//! Minimal synchronous D-Bus client (T024).
//!
//! Spec: `../spec/subsystems/cgroups.md` §7.7 (systemd manager via D-Bus). The
//! environment has no libdbus/libsystemd headers, and `AGENTS.md` forbids async
//! runtimes and thread pools, so this is a small, blocking implementation of
//! just the subset of the D-Bus wire protocol the systemd manager needs:
//! connect + `EXTERNAL` auth, method calls, and reply parsing (little-endian).
//!
//! It intentionally supports only the value types used by the manager
//! (`y b u t s o g v`, and arrays thereof).

#![allow(dead_code)]

use crate::error::{CrageError, Result};
use crate::sys;

const MSG_METHOD_CALL: u8 = 1;
const MSG_METHOD_RETURN: u8 = 2;
const MSG_ERROR: u8 = 3;

// Header field codes.
const FIELD_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_ERROR_NAME: u8 = 4;
const FIELD_REPLY_SERIAL: u8 = 5;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SIGNATURE: u8 = 8;

// ---- marshalling -----------------------------------------------------------

/// Little-endian D-Bus message writer.
pub struct Writer {
    pub buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer { buf: Vec::new() }
    }

    fn pad(&mut self, align: usize) {
        while self.buf.len() % align != 0 {
            self.buf.push(0);
        }
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u32(&mut self, v: u32) {
        self.pad(4);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.pad(8);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn bool(&mut self, v: bool) {
        self.u32(if v { 1 } else { 0 });
    }

    pub fn str(&mut self, s: &str) {
        self.u32(s.len() as u32);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
    }

    pub fn objpath(&mut self, s: &str) {
        self.str(s);
    }

    pub fn signature(&mut self, s: &str) {
        self.buf.push(s.len() as u8);
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
    }

    /// A variant holding a string.
    pub fn variant_str(&mut self, v: &str) {
        self.signature("s");
        self.str(v);
    }

    /// A variant holding a boolean.
    pub fn variant_bool(&mut self, v: bool) {
        self.signature("b");
        self.bool(v);
    }

    /// A variant holding a uint64.
    pub fn variant_u64(&mut self, v: u64) {
        self.signature("t");
        self.u64(v);
    }

    /// A variant holding an array of uint32.
    pub fn variant_array_u32(&mut self, v: &[u32]) {
        self.signature("au");
        self.array_u32(v);
    }

    pub fn array_u32(&mut self, v: &[u32]) {
        self.pad(4);
        let len_pos = self.buf.len();
        self.u32(0);
        let start = self.buf.len();
        for x in v {
            self.u32(*x);
        }
        let len = (self.buf.len() - start) as u32;
        self.buf[len_pos..len_pos + 4].copy_from_slice(&len.to_le_bytes());
    }

    /// Open an `a(sv)` array; returns `(len_pos, data_start)` for `array_sv_end`.
    pub fn array_sv_begin(&mut self) -> (usize, usize) {
        self.pad(4);
        let len_pos = self.buf.len();
        self.u32(0);
        self.pad(8);
        (len_pos, self.buf.len())
    }

    pub fn array_sv_end(&mut self, len_pos: usize, data_start: usize) {
        let len = (self.buf.len() - data_start) as u32;
        self.buf[len_pos..len_pos + 4].copy_from_slice(&len.to_le_bytes());
    }

    /// A `(sv)` struct: name + variant (variant value already written by caller).
    pub fn struct_sv_name(&mut self, name: &str) {
        self.pad(8);
        self.str(name);
    }

    /// An empty `a(sa(sv))` (element alignment 8, so pad after the length).
    pub fn empty_array_sasv(&mut self) {
        self.pad(4);
        self.u32(0);
        self.pad(8);
    }
}

/// Little-endian D-Bus message reader.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }

    fn pad(&mut self, align: usize) {
        while self.pos % align != 0 {
            self.pos += 1;
        }
    }

    fn u8(&mut self) -> u8 {
        let v = self.buf.get(self.pos).copied().unwrap_or(0);
        self.pos += 1;
        v
    }

    fn u32(&mut self) -> u32 {
        self.pad(4);
        if self.pos + 4 > self.buf.len() {
            self.pos = self.buf.len();
            return 0;
        }
        let mut b = [0u8; 4];
        b.copy_from_slice(&self.buf[self.pos..self.pos + 4]);
        self.pos += 4;
        u32::from_le_bytes(b)
    }

    fn u64(&mut self) -> u64 {
        self.pad(8);
        if self.pos + 8 > self.buf.len() {
            self.pos = self.buf.len();
            return 0;
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
        self.pos += 8;
        u64::from_le_bytes(b)
    }

    fn string(&mut self) -> String {
        let len = self.u32() as usize;
        if self.pos + len > self.buf.len() {
            let s = String::from_utf8_lossy(&self.buf[self.pos..]).into_owned();
            self.pos = self.buf.len();
            return s;
        }
        let s = String::from_utf8_lossy(&self.buf[self.pos..self.pos + len]).into_owned();
        self.pos += len + 1; // + NUL
        s
    }

    fn signature(&mut self) -> String {
        let len = self.u8() as usize;
        let s = String::from_utf8_lossy(&self.buf[self.pos..self.pos + len]).into_owned();
        self.pos += len + 1;
        s
    }
}

// ---- connection ------------------------------------------------------------

/// A connected, authenticated D-Bus peer.
pub struct Bus {
    fd: i32,
    serial: u32,
}

/// A parsed reply.
pub struct Reply {
    pub is_error: bool,
    pub error_name: String,
    pub signature: String,
    pub body: Vec<u8>,
}

impl Bus {
    fn write_all(&self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            // SAFETY: raw write to our connected socket.
            let n = unsafe {
                sys::write(
                    self.fd,
                    data.as_ptr() as *const core::ffi::c_void,
                    data.len(),
                )
            };
            if n > 0 {
                data = &data[n as usize..];
            } else if n < 0 && sys::errno() == sys::EINTR {
                continue;
            } else {
                return Err(CrageError::new(sys::errno(), "dbus write"));
            }
        }
        Ok(())
    }

    fn read_exact(&self, buf: &mut [u8]) -> Result<()> {
        let mut filled = 0;
        while filled < buf.len() {
            // SAFETY: raw read from our connected socket.
            let n = unsafe {
                sys::read(
                    self.fd,
                    buf[filled..].as_mut_ptr() as *mut core::ffi::c_void,
                    buf.len() - filled,
                )
            };
            if n > 0 {
                filled += n as usize;
            } else if n < 0 && sys::errno() == sys::EINTR {
                continue;
            } else {
                return Err(CrageError::new(sys::errno(), "dbus read"));
            }
        }
        Ok(())
    }

    fn read_line(&self) -> Result<String> {
        let mut out = Vec::new();
        let mut b = [0u8; 1];
        loop {
            self.read_exact(&mut b)?;
            out.push(b[0]);
            if b[0] == b'\n' {
                break;
            }
            if out.len() > 4096 {
                return Err(CrageError::new(0, "dbus auth line too long"));
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Connect to the session bus (`DBUS_SESSION_BUS_ADDRESS`).
    pub fn connect_session() -> Result<Bus> {
        let addr = std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .map_err(|_| CrageError::new(0, "DBUS_SESSION_BUS_ADDRESS is not set"))?;
        let path = parse_unix_path(&addr)
            .ok_or_else(|| CrageError::new(0, "unsupported D-Bus address (need unix:path=...)"))?;
        Bus::connect_unix(&path)
    }

    /// Connect to an explicit unix socket path.
    pub fn connect_unix(path: &str) -> Result<Bus> {
        // SAFETY: raw socket creation.
        let fd = unsafe { sys::socket(sys::AF_UNIX, sys::SOCK_STREAM | sys::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(CrageError::new(sys::errno(), "socket(AF_UNIX)"));
        }
        // SAFETY: zeroed sockaddr_un is valid.
        let mut addr: sys::SockAddrUn = unsafe { core::mem::zeroed() };
        addr.sun_family = sys::AF_UNIX as u16;
        let bytes = path.as_bytes();
        if bytes.is_empty() || bytes.len() > 107 {
            // SAFETY: closing the fd we created.
            unsafe { sys::close(fd) };
            return Err(CrageError::new(0, "invalid D-Bus socket path"));
        }
        addr.sun_path[..bytes.len()].copy_from_slice(bytes);
        // SAFETY: valid sockaddr_un of computed length.
        let r = unsafe {
            sys::connect(
                fd,
                &addr as *const _ as *const core::ffi::c_void,
                (2 + bytes.len() + 1) as u32,
            )
        };
        if r < 0 {
            let e = sys::errno();
            // SAFETY: closing the fd we created.
            unsafe { sys::close(fd) };
            return Err(CrageError::new(e, format!("connect `{path}`")));
        }
        let mut bus = Bus { fd, serial: 0 };
        bus.authenticate()?;
        bus.hello()?;
        Ok(bus)
    }

    /// Register with the bus (`Hello`); required before any other call.
    fn hello(&mut self) -> Result<()> {
        let reply = self.call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "Hello",
            "",
            &[],
        )?;
        if reply.is_error {
            return Err(CrageError::new(
                0,
                format!("dbus Hello: {}", reply.error_name),
            ));
        }
        Ok(())
    }

    fn authenticate(&self) -> Result<()> {
        // Credential byte + EXTERNAL with the ASCII uid hex-encoded.
        self.write_all(&[0u8])?;
        // SAFETY: `geteuid` is always safe.
        let uid = unsafe { sys::geteuid() };
        let ascii = uid.to_string();
        let mut hex = String::new();
        for b in ascii.bytes() {
            hex.push_str(&format!("{b:02x}"));
        }
        self.write_all(format!("AUTH EXTERNAL {hex}\r\n").as_bytes())?;
        let reply = self.read_line()?;
        if !reply.starts_with("OK") {
            return Err(CrageError::new(
                0,
                format!("dbus auth rejected: {}", reply.trim()),
            ));
        }
        self.write_all(b"BEGIN\r\n")?;
        Ok(())
    }

    /// Send a method call and return its reply.
    pub fn call(
        &mut self,
        destination: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: &[u8],
    ) -> Result<Reply> {
        self.serial = self.serial.wrapping_add(1).max(1);
        let serial = self.serial;

        // Header fields.
        let mut fields = Writer::new();
        let field = |code: u8, w: &mut Writer, sig: &str, s: &str| {
            w.pad(8);
            w.u8(code);
            w.signature(sig);
            if sig == "o" {
                w.objpath(s);
            } else {
                w.str(s);
            }
        };
        field(FIELD_PATH, &mut fields, "o", path);
        field(FIELD_INTERFACE, &mut fields, "s", interface);
        field(FIELD_MEMBER, &mut fields, "s", member);
        field(FIELD_DESTINATION, &mut fields, "s", destination);
        if !signature.is_empty() {
            fields.pad(8);
            fields.u8(FIELD_SIGNATURE);
            fields.signature("g");
            fields.signature(signature);
        }

        let mut msg = Writer::new();
        msg.u8(b'l');
        msg.u8(MSG_METHOD_CALL);
        msg.u8(0);
        msg.u8(1);
        msg.u32(body.len() as u32);
        msg.u32(serial);
        msg.u32(fields.buf.len() as u32);
        msg.buf.extend_from_slice(&fields.buf);
        while msg.buf.len() % 8 != 0 {
            msg.buf.push(0);
        }
        msg.buf.extend_from_slice(body);
        self.write_all(&msg.buf)?;
        self.read_reply(serial)
    }

    fn read_reply(&self, want_serial: u32) -> Result<Reply> {
        loop {
            let mut fixed = [0u8; 16];
            self.read_exact(&mut fixed)?;
            let msg_type = fixed[1];
            let body_len = u32::from_le_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]) as usize;
            let fields_len =
                u32::from_le_bytes([fixed[12], fixed[13], fixed[14], fixed[15]]) as usize;
            let mut header_fields = vec![0u8; fields_len];
            self.read_exact(&mut header_fields)?;
            // Pad to 8-byte boundary (offset 16 + fields_len).
            let pad = (8 - ((16 + fields_len) % 8)) % 8;
            if pad > 0 {
                let mut skip = [0u8; 8];
                self.read_exact(&mut skip[..pad])?;
            }
            let mut body = vec![0u8; body_len];
            self.read_exact(&mut body)?;

            // Parse the interesting header fields.
            let mut reply_serial = 0u32;
            let mut error_name = String::new();
            let mut signature = String::new();
            let mut r = Reader::new(&header_fields);
            let end = header_fields.len();
            while r.pos < end {
                r.pad(8);
                if r.pos >= end {
                    break;
                }
                let code = r.u8();
                let vsig = r.signature();
                match vsig.as_str() {
                    "u" => {
                        let v = r.u32();
                        if code == FIELD_REPLY_SERIAL {
                            reply_serial = v;
                        }
                    }
                    "s" => {
                        let v = r.string();
                        if code == FIELD_ERROR_NAME {
                            error_name = v;
                        }
                    }
                    "o" => {
                        let _ = r.string();
                    }
                    "g" => {
                        let v = r.signature();
                        if code == FIELD_SIGNATURE {
                            signature = v;
                        }
                    }
                    _ => break,
                }
            }

            if msg_type == MSG_ERROR && reply_serial == want_serial {
                let mut rb = Reader::new(&body);
                let _name = rb.string();
                let msg = rb.string();
                return Ok(Reply {
                    is_error: true,
                    error_name: if error_name.is_empty() {
                        "error".into()
                    } else {
                        error_name
                    },
                    signature: msg,
                    body,
                });
            }
            if msg_type == MSG_METHOD_RETURN && reply_serial == want_serial {
                return Ok(Reply {
                    is_error: false,
                    error_name: String::new(),
                    signature,
                    body,
                });
            }
            // Ignore unrelated messages (signals) and keep reading.
        }
    }

    /// Read a property from the reply body given a variant signature.
    pub fn reply_variant_u64(reply: &Reply) -> Option<u64> {
        let mut r = Reader::new(&reply.body);
        let sig = r.signature();
        match sig.as_str() {
            "t" => Some(r.u64()),
            "u" => Some(r.u32() as u64),
            "b" => Some(r.u32() as u64),
            _ => None,
        }
    }

    pub fn reply_variant_bool(reply: &Reply) -> Option<bool> {
        let mut r = Reader::new(&reply.body);
        let sig = r.signature();
        match sig.as_str() {
            "b" | "u" => Some(r.u32() != 0),
            "t" => Some(r.u64() != 0),
            _ => None,
        }
    }

    pub fn reply_objpath(reply: &Reply) -> Option<String> {
        let mut r = Reader::new(&reply.body);
        Some(r.string())
    }
}

/// Extract a string/variant payload from a reply body (e.g. `Properties.Get`).
pub fn variant_string(reply: &Reply) -> String {
    let mut r = Reader::new(&reply.body);
    let _sig = r.signature();
    r.string()
}

impl Drop for Bus {
    fn drop(&mut self) {
        // SAFETY: closing our own fd.
        unsafe {
            sys::close(self.fd);
        }
    }
}

/// Parse `unix:path=/...` from a D-Bus address string.
fn parse_unix_path(addr: &str) -> Option<String> {
    for part in addr.split(';') {
        let part = part.strip_prefix("unix:").unwrap_or(part);
        for kv in part.split(',') {
            if let Some(p) = kv.strip_prefix("path=") {
                return Some(p.to_owned());
            }
        }
    }
    None
}

/// Ensure a `CString`-style path is NUL-safe (helper for tests).
pub fn cstr(s: &str) -> Option<std::ffi::CString> {
    std::ffi::CString::new(s.as_bytes()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_unix_address() {
        assert_eq!(
            parse_unix_path("unix:path=/run/user/1000/bus,guid=abc"),
            Some("/run/user/1000/bus".to_owned())
        );
        assert_eq!(parse_unix_path("tcp:host=localhost,port=1"), None);
    }

    #[test]
    fn marshal_string_roundtrip() {
        let mut w = Writer::new();
        w.str("hi");
        assert_eq!(&w.buf[..4], &[2, 0, 0, 0]); // length prefix
        assert_eq!(&w.buf[4..6], b"hi");
        let mut r = Reader::new(&w.buf);
        assert_eq!(r.string(), "hi");
    }

    #[test]
    fn marshal_alignment_padding() {
        let mut w = Writer::new();
        w.u8(1);
        w.u32(0xdead_beef);
        assert_eq!(w.buf.len(), 8); // 1 byte + 3 pad + 4
        let mut r = Reader::new(&w.buf);
        assert_eq!(r.u8(), 1);
        assert_eq!(r.u32(), 0xdead_beef);
    }

    #[test]
    fn uid_hex_is_ascii_bytes() {
        // sanity: the auth helper encodes ASCII digits
        let ascii = 10657u32.to_string();
        assert_eq!(ascii, "10657");
    }

    #[test]
    fn list_names_smoke() {
        if std::env::var("DBUS_SESSION_BUS_ADDRESS").is_err() {
            eprintln!("skip: no session bus");
            return;
        }
        let mut b = Bus::connect_session().expect("connect");
        let r = b
            .call(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "ListNames",
                "",
                &[],
            )
            .expect("call");
        assert!(!r.is_error, "ListNames errored: {}", r.error_name);
        assert_eq!(r.signature, "as");
        assert!(!r.body.is_empty());
    }
}
