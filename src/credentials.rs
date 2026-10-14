//! Process credentials: capabilities, `no_new_privileges`, and the session
//! keyring.
//!
//! Spec: `../spec/subsystems/security-credentials.md`,
//! `../spec/KERNEL_INTERFACES.md` §1.3. Capability parsing happens in the
//! parent; [`apply`] runs on the allocation-free child path using only raw
//! syscalls and stack data.

#![allow(dead_code)]

use crate::config::Capabilities as ConfigCaps;
use crate::error::{CrageError, Result};
use crate::process::{ChildError, ChildResult};
use crate::sys;
use std::ffi::CString;

/// `_LINUX_CAPABILITY_VERSION_3`.
const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// `PR_SET_KEEPCAPS`.
const PR_SET_KEEPCAPS: i32 = 8;
/// `PR_CAPBSET_READ`.
const PR_CAPBSET_READ: i32 = 23;
/// `PR_CAPBSET_DROP`.
const PR_CAPBSET_DROP: i32 = 24;
/// `PR_SET_NO_NEW_PRIVS`.
const PR_SET_NO_NEW_PRIVS: i32 = 38;
/// `PR_GET_NO_NEW_PRIVS`.
const PR_GET_NO_NEW_PRIVS: i32 = 39;
/// `PR_CAP_AMBIENT`.
const PR_CAP_AMBIENT: i32 = 47;
/// `PR_CAP_AMBIENT_RAISE`.
const PR_CAP_AMBIENT_RAISE: i32 = 2;
/// `PR_CAP_AMBIENT_CLEAR_ALL`.
const PR_CAP_AMBIENT_CLEAR_ALL: i32 = 4;

/// `KEYCTL_JOIN_SESSION_KEYRING`.
const KEYCTL_JOIN_SESSION_KEYRING: i64 = 1;
/// `__NR_keyctl` on x86_64.
#[cfg(target_arch = "x86_64")]
const SYS_KEYCTL: i64 = 250;
/// `__NR_keyctl` on aarch64.
#[cfg(target_arch = "aarch64")]
const SYS_KEYCTL: i64 = 219;

const EINVAL: i32 = 22;
const EPERM: i32 = 1;
const ENOSYS: i32 = 38;

/// `struct __user_cap_header_struct`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CapHeader {
    pub version: u32,
    pub pid: i32,
}

/// `struct __user_cap_data_struct`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CapData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

/// Parsed capability bitmasks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapSets {
    pub bounding: u64,
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
    pub ambient: u64,
}

/// Pre-resolved credential data (built in the parent, applied in the child).
#[derive(Clone, Debug)]
pub struct CredentialSetup {
    pub caps: CapSets,
    pub uid: u32,
    pub gid: u32,
    pub no_new_privs: bool,
    pub keyring: Option<CString>,
    pub no_new_keyring: bool,
}

/// Capability name -> bit index (`libcrun_init_caps` name table).
pub fn cap_index(name: &str) -> Option<u32> {
    Some(match name {
        "CAP_CHOWN" => 0,
        "CAP_DAC_OVERRIDE" => 1,
        "CAP_DAC_READ_SEARCH" => 2,
        "CAP_FOWNER" => 3,
        "CAP_FSETID" => 4,
        "CAP_KILL" => 5,
        "CAP_SETGID" => 6,
        "CAP_SETUID" => 7,
        "CAP_SETPCAP" => 8,
        "CAP_LINUX_IMMUTABLE" => 9,
        "CAP_NET_BIND_SERVICE" => 10,
        "CAP_NET_BROADCAST" => 11,
        "CAP_NET_ADMIN" => 12,
        "CAP_NET_RAW" => 13,
        "CAP_IPC_LOCK" => 14,
        "CAP_IPC_OWNER" => 15,
        "CAP_SYS_MODULE" => 16,
        "CAP_SYS_RAWIO" => 17,
        "CAP_SYS_CHROOT" => 18,
        "CAP_SYS_PTRACE" => 19,
        "CAP_SYS_PACCT" => 20,
        "CAP_SYS_ADMIN" => 21,
        "CAP_SYS_BOOT" => 22,
        "CAP_SYS_NICE" => 23,
        "CAP_SYS_RESOURCE" => 24,
        "CAP_SYS_TIME" => 25,
        "CAP_SYS_TTY_CONFIG" => 26,
        "CAP_MKNOD" => 27,
        "CAP_LEASE" => 28,
        "CAP_AUDIT_WRITE" => 29,
        "CAP_AUDIT_CONTROL" => 30,
        "CAP_SETFCAP" => 31,
        "CAP_MAC_OVERRIDE" => 32,
        "CAP_MAC_ADMIN" => 33,
        "CAP_SYSLOG" => 34,
        "CAP_WAKE_ALARM" => 35,
        "CAP_BLOCK_SUSPEND" => 36,
        "CAP_AUDIT_READ" => 37,
        "CAP_PERFMON" => 38,
        "CAP_BPF" => 39,
        "CAP_CHECKPOINT_RESTORE" => 40,
        _ => return None,
    })
}

fn mask(names: &[String]) -> Result<u64> {
    let mut value = 0u64;
    for name in names {
        let index = cap_index(name)
            .ok_or_else(|| CrageError::new(0, format!("unknown capability `{name}`")))?;
        if index < 64 {
            value |= 1u64 << index;
        }
    }
    Ok(value)
}

/// Parse OCI capability sets into bitmasks.
pub fn parse_capabilities(caps: &ConfigCaps) -> Result<CapSets> {
    Ok(CapSets {
        bounding: mask(&caps.bounding)?,
        effective: mask(&caps.effective)?,
        permitted: mask(&caps.permitted)?,
        inheritable: mask(&caps.inheritable)?,
        ambient: mask(&caps.ambient)?,
    })
}

/// Read `/proc/sys/kernel/cap_last_cap` (allocation-free).
fn read_cap_last_cap() -> u32 {
    // SAFETY: opening a fixed NUL-terminated path.
    let fd = unsafe {
        sys::open(
            b"/proc/sys/kernel/cap_last_cap\0".as_ptr() as *const std::os::raw::c_char,
            0,
            0,
        )
    };
    if fd < 0 {
        return 40;
    }
    let mut buf = [0u8; 16];
    // SAFETY: reading into a stack buffer.
    let n = unsafe { sys::read(fd, buf.as_mut_ptr() as *mut core::ffi::c_void, buf.len()) };
    // SAFETY: closing the fd.
    unsafe {
        sys::close(fd);
    }
    if n <= 0 {
        return 40;
    }
    let mut value = 0u32;
    for &b in &buf[..n as usize] {
        if b.is_ascii_digit() {
            value = value * 10 + (b - b'0') as u32;
        } else {
            break;
        }
    }
    value
}

fn prctl(option: i32, a: usize, b: usize, c: usize, d: usize) -> i32 {
    // SAFETY: prctl with numeric arguments.
    unsafe { sys::prctl(option, a, b, c, d) }
}

fn capget(hdr: &mut CapHeader, data: &mut [CapData; 2]) -> i32 {
    // SAFETY: valid out-pointers for the capability ABI.
    unsafe {
        sys::capget(
            hdr as *mut CapHeader as *mut core::ffi::c_void,
            data.as_mut_ptr() as *mut core::ffi::c_void,
        )
    }
}

/// Current effective/permitted/inheritable masks (used by tests and `exec`).
pub fn capget_current() -> ChildResult<CapSets> {
    let mut hdr = CapHeader {
        version: CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    if capget(&mut hdr, &mut data) < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "capget",
        });
    }
    Ok(CapSets {
        effective: (data[0].effective as u64) | ((data[1].effective as u64) << 32),
        permitted: (data[0].permitted as u64) | ((data[1].permitted as u64) << 32),
        inheritable: (data[0].inheritable as u64) | ((data[1].inheritable as u64) << 32),
        ..CapSets::default()
    })
}

/// Read whether `cap` is in the bounding set (or -1 on error).
pub fn cap_bounding_read(cap: u32) -> i32 {
    prctl(PR_CAPBSET_READ, cap as usize, 0, 0, 0)
}

/// Apply the credential model in the REQUIRED order
/// (`set_required_caps`, `linux.c:4897`).
pub fn apply(setup: &CredentialSetup) -> ChildResult<()> {
    let cap_last = read_cap_last_cap();

    // 1. Drop bounding capabilities not present in the configured set.
    for cap in 0..=cap_last {
        if setup.caps.bounding & (1u64 << cap) == 0
            && prctl(PR_CAPBSET_DROP, cap as usize, 0, 0, 0) < 0
            && sys::errno() != EINVAL
        {
            return Err(ChildError {
                errno: sys::errno(),
                msg: "prctl drop bounding",
            });
        }
    }

    // 2. Retain permitted across the setuid.
    if prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "prctl set KEEPCAPS",
        });
    }

    // 3/4. Drop group then user.
    if unsafe { sys::setresgid(setup.gid, setup.gid, setup.gid) } < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "setresgid",
        });
    }
    if unsafe { sys::setresuid(setup.uid, setup.uid, setup.uid) } < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "setresuid",
        });
    }

    // 5. Restore the configured capability sets.
    let mut hdr = CapHeader {
        version: CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    data[0].effective = setup.caps.effective as u32;
    data[1].effective = (setup.caps.effective >> 32) as u32;
    data[0].permitted = setup.caps.permitted as u32;
    data[1].permitted = (setup.caps.permitted >> 32) as u32;
    data[0].inheritable = setup.caps.inheritable as u32;
    data[1].inheritable = (setup.caps.inheritable >> 32) as u32;
    // SAFETY: valid header/data for the capability ABI.
    if unsafe {
        sys::capset(
            &mut hdr as *mut CapHeader as *const core::ffi::c_void,
            data.as_ptr() as *const core::ffi::c_void,
        )
    } < 0
    {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "capset",
        });
    }

    // 6. Ambient caps: clear all, then raise each configured one, tolerating
    // EINVAL/EPERM (the kernel enforces ambient <= permitted & inheritable).
    let clear = prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL as usize, 0, 0, 0);
    if clear < 0 && sys::errno() != EINVAL && sys::errno() != EPERM {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "prctl reset ambient",
        });
    }
    for cap in 0..=cap_last {
        if setup.caps.ambient & (1u64 << cap) == 0 {
            continue;
        }
        if prctl(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_RAISE as usize,
            cap as usize,
            0,
            0,
        ) < 0
            && sys::errno() != EINVAL
            && sys::errno() != EPERM
        {
            return Err(ChildError {
                errno: sys::errno(),
                msg: "prctl ambient raise",
            });
        }
    }

    // 7. no_new_privileges (irreversible).
    if setup.no_new_privs && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "prctl set no new privs",
        });
    }

    // Session keyring: ENOSYS is a warning, not fatal (spec §7.6).
    if !setup.no_new_keyring {
        let name = setup
            .keyring
            .as_ref()
            .map(|c| c.as_ptr())
            .unwrap_or(std::ptr::null());
        // SAFETY: `name` is a valid C string or NULL.
        let r = unsafe { sys::syscall(SYS_KEYCTL, KEYCTL_JOIN_SESSION_KEYRING, name, 0i64) };
        let _ = r; // ENOSYS/EPERM are non-fatal.
    }

    Ok(())
}

/// `PR_GET_NO_NEW_PRIVS` (used by tests).
pub fn get_no_new_privs() -> i32 {
    prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps() -> ConfigCaps {
        ConfigCaps::default()
    }

    #[test]
    fn parses_known_caps() {
        let mut c = caps();
        c.bounding = vec!["CAP_NET_BIND_SERVICE".to_owned(), "CAP_CHOWN".to_owned()];
        c.effective = vec!["CAP_NET_BIND_SERVICE".to_owned()];
        let parsed = parse_capabilities(&c).unwrap();
        assert_eq!(parsed.bounding, (1 << 10) | (1 << 0));
        assert_eq!(parsed.effective, 1 << 10);
    }

    #[test]
    fn rejects_unknown_cap() {
        let mut c = caps();
        c.bounding = vec!["CAP_NOT_REAL".to_owned()];
        let err = parse_capabilities(&c).unwrap_err();
        assert!(
            err.to_string()
                .contains("unknown capability `CAP_NOT_REAL`"),
            "{err}"
        );
    }

    #[test]
    fn empty_caps_are_zero() {
        let parsed = parse_capabilities(&caps()).unwrap();
        assert_eq!(parsed, CapSets::default());
    }

    #[test]
    fn cap_index_is_stable() {
        assert_eq!(cap_index("CAP_CHOWN"), Some(0));
        assert_eq!(cap_index("CAP_NET_BIND_SERVICE"), Some(10));
        assert_eq!(cap_index("CAP_SYS_ADMIN"), Some(21));
        assert_eq!(cap_index("CAP_CHECKPOINT_RESTORE"), Some(40));
        assert_eq!(cap_index("bogus"), None);
    }
}
