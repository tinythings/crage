//! OCI `linux.seccomp` compilation and application (T019).
//!
//! Spec: `../spec/subsystems/seccomp.md`. A classic-BPF filter is generated in
//! the parent and installed on the container init via `seccomp(2)` after
//! capabilities. Argument filters, notify/listener, caching and precompiled BPF
//! are deferred (see the task's verification debt).

#![allow(dead_code)]

use crate::config::Seccomp;
use crate::error::{CrageError, Result};
use crate::process::{ChildError, ChildResult};
use crate::sys;

/// A classic-BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// `struct sock_fprog`.
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const LD_W_ABS: u16 = 0x20;
const JEQ_K: u16 = 0x15;
const RET_K: u16 = 0x06;

const FILTER_FLAG_TSYNC: u32 = 1;
const FILTER_FLAG_LOG: u32 = 2;
const FILTER_FLAG_SPEC_ALLOW: u32 = 4;
const FILTER_FLAG_WAIT_KILLABLE_RECV: u32 = 32;

const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_NATIVE: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_NATIVE: u32 = 0xC000_00B7;

fn action_from_name(name: &str, errno: Option<u32>) -> Result<u32> {
    let name = name.trim();
    let name = name.strip_prefix("SCMP_ACT_").unwrap_or(name);
    if errno.is_some() && !matches!(name, "ERRNO" | "TRACE") {
        return Err(CrageError::new(
            0,
            format!("errnoRet is only valid for ERRNO/TRACE, not `{name}`"),
        ));
    }
    Ok(match name {
        "ALLOW" => SECCOMP_RET_ALLOW,
        "KILL" | "KILL_THREAD" => SECCOMP_RET_KILL_THREAD,
        "KILL_PROCESS" => SECCOMP_RET_KILL_PROCESS,
        "TRAP" => SECCOMP_RET_TRAP,
        "ERRNO" => SECCOMP_RET_ERRNO | (errno.unwrap_or(1) & 0xffff),
        "TRACE" => SECCOMP_RET_TRACE | (errno.unwrap_or(0) & 0xffff),
        "LOG" => SECCOMP_RET_LOG,
        "NOTIFY" => SECCOMP_RET_USER_NOTIF,
        other => {
            return Err(CrageError::new(
                0,
                format!("unknown seccomp action `{other}`"),
            ))
        }
    })
}

/// Map `linux.seccomp.flags` to a `SECCOMP_SET_MODE_FILTER` flag mask.
/// Empty means the default `SPEC_ALLOW` (`seccomp.md` §7.4).
pub fn flags_from_spec(flags: &[String]) -> Result<u32> {
    if flags.is_empty() {
        return Ok(FILTER_FLAG_SPEC_ALLOW);
    }
    let mut mask = 0u32;
    for flag in flags {
        let flag = flag.trim().strip_prefix("SECCOMP_FILTER_FLAG_").unwrap_or(flag);
        mask |= match flag {
            "TSYNC" => FILTER_FLAG_TSYNC,
            "LOG" => FILTER_FLAG_LOG,
            "SPEC_ALLOW" => FILTER_FLAG_SPEC_ALLOW,
            "WAIT_KILLABLE_RECV" => FILTER_FLAG_WAIT_KILLABLE_RECV,
            other => {
                return Err(CrageError::new(
                    0,
                    format!("unknown seccomp flag `{other}`"),
                ))
            }
        };
    }
    Ok(mask)
}

/// Native syscall name -> number (subset; unknown names are reported).
fn syscall_nr(name: &str) -> Option<u32> {
    #[cfg(target_arch = "x86_64")]
    let nr = match name {
        "read" => 0,
        "write" => 1,
        "open" => 2,
        "close" => 3,
        "stat" => 4,
        "fstat" => 5,
        "lstat" => 6,
        "poll" => 7,
        "lseek" => 8,
        "mmap" => 9,
        "mprotect" => 10,
        "munmap" => 11,
        "brk" => 12,
        "rt_sigaction" => 13,
        "rt_sigprocmask" => 14,
        "ioctl" => 16,
        "pread64" => 17,
        "pwrite64" => 18,
        "readv" => 19,
        "writev" => 20,
        "access" => 21,
        "pipe" => 22,
        "select" => 23,
        "sched_yield" => 24,
        "mremap" => 25,
        "msync" => 26,
        "dup" => 32,
        "dup2" => 33,
        "nanosleep" => 35,
        "getpid" => 39,
        "getppid" => 110,
        "socket" => 41,
        "connect" => 42,
        "accept" => 43,
        "sendto" => 44,
        "recvfrom" => 45,
        "sendmsg" => 46,
        "recvmsg" => 47,
        "bind" => 49,
        "listen" => 50,
        "setsockopt" => 54,
        "getsockopt" => 55,
        "clone" => 56,
        "fork" => 57,
        "vfork" => 58,
        "execve" => 59,
        "exit" => 60,
        "wait4" => 61,
        "kill" => 62,
        "uname" => 63,
        "fcntl" => 72,
        "getcwd" => 79,
        "chdir" => 80,
        "mkdir" => 83,
        "rmdir" => 84,
        "creat" => 85,
        "link" => 86,
        "unlink" => 87,
        "chmod" => 90,
        "chown" => 92,
        "getuid" => 102,
        "getgid" => 104,
        "geteuid" => 107,
        "getegid" => 108,
        "setuid" => 105,
        "setgid" => 106,
        "gettid" => 186,
        "futex" => 202,
        "set_tid_address" => 218,
        "openat" => 257,
        "newfstatat" => 262,
        "unlinkat" => 263,
        "mkdirat" => 258,
        "fchmodat" => 268,
        "fchownat" => 260,
        "execveat" => 322,
        "prlimit64" => 302,
        "getrandom" => 318,
        "rseq" => 334,
        "clone3" => 435,
        "close_range" => 436,
        _ => return None,
    };
    #[cfg(target_arch = "aarch64")]
    let nr = match name {
        "read" => 63,
        "write" => 64,
        "close" => 57,
        "getpid" => 172,
        "getppid" => 173,
        "clone" => 220,
        "execve" => 221,
        "exit" => 93,
        "openat" => 56,
        "futex" => 98,
        "prlimit64" => 261,
        "getrandom" => 278,
        "rseq" => 293,
        "clone3" => 435,
        "close_range" => 436,
        _ => return None,
    };
    Some(nr)
}

/// Compile an OCI seccomp profile into a classic-BPF program.
///
/// `strict_unknown` is the `run.oci.seccomp_fail_unknown_syscall` annotation:
/// when false, unknown syscall names are skipped (default); when true they are
/// an error (`seccomp.md` §7.3, §9).
pub fn compile(sec: &Seccomp, strict_unknown: bool) -> Result<Vec<SockFilter>> {
    if sec.default_action.is_empty() {
        return Err(CrageError::new(0, "seccomp `defaultAction` is required"));
    }
    let default = action_from_name(&sec.default_action, sec.default_errno)?;

    let mut rules: Vec<(u32, u32)> = Vec::new();
    for sc in &sec.syscalls {
        let action = action_from_name(&sc.action, sc.errno)?;
        if !sc.args.is_empty() {
            return Err(CrageError::new(
                0,
                "seccomp argument filters are not implemented",
            ));
        }
        if action == default {
            continue;
        }
        for name in &sc.names {
            match syscall_nr(name) {
                Some(nr) => rules.push((nr, action)),
                None if strict_unknown => {
                    return Err(CrageError::new(0, format!("unknown syscall `{name}`")))
                }
                // Unknown syscalls default to skip (`seccomp.md` §12).
                None => continue,
            }
        }
    }

    let mut prog = Vec::with_capacity(5 + rules.len() * 2);
    // Validate the audit architecture; foreign archs get the default action.
    prog.push(SockFilter {
        code: LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    prog.push(SockFilter {
        code: JEQ_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH_NATIVE,
    });
    prog.push(SockFilter {
        code: RET_K,
        jt: 0,
        jf: 0,
        k: default,
    });
    // Load the syscall number.
    prog.push(SockFilter {
        code: LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });
    for (nr, action) in &rules {
        prog.push(SockFilter {
            code: JEQ_K,
            jt: 0,
            jf: 1,
            k: *nr,
        });
        prog.push(SockFilter {
            code: RET_K,
            jt: 0,
            jf: 0,
            k: *action,
        });
    }
    prog.push(SockFilter {
        code: RET_K,
        jt: 0,
        jf: 0,
        k: default,
    });
    Ok(prog)
}

/// Install `prog` on the calling process with `flags`. Allocation-free.
pub fn apply(prog: &[SockFilter], flags: u32) -> ChildResult<()> {
    // SAFETY: `PR_SET_NO_NEW_PRIVS` is required to load a filter unprivileged.
    unsafe {
        sys::prctl(sys::PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize);
    }
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    // SAFETY: `fprog` points at a valid program for the duration of the call.
    let r = unsafe {
        sys::syscall(
            sys::SYS_SECCOMP,
            sys::SECCOMP_SET_MODE_FILTER as i64,
            flags as i64,
            &fprog as *const SockFprog as i64,
        ) as i32
    };
    if r == 0 {
        return Ok(());
    }
    // Retry without flags on EINVAL (`seccomp.md` §7.4).
    if sys::errno() == 22 {
        let r = unsafe {
            sys::syscall(
                sys::SYS_SECCOMP,
                sys::SECCOMP_SET_MODE_FILTER as i64,
                0i64,
                &fprog as *const SockFprog as i64,
            ) as i32
        };
        if r == 0 {
            return Ok(());
        }
    }
    Err(ChildError {
        errno: sys::errno(),
        msg: "seccomp",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Seccomp, SeccompSyscall};

    #[test]
    fn compiles_default_and_rule() {
        let sec = Seccomp {
            default_action: "SCMP_ACT_ERRNO".to_owned(),
            default_errno: Some(1),
            syscalls: vec![SeccompSyscall {
                names: vec!["getpid".to_owned()],
                action: "SCMP_ACT_ALLOW".to_owned(),
                ..SeccompSyscall::default()
            }],
            ..Seccomp::default()
        };
        let prog = compile(&sec, false).unwrap();
        // arch-check (3) + load nr (1) + one rule (2) + final default (1)
        assert_eq!(prog.len(), 7);
        assert_eq!(*prog.last().unwrap(), SockFilter { code: RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | 1 });
    }

    #[test]
    fn unknown_action_is_rejected() {
        let sec = Seccomp {
            default_action: "SCMP_ACT_BOGUS".to_owned(),
            ..Seccomp::default()
        };
        assert!(compile(&sec, false).is_err());
    }

    #[test]
    fn unknown_syscall_is_skipped_or_rejected() {
        let sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            syscalls: vec![SeccompSyscall {
                names: vec!["not_a_syscall".to_owned()],
                action: "SCMP_ACT_ERRNO".to_owned(),
                ..SeccompSyscall::default()
            }],
            ..Seccomp::default()
        };
        assert!(compile(&sec, false).is_ok());
        assert!(compile(&sec, true).is_err());
    }

    #[test]
    fn errno_ret_on_non_errno_action_is_rejected() {
        let sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            syscalls: vec![SeccompSyscall {
                names: vec!["getpid".to_owned()],
                action: "SCMP_ACT_ALLOW".to_owned(),
                errno: Some(1),
                ..SeccompSyscall::default()
            }],
            ..Seccomp::default()
        };
        assert!(compile(&sec, false).is_err());
    }

    #[test]
    fn flags_default_and_reject_unknown() {
        assert_eq!(flags_from_spec(&[]).unwrap(), FILTER_FLAG_SPEC_ALLOW);
        assert_eq!(
            flags_from_spec(&["SECCOMP_FILTER_FLAG_LOG".to_owned()]).unwrap(),
            FILTER_FLAG_LOG
        );
        assert_eq!(
            flags_from_spec(&["TSYNC".to_owned(), "SPEC_ALLOW".to_owned()]).unwrap(),
            FILTER_FLAG_TSYNC | FILTER_FLAG_SPEC_ALLOW
        );
        assert!(flags_from_spec(&["BOGUS".to_owned()]).is_err());
    }

    #[test]
    fn missing_default_action_is_rejected() {
        assert!(compile(&Seccomp::default(), false).is_err());
    }
}
