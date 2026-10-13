//! OCI `linux.seccomp` compilation and application (T019).
//!
//! Spec: `../spec/subsystems/seccomp.md`. A classic-BPF filter is generated in
//! the parent and installed on the container init via `seccomp(2)` after
//! capabilities. Notify/listener, caching, and precompiled BPF are deferred
//! (see the task's verification debt).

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
const JGT_K: u16 = 0x25;
const JGE_K: u16 = 0x35;
const JSET_K: u16 = 0x45;
/// `BPF_ALU | BPF_AND | BPF_K` — mask the accumulator (`seccomp(2)` permits
/// ALU ops on the accumulator; libseccomp uses this for `SCMP_CMP_MASKED_EQ`).
const ALU_AND_K: u16 = 0x54;
const JA: u16 = 0x05;
const RET_K: u16 = 0x06;

/// `seccomp_data` offsets (`seccomp(2)`): nr, arch, then `args[0..6]`.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARGS: u32 = 16;
/// Size of one `args[]` entry (u64): low word at +0, high word at +4.
const ARG_SIZE: u32 = 8;

/// `SCMP_CMP_*` operator ids, as validated by [`arg_op`].
const ARG_CMP_NE: u8 = 1;
const ARG_CMP_LT: u8 = 2;
const ARG_CMP_LE: u8 = 3;
const ARG_CMP_EQ: u8 = 4;
const ARG_CMP_GE: u8 = 5;
const ARG_CMP_GT: u8 = 6;
const ARG_CMP_MASKED_EQ: u8 = 7;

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

const AUDIT_ARCH_X86: u32 = 0x4000_0003;
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
/// x32 uses the x86_64 audit architecture and marks the syscall number
/// instead.  It is not an audit-architecture value of its own.
const X32_SYSCALL_BIT: u32 = 0x4000_0000;
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_NATIVE: u32 = AUDIT_ARCH_X86_64;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_NATIVE: u32 = AUDIT_ARCH_AARCH64;

/// Linux's maximum classic-BPF instruction count for a seccomp filter.
const MAX_BPF_INSNS: usize = 4096;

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
        "ERRNO" => {
            let errno = errno.unwrap_or(1);
            if errno > 0xffff {
                return Err(CrageError::new(
                    0,
                    format!("seccomp errnoRet `{errno}` exceeds the 16-bit action data range"),
                ));
            }
            SECCOMP_RET_ERRNO | errno
        }
        "TRACE" => {
            let errno = errno.unwrap_or(0);
            if errno > 0xffff {
                return Err(CrageError::new(
                    0,
                    format!("seccomp errnoRet `{errno}` exceeds the 16-bit action data range"),
                ));
            }
            SECCOMP_RET_TRACE | errno
        }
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
        let flag = flag
            .trim()
            .strip_prefix("SECCOMP_FILTER_FLAG_")
            .unwrap_or(flag);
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

/// ABI-specific syscall table used by the compiler.  Tables are generated
/// from Linux UAPI headers and checked in beside this module; they are not a
/// runtime dependency on host headers or libseccomp.
type SyscallTable = &'static [(&'static str, u32)];

#[cfg(target_arch = "x86_64")]
const X86_64_SYSCALLS: SyscallTable = include!("seccomp_syscalls_x86_64.rs");
#[cfg(target_arch = "x86_64")]
const X86_SYSCALLS: SyscallTable = include!("seccomp_syscalls_x86.rs");
#[cfg(target_arch = "x86_64")]
const X32_SYSCALLS: SyscallTable = include!("seccomp_syscalls_x32.rs");
#[cfg(target_arch = "aarch64")]
const AARCH64_SYSCALLS: SyscallTable = include!("seccomp_syscalls_aarch64.rs");

/// Architectures for which this compiler has an ABI-specific syscall table.
/// Additional OCI names are parsed in the architecture stage below; they are
/// rejected rather than accepted without enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyscallArch {
    X86_64,
    X86,
    X32,
    Aarch64,
}

impl SyscallArch {
    fn name(self) -> &'static str {
        match self {
            SyscallArch::X86_64 => "x86_64",
            SyscallArch::X86 => "x86",
            SyscallArch::X32 => "x32",
            SyscallArch::Aarch64 => "aarch64",
        }
    }
}

#[cfg(target_arch = "x86_64")]
const NATIVE_SYSCALL_ARCH: SyscallArch = SyscallArch::X86_64;
#[cfg(target_arch = "aarch64")]
const NATIVE_SYSCALL_ARCH: SyscallArch = SyscallArch::Aarch64;

fn arch_from_name(name: &str) -> Result<SyscallArch> {
    let original = name.trim();
    let normalized = original.to_ascii_lowercase();
    let normalized = normalized
        .strip_prefix("scmp_arch_")
        .unwrap_or(normalized.as_str());
    let arch = match normalized {
        "x86_64" => SyscallArch::X86_64,
        "x86" => SyscallArch::X86,
        "x32" => SyscallArch::X32,
        "aarch64" => SyscallArch::Aarch64,
        _ => {
            return Err(CrageError::new(
                0,
                format!("unsupported seccomp architecture `{original}`"),
            ))
        }
    };
    #[cfg(target_arch = "x86_64")]
    let supported = matches!(
        arch,
        SyscallArch::X86_64 | SyscallArch::X86 | SyscallArch::X32
    );
    #[cfg(target_arch = "aarch64")]
    let supported = matches!(arch, SyscallArch::Aarch64);
    if !supported {
        return Err(CrageError::new(
            0,
            format!(
                "seccomp architecture `{original}` is unsupported by this {} build",
                NATIVE_SYSCALL_ARCH.name()
            ),
        ));
    }
    Ok(arch)
}

/// The native architecture is always present (as with `seccomp_init`), while
/// `architectures[]` can opt in supported compat ABIs.  Any ABI not selected
/// receives KILL_PROCESS rather than the profile default action.
fn selected_architectures(sec: &Seccomp) -> Result<Vec<SyscallArch>> {
    let mut result = vec![NATIVE_SYSCALL_ARCH];
    for name in &sec.architectures {
        let arch = arch_from_name(name)?;
        if !result.contains(&arch) {
            result.push(arch);
        }
    }
    Ok(result)
}

fn syscall_alias(name: &str) -> &str {
    // libseccomp accepts these established aliases while Linux UAPI uses the
    // canonical spelling in its syscall-number headers.
    match name {
        "fstatat" => "newfstatat",
        "llseek" => "_llseek",
        "sysctl" => "_sysctl",
        "newselect" => "_newselect",
        "sync_file_range2" => "sync_file_range",
        other => other,
    }
}

/// On i386, Linux retains the `socketcall(2)` and `ipc(2)` multiplexers even
/// where newer direct syscall numbers exist.  `seccomp_rule_add()` emits a
/// selector rule for those legacy entry points in addition to a direct rule;
/// without it, a raw `int $0x80` caller can bypass a rule named `socket`,
/// `semget`, and so on.  The selector is argument 0 of the multiplexer.
///
/// `ksys_ipc` first saves `call >> 16` as a version and dispatches on
/// `call & 0xffff`; its selector condition must consequently ignore the upper
/// version bits.  `socketcall` has no corresponding version field.
///
/// Argument comparisons supplied for the original syscall cannot be applied
/// to the pointed-to argument array.  A selector-only translation would widen
/// such a rule. For an allow rule under a denying default, do not synthesize a
/// selector-only allow; the legacy path instead follows explicit
/// `socketcall`/`ipc` rules and otherwise the default action. Other conditioned
/// translations fail closed in [`resolve_rules_for_arch`].
#[cfg(target_arch = "x86_64")]
fn x86_legacy_multiplexer(name: &str) -> Option<(u32, u32)> {
    const SOCKETCALL: u32 = 102;
    const IPC: u32 = 117;
    let selector = match syscall_alias(name) {
        "socket" => (SOCKETCALL, 1),
        "bind" => (SOCKETCALL, 2),
        "connect" => (SOCKETCALL, 3),
        "listen" => (SOCKETCALL, 4),
        "accept" => (SOCKETCALL, 5),
        "getsockname" => (SOCKETCALL, 6),
        "getpeername" => (SOCKETCALL, 7),
        "socketpair" => (SOCKETCALL, 8),
        "send" => (SOCKETCALL, 9),
        "recv" => (SOCKETCALL, 10),
        "sendto" => (SOCKETCALL, 11),
        "recvfrom" => (SOCKETCALL, 12),
        "shutdown" => (SOCKETCALL, 13),
        "setsockopt" => (SOCKETCALL, 14),
        "getsockopt" => (SOCKETCALL, 15),
        "sendmsg" => (SOCKETCALL, 16),
        "recvmsg" => (SOCKETCALL, 17),
        "accept4" => (SOCKETCALL, 18),
        "recvmmsg" => (SOCKETCALL, 19),
        "sendmmsg" => (SOCKETCALL, 20),
        "semop" => (IPC, 1),
        "semget" => (IPC, 2),
        "semctl" => (IPC, 3),
        "semtimedop" => (IPC, 4),
        "msgsnd" => (IPC, 11),
        "msgrcv" => (IPC, 12),
        "msgget" => (IPC, 13),
        "msgctl" => (IPC, 14),
        "shmat" => (IPC, 21),
        "shmdt" => (IPC, 22),
        "shmget" => (IPC, 23),
        "shmctl" => (IPC, 24),
        _ => return None,
    };
    Some(selector)
}

#[cfg(target_arch = "x86_64")]
fn seccomp_action_denies(action: u32) -> bool {
    matches!(
        action & 0xffff_0000,
        SECCOMP_RET_KILL_THREAD | SECCOMP_RET_KILL_PROCESS | SECCOMP_RET_TRAP | SECCOMP_RET_ERRNO
    )
}

fn lookup_syscall(table: SyscallTable, name: &str) -> Option<u32> {
    let name = syscall_alias(name);
    table
        .iter()
        .find(|(candidate, _)| *candidate == name)
        .map(|(_, nr)| *nr)
}

fn syscall_nr_for_arch(arch: SyscallArch, name: &str) -> Option<u32> {
    #[cfg(target_arch = "x86_64")]
    {
        return match arch {
            SyscallArch::X86_64 => lookup_syscall(X86_64_SYSCALLS, name),
            SyscallArch::X86 => lookup_syscall(X86_SYSCALLS, name),
            SyscallArch::X32 => lookup_syscall(X32_SYSCALLS, name),
            SyscallArch::Aarch64 => None,
        };
    }
    #[cfg(target_arch = "aarch64")]
    {
        return match arch {
            SyscallArch::Aarch64 => lookup_syscall(AARCH64_SYSCALLS, name),
            SyscallArch::X86_64 | SyscallArch::X86 | SyscallArch::X32 => None,
        };
    }
}

fn known_syscall(name: &str) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        return lookup_syscall(X86_64_SYSCALLS, name).is_some()
            || lookup_syscall(X86_SYSCALLS, name).is_some()
            || lookup_syscall(X32_SYSCALLS, name).is_some();
    }
    #[cfg(target_arch = "aarch64")]
    {
        return lookup_syscall(AARCH64_SYSCALLS, name).is_some();
    }
}

/// Native syscall name -> number.  Used by the native-only compiler path and
/// unit tests; architecture-aware compilation calls [`syscall_nr_for_arch`].
fn syscall_nr(name: &str) -> Option<u32> {
    syscall_nr_for_arch(NATIVE_SYSCALL_ARCH, name)
}

/// Resolve an OCI operator name to an `ARG_CMP_*` id (`seccomp.md` §7.2).
/// The `SCMP_CMP_` prefix is required; unknown operators are an error.
fn arg_op(name: &str) -> Result<u8> {
    let name = name.trim();
    let name = name.strip_prefix("SCMP_CMP_").unwrap_or("");
    Ok(match name {
        "NE" => ARG_CMP_NE,
        "LT" => ARG_CMP_LT,
        "LE" => ARG_CMP_LE,
        "EQ" => ARG_CMP_EQ,
        "GE" => ARG_CMP_GE,
        "GT" => ARG_CMP_GT,
        "MASKED_EQ" => ARG_CMP_MASKED_EQ,
        other => {
            return Err(CrageError::new(
                0,
                format!("unknown seccomp operator `SCMP_CMP_{other}`"),
            ))
        }
    })
}

/// One validated argument comparison (`SCMP_CMP_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cond {
    index: u32,
    op: u8,
    /// `value`: comparison value, or the value compared after masking for
    /// `MASKED_EQ`.
    value: u64,
    /// `valueTwo`: the mask for `MASKED_EQ`; ignored otherwise.
    mask: u64,
}

/// Build the condition for a legacy i386 multiplexer selector.  IPC's upper
/// selector bits are a version field, whereas socketcall's selector is exact.
#[cfg(target_arch = "x86_64")]
fn x86_legacy_selector_condition(nr: u32, selector: u32) -> Cond {
    const SOCKETCALL: u32 = 102;
    const IPC: u32 = 117;
    match nr {
        SOCKETCALL => Cond {
            index: 0,
            op: ARG_CMP_EQ,
            value: selector as u64,
            mask: 0,
        },
        IPC => Cond {
            index: 0,
            op: ARG_CMP_MASKED_EQ,
            // `MASKED_EQ` stores its mask in `value` and datum in `mask`.
            // Linux's IPC dispatcher uses only the low 16-bit selector.
            value: 0xffff,
            mask: selector as u64,
        },
        _ => unreachable!("unknown i386 legacy multiplexer"),
    }
}

/// Relative jump offset for a conditional jump at absolute index `from`
/// targeting absolute index `to`.  Conditional classic-BPF offsets are u8;
/// truncation would redirect a deny path, so reject it instead.
fn jump_off(from: usize, to: usize) -> Result<u8> {
    let Some(offset) = to
        .checked_sub(from)
        .and_then(|distance| distance.checked_sub(1))
    else {
        return Err(CrageError::new(
            0,
            "invalid backward seccomp conditional jump",
        ));
    };
    u8::try_from(offset)
        .map_err(|_| CrageError::new(0, "seccomp conditional jump exceeds BPF u8 range"))
}

/// Relative jump offset for an unconditional `BPF_JA`.  Unlike conditional
/// classic-BPF jumps, `JA` takes its 32-bit offset from the `k` field, not
/// `jt` or `jf` (`linux/filter.h`).
fn ja_off(from: usize, to: usize) -> Result<u32> {
    let Some(offset) = to
        .checked_sub(from)
        .and_then(|distance| distance.checked_sub(1))
    else {
        return Err(CrageError::new(0, "invalid backward seccomp JA jump"));
    };
    u32::try_from(offset).map_err(|_| CrageError::new(0, "seccomp JA jump exceeds BPF u32 range"))
}

/// Which classic-BPF field carries a deferred branch target.
#[derive(Clone, Copy)]
enum JumpField {
    Jt,
    Jf,
    K,
}

fn filter(code: u16, jt: u8, jf: u8, k: u32) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    filter(code, jt, jf, k)
}

fn load(offset: u32) -> SockFilter {
    filter(LD_W_ABS, 0, 0, offset)
}

fn load_lo(idx: u32) -> SockFilter {
    load(OFF_ARGS + idx * ARG_SIZE)
}

fn load_hi(idx: u32) -> SockFilter {
    load(OFF_ARGS + idx * ARG_SIZE + 4)
}

/// Compute the exact number of instructions [`emit_cond`] emits for `cond`,
/// without computing any jumps (safe to call for measurement).
fn cond_len(cond: &Cond) -> usize {
    match cond.op {
        ARG_CMP_EQ => 4,
        ARG_CMP_NE => 5,
        ARG_CMP_MASKED_EQ => {
            // One (load + AND + JEQ) triple per non-zero mask half.
            3 * usize::from(cond.value as u32 != 0)
                + 3 * usize::from((cond.value >> 32) as u32 != 0)
        }
        // ordered: both words need one test each.
        ARG_CMP_LT | ARG_CMP_LE | ARG_CMP_GE | ARG_CMP_GT => 5,
        // `arg_op` only produces the seven operators above.
        _ => unreachable!("validated seccomp operator"),
    }
}

/// Emit one condition group for `cond` into `prog`.
///
/// Semantics: the *matched* comparison reaches the end of the group by falling
/// through; a *miss* jump is appended to `misses` (instruction index + whether
/// the jump field is `jt`). `match_at` is the pass-through index a "matched but
/// needs an explicit jump" path uses (the rule's action); it is known before
/// the groups are emitted.
///
/// The miss target (the next rule) is not known yet — the caller patches all
/// `misses` entries after laying out every rule.
///
/// Comparisons are unsigned 64-bit on two 32-bit words, replicating
/// libseccomp 2.6.1's exported BPF (verified empirically).
fn emit_cond(
    prog: &mut Vec<SockFilter>,
    cond: &Cond,
    match_at: usize,
    misses: &mut Vec<(usize, JumpField)>,
) -> Result<()> {
    let idx = cond.index;
    // A jump to the known `match_at` target.
    macro_rules! jmatch {
        ($code:expr, $k:expr, $via_jt:expr) => {{
            let at = prog.len();
            if $code == JA {
                prog.push(jump($code, ja_off(at, match_at)?, 0, 0));
            } else if $via_jt {
                let off = jump_off(at, match_at)?;
                prog.push(jump($code, $k, off, 0));
            } else {
                let off = jump_off(at, match_at)?;
                prog.push(jump($code, $k, 0, off));
            }
        }};
    }
    // A jump to the deferred miss target.
    macro_rules! jmiss {
        ($code:expr, $k:expr, $via_jt:expr) => {{
            let at = prog.len();
            prog.push(jump($code, $k, 0, 0));
            misses.push((
                at,
                if $code == JA {
                    JumpField::K
                } else if $via_jt {
                    JumpField::Jt
                } else {
                    JumpField::Jf
                },
            ));
        }};
    }
    match cond.op {
        ARG_CMP_EQ => {
            // Both words must equal; a mismatch misses.
            prog.push(load_lo(idx));
            jmiss!(JEQ_K, cond.value as u32, false);
            prog.push(load_hi(idx));
            jmiss!(JEQ_K, (cond.value >> 32) as u32, false);
        }
        ARG_CMP_NE => {
            // Either word differing matches; only an equal pair misses.
            // JEQ's `jt` is the equal branch (fall through to the high check);
            // its `jf` (differ) jumps to the match target.
            prog.push(load_lo(idx));
            jmatch!(JEQ_K, cond.value as u32, false);
            prog.push(load_hi(idx));
            jmatch!(JEQ_K, (cond.value >> 32) as u32, false);
            jmiss!(JA, 0, true); // exactly equal -> miss
        }
        ARG_CMP_MASKED_EQ => {
            // OCI semantics (verified against libseccomp 2.6.1's exported BPF):
            // `(arg & mask) == (valueTwo & mask)`, where `value` is the mask and
            // `valueTwo` the datum. The accumulator is masked with
            // `BPF_ALU|BPF_AND|BPF_K` before each comparison; a zero mask half
            // is vacuous and is skipped. The high word is compared first, in
            // libseccomp's order.
            let mask_lo = cond.value as u32;
            let mask_hi = (cond.value >> 32) as u32;
            let want_lo = (cond.mask as u32) & mask_lo;
            let want_hi = ((cond.mask >> 32) as u32) & mask_hi;
            if mask_hi != 0 {
                prog.push(load_hi(idx));
                prog.push(filter(ALU_AND_K, 0, 0, mask_hi));
                jmiss!(JEQ_K, want_hi, false); // masked mismatch
            }
            if mask_lo != 0 {
                prog.push(load_lo(idx));
                prog.push(filter(ALU_AND_K, 0, 0, mask_lo));
                jmiss!(JEQ_K, want_lo, false); // masked mismatch
            }
        }
        ARG_CMP_LT | ARG_CMP_LE | ARG_CMP_GE | ARG_CMP_GT => {
            // Unsigned 64-bit ordering, five instructions:
            //   [0] load_hi
            //   [1] JEQ  hi, value_hi -> [3] (equal: low decides)  else -> [2]
            //   [2] JGT hi, value_hi -> match or miss (high words differ)
            //   [3] load_lo
            //   [4] JGT/JGE lo -> match or miss (equal high words: low decides)
            //
            // High words: for LT/LE `high > value_high` is too large (miss) and
            // `high <` is a match; for GT/GE it is the reverse. Low words, with
            // the high words equal: LT/LE match when `low` falls at or below
            // `value_low` (strict: strictly below; inclusive: equal too), and
            // GT/GE match at or above. One test per word suffices because the
            // match and miss branches are the two directions of the same
            // comparison.
            let low = cond.value as u32;
            let high = (cond.value >> 32) as u32;
            prog.push(load_hi(idx));
            // [1] Equal high words -> jump to the low comparison ([3]).
            let j_eq = prog.len();
            prog.push(jump(JEQ_K, high, 0, 0));
            // [2] High words differ.
            let j_hi = prog.len();
            let off_pass = jump_off(j_hi, match_at)?;
            if matches!(cond.op, ARG_CMP_GT | ARG_CMP_GE) {
                // `>` -> match (jt); `<` -> miss (jf, patched).
                prog.push(jump(JGT_K, high, off_pass, 0));
                misses.push((j_hi, JumpField::Jf));
            } else {
                // `>` -> miss (jt, patched); `<` -> match (jf).
                prog.push(jump(JGT_K, high, 0, off_pass));
                misses.push((j_hi, JumpField::Jt));
            }
            // [1]'s target: the low load is the next instruction.
            prog[j_eq].jt = jump_off(j_eq, j_eq + 2)?;
            // [3] Equal high words: load the low word.
            prog.push(load_lo(idx));
            // [4] The low comparison decides.
            match cond.op {
                // low < value_low matches: JGE (>=) misses (jt), `<` falls
                // through to the next group / action.
                ARG_CMP_LT => jmiss!(JGE_K, low, true),
                // low <= value_low matches: JGT (>) misses (jt).
                ARG_CMP_LE => jmiss!(JGT_K, low, true),
                // low > value_low matches: JGT jt = match, jf = miss.
                ARG_CMP_GT => {
                    let at = prog.len();
                    jmatch!(JGT_K, low, true);
                    misses.push((at, JumpField::Jf));
                }
                // low >= value_low matches: JGE jt = match, jf = miss.
                ARG_CMP_GE => {
                    let at = prog.len();
                    jmatch!(JGE_K, low, true);
                    misses.push((at, JumpField::Jf));
                }
                _ => unreachable!(),
            }
        }
        _ => {}
    }
    Ok(())
}

/// One fully validated OCI rule before its syscall name is resolved for a
/// particular ABI.
struct RuleSpec<'a> {
    name: &'a str,
    action: u32,
    conds: Vec<Cond>,
}

/// Validate all rule syntax before dropping a rule that has the default
/// action.  Otherwise malformed redundant rules could be silently accepted.
fn expanded_rules<'a>(sec: &'a Seccomp, default: u32) -> Result<Vec<RuleSpec<'a>>> {
    let mut rules = Vec::new();
    for sc in &sec.syscalls {
        let action = action_from_name(&sc.action, sc.errno)?;
        if sc.names.is_empty() {
            return Err(CrageError::new(0, "seccomp syscall rule has no names"));
        }

        let mut conds = Vec::with_capacity(sc.args.len());
        let mut repeated = false;
        let mut seen = [false; 6];
        for arg in &sc.args {
            if arg.index >= 6 {
                return Err(CrageError::new(
                    0,
                    format!("invalid seccomp argument index `{}`", arg.index),
                ));
            }
            if seen[arg.index as usize] {
                repeated = true;
            }
            seen[arg.index as usize] = true;
            conds.push(Cond {
                index: arg.index,
                op: arg_op(&arg.op)?,
                value: arg.value,
                mask: arg.value_two,
            });
        }

        for name in &sc.names {
            if name.trim().is_empty() {
                return Err(CrageError::new(0, "seccomp syscall name must not be empty"));
            }
            if action == default {
                continue;
            }
            if conds.is_empty() {
                rules.push(RuleSpec {
                    name,
                    action,
                    conds: Vec::new(),
                });
            } else if repeated {
                // Same-index OR: every condition becomes its own rule.
                for cond in &conds {
                    rules.push(RuleSpec {
                        name,
                        action,
                        conds: vec![*cond],
                    });
                }
            } else {
                rules.push(RuleSpec {
                    name,
                    action,
                    conds: conds.clone(),
                });
            }
        }
    }
    Ok(rules)
}

/// A condition on a named i386 subcall cannot be applied to the pointed-to
/// argument array of `socketcall` or `ipc`. Check original OCI entries rather
/// than only expanded non-default rules. A conditional ALLOW with a hard-deny
/// default does not itself grant permission to the legacy entry point, so
/// leave it to explicit multiplexer rules and the default; other cases cannot
/// be represented without weakening the policy and remain errors.
#[cfg(target_arch = "x86_64")]
fn validate_x86_legacy_conditions(
    sec: &Seccomp,
    architectures: &[SyscallArch],
    default: u32,
) -> Result<()> {
    if !architectures.contains(&SyscallArch::X86) {
        return Ok(());
    }
    for sc in &sec.syscalls {
        if sc.args.is_empty() {
            continue;
        }
        let action = action_from_name(&sc.action, sc.errno)?;
        for name in &sc.names {
            if x86_legacy_multiplexer(name).is_some() {
                if action == SECCOMP_RET_ALLOW && seccomp_action_denies(default) {
                    crate::log::warning(format_args!(
                        "conditioned ALLOW for `{name}` is enforced on direct i386 syscalls; no legacy socketcall/ipc selector ALLOW is synthesized, so explicit multiplexer rules and the default action govern those calls"
                    ));
                    continue;
                }
                return Err(CrageError::new(
                    0,
                    format!(
                        "syscall `{name}` argument conditions cannot be represented faithfully for i386 legacy socketcall/ipc"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn resolve_rules_for_arch(
    rules: &[RuleSpec<'_>],
    arch: SyscallArch,
    strict_unknown: bool,
    default: u32,
) -> Result<Vec<(u32, u32, Vec<Cond>)>> {
    let mut resolved = Vec::with_capacity(rules.len());
    for rule in rules {
        #[cfg(target_arch = "x86_64")]
        let legacy_multiplexer = if arch == SyscallArch::X86 {
            x86_legacy_multiplexer(rule.name)
        } else {
            None
        };
        #[cfg(target_arch = "x86_64")]
        if legacy_multiplexer.is_some()
            && !rule.conds.is_empty()
            && !(rule.action == SECCOMP_RET_ALLOW && seccomp_action_denies(default))
        {
            return Err(CrageError::new(
                0,
                format!(
                    "syscall `{}` argument conditions cannot be represented faithfully for i386 legacy socketcall/ipc",
                    rule.name
                ),
            ));
        }

        let nr = match syscall_nr_for_arch(arch, rule.name) {
            Some(nr) => Some(nr),
            // Some i386 names exist only through a multiplexer (for example
            // `accept` and `semop`). They are still resolvable and receive the
            // selector rule below.
            #[cfg(target_arch = "x86_64")]
            None if legacy_multiplexer.is_some() => None,
            // OCI profiles commonly contain the union of syscall names for
            // every selected ABI (for example `chown32` is i386-only). Such a
            // name has no syscall on this ABI, so diagnose and skip it here;
            // it remains resolved and enforced in the ABI where it exists.
            None if known_syscall(rule.name) => {
                crate::log::warning(format_args!(
                    "seccomp syscall `{}` is not present in architecture `{}`; skipping rule for this ABI",
                    rule.name,
                    arch.name()
                ));
                continue;
            }
            None if strict_unknown => {
                return Err(CrageError::new(
                    0,
                    format!("unknown syscall `{}`", rule.name),
                ))
            }
            // The compatibility contract permits a genuinely unknown name in
            // non-strict mode, but it is explicitly diagnosed.  Complete
            // checked-in tables above ensure this is never an internal table
            // omission for a supported ABI.
            None => {
                crate::log::warning(format_args!(
                    "unknown seccomp syscall `{}`; skipping rule for `{}`",
                    rule.name,
                    arch.name()
                ));
                continue;
            }
        };
        if let Some(nr) = nr {
            resolved.push((nr, rule.action, rule.conds.clone()));
        }
        #[cfg(target_arch = "x86_64")]
        if let Some((nr, selector)) = legacy_multiplexer {
            // The original subcall arguments are behind a userspace pointer.
            // Never turn a conditional ALLOW into a selector-only ALLOW. Under
            // a hard-deny default, omitting this expansion grants no
            // permission; explicit multiplexer rules and the default action
            // govern the legacy entry point.
            if !rule.conds.is_empty()
                && rule.action == SECCOMP_RET_ALLOW
                && seccomp_action_denies(default)
            {
                continue;
            }
            resolved.push((
                nr,
                rule.action,
                vec![x86_legacy_selector_condition(nr, selector)],
            ));
        }
    }
    Ok(resolved)
}

/// Compile one architecture's first-matching-rule chain.  All conditional
/// jumps stay within one rule (at most six distinct argument indices), while
/// each failed rule advances to the next rule or its architecture default.
fn compile_arch_block(rules: &[(u32, u32, Vec<Cond>)], default: u32) -> Result<Vec<SockFilter>> {
    let mut prog = Vec::new();
    let mut rule_bases = Vec::with_capacity(rules.len());
    let mut rule_jes = Vec::with_capacity(rules.len());
    let mut patches: Vec<(usize, JumpField, usize)> = Vec::new();

    for (rule_index, (nr, action, conds)) in rules.iter().enumerate() {
        let base = prog.len();
        let mut body = Vec::new();
        body.push(load(OFF_NR));
        let jeq = body.len();
        body.push(jump(JEQ_K, *nr, 0, 0));

        let sizes: Vec<usize> = conds.iter().map(cond_len).collect();
        let action_at = jeq + 1 + sizes.iter().sum::<usize>();
        let mut misses = Vec::new();
        let mut group_at = jeq + 1;
        for (index, cond) in conds.iter().enumerate() {
            let match_at = if index + 1 == conds.len() {
                action_at
            } else {
                group_at + sizes[index]
            };
            let before = body.len();
            emit_cond(&mut body, cond, match_at, &mut misses)?;
            if body.len() - before != sizes[index] {
                return Err(CrageError::new(
                    0,
                    "seccomp condition encoder size mismatch",
                ));
            }
            group_at += sizes[index];
        }
        if body.len() != action_at {
            return Err(CrageError::new(0, "seccomp rule encoder layout mismatch"));
        }
        body.push(filter(RET_K, 0, 0, *action));

        for (at, field) in misses {
            patches.push((base + at, field, rule_index));
        }
        prog.extend_from_slice(&body);
        rule_bases.push(base);
        rule_jes.push(base + jeq);
    }

    let default_ret = prog.len();
    prog.push(filter(RET_K, 0, 0, default));
    for (index, jeq) in rule_jes.iter().copied().enumerate() {
        let target = rule_bases.get(index + 1).copied().unwrap_or(default_ret);
        prog[jeq].jf = jump_off(jeq, target)?;
    }
    for (at, field, rule_index) in patches {
        let target = rule_bases
            .get(rule_index + 1)
            .copied()
            .unwrap_or(default_ret);
        match field {
            JumpField::Jt => prog[at].jt = jump_off(at, target)?,
            JumpField::Jf => prog[at].jf = jump_off(at, target)?,
            JumpField::K => prog[at].k = ja_off(at, target)?,
        }
    }
    validate_program(&prog)?;
    Ok(prog)
}

fn bpf_target(at: usize, offset: usize) -> Result<usize> {
    at.checked_add(1)
        .and_then(|next| next.checked_add(offset))
        .ok_or_else(|| CrageError::new(0, "seccomp BPF jump target overflow"))
}

/// Check the generated subset before handing it to the kernel.  This is not a
/// substitute for kernel verification; it prevents length truncation or an
/// internal patch error from producing a differently routed policy in release
/// builds.
fn validate_program(prog: &[SockFilter]) -> Result<()> {
    if prog.is_empty() || prog.len() > MAX_BPF_INSNS {
        return Err(CrageError::new(
            0,
            format!("seccomp BPF program has invalid length {}", prog.len()),
        ));
    }
    if prog.last().map(|ins| ins.code) != Some(RET_K) {
        return Err(CrageError::new(
            0,
            "seccomp BPF program does not end in RET",
        ));
    }
    for (at, ins) in prog.iter().enumerate() {
        match ins.code {
            LD_W_ABS | ALU_AND_K | RET_K => {}
            JA => {
                if bpf_target(at, ins.k as usize)? >= prog.len() {
                    return Err(CrageError::new(
                        0,
                        "seccomp BPF JA target is outside program",
                    ));
                }
            }
            JEQ_K | JGT_K | JGE_K | JSET_K => {
                if bpf_target(at, ins.jt as usize)? >= prog.len()
                    || bpf_target(at, ins.jf as usize)? >= prog.len()
                {
                    return Err(CrageError::new(
                        0,
                        "seccomp BPF conditional target is outside program",
                    ));
                }
            }
            other => {
                return Err(CrageError::new(
                    0,
                    format!("unsupported generated seccomp BPF opcode {other:#x}"),
                ))
            }
        }
    }
    Ok(())
}

fn checked_program_len(
    dispatch_len: usize,
    blocks: &[(SyscallArch, Vec<SockFilter>)],
) -> Result<usize> {
    let total = blocks.iter().try_fold(dispatch_len, |total, (_, block)| {
        total
            .checked_add(block.len())
            .ok_or_else(|| CrageError::new(0, "seccomp BPF program length overflow"))
    })?;
    if total > MAX_BPF_INSNS {
        return Err(CrageError::new(
            0,
            format!("seccomp BPF program has {total} instructions (maximum {MAX_BPF_INSNS})"),
        ));
    }
    Ok(total)
}

fn block<'a>(
    blocks: &'a [(SyscallArch, Vec<SockFilter>)],
    arch: SyscallArch,
) -> Result<&'a [SockFilter]> {
    blocks
        .iter()
        .find(|(candidate, _)| *candidate == arch)
        .map(|(_, block)| block.as_slice())
        .ok_or_else(|| CrageError::new(0, "missing generated seccomp architecture block"))
}

#[cfg(target_arch = "x86_64")]
fn compile_dispatch_x86_64(blocks: Vec<(SyscallArch, Vec<SockFilter>)>) -> Result<Vec<SockFilter>> {
    let native = block(&blocks, SyscallArch::X86_64)?;
    let x86 = blocks
        .iter()
        .find(|(arch, _)| *arch == SyscallArch::X86)
        .map(|(_, block)| block.as_slice());
    let x32 = blocks
        .iter()
        .find(|(arch, _)| *arch == SyscallArch::X32)
        .map(|(_, block)| block.as_slice());

    // Layout:
    //
    //   arch dispatch -> x86_64 selector -> x32/native block
    //                 -> i386 block (when selected)
    //                 -> KILL_PROCESS for every other ABI
    //
    // x32 and x86_64 deliberately share AUDIT_ARCH_X86_64.  The kernel uses
    // bit 30 of seccomp_data.nr to distinguish them (seccomp(2) Caveats), so a
    // separate audit-arch comparison would leave the x32 block unreachable.
    let dispatch_len = 9 + if x86.is_some() { 2 } else { 0 };
    let total_len = checked_program_len(dispatch_len, &blocks)?;
    let mut prog = Vec::with_capacity(total_len);

    prog.push(load(OFF_ARCH));
    // x86_64 (including potential x32): equal falls through to its selector;
    // false skips its JA and continues to the i386 check/fallback.
    prog.push(jump(JEQ_K, AUDIT_ARCH_X86_64, 0, 1));
    let x86_64_selector_ja = prog.len();
    prog.push(jump(JA, 0, 0, 0));

    let x86_ja = if x86.is_some() {
        prog.push(jump(JEQ_K, AUDIT_ARCH_X86, 0, 1));
        let ja = prog.len();
        prog.push(jump(JA, 0, 0, 0));
        Some(ja)
    } else {
        None
    };

    // All audit architectures other than selected x86_64/i386 fall through
    // here and are killed. This JA is patched after the selector is emitted.
    let foreign_ja = prog.len();
    prog.push(jump(JA, 0, 0, 0));

    let x86_64_selector = prog.len();
    prog[x86_64_selector_ja].k = ja_off(x86_64_selector_ja, x86_64_selector)?;
    prog.push(load(OFF_NR));
    // If bit 30 is set, choose the selected x32 policy. Without an explicit
    // SCMP_ARCH_X32 entry, kill it instead of letting a native default ALLOW
    // bypass a deny-list rule.
    prog.push(jump(JSET_K, X32_SYSCALL_BIT, 0, 1));
    let x32_or_kill_ja = prog.len();
    prog.push(jump(JA, 0, 0, 0));
    let native_ja = prog.len();
    prog.push(jump(JA, 0, 0, 0));

    let kill_ret = prog.len();
    prog.push(filter(RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS));

    let native_start = prog.len();
    prog.extend_from_slice(native);
    let x32_start = x32.map(|block| {
        let start = prog.len();
        prog.extend_from_slice(block);
        start
    });
    let x86_start = x86.map(|block| {
        let start = prog.len();
        prog.extend_from_slice(block);
        start
    });

    prog[foreign_ja].k = ja_off(foreign_ja, kill_ret)?;
    prog[x32_or_kill_ja].k = ja_off(x32_or_kill_ja, x32_start.unwrap_or(kill_ret))?;
    prog[native_ja].k = ja_off(native_ja, native_start)?;
    if let Some(ja) = x86_ja {
        prog[ja].k = ja_off(
            ja,
            x86_start.ok_or_else(|| CrageError::new(0, "missing x86 seccomp block"))?,
        )?;
    }

    validate_program(&prog)?;
    Ok(prog)
}

#[cfg(target_arch = "aarch64")]
fn compile_dispatch_aarch64(
    blocks: Vec<(SyscallArch, Vec<SockFilter>)>,
) -> Result<Vec<SockFilter>> {
    let native = block(&blocks, SyscallArch::Aarch64)?;
    // AArch64 has no compat ABI implemented by this compiler. `arch_from_name`
    // rejects other architecture names, so foreign ABI values must be killed.
    let total_len = checked_program_len(4, &blocks)?;
    let mut prog = Vec::with_capacity(total_len);
    prog.push(load(OFF_ARCH));
    prog.push(jump(JEQ_K, AUDIT_ARCH_AARCH64, 0, 1));
    let native_ja = prog.len();
    prog.push(jump(JA, 0, 0, 0));
    prog.push(filter(RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS));
    let native_start = prog.len();
    prog.extend_from_slice(native);
    prog[native_ja].k = ja_off(native_ja, native_start)?;
    validate_program(&prog)?;
    Ok(prog)
}

pub fn compile(sec: &Seccomp, strict_unknown: bool) -> Result<Vec<SockFilter>> {
    if sec.default_action.is_empty() {
        return Err(CrageError::new(0, "seccomp `defaultAction` is required"));
    }
    let default = action_from_name(&sec.default_action, sec.default_errno)?;
    let rules = expanded_rules(sec, default)?;
    let architectures = selected_architectures(sec)?;
    #[cfg(target_arch = "x86_64")]
    validate_x86_legacy_conditions(sec, &architectures, default)?;

    let mut blocks = Vec::with_capacity(architectures.len());
    for arch in architectures {
        let rules = resolve_rules_for_arch(&rules, arch, strict_unknown, default)?;
        blocks.push((arch, compile_arch_block(&rules, default)?));
    }

    #[cfg(target_arch = "x86_64")]
    {
        compile_dispatch_x86_64(blocks)
    }
    #[cfg(target_arch = "aarch64")]
    {
        compile_dispatch_aarch64(blocks)
    }
}

pub fn apply(prog: &[SockFilter], flags: u32) -> ChildResult<()> {
    // `sock_fprog.len` is u16, and Linux additionally limits seccomp classic
    // BPF programs to MAX_BPF_INSNS.  Never truncate an externally supplied
    // program before asking the kernel to install it.
    if prog.is_empty() || prog.len() > MAX_BPF_INSNS {
        return Err(ChildError {
            errno: sys::EINVAL,
            msg: "invalid seccomp BPF length",
        });
    }
    // Detect an unavailable seccomp interface before changing no_new_privs,
    // matching the generation/apply precondition in seccomp.md §4/§7.3.
    if unsafe { sys::prctl(sys::PR_GET_SECCOMP, 0usize, 0usize, 0usize, 0usize) } < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "prctl(PR_GET_SECCOMP)",
        });
    }
    // SAFETY: `PR_SET_NO_NEW_PRIVS` is required to load a filter unprivileged.
    if unsafe { sys::prctl(sys::PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize) } < 0 {
        return Err(ChildError {
            errno: sys::errno(),
            msg: "prctl(PR_SET_NO_NEW_PRIVS)",
        });
    }
    let fprog = SockFprog {
        // Bounded above, so the conversion cannot truncate.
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
    let mut errno = sys::errno();
    // No listener path is implemented here, so follow the specified
    // no-listener fallback: old kernels that reject configured filter flags
    // retry the same BPF program with flags 0 (`seccomp.md` §7.4).
    if errno == sys::EINVAL {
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
        errno = sys::errno();
    }
    Err(ChildError {
        errno,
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
        // x86_64 dispatcher with the mandatory x32-bit guard (9) + one rule
        // (ld nr + JEQ + RET + default RET = 4).
        #[cfg(target_arch = "x86_64")]
        assert_eq!(prog.len(), 13);
        #[cfg(target_arch = "aarch64")]
        assert_eq!(prog.len(), 8);
        assert_eq!(
            *prog.last().unwrap(),
            SockFilter {
                code: RET_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ERRNO | 1
            }
        );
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

        let sec = Seccomp {
            default_action: "SCMP_ACT_ERRNO".to_owned(),
            default_errno: Some(0x1_0000),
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
    fn oversized_program_is_rejected_before_installation() {
        let prog = vec![filter(RET_K, 0, 0, SECCOMP_RET_ALLOW); MAX_BPF_INSNS + 1];
        let err = apply(&prog, 0).unwrap_err();
        assert_eq!(err.errno, sys::EINVAL);
        assert_eq!(err.msg, "invalid seccomp BPF length");
    }

    #[test]
    fn missing_default_action_is_rejected() {
        assert!(compile(&Seccomp::default(), false).is_err());
    }

    #[test]
    fn complete_native_table_resolves_recent_syscalls() {
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(syscall_nr("openat2"), Some(437));
            assert_eq!(syscall_nr("landlock_create_ruleset"), Some(444));
            assert_eq!(syscall_nr("fstatat"), Some(262));
        }
        #[cfg(target_arch = "aarch64")]
        {
            assert_eq!(syscall_nr("openat2"), Some(437));
            assert_eq!(syscall_nr("landlock_create_ruleset"), Some(444));
            assert_eq!(syscall_nr("fcntl"), Some(25));
            assert_eq!(syscall_nr("newfstatat"), Some(79));
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn syscall_table_agrees_with_libseccomp_oracle() {
        use std::process::Command;

        for (arch_name, arch, names) in [
            (
                "x86_64",
                SyscallArch::X86_64,
                &["getpid", "openat2", "landlock_create_ruleset"][..],
            ),
            ("x86", SyscallArch::X86, &["getpid", "openat2", "bpf"][..]),
            (
                "x32",
                SyscallArch::X32,
                &["getpid", "openat2", "clone3"][..],
            ),
        ] {
            for name in names {
                let output = match Command::new("scmp_sys_resolver")
                    .args(["-a", arch_name, name])
                    .output()
                {
                    Ok(output) => output,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        eprintln!(
                            "skipping libseccomp resolver oracle: scmp_sys_resolver is unavailable"
                        );
                        return;
                    }
                    Err(error) => panic!("run scmp_sys_resolver: {error}"),
                };
                assert!(
                    output.status.success(),
                    "scmp_sys_resolver -a {arch_name} {name}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let expected = String::from_utf8(output.stdout)
                    .unwrap()
                    .trim()
                    .parse::<u32>()
                    .unwrap();
                assert_eq!(
                    syscall_nr_for_arch(arch, name),
                    Some(expected),
                    "{arch_name} {name}"
                );
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn i386_legacy_multiplexer_selectors_agree_with_libseccomp_oracle() {
        use std::process::Command;

        for (name, expected_pseudo_nr, expected) in [
            ("socket", -101, (102, 1)),
            ("accept4", -118, (102, 18)),
            ("semop", -201, (117, 1)),
            ("shmctl", -224, (117, 24)),
        ] {
            let output = match Command::new("scmp_sys_resolver")
                .args(["-a", "x86", name])
                .output()
            {
                Ok(output) => output,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    eprintln!(
                        "skipping libseccomp multiplexer oracle: scmp_sys_resolver is unavailable"
                    );
                    return;
                }
                Err(error) => panic!("run scmp_sys_resolver: {error}"),
            };
            assert!(
                output.status.success(),
                "scmp_sys_resolver -a x86 {name}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let pseudo_nr = String::from_utf8(output.stdout)
                .unwrap()
                .trim()
                .parse::<i32>()
                .unwrap();
            assert_eq!(pseudo_nr, expected_pseudo_nr, "x86 {name}");
            assert_eq!(x86_legacy_multiplexer(name), Some(expected), "x86 {name}");
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn aarch64_syscall_table_agrees_with_libseccomp_oracle() {
        use std::process::Command;

        for name in ["fcntl", "newfstatat", "openat2", "landlock_create_ruleset"] {
            let output = match Command::new("scmp_sys_resolver")
                .args(["-a", "aarch64", name])
                .output()
            {
                Ok(output) => output,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    eprintln!(
                        "skipping libseccomp resolver oracle: scmp_sys_resolver is unavailable"
                    );
                    return;
                }
                Err(error) => panic!("run scmp_sys_resolver: {error}"),
            };
            assert!(
                output.status.success(),
                "scmp_sys_resolver -a aarch64 {name}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let expected = String::from_utf8(output.stdout)
                .unwrap()
                .trim()
                .parse::<u32>()
                .unwrap();
            assert_eq!(syscall_nr(name), Some(expected), "aarch64 {name}");
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn selected_i386_architecture_enforces_its_own_numbers() {
        let sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            // Prefix and case are normalized as specified in §7.3.
            architectures: vec!["scmp_arch_x86".to_owned()],
            syscalls: vec![SeccompSyscall {
                names: vec!["getpid".to_owned()],
                action: "SCMP_ACT_ERRNO".to_owned(),
                errno: Some(13),
                ..SeccompSyscall::default()
            }],
            ..Seccomp::default()
        };
        let prog = compile(&sec, false).unwrap();
        assert_eq!(
            eval_with_arch(
                &prog,
                syscall_nr_for_arch(SyscallArch::X86, "getpid").unwrap(),
                AUDIT_ARCH_X86,
                [0; 6],
            ),
            SECCOMP_RET_ERRNO | 13
        );
        // seccomp_init also retains the native ABI when compat x86 is added.
        assert_eq!(
            eval(&prog, syscall_nr("getpid").unwrap(), [0; 6]),
            SECCOMP_RET_ERRNO | 13
        );
        assert_eq!(
            eval_with_arch(&prog, 172, AUDIT_ARCH_AARCH64, [0; 6]),
            SECCOMP_RET_KILL_PROCESS
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn i386_legacy_socketcall_and_ipc_paths_are_filtered() {
        let sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            architectures: vec!["SCMP_ARCH_X86".to_owned()],
            syscalls: vec![
                SeccompSyscall {
                    names: vec!["socket".to_owned()],
                    action: "SCMP_ACT_ERRNO".to_owned(),
                    errno: Some(13),
                    ..SeccompSyscall::default()
                },
                // `semop` has no direct i386 number; its legacy IPC selector
                // must nevertheless be represented instead of rejected.
                SeccompSyscall {
                    names: vec!["semop".to_owned()],
                    action: "SCMP_ACT_ERRNO".to_owned(),
                    errno: Some(13),
                    ..SeccompSyscall::default()
                },
            ],
            ..Seccomp::default()
        };
        let prog = compile(&sec, false).unwrap();
        // socketcall(SYS_SOCKET=1, ...) and ipc(SEMOP=1, ...) are both used by
        // legacy i386 userspace. Other selectors must retain the default.
        assert_eq!(
            eval_with_arch(&prog, 102, AUDIT_ARCH_X86, [1, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 13
        );
        assert_eq!(
            eval_with_arch(&prog, 102, AUDIT_ARCH_X86, [2, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_with_arch(&prog, 117, AUDIT_ARCH_X86, [1, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 13
        );
        assert_eq!(
            eval_with_arch(&prog, 117, AUDIT_ARCH_X86, [2, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn i386_legacy_ipc_selector_ignores_version_bits() {
        const IPC: u32 = 117;
        // `ksys_ipc` dispatches on `call & 0xffff`; the latter two values
        // carry nonzero version fields and must retain selector SEMGET=2.
        let semget_selectors = [2u64, 0x0001_0002, 0x0100_0002];
        let unrelated_selectors = [1u64, 0x0001_0001, 11];

        // A deny rule under default ALLOW must cover unversioned and versioned
        // selectors alike, while unrelated operations keep the default.
        let deny = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            architectures: vec!["SCMP_ARCH_X86".to_owned()],
            syscalls: vec![SeccompSyscall {
                names: vec!["semget".to_owned()],
                action: "SCMP_ACT_ERRNO".to_owned(),
                errno: Some(13),
                ..SeccompSyscall::default()
            }],
            ..Seccomp::default()
        };
        let prog = compile(&deny, false).unwrap();
        for selector in semget_selectors {
            assert_eq!(
                eval_with_arch(&prog, IPC, AUDIT_ARCH_X86, [selector, 0, 0, 0, 0, 0]),
                SECCOMP_RET_ERRNO | 13,
                "semget IPC selector {selector:#x} must be denied"
            );
        }
        for selector in unrelated_selectors {
            assert_eq!(
                eval_with_arch(&prog, IPC, AUDIT_ARCH_X86, [selector, 0, 0, 0, 0, 0]),
                SECCOMP_RET_ALLOW,
                "unrelated IPC selector {selector:#x} must retain default ALLOW"
            );
        }

        // An ALLOW rule under default DENY has the inverse requirement.
        let allow = Seccomp {
            default_action: "SCMP_ACT_ERRNO".to_owned(),
            default_errno: Some(1),
            architectures: vec!["SCMP_ARCH_X86".to_owned()],
            syscalls: vec![SeccompSyscall {
                names: vec!["semget".to_owned()],
                action: "SCMP_ACT_ALLOW".to_owned(),
                ..SeccompSyscall::default()
            }],
            ..Seccomp::default()
        };
        let prog = compile(&allow, false).unwrap();
        for selector in semget_selectors {
            assert_eq!(
                eval_with_arch(&prog, IPC, AUDIT_ARCH_X86, [selector, 0, 0, 0, 0, 0]),
                SECCOMP_RET_ALLOW,
                "semget IPC selector {selector:#x} must be allowed"
            );
        }
        for selector in unrelated_selectors {
            assert_eq!(
                eval_with_arch(&prog, IPC, AUDIT_ARCH_X86, [selector, 0, 0, 0, 0, 0]),
                SECCOMP_RET_ERRNO | 1,
                "unrelated IPC selector {selector:#x} must retain default ERRNO"
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn i386_legacy_unconditional_allow_rules_override_default_deny() {
        let sec = Seccomp {
            default_action: "SCMP_ACT_ERRNO".to_owned(),
            default_errno: Some(1),
            architectures: vec!["SCMP_ARCH_X86".to_owned()],
            syscalls: vec![
                SeccompSyscall {
                    names: vec!["socket".to_owned()],
                    action: "SCMP_ACT_ALLOW".to_owned(),
                    ..SeccompSyscall::default()
                },
                SeccompSyscall {
                    names: vec!["semop".to_owned()],
                    action: "SCMP_ACT_ALLOW".to_owned(),
                    ..SeccompSyscall::default()
                },
            ],
            ..Seccomp::default()
        };
        let prog = compile(&sec, false).unwrap();
        assert_eq!(
            eval_with_arch(&prog, 102, AUDIT_ARCH_X86, [1, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_with_arch(&prog, 102, AUDIT_ARCH_X86, [2, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 1
        );
        assert_eq!(
            eval_with_arch(&prog, 117, AUDIT_ARCH_X86, [1, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_with_arch(&prog, 117, AUDIT_ARCH_X86, [2, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 1
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn conditional_i386_legacy_denials_are_rejected_when_default_allows() {
        for name in ["socket", "semget"] {
            let sec = Seccomp {
                default_action: "SCMP_ACT_ALLOW".to_owned(),
                architectures: vec!["SCMP_ARCH_X86".to_owned()],
                // Dropping this conditional denial would leave the legacy
                // multiplexer path allowed by the profile default.
                syscalls: vec![SeccompSyscall {
                    names: vec![name.to_owned()],
                    action: "SCMP_ACT_ERRNO".to_owned(),
                    errno: Some(1),
                    args: vec![crate::config::SeccompArg {
                        index: 0,
                        value: 1,
                        value_two: 0,
                        op: "SCMP_CMP_EQ".to_owned(),
                    }],
                    ..SeccompSyscall::default()
                }],
                ..Seccomp::default()
            };
            let error = compile(&sec, false).unwrap_err().to_string();
            assert!(error.contains(name), "{error}");
            assert!(
                error.contains("cannot be represented faithfully"),
                "{error}"
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn i386_conditioned_subcalls_reject_full_profiles_regardless_of_order() {
        // These cases include a valid explicit multiplexer rule.  The
        // conditioned named subcall must nevertheless reject the *whole*
        // profile, including when its action happens to equal the default and
        // would otherwise be discarded during rule expansion.
        for (explicit_name, subcall_name, default_action, subcall_action) in [
            ("ipc", "semget", "SCMP_ACT_ERRNO", "SCMP_ACT_ERRNO"),
            ("ipc", "semget", "SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO"),
        ] {
            let explicit_action = if default_action == "SCMP_ACT_ALLOW" {
                "SCMP_ACT_ERRNO"
            } else {
                "SCMP_ACT_ALLOW"
            };
            for subcall_first in [false, true] {
                let explicit = SeccompSyscall {
                    names: vec![explicit_name.to_owned()],
                    action: explicit_action.to_owned(),
                    errno: (explicit_action == "SCMP_ACT_ERRNO").then_some(13),
                    // Explicit raw multiplexer rules are representable and may
                    // have their own conditions.
                    args: vec![crate::config::SeccompArg {
                        index: 0,
                        value: if explicit_name == "socketcall" { 1 } else { 2 },
                        value_two: 0,
                        op: "SCMP_CMP_EQ".to_owned(),
                    }],
                };
                let subcall = SeccompSyscall {
                    names: vec![subcall_name.to_owned()],
                    action: subcall_action.to_owned(),
                    errno: if subcall_action == "SCMP_ACT_ERRNO" {
                        // Match the default's embedded errno in the
                        // redundant-action case, so rule expansion would have
                        // dropped this entry before the prevalidation fix.
                        Some(if default_action == "SCMP_ACT_ERRNO" {
                            1
                        } else {
                            13
                        })
                    } else {
                        None
                    },
                    args: vec![crate::config::SeccompArg {
                        index: 0,
                        value: 1,
                        value_two: 0,
                        op: "SCMP_CMP_EQ".to_owned(),
                    }],
                };
                let sec = Seccomp {
                    default_action: default_action.to_owned(),
                    default_errno: (default_action == "SCMP_ACT_ERRNO").then_some(1),
                    architectures: vec!["SCMP_ARCH_X86".to_owned()],
                    syscalls: if subcall_first {
                        vec![subcall, explicit]
                    } else {
                        vec![explicit, subcall]
                    },
                    ..Seccomp::default()
                };
                let error = compile(&sec, false).unwrap_err().to_string();
                assert!(error.contains(subcall_name), "{error}");
                assert!(
                    error.contains("cannot be represented faithfully"),
                    "{error}"
                );
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn explicit_i386_multiplexer_rules_retain_conditions() {
        let cond = Cond {
            index: 0,
            op: ARG_CMP_EQ,
            value: 1,
            mask: 0,
        };
        for (name, nr) in [("socketcall", 102), ("ipc", 117)] {
            let rules = [RuleSpec {
                name,
                action: SECCOMP_RET_ALLOW,
                conds: vec![cond],
            }];
            assert_eq!(
                resolve_rules_for_arch(&rules, SyscallArch::X86, false, SECCOMP_RET_ERRNO | 1)
                    .unwrap(),
                vec![(nr, SECCOMP_RET_ALLOW, vec![cond])],
                "{name}"
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn native_conditioned_socket_rule_remains_supported() {
        let sec = Seccomp {
            default_action: "SCMP_ACT_ERRNO".to_owned(),
            default_errno: Some(1),
            syscalls: vec![SeccompSyscall {
                names: vec!["socket".to_owned()],
                action: "SCMP_ACT_ALLOW".to_owned(),
                args: vec![crate::config::SeccompArg {
                    index: 0,
                    value: 2,
                    value_two: 0,
                    op: "SCMP_CMP_EQ".to_owned(),
                }],
                ..SeccompSyscall::default()
            }],
            ..Seccomp::default()
        };
        let prog = compile(&sec, false).unwrap();
        let socket = syscall_nr("socket").unwrap();
        assert_eq!(eval(&prog, socket, [2, 0, 0, 0, 0, 0]), SECCOMP_RET_ALLOW);
        assert_eq!(
            eval(&prog, socket, [1, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 1
        );
    }

    #[test]
    fn native_ipc_argument_conditions_are_preserved() {
        let sec = Seccomp {
            default_action: "SCMP_ACT_ERRNO".to_owned(),
            default_errno: Some(1),
            syscalls: vec![SeccompSyscall {
                names: vec!["semget".to_owned()],
                action: "SCMP_ACT_ALLOW".to_owned(),
                args: vec![crate::config::SeccompArg {
                    // `semget(key, nsems, semflg)`: permit one key only.
                    index: 0,
                    value: 0x1234,
                    value_two: 0,
                    op: "SCMP_CMP_EQ".to_owned(),
                }],
                ..SeccompSyscall::default()
            }],
            ..Seccomp::default()
        };
        let prog = compile(&sec, false).unwrap();
        let semget = syscall_nr("semget").unwrap();
        assert_eq!(
            eval(&prog, semget, [0x1234, 1, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval(&prog, semget, [0x1235, 1, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 1
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn resolved_k3s_default_profile_compiles_without_widening_i386_socketcall() {
        let config = crate::config::Config::from_json(
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/k3s-runtime-default-seccomp.json"
            )),
            "K3s RuntimeDefault seccomp fixture",
        )
        .unwrap();
        let sec = config
            .linux
            .as_ref()
            .and_then(|linux| linux.seccomp.as_ref())
            .unwrap();
        let prog = compile(sec, false).unwrap();

        // The captured profile's three socket rules allow domains <38, ==39,
        // or >40. Native x86-64 and direct i386 socket calls retain these
        // predicates exactly.
        let domains = [
            (37, SECCOMP_RET_ALLOW),
            (38, SECCOMP_RET_ERRNO | 1),
            (39, SECCOMP_RET_ALLOW),
            (40, SECCOMP_RET_ERRNO | 1),
            (41, SECCOMP_RET_ALLOW),
        ];
        let native_socket = syscall_nr("socket").unwrap();
        let i386_socket = syscall_nr_for_arch(SyscallArch::X86, "socket").unwrap();
        let i386_chown32 = syscall_nr_for_arch(SyscallArch::X86, "chown32").unwrap();
        for (domain, expected) in domains {
            assert_eq!(
                eval_with_arch(
                    &prog,
                    native_socket,
                    AUDIT_ARCH_X86_64,
                    [domain, 1, 0, 0, 0, 0],
                ),
                expected,
                "native socket domain {domain}"
            );
            assert_eq!(
                eval_with_arch(
                    &prog,
                    i386_socket,
                    AUDIT_ARCH_X86,
                    [domain, 1, 0, 0, 0, 0],
                ),
                expected,
                "direct i386 socket domain {domain}"
            );
        }
        assert_eq!(
            eval_with_arch(&prog, i386_chown32, AUDIT_ARCH_X86, [0; 6]),
            SECCOMP_RET_ALLOW,
            "ABI-specific i386 allow rules must not be dropped"
        );

        // The captured K3s profile independently and unconditionally allows
        // the raw `socketcall` syscall in its syscall allowlist. Preserve that
        // explicit rule, but do not let the conditional `socket` rules invent
        // such an ALLOW when the raw syscall rule is absent.
        assert_eq!(
            eval_with_arch(
                &prog,
                102,
                AUDIT_ARCH_X86,
                [1, 0x1234, 0, 0, 0, 0],
            ),
            SECCOMP_RET_ALLOW
        );

        let mut without_explicit_socketcall = sec.clone();
        for rule in &mut without_explicit_socketcall.syscalls {
            rule.names.retain(|name| name != "socketcall");
        }
        let restricted_prog = compile(&without_explicit_socketcall, false).unwrap();
        assert_eq!(
            eval_with_arch(
                &restricted_prog,
                102,
                AUDIT_ARCH_X86,
                [1, 0x1234, 0, 0, 0, 0],
            ),
            SECCOMP_RET_ERRNO | 1
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x32_requires_explicit_architecture_and_uses_x32_numbers() {
        let mut sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            syscalls: vec![SeccompSyscall {
                names: vec!["getpid".to_owned()],
                action: "SCMP_ACT_ERRNO".to_owned(),
                errno: Some(13),
                ..SeccompSyscall::default()
            }],
            ..Seccomp::default()
        };
        let x32_getpid = syscall_nr_for_arch(SyscallArch::X32, "getpid").unwrap();
        let without_x32 = compile(&sec, false).unwrap();
        // x32 reports AUDIT_ARCH_X86_64, so this proves the dispatcher checks
        // the number bit as well as the architecture field.
        assert_eq!(
            eval_with_arch(&without_x32, x32_getpid, AUDIT_ARCH_X86_64, [0; 6]),
            SECCOMP_RET_KILL_PROCESS
        );

        sec.architectures.push("SCMP_ARCH_X32".to_owned());
        let with_x32 = compile(&sec, false).unwrap();
        assert_eq!(
            eval_with_arch(&with_x32, x32_getpid, AUDIT_ARCH_X86_64, [0; 6]),
            SECCOMP_RET_ERRNO | 13
        );
    }

    #[test]
    fn parsed_full_u64_argument_reaches_the_filter() {
        let config = crate::config::Config::from_json(
            r#"{
                "ociVersion":"1.0.0",
                "linux":{"seccomp":{
                    "defaultAction":"SCMP_ACT_ALLOW",
                    "syscalls":[{
                        "names":["getpid"],
                        "action":"SCMP_ACT_ERRNO",
                        "errnoRet":13,
                        "args":[{
                            "index":0,
                            "value":18446744073709551615,
                            "op":"SCMP_CMP_EQ"
                        }]
                    }]
                }}
            }"#,
            "u64-seccomp.json",
        )
        .unwrap();
        let sec = config
            .linux
            .as_ref()
            .and_then(|linux| linux.seccomp.as_ref())
            .unwrap();
        let prog = compile(sec, false).unwrap();
        let getpid = syscall_nr("getpid").unwrap();
        assert_eq!(
            eval(&prog, getpid, [u64::MAX, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 13
        );
        assert_eq!(
            eval(&prog, getpid, [u64::MAX - 1, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn unsupported_architecture_fails_closed() {
        let sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            architectures: vec!["SCMP_ARCH_ARM".to_owned()],
            ..Seccomp::default()
        };
        assert!(compile(&sec, false).is_err());
    }

    // ---- argument filters (SEC-3) ------------------------------------------

    /// Minimal classic-BPF interpreter for the instructions `compile` emits,
    /// evaluating a filter exactly as the kernel would for one syscall.
    fn eval(prog: &[SockFilter], nr: u32, args: [u64; 6]) -> u32 {
        eval_with_arch(prog, nr, AUDIT_ARCH_NATIVE, args)
    }

    fn eval_with_arch(prog: &[SockFilter], nr: u32, arch: u32, args: [u64; 6]) -> u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_le_bytes());
        data[4..8].copy_from_slice(&arch.to_le_bytes());
        for (i, a) in args.iter().enumerate() {
            data[16 + i * 8..24 + i * 8].copy_from_slice(&a.to_le_bytes());
        }
        let word = |off: usize| u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        let mut a = 0u32;
        let mut pc = 0usize;
        loop {
            let ins = prog[pc];
            pc += 1;
            match ins.code {
                LD_W_ABS => {
                    a = word(ins.k as usize);
                }
                JA => {
                    pc += ins.k as usize;
                }
                JEQ_K => {
                    pc += if a == ins.k {
                        ins.jt as usize
                    } else {
                        ins.jf as usize
                    };
                }
                JGT_K => {
                    pc += if a > ins.k {
                        ins.jt as usize
                    } else {
                        ins.jf as usize
                    };
                }
                JGE_K => {
                    pc += if a >= ins.k {
                        ins.jt as usize
                    } else {
                        ins.jf as usize
                    };
                }
                JSET_K => {
                    pc += if a & ins.k != 0 {
                        ins.jt as usize
                    } else {
                        ins.jf as usize
                    };
                }
                ALU_AND_K => {
                    a &= ins.k;
                }
                RET_K => return ins.k,
                other => panic!("unexpected instruction code {other:#x} at {pc}"),
            }
            assert!(pc <= prog.len(), "filter ran off the end");
        }
    }

    fn rule(op_name: &str, index: u32, value: u64, value_two: u64) -> SeccompSyscall {
        SeccompSyscall {
            names: vec!["getpid".to_owned()],
            action: "SCMP_ACT_ERRNO".to_owned(),
            errno: Some(1),
            args: vec![crate::config::SeccompArg {
                index,
                value,
                value_two,
                op: op_name.to_owned(),
            }],
        }
    }

    fn blocked(op_name: &str, value: u64, arg: u64) -> bool {
        let sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            syscalls: vec![rule(op_name, 0, value, 0)],
            ..Seccomp::default()
        };
        let prog = compile(&sec, false).unwrap();
        eval(&prog, syscall_nr("getpid").unwrap(), [arg, 0, 0, 0, 0, 0]) == (SECCOMP_RET_ERRNO | 1)
    }

    #[test]
    fn arg_ops_compare_unsigned_64bit() {
        // EQ / NE.
        assert!(blocked("SCMP_CMP_EQ", 0xdead_beef, 0xdead_beef));
        assert!(!blocked("SCMP_CMP_EQ", 0xdead_beef, 0xcafe));
        assert!(!blocked("SCMP_CMP_NE", 0xdead_beef, 0xdead_beef));
        assert!(blocked("SCMP_CMP_NE", 0xdead_beef, 0xcafe));

        // 64-bit awareness: the same low word with a different high word.
        let big = 0x1_0000_0000_u64;
        assert!(blocked("SCMP_CMP_EQ", big, big));
        assert!(!blocked("SCMP_CMP_EQ", big, 0));
        assert!(!blocked("SCMP_CMP_EQ", 0, big));
        assert!(blocked("SCMP_CMP_NE", big, 0));
        assert!(blocked("SCMP_CMP_NE", 0, big));
        assert!(!blocked("SCMP_CMP_NE", big, big));

        // Ordered operators, unsigned semantics.
        let v = 0x1122_3344_5566_7788_u64;
        for (op, arg, want) in [
            ("SCMP_CMP_LT", v - 1, true),
            ("SCMP_CMP_LT", v, false),
            ("SCMP_CMP_LT", v + 1, false),
            ("SCMP_CMP_LE", v - 1, true),
            ("SCMP_CMP_LE", v, true),
            ("SCMP_CMP_LE", v + 1, false),
            ("SCMP_CMP_GT", v, false),
            ("SCMP_CMP_GT", v + 1, true),
            ("SCMP_CMP_GT", v - 1, false),
            ("SCMP_CMP_GE", v, true),
            ("SCMP_CMP_GE", v - 1, false),
            ("SCMP_CMP_GE", v + 1, true),
        ] {
            assert_eq!(blocked(op, v, arg), want, "{op} arg={arg:#x}");
        }
        // Borrow across the low word: value low = 0, arg low = u32::MAX with the
        // same high word means arg > value (not LT).
        assert!(!blocked("SCMP_CMP_LT", 0x1_0000_0000, 0x1_ffff_ffff));
        assert!(blocked("SCMP_CMP_GT", 0x1_0000_0000, 0x1_ffff_ffff));

        // MASKED_EQ: `value` is the mask and `valueTwo` the datum; the
        // comparison is `(arg & mask) == (valueTwo & mask)` (OCI/libseccomp,
        // datum masked too). Mask 0xff00 with datum 0x12ab therefore matches
        // 0x12cd (both 0x1200) and not 0x11cd (0x1100).
        let getpid = syscall_nr("getpid").unwrap();
        let sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            syscalls: vec![rule("SCMP_CMP_MASKED_EQ", 0, 0xff00, 0x12ab)],
            ..Seccomp::default()
        };
        let prog = compile(&sec, false).unwrap();
        assert_eq!(
            eval(&prog, getpid, [0x12cd, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 1
        );
        assert_eq!(
            eval(&prog, getpid, [0x12ab, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 1
        );
        assert_eq!(
            eval(&prog, getpid, [0x11cd, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        // A mask spanning both words: mask 0x1_0000_00ff, datum 0x1_0000_00ab.
        let sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            syscalls: vec![rule(
                "SCMP_CMP_MASKED_EQ",
                0,
                0x0000_0001_0000_00ff_u64,
                0x0000_0001_0000_00ab_u64,
            )],
            ..Seccomp::default()
        };
        let prog = compile(&sec, false).unwrap();
        assert_eq!(
            eval(&prog, getpid, [0x1_0000_00ab, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 1
        );
        // High word mismatch.
        assert_eq!(
            eval(&prog, getpid, [0x0_0000_00ab, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        // Low word mismatch.
        assert_eq!(
            eval(&prog, getpid, [0x1_0000_00ac, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn unconditional_jump_offsets_use_k() {
        // Compile one rule block directly so the only BPF_JA is NE's
        // equal-pair miss branch, not an ABI dispatcher branch.
        let prog = compile_arch_block(
            &[(
                syscall_nr("getpid").unwrap(),
                SECCOMP_RET_ERRNO | 1,
                vec![Cond {
                    index: 0,
                    op: ARG_CMP_NE,
                    value: 7,
                    mask: 0,
                }],
            )],
            SECCOMP_RET_ALLOW,
        )
        .unwrap();

        // A NE condition has one unconditional branch for the equal-pair
        // miss. Classic BPF reads that branch distance from `k`; `jt` and
        // `jf` must remain unused for BPF_JA.
        let jas: Vec<_> = prog
            .iter()
            .enumerate()
            .filter(|(_, ins)| ins.code == JA)
            .collect();
        assert_eq!(jas.len(), 1, "single NE block must contain one BPF_JA");
        let (at, ja) = jas[0];
        assert_eq!(ja.jt, 0);
        assert_eq!(ja.jf, 0);
        assert_eq!(bpf_target(at, ja.k as usize).unwrap(), prog.len() - 1);
    }

    #[test]
    fn arg_conditions_and_across_distinct_indices() {
        // socket(AF_INET, _, SOCK_RAW=9): two conditions on indices 0 and 2.
        let mut sc = rule("SCMP_CMP_EQ", 0, 16, 0);
        sc.names = vec!["socket".to_owned()];
        sc.args = vec![
            crate::config::SeccompArg {
                index: 0,
                value: 16,
                value_two: 0,
                op: "SCMP_CMP_EQ".to_owned(),
            },
            crate::config::SeccompArg {
                index: 2,
                value: 9,
                value_two: 0,
                op: "SCMP_CMP_EQ".to_owned(),
            },
        ];
        let sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            syscalls: vec![sc],
            ..Seccomp::default()
        };
        let prog = compile(&sec, false).unwrap();
        let socket = syscall_nr("socket").unwrap();
        let getpid = syscall_nr("getpid").unwrap();
        // Both conditions match -> blocked.
        assert_eq!(
            eval(&prog, socket, [16, 0, 9, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 1
        );
        // One mismatch -> allowed (AND).
        assert_eq!(eval(&prog, socket, [16, 0, 8, 0, 0, 0]), SECCOMP_RET_ALLOW);
        assert_eq!(eval(&prog, socket, [2, 0, 9, 0, 0, 0]), SECCOMP_RET_ALLOW);
        // A different syscall is unaffected.
        assert_eq!(eval(&prog, getpid, [16, 0, 9, 0, 0, 0]), SECCOMP_RET_ALLOW);
    }

    #[test]
    fn repeated_index_becomes_or() {
        // personality(0) or personality(8) allowed; everything else denied.
        let sec = Seccomp {
            default_action: "SCMP_ACT_ERRNO".to_owned(),
            default_errno: Some(1),
            syscalls: vec![SeccompSyscall {
                names: vec!["personality".to_owned()],
                action: "SCMP_ACT_ALLOW".to_owned(),
                errno: None,
                args: vec![
                    crate::config::SeccompArg {
                        index: 0,
                        value: 0,
                        value_two: 0,
                        op: "SCMP_CMP_EQ".to_owned(),
                    },
                    crate::config::SeccompArg {
                        index: 0,
                        value: 8,
                        value_two: 0,
                        op: "SCMP_CMP_EQ".to_owned(),
                    },
                ],
            }],
            ..Seccomp::default()
        };
        let prog = compile(&sec, false).unwrap();
        let personality = syscall_nr("personality").unwrap();
        let getpid = syscall_nr("getpid").unwrap();
        assert_eq!(
            eval(&prog, personality, [0, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval(&prog, personality, [8, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        // OR, not AND: 8 does not have to equal 0 too.
        assert_eq!(
            eval(&prog, personality, [1, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 1
        );
        // Unrelated syscalls still hit the default deny.
        assert_eq!(
            eval(&prog, getpid, [0, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 1
        );
    }

    #[test]
    fn synthetic_containers_profile_argument_rule_shapes() {
        // This is a deliberately reduced synthetic fixture derived from
        // argument-rule shapes in containers' default profile. It omits the
        // profile's capability selectors and non-argument rules, so it is NOT
        // evidence of complete Kubernetes or containers-profile compatibility.
        let json = r#"{
            "ociVersion": "1.0.0",
            "linux": {
                "namespaces": [],
                "seccomp": {
                    "defaultAction": "SCMP_ACT_ERRNO",
                    "defaultErrnoRet": 1,
                    "syscalls": [
                        {"names":["personality"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":0,"valueTwo":0,"op":"SCMP_CMP_EQ"}]},
                        {"names":["personality"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":8,"valueTwo":0,"op":"SCMP_CMP_EQ"}]},
                        {"names":["personality"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":131072,"valueTwo":0,"op":"SCMP_CMP_EQ"}]},
                        {"names":["personality"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":131080,"valueTwo":0,"op":"SCMP_CMP_EQ"}]},
                        {"names":["personality"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":4294967295,"valueTwo":0,"op":"SCMP_CMP_EQ"}]},
                        {"names":["socket"],"action":"SCMP_ACT_ERRNO","args":[{"index":0,"value":40,"valueTwo":0,"op":"SCMP_CMP_EQ"}]},
                        {"names":["socket"],"action":"SCMP_ACT_ERRNO","args":[{"index":0,"value":16,"valueTwo":0,"op":"SCMP_CMP_EQ"},{"index":2,"value":9,"valueTwo":0,"op":"SCMP_CMP_EQ"}]},
                        {"names":["socket"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":16,"valueTwo":0,"op":"SCMP_CMP_EQ"},{"index":2,"value":9,"valueTwo":0,"op":"SCMP_CMP_NE"}]},
                        {"names":["socket"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":16,"valueTwo":0,"op":"SCMP_CMP_NE"}]},
                        {"names":["socket"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":40,"valueTwo":0,"op":"SCMP_CMP_NE"}]}
                    ]
                }
            }
        }"#;
        let config = crate::config::Config::from_json(json, "containers-seccomp-test").unwrap();
        let sec = config
            .linux
            .as_ref()
            .and_then(|l| l.seccomp.as_ref())
            .expect("seccomp profile parsed");
        let prog = compile(sec, false).unwrap();
        let personality = syscall_nr("personality").unwrap();
        let socket = syscall_nr("socket").unwrap();

        // personality: the allowlisted arguments pass, anything else is denied.
        for arg in [0u64, 8, 131072, 131080, 0xffff_ffff] {
            assert_eq!(
                eval(&prog, personality, [arg, 0, 0, 0, 0, 0]),
                SECCOMP_RET_ALLOW,
                "personality({arg:#x})"
            );
        }
        assert_eq!(
            eval(&prog, personality, [1, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO | 1,
            "personality(1) must be denied"
        );

        // socket: the profile's two ERRNO rules equal the default action and
        // are dropped (runc/crun/libseccomp all skip default-action rules), so
        // only the ALLOW rules remain and every probe passes. This pins the
        // drop semantics so it cannot silently drift.
        for args in [
            [40u64, 0, 0, 0, 0, 0],
            [16, 0, 9, 0, 0, 0],
            [16, 0, 8, 0, 0, 0],
            [17, 0, 0, 0, 0, 0],
        ] {
            assert_eq!(
                eval(&prog, socket, args),
                SECCOMP_RET_ALLOW,
                "socket({args:?})"
            );
        }
    }

    #[test]
    fn invalid_arg_index_and_operator_fail_closed() {
        let sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            syscalls: vec![rule("SCMP_CMP_EQ", 6, 0, 0)],
            ..Seccomp::default()
        };
        let err = compile(&sec, false).unwrap_err();
        assert!(err.message.contains("invalid seccomp argument index"));

        let sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            syscalls: vec![rule("SCMP_CMP_BOGUS", 0, 0, 0)],
            ..Seccomp::default()
        };
        let err = compile(&sec, false).unwrap_err();
        assert!(err.message.contains("unknown seccomp operator"));

        // Operators require the `SCMP_CMP_` prefix, matching crun.
        let sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            syscalls: vec![rule("EQ", 0, 0, 0)],
            ..Seccomp::default()
        };
        assert!(compile(&sec, false).is_err());
    }

    #[test]
    fn argument_offsets_are_within_seccomp_data() {
        // args[index] low/high words for index 5 must stay inside the 64-byte
        // `seccomp_data` (end at 64).
        let sec = Seccomp {
            default_action: "SCMP_ACT_ALLOW".to_owned(),
            syscalls: vec![rule("SCMP_CMP_EQ", 5, 1, 0)],
            ..Seccomp::default()
        };
        let prog = compile(&sec, false).unwrap();
        for ins in &prog {
            if ins.code == LD_W_ABS {
                assert!(ins.k + 4 <= 64, "load offset {} out of seccomp_data", ins.k);
            }
        }
    }
}
