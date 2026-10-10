//! Default OCI configuration generation for `crage spec`.
//!
//! Spec: `../spec/subsystems/configuration.md` §3; mirrors
//! `libcrun_container_spec` (`src/libcrun/spec.c`), including the three
//! conditional insertions: `gid=5` on `/dev/pts` when root, a `user` namespace
//! when not root, and a `cgroup` namespace when the cgroup mode is unified.

use crate::error::{CrageError, Result};
use crate::sys;

/// Cgroup hierarchy mode (`libcrun_get_cgroup_mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgroupMode {
    /// cgroup v2 (`/sys/fs/cgroup` is cgroup2).
    Unified,
    /// cgroup v1 with a v2 `unified` mount.
    Hybrid,
    /// cgroup v1 only.
    Legacy,
}

/// Detect the cgroup mode via `statfs` (`cgroup-utils.c:177`).
pub fn detect_cgroup_mode() -> Result<CgroupMode> {
    let magic = sys::fs_type("/sys/fs/cgroup")
        .map_err(|e| CrageError::new(e, "statfs `/sys/fs/cgroup`"))?;
    if magic == sys::CGROUP2_SUPER_MAGIC {
        return Ok(CgroupMode::Unified);
    }
    if magic != sys::TMPFS_MAGIC {
        return Err(CrageError::new(
            0,
            "invalid file system type on `/sys/fs/cgroup`",
        ));
    }
    match sys::fs_type("/sys/fs/cgroup/unified") {
        Ok(m) if m == sys::CGROUP2_SUPER_MAGIC => Ok(CgroupMode::Hybrid),
        Ok(_) => Ok(CgroupMode::Legacy),
        Err(e) if e == sys::ENOENT => Ok(CgroupMode::Legacy),
        Err(e) => Err(CrageError::new(e, "statfs `/sys/fs/cgroup/unified`")),
    }
}

/// Produce the default config JSON. `root` mirrors crun's `!rootless`.
pub fn default_config(root: bool, mode: CgroupMode) -> String {
    let pts = if root {
        ",\n\t\t\t\t\"gid=5\"\n"
    } else {
        "\n"
    };
    let user_ns = if root {
        ""
    } else {
        "\t\t\t{\n\t\t\t\t\"type\": \"user\"\n\t\t\t},\n"
    };
    let cgroup_ns = if mode == CgroupMode::Unified {
        "\t\t\t{\n\t\t\t\t\"type\": \"cgroup\"\n\t\t\t},\n"
    } else {
        ""
    };

    TEMPLATE
        .replace("__PTS__", pts)
        .replace("__USERNS__", user_ns)
        .replace("__CGROUPNS__", cgroup_ns)
}

// Byte-for-byte transcription of `spec_file` in `src/libcrun/spec.c`, with the
// three `%s` insertion points replaced by named markers.
const TEMPLATE: &str = "{\n\
\t\"ociVersion\": \"1.0.0\",\n\
\t\"process\": {\n\
\t\t\"terminal\": true,\n\
\t\t\"user\": {\n\
\t\t\t\"uid\": 0,\n\
\t\t\t\"gid\": 0\n\
\t\t},\n\
\t\t\"args\": [\n\
\t\t\t\"sh\"\n\
\t\t],\n\
\t\t\"env\": [\n\
\t\t\t\"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\",\n\
\t\t\t\"TERM=xterm\"\n\
\t\t],\n\
\t\t\"cwd\": \"/\",\n\
\t\t\"capabilities\": {\n\
\t\t\t\"bounding\": [\n\
\t\t\t\t\"CAP_AUDIT_WRITE\",\n\
\t\t\t\t\"CAP_KILL\",\n\
\t\t\t\t\"CAP_NET_BIND_SERVICE\"\n\
\t\t\t],\n\
\t\t\t\"effective\": [\n\
\t\t\t\t\"CAP_AUDIT_WRITE\",\n\
\t\t\t\t\"CAP_KILL\",\n\
\t\t\t\t\"CAP_NET_BIND_SERVICE\"\n\
\t\t\t],\n\
\t\t\t\"inheritable\": [\n\
\t\t\t],\n\
\t\t\t\"permitted\": [\n\
\t\t\t\t\"CAP_AUDIT_WRITE\",\n\
\t\t\t\t\"CAP_KILL\",\n\
\t\t\t\t\"CAP_NET_BIND_SERVICE\"\n\
\t\t\t],\n\
\t\t\t\"ambient\": [\n\
\t\t\t\t\"CAP_AUDIT_WRITE\",\n\
\t\t\t\t\"CAP_KILL\",\n\
\t\t\t\t\"CAP_NET_BIND_SERVICE\"\n\
\t\t\t]\n\
\t\t},\n\
\t\t\"rlimits\": [\n\
\t\t\t{\n\
\t\t\t\t\"type\": \"RLIMIT_NOFILE\",\n\
\t\t\t\t\"hard\": 1024,\n\
\t\t\t\t\"soft\": 1024\n\
\t\t\t}\n\
\t\t],\n\
\t\t\"noNewPrivileges\": true\n\
\t},\n\
\t\"root\": {\n\
\t\t\"path\": \"rootfs\",\n\
\t\t\"readonly\": true\n\
\t},\n\
\t\"hostname\": \"crun\",\n\
\t\"mounts\": [\n\
\t\t{\n\
\t\t\t\"destination\": \"/proc\",\n\
\t\t\t\"type\": \"proc\",\n\
\t\t\t\"source\": \"proc\"\n\
\t\t},\n\
\t\t{\n\
\t\t\t\"destination\": \"/dev\",\n\
\t\t\t\"type\": \"tmpfs\",\n\
\t\t\t\"source\": \"tmpfs\",\n\
\t\t\t\"options\": [\n\
\t\t\t\t\"nosuid\",\n\
\t\t\t\t\"strictatime\",\n\
\t\t\t\t\"mode=755\",\n\
\t\t\t\t\"size=65536k\"\n\
\t\t\t]\n\
\t\t},\n\
\t\t{\n\
\t\t\t\"destination\": \"/dev/pts\",\n\
\t\t\t\"type\": \"devpts\",\n\
\t\t\t\"source\": \"devpts\",\n\
\t\t\t\"options\": [\n\
\t\t\t\t\"nosuid\",\n\
\t\t\t\t\"noexec\",\n\
\t\t\t\t\"newinstance\",\n\
\t\t\t\t\"ptmxmode=0666\",\n\
\t\t\t\t\"mode=0620\"__PTS__\n\
\t\t\t]\n\
\t\t},\n\
\t\t{\n\
\t\t\t\"destination\": \"/dev/shm\",\n\
\t\t\t\"type\": \"tmpfs\",\n\
\t\t\t\"source\": \"shm\",\n\
\t\t\t\"options\": [\n\
\t\t\t\t\"nosuid\",\n\
\t\t\t\t\"noexec\",\n\
\t\t\t\t\"nodev\",\n\
\t\t\t\t\"mode=1777\",\n\
\t\t\t\t\"size=65536k\"\n\
\t\t\t]\n\
\t\t},\n\
\t\t{\n\
\t\t\t\"destination\": \"/dev/mqueue\",\n\
\t\t\t\"type\": \"mqueue\",\n\
\t\t\t\"source\": \"mqueue\",\n\
\t\t\t\"options\": [\n\
\t\t\t\t\"nosuid\",\n\
\t\t\t\t\"noexec\",\n\
\t\t\t\t\"nodev\"\n\
\t\t\t]\n\
\t\t},\n\
\t\t{\n\
\t\t\t\"destination\": \"/sys\",\n\
\t\t\t\"type\": \"sysfs\",\n\
\t\t\t\"source\": \"sysfs\",\n\
\t\t\t\"options\": [\n\
\t\t\t\t\"nosuid\",\n\
\t\t\t\t\"noexec\",\n\
\t\t\t\t\"nodev\",\n\
\t\t\t\t\"ro\"\n\
\t\t\t]\n\
\t\t},\n\
\t\t{\n\
\t\t\t\"destination\": \"/sys/fs/cgroup\",\n\
\t\t\t\"type\": \"cgroup\",\n\
\t\t\t\"source\": \"cgroup\",\n\
\t\t\t\"options\": [\n\
\t\t\t\t\"nosuid\",\n\
\t\t\t\t\"noexec\",\n\
\t\t\t\t\"nodev\",\n\
\t\t\t\t\"relatime\",\n\
\t\t\t\t\"ro\"\n\
\t\t\t]\n\
\t\t}\n\
\t],\n\
\t\"linux\": {\n\
\t\t\"resources\": {\n\
\t\t\t\"devices\": [\n\
\t\t\t\t{\n\
\t\t\t\t\t\"allow\": false,\n\
\t\t\t\t\t\"access\": \"rwm\"\n\
\t\t\t\t}\n\
\t\t\t]\n\
\t\t},\n\
\t\t\"namespaces\": [\n\
\t\t\t{\n\
\t\t\t\t\"type\": \"pid\"\n\
\t\t\t},\n\
\t\t\t{\n\
\t\t\t\t\"type\": \"network\"\n\
\t\t\t},\n\
\t\t\t{\n\
\t\t\t\t\"type\": \"ipc\"\n\
\t\t\t},\n\
\t\t\t{\n\
\t\t\t\t\"type\": \"uts\"\n\
\t\t\t},\n\
__USERNS__\
__CGROUPNS__\
\t\t\t{\n\
\t\t\t\t\"type\": \"mount\"\n\
\t\t\t}\n\
\t\t],\n\
\t\t\"maskedPaths\": [\n\
\t\t\t\"/proc/acpi\",\n\
\t\t\t\"/proc/asound\",\n\
\t\t\t\"/proc/kcore\",\n\
\t\t\t\"/proc/keys\",\n\
\t\t\t\"/proc/latency_stats\",\n\
\t\t\t\"/proc/timer_list\",\n\
\t\t\t\"/proc/timer_stats\",\n\
\t\t\t\"/proc/sched_debug\",\n\
\t\t\t\"/sys/firmware\",\n\
\t\t\t\"/proc/scsi\"\n\
\t\t],\n\
\t\t\"readonlyPaths\": [\n\
\t\t\t\"/proc/bus\",\n\
\t\t\t\"/proc/fs\",\n\
\t\t\t\"/proc/irq\",\n\
\t\t\t\"/proc/sys\",\n\
\t\t\t\"/proc/sysrq-trigger\"\n\
\t\t]\n\
\t}\n\
}\n";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn root_unified_has_gid_and_cgroup_ns() {
        let config = Config::from_json(&default_config(true, CgroupMode::Unified), "spec").unwrap();
        let linux = config.linux.unwrap();
        let types: Vec<&str> = linux.namespaces.iter().map(|n| n.typ.as_str()).collect();
        assert!(types.contains(&"cgroup"));
        assert!(!types.contains(&"user"));
        // gid=5 is added to /dev/pts via a mount option.
        let devpts = config
            .mounts
            .unwrap()
            .into_iter()
            .find(|m| m.destination == "/dev/pts")
            .unwrap();
        assert!(devpts.options.iter().any(|o| o == "gid=5"));
    }

    #[test]
    fn rootless_legacy_has_user_no_gid_no_cgroup() {
        let config =
            Config::from_json(&default_config(false, CgroupMode::Legacy), "spec").unwrap();
        let linux = config.linux.as_ref().unwrap();
        let types: Vec<&str> = linux.namespaces.iter().map(|n| n.typ.as_str()).collect();
        assert!(types.contains(&"user"));
        assert!(!types.contains(&"cgroup"));
        let devpts = config
            .mounts
            .as_ref()
            .unwrap()
            .iter()
            .find(|m| m.destination == "/dev/pts")
            .unwrap();
        assert!(!devpts.options.iter().any(|o| o == "gid=5"));
    }
}
