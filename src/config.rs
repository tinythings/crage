//! OCI `config.json` loading and typed access for the fields CRAGE consumes.
//!
//! Spec: `../spec/subsystems/configuration.md`, `../spec/CONTRACTS.md`.
//!
//! Parser policy for Blocker B001, established from the exact dependency crun
//! pins (libocispec `872b8b0b…`, generator `src/ocispec/sources.py`) and the
//! OCI runtime-spec schema it is generated from (`runtime-spec` `d64c1d94…`):
//!
//! - **Unknown fields are ignored** (non-fatal). libocispec only counts them
//!   and, under `OPT_PARSE_STRICT` with a non-NULL `errfile`, prints a warning;
//!   crun passes `ctx == NULL` (`container.c:446`), so neither strict mode nor
//!   residual capture is active. CRAGE therefore ignores them.
//! - **Type mismatches on a present field are treated as absent**
//!   (`json_common.c::get_val` returns NULL on type mismatch).
//! - **Required fields** (libocispec `"Required field '%s' not present"`):
//!   `ociVersion` at the top level; `cwd` inside a present `process`; `path`
//!   inside a present `root`; `destination` inside a mount; `type` inside a
//!   namespace. The schema declares no defaults.
//! - **Required blocks beyond the schema** (crun `check_config_file`,
//!   `container.c:3136`): `linux` always; `root` and `mounts` unless a handler
//!   is configured. `process` is required for create/run
//!   (`container.c:1676`).

#![allow(dead_code)]

use crate::error::{CrageError, Result};
use crate::json::{self, JsonValue};
use std::path::Path;

/// OCI process block (fields CRAGE consumes).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Process {
    pub terminal: bool,
    pub args: Vec<String>,
    pub cwd: String,
    pub env: Vec<String>,
    pub user: User,
    pub capabilities: Capabilities,
    pub rlimits: Vec<Rlimit>,
    pub no_new_privileges: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
    pub additional_gids: Vec<u32>,
    pub umask: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub bounding: Vec<String>,
    pub permitted: Vec<String>,
    pub effective: Vec<String>,
    pub inheritable: Vec<String>,
    pub ambient: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rlimit {
    pub typ: String,
    pub hard: u64,
    pub soft: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
    pub path: String,
    pub readonly: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mount {
    pub destination: String,
    pub typ: Option<String>,
    pub source: Option<String>,
    pub options: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Namespace {
    pub typ: String,
    /// An empty `path` is normalized to `None`, meaning "create a new namespace"
    /// (`make_container`, `container.c:402-407`).
    pub path: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdMapping {
    pub container_id: u32,
    pub host_id: u32,
    pub size: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Linux {
    pub namespaces: Vec<Namespace>,
    pub uid_mappings: Vec<IdMapping>,
    pub gid_mappings: Vec<IdMapping>,
    /// `linux.rootfsPropagation` (T008).
    pub rootfs_propagation: Option<String>,
    /// `linux.maskedPaths` (T009).
    pub masked_paths: Vec<String>,
    /// `linux.readonlyPaths` (T009).
    pub readonly_paths: Vec<String>,
    /// `linux.cgroupsPath` (T014).
    pub cgroups_path: Option<String>,
    /// `linux.resources` (T015).
    pub resources: Option<Resources>,
    /// `linux.seccomp` (T019).
    pub seccomp: Option<Seccomp>,
}

/// OCI `linux.seccomp` (T019).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seccomp {
    pub default_action: String,
    pub default_errno: Option<u32>,
    pub architectures: Vec<String>,
    pub syscalls: Vec<SeccompSyscall>,
    pub flags: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeccompSyscall {
    pub names: Vec<String>,
    pub action: String,
    pub errno: Option<u32>,
    pub args: Vec<SeccompArg>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeccompArg {
    pub index: u32,
    pub value: u64,
    pub value_two: u64,
    pub op: String,
}

/// OCI `linux.resources` subset CRAGE maps to cgroup v2 files (T015).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resources {
    pub memory_limit: Option<i64>,
    pub memory_reservation: Option<i64>,
    pub memory_swap: Option<i64>,
    pub cpu_quota: Option<i64>,
    pub cpu_period: Option<u64>,
    pub cpu_shares: Option<u64>,
    pub cpu_burst: Option<u64>,
    pub cpu_idle: Option<i64>,
    pub pids_limit: Option<i64>,
    pub cpuset_cpus: Option<String>,
    pub cpuset_mems: Option<String>,
    /// `resources.unified`: raw `file=value` overrides, written last.
    pub unified: Vec<(String, String)>,
}

/// An OCI lifecycle hook (`hooks.md` §2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hook {
    pub path: String,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub timeout: Option<u64>,
}

/// The six OCI hook phases (`hooks.md` §7.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hooks {
    pub prestart: Vec<Hook>,
    pub create_runtime: Vec<Hook>,
    pub create_container: Vec<Hook>,
    pub start_container: Vec<Hook>,
    pub poststart: Vec<Hook>,
    pub poststop: Vec<Hook>,
}

/// A parsed OCI container configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub oci_version: String,
    pub hostname: Option<String>,
    pub domainname: Option<String>,
    pub process: Option<Process>,
    pub root: Option<Root>,
    pub mounts: Option<Vec<Mount>>,
    pub linux: Option<Linux>,
    pub hooks: Hooks,
    annotations: Vec<(String, String)>,
}

impl Config {
    /// Parse a config document. `source` names the file for error text.
    pub fn from_json(input: &str, source: &str) -> Result<Config> {
        let value = json::parse(input).map_err(|e| load_error(source, e.to_string()))?;
        if !matches!(value, JsonValue::Object(_)) {
            return Err(load_error(source, "expected a JSON object"));
        }

        let oci_version = match value.get("ociVersion").and_then(JsonValue::as_str) {
            Some(v) => v.to_owned(),
            None => return Err(required_field("ociVersion", source)),
        };

        let process = match value.get("process") {
            Some(JsonValue::Object(_)) => Some(parse_process(&value, source)?),
            _ => None,
        };
        let root = match value.get("root") {
            Some(JsonValue::Object(_)) => Some(parse_root(&value, source)?),
            _ => None,
        };
        let mounts = match value.get("mounts") {
            Some(JsonValue::Array(items)) => {
                let mut mounts = Vec::with_capacity(items.len());
                for item in items {
                    mounts.push(parse_mount(item, source)?);
                }
                Some(mounts)
            }
            _ => None,
        };
        let linux = match value.get("linux") {
            Some(JsonValue::Object(_)) => Some(parse_linux(&value, source)?),
            _ => None,
        };

        Ok(Config {
            oci_version,
            hostname: optional_str(&value, "hostname"),
            domainname: optional_str(&value, "domainname"),
            process,
            root,
            mounts,
            linux,
            hooks: parse_hooks(&value),
            annotations: parse_annotations(&value),
        })
    }

    /// Read and parse a config file (`libcrun_container_load_from_file`).
    pub fn load_file(path: &Path) -> Result<Config> {
        let input = std::fs::read_to_string(path).map_err(|e| {
            CrageError::new(
                e.raw_os_error().unwrap_or(0),
                format!("cannot read the file: {}", path.display()),
            )
        })?;
        Config::from_json(&input, &path.display().to_string())
    }

    /// Annotation lookup.
    pub fn annotation(&self, key: &str) -> Option<&str> {
        self.annotations
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    /// All annotations (for the hook state JSON).
    pub fn annotations(&self) -> &[(String, String)] {
        &self.annotations
    }

    /// Enforce crun's required-block policy (`check_config_file`,
    /// `container.c:3136`; `process` via `container.c:1676`).
    pub fn validate_for_create(&self, handler: bool) -> Result<()> {
        if self.linux.is_none() {
            return Err(CrageError::new(
                0,
                "invalid config file, no `linux` block specified",
            ));
        }
        if !handler {
            if self.root.is_none() {
                return Err(CrageError::new(
                    0,
                    "invalid config file, no `root` block specified",
                ));
            }
            if self.mounts.is_none() {
                return Err(CrageError::new(
                    0,
                    "invalid config file, no `mounts` block specified",
                ));
            }
        }
        if self.process.is_none() {
            return Err(CrageError::new(0, "block `process` not found"));
        }
        Ok(())
    }
}

fn load_error(source: &str, detail: impl AsRef<str>) -> CrageError {
    CrageError::new(0, format!("load `{source}`: {}", detail.as_ref()))
}

fn required_field(field: &str, source: &str) -> CrageError {
    load_error(source, format!("Required field '{field}' not present"))
}

fn optional_str(value: &JsonValue, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
}

fn bool_field(value: &JsonValue, key: &str) -> bool {
    value.get(key).and_then(JsonValue::as_bool).unwrap_or(false)
}

fn u32_field(value: &JsonValue, key: &str) -> u32 {
    match value.get(key).and_then(JsonValue::as_i64) {
        Some(n) if n >= 0 => n as u32,
        _ => 0,
    }
}

fn u64_field(value: &JsonValue, key: &str) -> u64 {
    value
        .get(key)
        .and_then(JsonValue::as_i64)
        .unwrap_or(0)
        .max(0) as u64
}

fn string_array(value: &JsonValue, key: &str) -> Vec<String> {
    match value.get(key) {
        Some(JsonValue::Array(items)) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_process(value: &JsonValue, source: &str) -> Result<Process> {
    let process = value.get("process").expect("caller checked object");
    parse_process_object(process, source)
}

/// Load a standalone OCI process document (`exec --process FILE`).
///
/// The document is the OCI `process` object itself, not a container config.
/// Security-sensitive settings CRAGE cannot apply are rejected explicitly
/// rather than silently ignored (`spec/subsystems/cli.md` §2.3).
pub fn load_exec_process(path: &Path) -> Result<Process> {
    let input = std::fs::read_to_string(path).map_err(|e| {
        CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("cannot read the file: {}", path.display()),
        )
    })?;
    parse_exec_process(&input, &path.display().to_string())
}

/// Parse and validate a standalone OCI process document.
fn parse_exec_process(input: &str, source: &str) -> Result<Process> {
    let value = json::parse(input).map_err(|e| load_error(source, e.to_string()))?;
    if !matches!(value, JsonValue::Object(_)) {
        return Err(load_error(source, "expected a JSON object"));
    }
    // LSM labels are not implemented (T019/B007); fail closed instead of
    // dropping a security-sensitive setting.
    for key in ["apparmorProfile", "selinuxLabel"] {
        if value.get(key).is_some() {
            return Err(CrageError::new(
                0,
                format!("exec process field `{key}` is not supported"),
            ));
        }
    }
    let process = parse_process_object(&value, source)?;
    if process.terminal {
        return Err(CrageError::new(
            0,
            "exec with a terminal is not supported (no console socket support)",
        ));
    }
    if process.user.umask.is_some() {
        return Err(CrageError::new(
            0,
            "exec process field `user.umask` is not supported",
        ));
    }
    if !process.rlimits.is_empty() {
        return Err(CrageError::new(
            0,
            "exec process rlimits are not supported",
        ));
    }
    Ok(process)
}

fn parse_process_object(process: &JsonValue, source: &str) -> Result<Process> {
    let cwd = process
        .get("cwd")
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
        .ok_or_else(|| required_field("cwd", source))?;

    let user = match process.get("user") {
        Some(JsonValue::Object(_)) => {
            let user = process.get("user").expect("checked object");
            let mut additional_gids = Vec::new();
            if let Some(JsonValue::Array(items)) = user.get("additionalGids") {
                additional_gids = items
                    .iter()
                    .filter_map(JsonValue::as_i64)
                    .filter(|n| *n >= 0)
                    .map(|n| n as u32)
                    .collect();
            }
            User {
                uid: u32_field(user, "uid"),
                gid: u32_field(user, "gid"),
                additional_gids,
                umask: user
                    .get("umask")
                    .and_then(JsonValue::as_i64)
                    .map(|n| n as u32),
            }
        }
        _ => User::default(),
    };

    let capabilities = match process.get("capabilities") {
        Some(JsonValue::Object(_)) => {
            let caps = process.get("capabilities").expect("checked object");
            Capabilities {
                bounding: string_array(caps, "bounding"),
                permitted: string_array(caps, "permitted"),
                effective: string_array(caps, "effective"),
                inheritable: string_array(caps, "inheritable"),
                ambient: string_array(caps, "ambient"),
            }
        }
        _ => Capabilities::default(),
    };

    let mut rlimits = Vec::new();
    if let Some(JsonValue::Array(items)) = process.get("rlimits") {
        for item in items {
            rlimits.push(Rlimit {
                typ: optional_str(item, "type").unwrap_or_default(),
                hard: u64_field(item, "hard"),
                soft: u64_field(item, "soft"),
            });
        }
    }

    Ok(Process {
        terminal: bool_field(process, "terminal"),
        args: string_array(process, "args"),
        cwd,
        env: string_array(process, "env"),
        user,
        capabilities,
        rlimits,
        no_new_privileges: bool_field(process, "noNewPrivileges"),
    })
}

fn parse_root(value: &JsonValue, source: &str) -> Result<Root> {
    let root = value.get("root").expect("caller checked object");
    let path = root
        .get("path")
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
        .ok_or_else(|| required_field("path", source))?;
    Ok(Root {
        path,
        readonly: bool_field(root, "readonly"),
    })
}

fn parse_mount(item: &JsonValue, source: &str) -> Result<Mount> {
    let destination = item
        .get("destination")
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
        .ok_or_else(|| required_field("destination", source))?;
    Ok(Mount {
        destination,
        typ: optional_str(item, "type"),
        source: optional_str(item, "source"),
        options: string_array(item, "options"),
    })
}

fn parse_linux(value: &JsonValue, source: &str) -> Result<Linux> {
    let linux = value.get("linux").expect("caller checked object");

    let mut namespaces = Vec::new();
    if let Some(JsonValue::Array(items)) = linux.get("namespaces") {
        for item in items {
            let typ = item
                .get("type")
                .and_then(JsonValue::as_str)
                .map(str::to_owned)
                .ok_or_else(|| required_field("type", source))?;
            let path = item.get("path").and_then(JsonValue::as_str).and_then(|p| {
                if p.is_empty() {
                    None
                } else {
                    Some(p.to_owned())
                }
            });
            namespaces.push(Namespace { typ, path });
        }
    }

    Ok(Linux {
        namespaces,
        uid_mappings: parse_id_mappings(linux, "uidMappings"),
        gid_mappings: parse_id_mappings(linux, "gidMappings"),
        rootfs_propagation: optional_str(linux, "rootfsPropagation"),
        masked_paths: string_array(linux, "maskedPaths"),
        readonly_paths: string_array(linux, "readonlyPaths"),
        cgroups_path: optional_str(linux, "cgroupsPath"),
        resources: parse_resources(linux),
        seccomp: parse_seccomp(linux, source)?,
    })
}

/// Parse `linux.seccomp` strictly.  The general OCI parser intentionally
/// follows libocispec's permissive type-mismatch policy, but applying that
/// policy to a security filter can silently discard a deny rule.  Once a
/// seccomp object is present, every field CRAGE consumes must therefore have
/// the required type and range.
fn parse_seccomp(linux: &JsonValue, source: &str) -> Result<Option<Seccomp>> {
    let sec = match linux.get("seccomp") {
        Some(value @ JsonValue::Object(_)) => value,
        None => return Ok(None),
        Some(_) => {
            return Err(load_error(
                source,
                "`linux.seccomp` must be an object when present",
            ))
        }
    };

    let default_action = seccomp_required_str(sec, "defaultAction", source, "linux.seccomp")?;
    let default_errno = seccomp_optional_u32(sec, "defaultErrnoRet", source, "linux.seccomp")?;
    let architectures = seccomp_string_array(sec, "architectures", source, "linux.seccomp")?;
    let flags = seccomp_string_array(sec, "flags", source, "linux.seccomp")?;

    let mut syscalls = Vec::new();
    match sec.get("syscalls") {
        None => {}
        Some(JsonValue::Array(items)) => {
            for item in items {
                if !matches!(item, JsonValue::Object(_)) {
                    return Err(load_error(
                        source,
                        "`linux.seccomp.syscalls[]` must be an object",
                    ));
                }
                let names = seccomp_required_string_array(
                    item,
                    "names",
                    source,
                    "linux.seccomp.syscalls[]",
                )?;
                if names.is_empty() {
                    return Err(load_error(
                        source,
                        "`linux.seccomp.syscalls[].names` must not be empty",
                    ));
                }
                let action =
                    seccomp_required_str(item, "action", source, "linux.seccomp.syscalls[]")?;
                let errno =
                    seccomp_optional_u32(item, "errnoRet", source, "linux.seccomp.syscalls[]")?;
                let args = match item.get("args") {
                    None => Vec::new(),
                    Some(JsonValue::Array(items)) => {
                        let mut args = Vec::with_capacity(items.len());
                        for arg in items {
                            if !matches!(arg, JsonValue::Object(_)) {
                                return Err(load_error(
                                    source,
                                    "`linux.seccomp.syscalls[].args[]` must be an object",
                                ));
                            }
                            args.push(SeccompArg {
                                index: seccomp_required_u32(
                                    arg,
                                    "index",
                                    source,
                                    "linux.seccomp.syscalls[].args[]",
                                )?,
                                value: seccomp_required_u64(
                                    arg,
                                    "value",
                                    source,
                                    "linux.seccomp.syscalls[].args[]",
                                )?,
                                value_two: seccomp_optional_u64(
                                    arg,
                                    "valueTwo",
                                    source,
                                    "linux.seccomp.syscalls[].args[]",
                                )?
                                .unwrap_or(0),
                                op: seccomp_required_str(
                                    arg,
                                    "op",
                                    source,
                                    "linux.seccomp.syscalls[].args[]",
                                )?,
                            });
                        }
                        args
                    }
                    Some(_) => {
                        return Err(load_error(
                            source,
                            "`linux.seccomp.syscalls[].args` must be an array when present",
                        ))
                    }
                };
                syscalls.push(SeccompSyscall {
                    names,
                    action,
                    errno,
                    args,
                });
            }
        }
        Some(_) => {
            return Err(load_error(
                source,
                "`linux.seccomp.syscalls` must be an array when present",
            ))
        }
    }
    Ok(Some(Seccomp {
        default_action,
        default_errno,
        architectures,
        syscalls,
        flags,
    }))
}

fn seccomp_field_name(scope: &str, key: &str) -> String {
    format!("`{scope}.{key}`")
}

fn seccomp_required_str(value: &JsonValue, key: &str, source: &str, scope: &str) -> Result<String> {
    let field = seccomp_field_name(scope, key);
    match value.get(key).and_then(JsonValue::as_str) {
        Some(value) if !value.is_empty() => Ok(value.to_owned()),
        Some(_) => Err(load_error(source, format!("{field} must not be empty"))),
        None if value.get(key).is_none() => Err(load_error(source, format!("{field} is required"))),
        None => Err(load_error(source, format!("{field} must be a string"))),
    }
}

fn seccomp_string_array(
    value: &JsonValue,
    key: &str,
    source: &str,
    scope: &str,
) -> Result<Vec<String>> {
    match value.get(key) {
        None => Ok(Vec::new()),
        Some(JsonValue::Array(items)) => {
            let mut result = Vec::with_capacity(items.len());
            for item in items {
                let Some(item) = item.as_str() else {
                    return Err(load_error(
                        source,
                        format!(
                            "{} must contain only strings",
                            seccomp_field_name(scope, key)
                        ),
                    ));
                };
                if item.is_empty() {
                    return Err(load_error(
                        source,
                        format!(
                            "{} must not contain an empty string",
                            seccomp_field_name(scope, key)
                        ),
                    ));
                }
                result.push(item.to_owned());
            }
            Ok(result)
        }
        Some(_) => Err(load_error(
            source,
            format!(
                "{} must be an array when present",
                seccomp_field_name(scope, key)
            ),
        )),
    }
}

fn seccomp_required_string_array(
    value: &JsonValue,
    key: &str,
    source: &str,
    scope: &str,
) -> Result<Vec<String>> {
    if value.get(key).is_none() {
        return Err(load_error(
            source,
            format!("{} is required", seccomp_field_name(scope, key)),
        ));
    }
    seccomp_string_array(value, key, source, scope)
}

fn seccomp_optional_u64(
    value: &JsonValue,
    key: &str,
    source: &str,
    scope: &str,
) -> Result<Option<u64>> {
    match value.get(key) {
        None => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| {
            load_error(
                source,
                format!(
                    "{} must be an unsigned integer",
                    seccomp_field_name(scope, key)
                ),
            )
        }),
    }
}

fn seccomp_required_u64(value: &JsonValue, key: &str, source: &str, scope: &str) -> Result<u64> {
    seccomp_optional_u64(value, key, source, scope)?.ok_or_else(|| {
        load_error(
            source,
            format!("{} is required", seccomp_field_name(scope, key)),
        )
    })
}

fn seccomp_optional_u32(
    value: &JsonValue,
    key: &str,
    source: &str,
    scope: &str,
) -> Result<Option<u32>> {
    seccomp_optional_u64(value, key, source, scope)?.map_or(Ok(None), |value| {
        u32::try_from(value).map(Some).map_err(|_| {
            load_error(
                source,
                format!("{} is out of range for u32", seccomp_field_name(scope, key)),
            )
        })
    })
}

fn seccomp_required_u32(value: &JsonValue, key: &str, source: &str, scope: &str) -> Result<u32> {
    seccomp_optional_u32(value, key, source, scope)?.ok_or_else(|| {
        load_error(
            source,
            format!("{} is required", seccomp_field_name(scope, key)),
        )
    })
}

fn parse_resources(linux: &JsonValue) -> Option<Resources> {
    let res = match linux.get("resources") {
        Some(JsonValue::Object(_)) => linux.get("resources").expect("checked object"),
        _ => return None,
    };
    Some(parse_resources_object(res))
}

/// Parse an OCI `resources` object (also used by `crage update -r`).
pub fn parse_resources_object(res: &JsonValue) -> Resources {
    let memory = res.get("memory");
    let cpu = res.get("cpu");
    let pids = res.get("pids");
    let cpuset = res.get("cpuset");

    let i64_of = |obj: Option<&JsonValue>, key: &str| -> Option<i64> {
        obj.and_then(|o| o.get(key)).and_then(JsonValue::as_i64)
    };
    let u64_of = |obj: Option<&JsonValue>, key: &str| -> Option<u64> {
        obj.and_then(|o| o.get(key))
            .and_then(JsonValue::as_i64)
            .filter(|n| *n >= 0)
            .map(|n| n as u64)
    };
    let str_of = |obj: Option<&JsonValue>, key: &str| -> Option<String> {
        obj.and_then(|o| o.get(key))
            .and_then(JsonValue::as_str)
            .map(str::to_owned)
    };

    let mut unified = Vec::new();
    if let Some(JsonValue::Object(members)) = res.get("unified") {
        for (key, value) in members {
            if let Some(value) = value.as_str() {
                unified.push((key.clone(), value.to_owned()));
            }
        }
    }

    Resources {
        memory_limit: i64_of(memory, "limit"),
        memory_reservation: i64_of(memory, "reservation"),
        memory_swap: i64_of(memory, "swap"),
        cpu_quota: i64_of(cpu, "quota"),
        cpu_period: u64_of(cpu, "period"),
        cpu_shares: u64_of(cpu, "shares"),
        cpu_burst: u64_of(cpu, "burst"),
        cpu_idle: i64_of(cpu, "idle"),
        pids_limit: i64_of(pids, "limit"),
        cpuset_cpus: str_of(cpuset, "cpus"),
        cpuset_mems: str_of(cpuset, "mems"),
        unified,
    }
}

/// Parse a standalone resources JSON document (root is the resources object).
pub fn resources_from_json(input: &str, source: &str) -> Result<Resources> {
    let value = json::parse(input).map_err(|e| load_error(source, e.to_string()))?;
    if !matches!(value, JsonValue::Object(_)) {
        return Err(load_error(source, "expected a JSON object"));
    }
    Ok(parse_resources_object(&value))
}

fn parse_id_mappings(value: &JsonValue, key: &str) -> Vec<IdMapping> {
    let mut mappings = Vec::new();
    if let Some(JsonValue::Array(items)) = value.get(key) {
        for item in items {
            mappings.push(IdMapping {
                container_id: u32_field(item, "containerID"),
                host_id: u32_field(item, "hostID"),
                size: u32_field(item, "size"),
            });
        }
    }
    mappings
}

fn parse_hook_array(value: &JsonValue, key: &str) -> Vec<Hook> {
    match value.get(key) {
        Some(JsonValue::Array(items)) => items
            .iter()
            .filter(|item| matches!(item, JsonValue::Object(_)))
            .map(|item| Hook {
                path: optional_str(item, "path").unwrap_or_default(),
                args: string_array(item, "args"),
                env: string_array(item, "env"),
                timeout: item
                    .get("timeout")
                    .and_then(JsonValue::as_i64)
                    .filter(|n| *n >= 0)
                    .map(|n| n as u64),
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_hooks(value: &JsonValue) -> Hooks {
    let hooks = match value.get("hooks") {
        Some(JsonValue::Object(_)) => value.get("hooks").expect("checked object"),
        _ => return Hooks::default(),
    };
    Hooks {
        prestart: parse_hook_array(hooks, "prestart"),
        create_runtime: parse_hook_array(hooks, "createRuntime"),
        create_container: parse_hook_array(hooks, "createContainer"),
        start_container: parse_hook_array(hooks, "startContainer"),
        poststart: parse_hook_array(hooks, "poststart"),
        poststop: parse_hook_array(hooks, "poststop"),
    }
}

fn parse_annotations(value: &JsonValue) -> Vec<(String, String)> {
    match value.get("annotations") {
        Some(JsonValue::Object(members)) => members
            .iter()
            .filter_map(|(key, value)| value.as_str().map(|v| (key.clone(), v.to_owned())))
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::{default_config, CgroupMode};

    #[test]
    fn default_spec_round_trips_root_unified() {
        let json = default_config(true, CgroupMode::Unified);
        let config = Config::from_json(&json, "config.json").unwrap();

        assert_eq!(config.oci_version, "1.0.0");
        assert_eq!(config.hostname.as_deref(), Some("crun"));
        let process = config.process.as_ref().unwrap();
        assert_eq!(process.cwd, "/");
        assert_eq!(process.args, vec!["sh".to_owned()]);
        assert!(process.no_new_privileges);
        assert_eq!(config.root.as_ref().unwrap().path, "rootfs");
        assert!(config.root.as_ref().unwrap().readonly);
        assert_eq!(config.mounts.as_ref().unwrap().len(), 7);

        let linux = config.linux.as_ref().unwrap();
        let types: Vec<&str> = linux.namespaces.iter().map(|n| n.typ.as_str()).collect();
        assert!(types.contains(&"pid"));
        assert!(types.contains(&"mount"));
        assert!(types.contains(&"cgroup"));
        assert!(!types.contains(&"user"));

        config.validate_for_create(false).unwrap();
    }

    #[test]
    fn default_spec_rootless_legacy_has_user_no_cgroup() {
        let json = default_config(false, CgroupMode::Legacy);
        let config = Config::from_json(&json, "config.json").unwrap();
        let linux = config.linux.as_ref().unwrap();
        let types: Vec<&str> = linux.namespaces.iter().map(|n| n.typ.as_str()).collect();
        assert!(types.contains(&"user"));
        assert!(!types.contains(&"cgroup"));
    }

    #[test]
    fn missing_process_errors() {
        let json = r#"{"ociVersion":"1.0.0","root":{"path":"/r"},"mounts":[],"linux":{}}"#;
        let config = Config::from_json(json, "config.json").unwrap();
        assert!(config.process.is_none());
        let err = config.validate_for_create(false).unwrap_err();
        assert!(
            err.to_string().contains("block `process` not found"),
            "{err}"
        );
    }

    #[test]
    fn missing_linux_errors() {
        let json =
            r#"{"ociVersion":"1.0.0","process":{"cwd":"/"},"root":{"path":"/r"},"mounts":[]}"#;
        let config = Config::from_json(json, "config.json").unwrap();
        let err = config.validate_for_create(false).unwrap_err();
        assert!(
            err.to_string().contains("no `linux` block specified"),
            "{err}"
        );
    }

    #[test]
    fn missing_root_and_mounts_error_without_handler() {
        let json = r#"{"ociVersion":"1.0.0","process":{"cwd":"/"},"linux":{}}"#;
        let config = Config::from_json(json, "config.json").unwrap();
        let err = config.validate_for_create(false).unwrap_err();
        assert!(
            err.to_string().contains("no `root` block specified"),
            "{err}"
        );

        // With a handler, root/mounts are not required; process is present here.
        config.validate_for_create(true).unwrap();
    }

    #[test]
    fn missing_required_field_errors() {
        let json = r#"{"ociVersion":"1.0.0","process":{},"linux":{}}"#;
        let err = Config::from_json(json, "config.json").unwrap_err();
        assert!(
            err.to_string().contains("Required field 'cwd' not present"),
            "{err}"
        );

        let err = Config::from_json(r#"{"process":{}}"#, "config.json").unwrap_err();
        assert!(
            err.to_string()
                .contains("Required field 'ociVersion' not present"),
            "{err}"
        );
    }

    #[test]
    fn empty_namespace_path_is_none() {
        let json = r#"{"ociVersion":"1.0.0","linux":{"namespaces":[{"type":"mount","path":""},{"type":"pid","path":"/proc/1/ns/pid"}]}}"#;
        let config = Config::from_json(json, "config.json").unwrap();
        let ns = &config.linux.unwrap().namespaces;
        assert_eq!(ns[0].path, None);
        assert_eq!(ns[1].path.as_deref(), Some("/proc/1/ns/pid"));
    }

    #[test]
    fn malformed_json_names_the_file() {
        let err = Config::from_json("{ not json", "/bundle/config.json").unwrap_err();
        assert!(
            err.to_string().contains("load `/bundle/config.json`:"),
            "{err}"
        );
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let json = r#"{"ociVersion":"1.0.0","unknownTop":{"a":1},"process":{"cwd":"/","weird":true},"linux":{"namespaces":[]}}"#;
        let config = Config::from_json(json, "config.json").unwrap();
        assert_eq!(config.oci_version, "1.0.0");
        assert_eq!(config.process.unwrap().cwd, "/");
    }

    #[test]
    fn type_mismatch_on_process_is_absent() {
        let json = r#"{"ociVersion":"1.0.0","process":"nope","linux":{}}"#;
        let config = Config::from_json(json, "config.json").unwrap();
        assert!(config.process.is_none());
    }

    #[test]
    fn annotations_are_looked_up() {
        let json = r#"{"ociVersion":"1.0.0","annotations":{"run.oci.handler":"krun","org.example.x":"1"}}"#;
        let config = Config::from_json(json, "config.json").unwrap();
        assert_eq!(config.annotation("run.oci.handler"), Some("krun"));
        assert_eq!(config.annotation("missing"), None);
    }

    #[test]
    fn seccomp_parses_full_unsigned_arguments() {
        let json = r#"{
            "ociVersion":"1.0.0",
            "linux":{"seccomp":{
                "defaultAction":"SCMP_ACT_ALLOW",
                "syscalls":[{
                    "names":["personality"],
                    "action":"SCMP_ACT_ERRNO",
                    "args":[{
                        "index":0,
                        "value":18446744073709551615,
                        "valueTwo":9223372036854775808,
                        "op":"SCMP_CMP_EQ"
                    }]
                }]
            }}
        }"#;
        let config = Config::from_json(json, "config.json").unwrap();
        let arg = &config.linux.unwrap().seccomp.unwrap().syscalls[0].args[0];
        assert_eq!(arg.value, u64::MAX);
        assert_eq!(arg.value_two, 1u64 << 63);
    }

    #[test]
    fn malformed_seccomp_never_becomes_no_policy() {
        let invalid = [
            r#"{"seccomp":false}"#,
            r#"{"seccomp":{"defaultAction":false}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":{}}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[false]}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["kill"],"action":"SCMP_ACT_ERRNO","args":false}]}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","defaultErrnoRet":4294967296}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","flags":false}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":[false],"action":"SCMP_ACT_ERRNO"}]}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["kill"],"action":"SCMP_ACT_ERRNO","errnoRet":4294967296}]}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["kill"],"action":"SCMP_ACT_ERRNO","args":[{"index":-1,"value":0,"op":"SCMP_CMP_EQ"}]}]}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["kill"],"action":"SCMP_ACT_ERRNO","args":[{"index":4294967296,"value":0,"op":"SCMP_CMP_EQ"}]}]}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["kill"],"action":"SCMP_ACT_ERRNO","args":[{"index":0,"value":-1,"op":"SCMP_CMP_EQ"}]}]}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["kill"],"action":"SCMP_ACT_ERRNO","args":[{"index":0,"value":0,"valueTwo":-1,"op":"SCMP_CMP_EQ"}]}]}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["kill"],"action":"SCMP_ACT_ERRNO","args":[{"index":0,"value":1.5,"op":"SCMP_CMP_EQ"}]}]}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["kill"],"action":"SCMP_ACT_ERRNO","args":[{"index":0,"value":0,"op":false}]}]}}"#,
            r#"{"seccomp":{"defaultAction":"SCMP_ACT_ALLOW","architectures":["SCMP_ARCH_X86_64",7]}}"#,
        ];
        for seccomp in invalid {
            let json = format!(r#"{{"ociVersion":"1.0.0","linux":{seccomp}}}"#);
            assert!(
                Config::from_json(&json, "config.json").is_err(),
                "malformed seccomp accepted: {seccomp}"
            );
        }
    }

    #[test]
    fn exec_process_document_is_parsed() {
        let json = r#"{
            "terminal": false,
            "user": {"uid": 65534, "gid": 65534, "additionalGids": [65534]},
            "args": ["/usr/bin/app", "verify"],
            "env": ["PATH=/usr/bin"],
            "cwd": "/data",
            "capabilities": {"bounding": ["CAP_CHOWN"], "effective": [], "permitted": []},
            "noNewPrivileges": true
        }"#;
        let process = parse_exec_process(json, "process.json").unwrap();
        assert_eq!(process.args, ["/usr/bin/app", "verify"]);
        assert_eq!(process.env, ["PATH=/usr/bin"]);
        assert_eq!(process.cwd, "/data");
        assert_eq!(process.user.uid, 65534);
        assert_eq!(process.user.gid, 65534);
        assert_eq!(process.user.additional_gids, [65534]);
        assert!(process.no_new_privileges);
        assert_eq!(process.capabilities.bounding, ["CAP_CHOWN"]);
    }

    #[test]
    fn exec_process_rejects_malformed_documents() {
        for bad in ["", "{", "[]", "\"x\"", r#"{"args":["/bin/true"]}"#] {
            assert!(
                parse_exec_process(bad, "process.json").is_err(),
                "accepted malformed process document: {bad}"
            );
        }
    }

    #[test]
    fn exec_process_rejects_unsupported_security_fields() {
        let cases: &[(&str, &str)] = &[
            (
                r#"{"cwd":"/","terminal":true,"args":["/bin/true"]}"#,
                "terminal",
            ),
            (
                r#"{"cwd":"/","args":["/bin/true"],"apparmorProfile":"unconfined"}"#,
                "apparmorProfile",
            ),
            (
                r#"{"cwd":"/","args":["/bin/true"],"selinuxLabel":"system_u:system_r:x"}"#,
                "selinuxLabel",
            ),
            (
                r#"{"cwd":"/","args":["/bin/true"],"user":{"uid":0,"gid":0,"umask":18}}"#,
                "umask",
            ),
            (
                r#"{"cwd":"/","args":["/bin/true"],"rlimits":[{"type":"RLIMIT_NOFILE","hard":1024,"soft":1024}]}"#,
                "rlimits",
            ),
        ];
        for (json, needle) in cases {
            let err = parse_exec_process(json, "process.json").unwrap_err();
            assert!(
                err.to_string().contains(needle),
                "error `{err}` lacks `{needle}`"
            );
        }
    }
}
