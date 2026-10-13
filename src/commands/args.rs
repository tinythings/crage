//! CLI command model, argument scanning, and `create`/`run` path resolution.
//!
//! Spec: `../spec/subsystems/cli.md` §2, `../spec/subsystems/configuration.md` §7.
//! Options precede the first positional (argp `ARGP_IN_ORDER` semantics); a
//! literal `--` terminates option scanning and the remainder is positional.

use crate::error::{CrageError, Result};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

/// A recognized option for one command.
#[derive(Clone, Copy, Debug)]
pub struct OptDef {
    /// Canonical long name (without `--`); used as the lookup key.
    pub long: &'static str,
    /// Optional single-character short name (without `-`).
    pub short: Option<char>,
    /// Whether the option consumes a value.
    pub value: bool,
}

const fn opt(long: &'static str, short: Option<char>, value: bool) -> OptDef {
    OptDef { long, short, value }
}

/// No options.
pub const NO_OPTS: &[OptDef] = &[];

const CREATE_OPTS: &[OptDef] = &[
    opt("bundle", Some('b'), true),
    opt("config", Some('f'), true),
    opt("console-socket", None, true),
    opt("preserve-fds", None, true),
    opt("no-pivot", None, false),
    opt("pid-file", None, true),
    opt("no-subreaper", None, false),
    opt("no-new-keyring", None, false),
];

const RUN_OPTS: &[OptDef] = &[
    opt("bundle", Some('b'), true),
    opt("config", Some('f'), true),
    opt("console-socket", None, true),
    opt("preserve-fds", None, true),
    opt("no-pivot", None, false),
    opt("pid-file", None, true),
    opt("no-subreaper", None, false),
    opt("no-new-keyring", None, false),
    opt("detach", Some('d'), false),
    opt("keep", None, false),
];

const DELETE_OPTS: &[OptDef] = &[
    opt("force", Some('f'), false),
    opt("regex", Some('r'), false),
];

const KILL_OPTS: &[OptDef] = &[opt("all", Some('a'), false), opt("regex", Some('r'), false)];

const EXEC_OPTS: &[OptDef] = &[
    opt("console-socket", None, true),
    opt("tty", Some('t'), false),
    opt("process", Some('p'), true),
    opt("cwd", None, true),
    opt("cgroup", None, true),
    opt("detach", Some('d'), false),
    opt("user", Some('u'), true),
    opt("env", Some('e'), true),
    opt("cap", Some('c'), true),
    opt("pid-file", None, true),
    opt("preserve-fds", None, true),
    opt("no-new-privs", None, false),
    opt("process-label", None, true),
    opt("apparmor", None, true),
];

const LIST_OPTS: &[OptDef] = &[
    opt("quiet", Some('q'), false),
    opt("format", Some('f'), true),
];

const PS_OPTS: &[OptDef] = &[opt("format", Some('f'), true)];

const UPDATE_OPTS: &[OptDef] = &[
    opt("resources", Some('r'), true),
    opt("blkio-weight", None, true),
    opt("cpu-period", None, true),
    opt("cpu-quota", None, true),
    opt("cpu-share", None, true),
    opt("cpu-rt-period", None, true),
    opt("cpu-rt-runtime", None, true),
    opt("cpu-burst", None, true),
    opt("cpu-idle", None, true),
    opt("cpuset-cpus", None, true),
    opt("cpuset-mems", None, true),
    opt("kernel-memory", None, true),
    opt("kernel-memory-tcp", None, true),
    opt("memory", None, true),
    opt("memory-reservation", None, true),
    opt("memory-swap", None, true),
    opt("pids-limit", None, true),
    opt("l3-cache-schema", None, true),
    opt("mem-bw-schema", None, true),
];

const SPEC_OPTS: &[OptDef] = &[
    opt("bundle", Some('b'), true),
    opt("file", Some('f'), true),
    opt("rootless", None, false),
];

/// The runtime subcommands (superset of the ones with bodies implemented).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Create,
    Run,
    Start,
    State,
    Delete,
    Kill,
    Exec,
    List,
    Ps,
    Pause,
    Resume,
    Update,
    Spec,
    Features,
    Mounts,
    Version,
}

impl Command {
    /// Resolve a subcommand name; `None` means "unknown command".
    pub fn from_name(name: &str) -> Option<Command> {
        Some(match name {
            "create" => Command::Create,
            "run" => Command::Run,
            "start" => Command::Start,
            "state" => Command::State,
            "delete" => Command::Delete,
            "kill" => Command::Kill,
            "exec" => Command::Exec,
            "list" => Command::List,
            "ps" => Command::Ps,
            "pause" => Command::Pause,
            "resume" => Command::Resume,
            "update" => Command::Update,
            "spec" => Command::Spec,
            "features" => Command::Features,
            "mounts" => Command::Mounts,
            "version" => Command::Version,
            _ => return None,
        })
    }

    /// Whether this command requires executable isolation (a sealed-memfd
    /// re-exec) before it runs.
    ///
    /// Only commands whose call path can enter container-controlled namespaces
    /// or execute container/attacker-controlled filesystem content require it:
    /// `create`/`run` (which `clone` the container init) and `exec` (which
    /// `setns` into a running container). See `security/CVE-2019-5736.md`.
    ///
    /// The match lists the **host-only** commands explicitly and negates them,
    /// so any newly added `Command` variant (or a command not updated here)
    /// defaults to `true` and fails closed.
    pub fn requires_isolation(self) -> bool {
        !matches!(
            self,
            Command::State
                | Command::Spec
                | Command::List
                | Command::Ps
                | Command::Start
                | Command::Kill
                | Command::Delete
                | Command::Pause
                | Command::Resume
                | Command::Update
                | Command::Version
        )
    }

    /// Canonical command name (used in diagnostics and arity errors).
    pub fn name(self) -> &'static str {
        match self {
            Command::Create => "create",
            Command::Run => "run",
            Command::Start => "start",
            Command::State => "state",
            Command::Delete => "delete",
            Command::Kill => "kill",
            Command::Exec => "exec",
            Command::List => "list",
            Command::Ps => "ps",
            Command::Pause => "pause",
            Command::Resume => "resume",
            Command::Update => "update",
            Command::Spec => "spec",
            Command::Features => "features",
            Command::Mounts => "mounts",
            Command::Version => "version",
        }
    }

    /// Recognized options (`../spec/subsystems/cli.md` §2.2–2.4).
    pub fn options(self) -> &'static [OptDef] {
        match self {
            Command::Create => CREATE_OPTS,
            Command::Run => RUN_OPTS,
            Command::Start | Command::State | Command::Pause | Command::Resume => NO_OPTS,
            Command::Delete => DELETE_OPTS,
            Command::Kill => KILL_OPTS,
            Command::Exec => EXEC_OPTS,
            Command::List => LIST_OPTS,
            Command::Ps => PS_OPTS,
            Command::Update => UPDATE_OPTS,
            Command::Spec => SPEC_OPTS,
            Command::Features => NO_OPTS,
            Command::Mounts => NO_OPTS,
            Command::Version => NO_OPTS,
        }
    }

    /// Positional argument bounds (`crun_assert_n_args` equivalent).
    pub fn arity(self) -> Arity {
        match self {
            Command::Create
            | Command::Run
            | Command::Start
            | Command::State
            | Command::Delete
            | Command::Ps
            | Command::Update
            | Command::Mounts => Arity::exactly(1),
            Command::Kill | Command::Pause | Command::Resume => Arity::range(1, 2),
            Command::Exec => Arity::range(2, usize::MAX),
            Command::List | Command::Spec | Command::Features | Command::Version => {
                Arity::exactly(0)
            }
        }
    }

    /// Enforce the positional argument count, including `exec`'s `--process`
    /// relaxation (`../spec/subsystems/cli.md` §2.3).
    pub fn check_arity(self, scanned: &Scanned) -> Result<()> {
        let mut arity = self.arity();
        if self == Command::Exec && scanned.has("process") {
            arity.min = 1;
        }
        let n = scanned.positionals().len();
        if n < arity.min {
            return Err(CrageError::usage(format!(
                "`{}` requires a minimum of {} arguments",
                self.name(),
                arity.min
            )));
        }
        if n > arity.max {
            return Err(CrageError::usage(format!(
                "`{}` requires a maximum of {} arguments",
                self.name(),
                arity.max
            )));
        }
        Ok(())
    }
}

/// Inclusive positional argument bounds.
#[derive(Clone, Copy, Debug)]
pub struct Arity {
    pub min: usize,
    pub max: usize,
}

impl Arity {
    const fn exactly(n: usize) -> Arity {
        Arity { min: n, max: n }
    }

    const fn range(min: usize, max: usize) -> Arity {
        Arity { min, max }
    }
}

/// Result of scanning a command's argv.
#[derive(Debug, Default)]
pub struct Scanned {
    flags: Vec<(&'static str, Option<OsString>)>,
    positionals: Vec<OsString>,
}

impl Scanned {
    /// Whether `long` was present.
    pub fn has(&self, long: &str) -> bool {
        self.flags.iter().any(|(name, _)| *name == long)
    }

    /// Value of the first occurrence of `long`, if any.
    pub fn value(&self, long: &str) -> Option<&OsStr> {
        self.flags
            .iter()
            .find(|(name, _)| *name == long)
            .and_then(|(_, value)| value.as_deref())
    }

    /// Positional arguments.
    pub fn positionals(&self) -> &[OsString] {
        &self.positionals
    }
}

/// Scan `args` against `opts`, validating option names and value arity.
///
/// Option scanning stops at the first positional or at `--`, matching argp's
/// `ARGP_IN_ORDER`. Unknown options and missing option values are usage errors.
pub fn scan(args: &[OsString], opts: &'static [OptDef]) -> Result<Scanned> {
    let mut out = Scanned::default();
    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_string_lossy();

        if s == "--" {
            out.positionals.extend_from_slice(&args[i + 1..]);
            return Ok(out);
        }

        if let Some(body) = s.strip_prefix("--") {
            let (name, inline) = match body.split_once('=') {
                Some((name, value)) => (name, Some(OsString::from(value))),
                None => (body, None),
            };
            let def = opts
                .iter()
                .find(|d| d.long == name)
                .ok_or_else(|| CrageError::usage(format!("unknown option `--{name}`")))?;
            let value = if def.value {
                match inline {
                    Some(v) => Some(v),
                    None => {
                        i += 1;
                        Some(args.get(i).cloned().ok_or_else(|| {
                            CrageError::usage(format!("`--{name}` requires an argument"))
                        })?)
                    }
                }
            } else {
                if inline.is_some() {
                    return Err(CrageError::usage(format!(
                        "`--{name}` does not take an argument"
                    )));
                }
                None
            };
            out.flags.push((def.long, value));
            i += 1;
            continue;
        }

        if s.len() > 1 {
            if let Some(short) = s.strip_prefix('-') {
                let c = short.chars().next().expect("checked length");
                let def = opts
                    .iter()
                    .find(|d| d.short == Some(c))
                    .ok_or_else(|| CrageError::usage(format!("unknown option `-{c}`")))?;
                let rest = &short[c.len_utf8()..];
                let value = if def.value {
                    if !rest.is_empty() {
                        Some(OsString::from(rest.strip_prefix('=').unwrap_or(rest)))
                    } else {
                        i += 1;
                        Some(args.get(i).cloned().ok_or_else(|| {
                            CrageError::usage(format!("`-{c}` requires an argument"))
                        })?)
                    }
                } else {
                    if !rest.is_empty() {
                        return Err(CrageError::usage(format!(
                            "`-{c}` does not take an argument"
                        )));
                    }
                    None
                };
                out.flags.push((def.long, value));
                i += 1;
                continue;
            }
        }

        // First positional: the remainder is positional (argp ARGP_IN_ORDER).
        out.positionals.extend_from_slice(&args[i..]);
        return Ok(out);
    }
    Ok(out)
}

/// Absolute paths resolved from `create`/`run` arguments.
///
/// `config` remains literally `config.json` (relative) when the default or that
/// exact name is used, so it is read from the bundle after `chdir`
/// (`../spec/subsystems/configuration.md` §7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatePaths {
    pub bundle: PathBuf,
    pub config: PathBuf,
    pub pid_file: Option<PathBuf>,
}

/// Resolve `-b/--bundle`, `-f/--config`, and `--pid-file` for `create`/`run`.
///
/// `cwd` stands in for the process working directory. Non-default relative
/// bundle/config paths are canonicalized (`realpath`); a relative pid-file is
/// joined onto `cwd` without requiring existence.
pub fn resolve_create_paths(scanned: &Scanned, cwd: &Path) -> Result<CreatePaths> {
    let config = match scanned.value("config") {
        None => PathBuf::from("config.json"),
        Some(value) if value == OsStr::new("config.json") => PathBuf::from("config.json"),
        Some(value) => {
            let path = Path::new(value);
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                realpath(path)?
            }
        }
    };

    let pid_file = scanned.value("pid-file").map(|value| {
        let path = Path::new(value);
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            cwd.join(path)
        }
    });

    let bundle = match scanned.value("bundle") {
        None => cwd.to_path_buf(),
        Some(value) => {
            let path = Path::new(value);
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                realpath(path)?
            }
        }
    };

    Ok(CreatePaths {
        bundle,
        config,
        pid_file,
    })
}

/// Default signal for `kill` when no signal is given (CLI-5).
pub const DEFAULT_KILL_SIGNAL: &str = "SIGTERM";

/// Resolve the `kill` signal from `CONTAINER [SIGNAL]` positionals.
pub fn kill_signal(positionals: &[OsString]) -> &str {
    positionals
        .get(1)
        .and_then(|s| s.to_str())
        .unwrap_or(DEFAULT_KILL_SIGNAL)
}

fn realpath(path: &Path) -> Result<PathBuf> {
    std::fs::canonicalize(path).map_err(|e| {
        CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("realpath `{}` failed", path.display()),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn osv(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn unknown_command_is_none() {
        assert_eq!(Command::from_name("bogus"), None);
        assert_eq!(Command::from_name("create"), Some(Command::Create));
    }

    #[test]
    fn every_command_name_round_trips() {
        for name in [
            "create", "run", "start", "state", "delete", "kill", "exec", "list", "ps", "pause",
            "resume", "update", "spec", "features", "mounts", "version",
        ] {
            let cmd = Command::from_name(name).expect("known command");
            assert_eq!(cmd.name(), name);
        }
    }

    #[test]
    fn arity_for_each_command() {
        let cases: &[(&str, &[&str], bool)] = &[
            ("create", &["id"], true),
            ("create", &[], false),
            ("create", &["a", "b"], false),
            ("run", &["id"], true),
            ("run", &[], false),
            ("start", &["id"], true),
            ("start", &[], false),
            ("state", &["id"], true),
            ("state", &["a", "b"], false),
            ("delete", &["id"], true),
            ("delete", &[], false),
            ("kill", &["id"], true),
            ("kill", &["id", "SIGKILL"], true),
            ("kill", &[], false),
            ("kill", &["a", "b", "c"], false),
            ("exec", &["id", "cmd"], true),
            ("exec", &["id"], false),
            ("list", &[], true),
            ("list", &["x"], false),
            ("ps", &["id"], true),
            ("ps", &[], false),
            ("pause", &["id"], true),
            ("pause", &["a", "b"], true),
            ("pause", &["a", "b", "c"], false),
            ("resume", &["id"], true),
            ("update", &["id"], true),
            ("update", &[], false),
            ("spec", &[], true),
            ("spec", &["x"], false),
            ("features", &[], true),
            ("mounts", &["id"], true),
            ("version", &[], true),
        ];
        for (name, args, should_pass) in cases {
            let cmd = Command::from_name(name).unwrap();
            let argv = osv(args);
            let scanned = scan(&argv, cmd.options()).unwrap();
            let result = cmd.check_arity(&scanned);
            assert_eq!(
                result.is_ok(),
                *should_pass,
                "{name} {args:?}: expected ok={should_pass}, got {result:?}"
            );
        }
    }

    #[test]
    fn exec_with_process_allows_single_positional() {
        let cmd = Command::Exec;
        let argv = osv(&["-p", "proc.json", "id"]);
        let scanned = scan(&argv, cmd.options()).unwrap();
        assert!(scanned.has("process"));
        assert!(cmd.check_arity(&scanned).is_ok());
    }

    #[test]
    fn options_require_values() {
        let cmd = Command::Create;
        for argv in [osv(&["-b"]), osv(&["--bundle"])] {
            let err = scan(&argv, cmd.options()).unwrap_err();
            assert!(err.to_string().contains("requires an argument"), "{err}");
        }
    }

    #[test]
    fn flag_options_reject_values() {
        let cmd = Command::Create;
        let err = scan(&osv(&["--no-pivot=yes"]), cmd.options()).unwrap_err();
        assert!(
            err.to_string().contains("does not take an argument"),
            "{err}"
        );
    }

    #[test]
    fn unknown_option_is_error() {
        let cmd = Command::Create;
        let err = scan(&osv(&["--nope"]), cmd.options()).unwrap_err();
        assert!(err.to_string().contains("unknown option `--nope`"), "{err}");
    }

    #[test]
    fn double_dash_terminates_options() {
        let cmd = Command::Exec;
        let argv = osv(&["--", "-l", "-a"]);
        let scanned = scan(&argv, cmd.options()).unwrap();
        assert_eq!(scanned.positionals().len(), 2);
        assert_eq!(scanned.positionals()[0], OsString::from("-l"));
        assert_eq!(scanned.positionals()[1], OsString::from("-a"));
    }

    #[test]
    fn after_first_positional_everything_is_positional() {
        let cmd = Command::Exec;
        let argv = osv(&["id", "--", "-l"]);
        let scanned = scan(&argv, cmd.options()).unwrap();
        assert_eq!(scanned.positionals().len(), 3);
    }

    #[test]
    fn option_scanning_stops_at_first_positional() {
        let cmd = Command::Exec;
        let argv = osv(&["-d", "id", "ls", "-l"]);
        let scanned = scan(&argv, cmd.options()).unwrap();
        assert!(scanned.has("detach"));
        assert_eq!(scanned.positionals().len(), 3);
        assert_eq!(scanned.positionals()[0], OsString::from("id"));
    }

    #[test]
    fn short_option_with_attached_value() {
        let cmd = Command::Create;
        let scanned = scan(&osv(&["-bbundle", "id"]), cmd.options()).unwrap();
        assert_eq!(scanned.value("bundle"), Some(OsStr::new("bundle")));
    }

    #[test]
    fn long_option_equals_value() {
        let cmd = Command::Create;
        let scanned = scan(&osv(&["--bundle=/tmp/x", "id"]), cmd.options()).unwrap();
        assert_eq!(scanned.value("bundle"), Some(OsStr::new("/tmp/x")));
    }

    #[test]
    fn default_paths_use_cwd_and_config_json() {
        let cmd = Command::Create;
        let scanned = scan(&osv(&["id"]), cmd.options()).unwrap();
        let cwd = Path::new("/some/cwd");
        let paths = resolve_create_paths(&scanned, cwd).unwrap();
        assert_eq!(paths.bundle, PathBuf::from("/some/cwd"));
        assert_eq!(paths.config, PathBuf::from("config.json"));
        assert_eq!(paths.pid_file, None);
    }

    #[test]
    fn absolute_paths_are_preserved() {
        let cmd = Command::Create;
        let scanned = scan(
            &osv(&["-b", "/abs/bundle", "-f", "/abs/cfg.json", "id"]),
            cmd.options(),
        )
        .unwrap();
        let paths = resolve_create_paths(&scanned, Path::new("/cwd")).unwrap();
        assert_eq!(paths.bundle, PathBuf::from("/abs/bundle"));
        assert_eq!(paths.config, PathBuf::from("/abs/cfg.json"));
    }

    #[test]
    fn relative_pid_file_joins_cwd() {
        let cmd = Command::Create;
        let scanned = scan(&osv(&["--pid-file", "pid", "id"]), cmd.options()).unwrap();
        let paths = resolve_create_paths(&scanned, Path::new("/cwd")).unwrap();
        assert_eq!(paths.pid_file, Some(PathBuf::from("/cwd/pid")));
    }

    #[test]
    fn kill_signal_defaults_to_sigterm() {
        assert_eq!(kill_signal(&osv(&["id"])), "SIGTERM");
        assert_eq!(kill_signal(&osv(&["id", "SIGKILL"])), "SIGKILL");
        assert_eq!(DEFAULT_KILL_SIGNAL, "SIGTERM");
    }
}
