//! `crage spec` — write a default OCI `config.json`.
//!
//! Spec: `../spec/subsystems/configuration.md` §3; mirrors `crun_command_spec`
//! (`src/spec.c`): optional `-b/--bundle` (canonicalize + chdir), `-f/--file`
//! destination (default `config.json`, which must not already exist),
//! `--rootless`, then write the generated configuration.

use crate::cli::Global;
use crate::commands::args::Scanned;
use crate::error::{CrageError, Result};
use crate::spec;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// Execute `spec`. Arity is enforced by the dispatcher.
pub fn run(_global: &Global, scanned: &Scanned) -> Result<u8> {
    if let Some(bundle) = scanned.value("bundle") {
        let bundle = absolute_dir(bundle)?;
        std::env::set_current_dir(&bundle).map_err(|e| {
            CrageError::new(
                e.raw_os_error().unwrap_or(0),
                format!("chdir `{}` failed", bundle.display()),
            )
        })?;
    }

    let file = scanned.value("file");
    let destination = file.unwrap_or_else(|| OsStr::new("config.json"));
    if file.is_none() && Path::new(destination).exists() {
        return Err(CrageError::new(
            0,
            format!("`{}` already exists", Path::new(destination).display()),
        ));
    }

    let rootless = scanned.has("rootless");
    let mode = spec::detect_cgroup_mode()?;
    let content = spec::default_config(!rootless, mode);

    std::fs::write(destination, content).map_err(|e| {
        CrageError::new(
            e.raw_os_error().unwrap_or(0),
            format!("cannot open `{}`", Path::new(destination).display()),
        )
    })?;
    Ok(0)
}

fn absolute_dir(bundle: &OsStr) -> Result<PathBuf> {
    let path = Path::new(bundle);
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        std::fs::canonicalize(path).map_err(|e| {
            CrageError::new(
                e.raw_os_error().unwrap_or(0),
                format!("realpath `{}` failed", path.display()),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::args::{scan, Command};
    use crate::config::Config;
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> TempDir {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut path = std::env::temp_dir();
            path.push(format!("crage-spec-test-{}-{}", std::process::id(), n));
            std::fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scanned(args: &[&OsStr]) -> Scanned {
        let argv: Vec<OsString> = args.iter().map(|a| a.to_os_string()).collect();
        scan(&argv, Command::Spec.options()).unwrap()
    }

    #[test]
    fn spec_output_round_trips_through_the_loader() {
        let tmp = TempDir::new();
        let out = tmp.path().join("config.json");
        let args = [OsString::from("-f"), out.as_os_str().to_os_string()];
        let argv: Vec<OsString> = args.to_vec();
        let parsed = scan(&argv, Command::Spec.options()).unwrap();

        run(&Global::default(), &parsed).unwrap();

        let config = Config::load_file(&out).unwrap();
        assert_eq!(config.oci_version, "1.0.0");
        assert_eq!(config.process.as_ref().unwrap().cwd, "/");
        assert_eq!(config.mounts.as_ref().unwrap().len(), 7);
        config.validate_for_create(false).unwrap();
    }

    #[test]
    fn default_destination_existing_errors() {
        let tmp = TempDir::new();
        let previous = std::env::current_dir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();
        std::fs::write(tmp.path().join("config.json"), "{}").unwrap();

        let result = super::run(&Global::default(), &scanned(&[]));

        std::env::set_current_dir(previous).unwrap();
        let err = result.unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
    }
}
