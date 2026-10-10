# CRAGE — Container Runtime And Guard Engine

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/rust-%23000000.svg?logo=rust&logoColor=white)
![MSRV](https://img.shields.io/badge/MSRV-1.74-blue)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)

**CRAGE** is a small, self-contained **OCI container runtime** written in Rust.
It implements the OCI Runtime Specification lifecycle — `create`, `start`, `run`,
`state`, `kill`, `delete`, plus `exec`, `pause`/`resume` and introspection — with a
focus on a small dependency-free binary, low startup overhead, and reliable cleanup.

> **Status: experimental.** CRAGE is under active development and is **not
> production-ready**. It is developed and tested primarily **rootless** (user
> namespaces); some features require a privileged host. See [Limitations](#limitations).

## Features

**Lifecycle / CLI**
- `create`, `start`, `run`, `state`, `kill`, `delete`, `pause`, `resume`
- `exec` into a running container
- `list`, `ps`, `update` (where controllers are delegated)
- `spec` (generate a starter `config.json`), `version`

**Isolation**
- Namespaces: user, mount, PID, UTS, IPC, network, cgroup
- `pivot_root` into the bundle rootfs; configured mounts and device nodes
- Rootless operation via unprivileged user namespaces and uid/gid mappings

**Security**
- Linux capabilities and `no_new_privileges`
- Seccomp (classic-BPF filter compiled from the OCI `linux.seccomp` profile)
- Session keyring handling

**cgroups (v2)**
- Placement, freeze/thaw (used by `pause`/`resume`), and process enumeration
- Resource mapping for `cpu`, `memory`, `pids` (requires a delegated subtree)
- systemd transient-scope manager (library; see [Limitations](#limitations))

**I/O**
- PTY terminal support with `--console-socket`
- OCI hooks (all phases: prestart, createRuntime, createContainer, startContainer, poststart, poststop)

**Build**
- No external crates: `std` plus hand-written `extern "C"` syscall bindings
- Static-ish, stripped release binary (`lto=fat`, `codegen-units=1`, `panic=abort`)

## Requirements

- Linux (`x86_64` or `aarch64`), with namespace support
- cgroup v2 for resource limits (cgroup v1/hybrid is detected but limited)
- For rootless use: unprivileged user namespaces enabled
  (`sysctl kernel.unprivileged_userns_clone=1`)
- Rust **stable** (>= 1.74; the toolchain is pinned to `stable` via `rust-toolchain.toml`)

## Build

```sh
cargo build --release
# -> target/release/crage
```

## Quick start

Create a minimal OCI bundle (a directory with `config.json` and a `rootfs/`):

```sh
BUNDLE=./mybundle
mkdir -p "$BUNDLE/rootfs/bin"

# A static busybox as the payload (any static binary works).
cp /bin/busybox "$BUNDLE/rootfs/busybox"
ln -sf /busybox "$BUNDLE/rootfs/bin/true"

cat > "$BUNDLE/config.json" <<EOF
{
  "ociVersion": "1.0.0",
  "process": {
    "terminal": false,
    "user": { "uid": 0, "gid": 0 },
    "args": ["/busybox", "echo", "hello from crage"],
    "env": ["PATH=/bin"],
    "cwd": "/",
    "noNewPrivileges": false
  },
  "root": { "path": "rootfs", "readonly": false },
  "mounts": [
    { "destination": "/proc", "type": "proc", "source": "proc" },
    { "destination": "/dev", "type": "tmpfs", "source": "tmpfs",
      "options": ["nosuid","strictatime","mode=755","size=65536k"] },
    { "destination": "/dev/pts", "type": "devpts", "source": "devpts",
      "options": ["nosuid","noexec","newinstance","ptmxmode=0666","mode=0620"] }
  ],
  "linux": {
    "uidMappings": [ { "containerID": 0, "hostID": $(id -u), "size": 1 } ],
    "gidMappings": [ { "containerID": 0, "hostID": $(id -g), "size": 1 } ],
    "namespaces": [
      { "type": "user" }, { "type": "mount" }, { "type": "pid" },
      { "type": "uts" }, { "type": "ipc" }
    ]
  }
}
EOF
```

Run it one-shot:

```sh
crage --root ./run run -b "$BUNDLE" demo
```

Or the full lifecycle:

```sh
crage --root ./run create -b "$BUNDLE" demo   # -> created
crage --root ./run start demo                 # -> running
crage --root ./run state demo
crage --root ./run delete -f demo
```

## CLI

Global options (before the subcommand):

| Option | Description |
|---|---|
| `--root <DIR>` | State directory for containers |
| `--systemd-cgroup` | Select the systemd cgroup manager (see Limitations) |
| `--cgroup-manager <cgroupfs\|systemd\|disabled>` | cgroup manager selection |
| `--log <FILE>` / `--log-format <text\|json>` / `--log-level <level>` | Logging |
| `--debug` | Debug logging |
| `--rootless` | Accepted for compatibility (rootless is auto-detected) |
| `-v`, `--version` | Print version |

Common subcommands: `spec`, `create`, `start`, `run`, `state`, `kill`, `delete`,
`pause`, `resume`, `list`, `ps`, `update`, `exec`, `version`.

Container commands (`create`/`run`) accept: `-b, --bundle`, `-f, --config`,
`--console-socket`, `--pid-file`, `--no-pivot`, `--no-new-keyring`, `--no-subreaper`.
`run` also accepts `-d, --detach` and `--keep`.

## Testing

```sh
cargo test
```

The suite covers unit tests, CLI end-to-end tests (`tests/cli.rs`), and
process/fork engine tests (`tests/engine.rs`, run single-threaded), plus seccomp,
terminal, hooks and cgroup scenarios against a static busybox rootfs.

## Limitations

- **Rootless `exec` returns `EPERM`.** Joining another user namespace with `setns`
  requires privilege; `exec` needs a privileged host or a setuid helper.
- **systemd cgroup manager is not wired into the CLI yet.** `--systemd-cgroup` is
  accepted, and the transient-scope manager (over D-Bus) is implemented as a
  library, but `create`/`delete` do not select it yet.
- **cgroup resource limits** require a delegated cgroup v2 subtree; on many
  rootless hosts no controllers are delegated, so limits are skipped with a warning.
- **cgroup v1 / hybrid** is detected, but a hybrid hierarchy that exposes v2
  controllers is rejected.
- **LSM (SELinux / AppArmor) labels** are not implemented.
- The runtime is **Linux-only**.

## Contributing

See [`AGENTS.md`](../AGENTS.md) for the project's implementation rules and conventions.
Run `cargo test` before submitting changes.

## License

Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE).

Copyright 2026 Bo Maryniuk.
