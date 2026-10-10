# CRAGE: Container Runtime And Guard Engine

An OCI container runtime implemented in Rust from the behavioral contract in
[`../spec/`](../spec). The project is bootstrapped per [`../bootstrap.md`](../bootstrap.md).

## Layout

```
crage/
  AGENTS.md              permanent implementation rules
  Cargo.toml             crate + release profile (lto, codegen-units=1, panic=abort, strip)
  rust-toolchain.toml    stable toolchain
  src/                   crate (bootstrap: CLI + error layer + stubs)
  tasks/                 bounded implementation tasks + INDEX/BLOCKERS/DEPENDENCIES
```

## Authority

- `../spec/` is the authoritative behavioral contract. Never modify it silently.
- `tasks/` decomposes `../spec/ROADMAP.md` into bounded tasks. Implement one at a time; see
  `AGENTS.md` and the `implement-contract` skill.
- `../crun/` is **not** an implementation template; consult only to resolve a specific ambiguity.

## Build

```sh
cargo build            # debug
cargo build --release  # optimized (lto=fat, panic=abort, stripped)
cargo test
```

## Status

Bootstrap only: `crage --version` works; every other command returns an explicit
"not implemented yet" error. The first goal is **T013 `mvp-e2e`** (a real OCI container
through create/start/state/kill/delete + run). See `tasks/INDEX.md`.

## Priorities

1. Correctness against `spec/` (behavior, not crun internals).
2. Minimal startup latency and low allocation (see `../spec/RUST_IMPLEMENTATION.md`).
3. Reliable, ordered resource cleanup.
4. Measurable lifecycle performance vs crun 1.30.1 (`../planning/bench_oci.sh`).
