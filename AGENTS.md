# AGENTS.md — CRAGE implementation rules

CRAGE = **C**ontainer **R**untime **A**nd **G**uard **E**ngine. This directory is the standalone
Rust implementation project. It implements the behavioral contract in `../spec/`.

These rules are permanent and apply to every session and every agent working in `crage/`.

## Authority

1. `../spec/` is the **authoritative behavioral contract**. Implement only behavior that is
   specified there.
2. **Never silently modify `../spec/`.** If the implementation appears to require a spec change,
   stop and record a blocker. Spec changes are made only by explicit human direction.
3. If a requirement is missing, ambiguous, or contradictory, record it as a **blocker** in
   `tasks/BLOCKERS.md` and do not invent behavior.
4. **Do not use `../crun/` source as an implementation template.** Consult it only to resolve a
   specific ambiguity that `spec/` does not settle, and record exactly what was consulted and why.

## Evidence and completion

5. Every implementation unit requires **executable tests**.
6. **Never claim completion without passing tests.** Preserve the raw command and its output as
   evidence in the task file.
7. Test evidence must survive across sessions: write actual command output (not a summary) into the
   task's "Completion evidence" section, with date, kernel, and runtime mode.
8. If a test cannot run (privilege, kernel feature), mark the task `BLOCKED` or record the test as
   skipped **with the reason**; never mark it passed.

## Task workflow

9. Work only on a task whose dependencies are `VERIFIED`.
10. Status vocabulary: `BLOCKED`, `READY`, `ACTIVE`, `VERIFIED`. Exactly one task is `ACTIVE` at a
    time.
11. Implement the **smallest complete vertical slice** that satisfies the task's acceptance
    criteria.
12. Prioritize the smallest end-to-end milestone that runs a real OCI container (see
    `tasks/INDEX.md`).

## Engineering constraints (from spec/RUST_IMPLEMENTATION.md)

13. Rust **stable** only; no nightly features.
14. Single-threaded, synchronous; no async runtime, no thread pool.
15. No unnecessary abstractions: concrete functions/enums, no trait-object indirection in hot paths.
16. The post-`clone`/`fork` child path MUST be allocation-free and async-signal-safe; use
    `libc::_exit`, never `std::process::exit`, after `clone`.
17. Resource cleanup is explicit and ordered, with RAII as a safety net; `panic = "abort"` means a
    panic skips cleanup, so no fallible `unwrap()`/`expect()` on the container path.
18. `panic = "abort"`, `lto = "fat"`, `codegen-units = 1`, `strip = true` for release (see
    `Cargo.toml`).

## Tooling rules

19. **Do not run git commands.**
20. Do not weaken or delete existing tests to make a task pass.
21. Only use dependencies that pass the review in `tasks/DEPENDENCIES.md`; prefer the standard
    library and raw syscalls. Any new dependency must be justified and recorded.
