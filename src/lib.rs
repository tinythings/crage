//! CRAGE — Container Runtime And Guard Engine (library).
//!
//! The `crage` binary is a thin wrapper over this library. Exposing the engine
//! as a library lets process/fork tests run in a dedicated single-threaded test
//! binary (`tests/engine.rs`), which is required because `clone`/`fork` must not
//! be performed from a multithreaded harness (the child can inherit a lock held
//! by another thread and deadlock).

pub mod cli;
pub mod cloned_binary;
pub mod commands;
pub mod config;
pub mod container;
pub mod credentials;
pub mod dbus;
pub mod error;
pub mod hooks;
pub mod json;
pub mod liveness;
pub mod log;
pub mod mounts;
pub mod namespaces;
pub mod process;
pub mod rootfs;
pub mod seccomp;
pub mod signals;
pub mod systemd;
pub mod terminal;
pub mod timing;
pub mod spec;
pub mod status;
pub mod sys;
pub mod userns;
pub mod cgroups;
pub mod cgroup_resources;

#[cfg(test)]
#[global_allocator]
static ALLOC_PROBE: alloc_probe::ProbeAlloc = alloc_probe::ProbeAlloc;

/// Test-only allocation counter used to prove the post-clone child path does
/// not allocate (`../spec/RUST_IMPLEMENTATION.md` §5). It only counts
/// allocations made by the thread that called [`alloc_probe::arm`].
#[cfg(test)]
pub mod alloc_probe {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static ARMED_THREAD: AtomicUsize = AtomicUsize::new(0);
    static COUNT: AtomicUsize = AtomicUsize::new(0);

    extern "C" {
        fn pthread_self() -> usize;
    }

    /// Wrapping allocator that counts allocations on the armed thread.
    pub struct ProbeAlloc;

    // SAFETY: delegates to `System`; the counter uses relaxed atomics only.
    unsafe impl GlobalAlloc for ProbeAlloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if ARMED_THREAD.load(Ordering::Relaxed) == pthread_self() {
                COUNT.fetch_add(1, Ordering::Relaxed);
            }
            System.alloc(layout)
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            System.dealloc(ptr, layout)
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            if ARMED_THREAD.load(Ordering::Relaxed) == pthread_self() {
                COUNT.fetch_add(1, Ordering::Relaxed);
            }
            System.realloc(ptr, layout, new_size)
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            if ARMED_THREAD.load(Ordering::Relaxed) == pthread_self() {
                COUNT.fetch_add(1, Ordering::Relaxed);
            }
            System.alloc_zeroed(layout)
        }
    }

    /// Start counting allocations on the calling thread.
    pub fn arm() {
        COUNT.store(0, Ordering::SeqCst);
        // SAFETY: `pthread_self` has no preconditions.
        ARMED_THREAD.store(unsafe { pthread_self() }, Ordering::SeqCst);
    }

    /// Stop counting and return the number of allocations observed.
    pub fn disarm() -> usize {
        ARMED_THREAD.store(0, Ordering::SeqCst);
        COUNT.load(Ordering::SeqCst)
    }
}
