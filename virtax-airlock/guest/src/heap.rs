//! What this service frees, it clears: its own heap would otherwise be one more place where
//! the values it handles outlive their use.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;

pub struct Clearing;

// SAFETY: every call goes on to the system's allocator as it came; `dealloc` only writes to
// the block it is about to give back. `realloc` is the trait's own: allocate, copy, `dealloc`.
unsafe impl GlobalAlloc for Clearing {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's promise, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        // SAFETY: the block is `layout.size()` bytes long and nobody uses it any more.
        unsafe {
            std::ptr::write_bytes(at, 0, layout.size());
            black_box(at);
            System.dealloc(at, layout);
        }
    }
}

/// Clears the part of this thread's stack that calls before this one may have used.
#[inline(never)]
pub fn clear_stack() {
    let mut below = [0_u8; 256 << 10];
    black_box(&mut below);
}
