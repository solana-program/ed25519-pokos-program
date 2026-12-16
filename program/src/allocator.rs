//! The heap allocator of the program.
//!
//! The standard bump allocator never frees.  The verifier decodes a proof of tens of
//! kilobytes into nested vectors, drops its intermediate forms and works on a heap of at
//! most 256 KB, so memory has to be reused, and adjacent free blocks have to merge, or the
//! heap fragments before the verification ends.  This is the first-fit allocator of
//! `linked_list_allocator`, which does both.
//!
//! SBF has no mutable statics, so the allocator cannot be a static that holds the heap.  Its
//! state lives in the first bytes of the heap instead, which the runtime zeroes, the way the
//! bump allocator of `pinocchio` keeps its cursor there.  The program runs on one thread.

// The sums here are addresses within the heap, whose bounds the caller of `new` vouches for.
#![allow(clippy::arithmetic_side_effects)]

use core::alloc::{GlobalAlloc, Layout};
use core::mem::size_of;
use core::ptr::{NonNull, null_mut};

use linked_list_allocator::Heap;

/// Bytes of the heap before the allocator's own state: a flag that says the state is set up.
const FLAG_LEN: usize = 16;

/// A heap of `len` bytes at `start`.
pub struct HeapAllocator {
    start: usize,
    len: usize,
}

impl HeapAllocator {
    /// An allocator over the memory `start..start + len`.
    ///
    /// # Safety
    ///
    /// The memory must be zeroed, valid for reads and writes, aligned to 16 bytes, and used
    /// by this allocator only.
    pub const unsafe fn new(start: usize, len: usize) -> Self {
        Self { start, len }
    }

    /// The state of the heap, set up on first use.
    ///
    /// # Safety
    ///
    /// The caller must not keep two references to the state alive: the program is single
    /// threaded and each call uses the state once.
    unsafe fn heap(&self) -> *mut Heap {
        let flag = self.start as *mut u8;
        let heap = (self.start + FLAG_LEN) as *mut Heap;
        // SAFETY: the region is valid, zeroed at first, and ours.
        unsafe {
            if *flag == 0 {
                heap.write(Heap::empty());
                let first = self.start + FLAG_LEN + size_of::<Heap>();
                let first = first.next_multiple_of(16);
                (*heap).init(first as *mut u8, self.start + self.len - first);
                *flag = 1;
            }
            heap
        }
    }
}

// SAFETY: blocks come from the region the constructor was given and never overlap while
// live.  The caller of `new` is the only user of the region.
unsafe impl GlobalAlloc for HeapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: single-threaded.
        match unsafe { &mut *self.heap() }.allocate_first_fit(layout) {
            Ok(ptr) => ptr.as_ptr(),
            Err(()) => null_mut(),
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(ptr) = NonNull::new(ptr) {
            // SAFETY: `ptr` came from `alloc` with this layout.
            unsafe { (*self.heap()).deallocate(ptr, layout) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(16))]
    struct Region([u8; 64 * 1024]);

    fn heap(region: &mut Region) -> HeapAllocator {
        unsafe { HeapAllocator::new(region.0.as_mut_ptr() as usize, region.0.len()) }
    }

    #[test]
    fn a_freed_block_is_reused() {
        let mut region = Region([0; 64 * 1024]);
        let heap = heap(&mut region);
        let layout = Layout::from_size_align(1000, 8).unwrap();
        unsafe {
            let a = heap.alloc(layout);
            assert!(!a.is_null());
            heap.dealloc(a, layout);
            assert_eq!(heap.alloc(layout), a);
        }
    }

    #[test]
    fn neighbours_merge_after_being_freed() {
        let mut region = Region([0; 64 * 1024]);
        let heap = heap(&mut region);
        let small = Layout::from_size_align(16 * 1024, 8).unwrap();
        let large = Layout::from_size_align(48 * 1024, 8).unwrap();
        unsafe {
            let blocks: Vec<_> = (0..3).map(|_| heap.alloc(small)).collect();
            assert!(blocks.iter().all(|b| !b.is_null()));
            assert!(heap.alloc(large).is_null());
            for block in blocks {
                heap.dealloc(block, small);
            }
            assert!(!heap.alloc(large).is_null());
        }
    }

    #[test]
    fn live_blocks_do_not_overlap_and_the_heap_runs_out() {
        let mut region = Region([0; 64 * 1024]);
        let heap = heap(&mut region);
        let layout = Layout::from_size_align(4096, 16).unwrap();
        let mut blocks = Vec::new();
        loop {
            let ptr = unsafe { heap.alloc(layout) };
            if ptr.is_null() {
                break;
            }
            assert_eq!(ptr as usize % 16, 0);
            blocks.push(ptr as usize);
        }
        assert!(blocks.len() >= 10);
        blocks.sort_unstable();
        assert!(blocks.windows(2).all(|w| w[1] - w[0] >= 4096));
    }
}
