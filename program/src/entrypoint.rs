//! The entrypoint of the program, its panic handler and its heap.

use pinocchio::program_entrypoint;

use crate::processor::process_instruction;

pinocchio::default_panic_handler!();

#[cfg(target_os = "solana")]
#[global_allocator]
static ALLOCATOR: crate::allocator::HeapAllocator = unsafe {
    crate::allocator::HeapAllocator::new(
        pinocchio::entrypoint::HEAP_START_ADDRESS as usize,
        pinocchio::entrypoint::MAX_HEAP_LENGTH as usize,
    )
};

program_entrypoint!(process_instruction);
