//! The processor of the Ed25519 POKOS proof program.
//!
//! The instructions and account layouts are in the interface crate, and the verification
//! itself is in the verifier crate.  This crate checks accounts, keeps the proof buffer's
//! state machine and moves lamports.

#![deny(clippy::arithmetic_side_effects)]

extern crate alloc;

#[cfg(any(target_os = "solana", test))]
mod allocator;
mod entrypoint;
pub mod processor;
