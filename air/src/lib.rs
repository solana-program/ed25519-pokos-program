//! The AIR of the seed chain: two SHA-512 compressions, then the scalar multiplication
//! that turns the last digest into the public key.
//!
//! This `no_std` crate is the part of the proof system that the prover and the on-chain
//! verifier share.

#![no_std]

pub mod settings;
pub mod sha512;
