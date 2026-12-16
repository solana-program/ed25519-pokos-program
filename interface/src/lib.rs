#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(clippy::arithmetic_side_effects)]

//! The Ed25519 POKOS proof program.
//!
//! The program verifies the proof of knowledge of an Ed25519 seed that the
//! [`solana-ed25519-pokos-prover`] crate produces: a Plonky3 STARK of more than 60 KB, which
//! fits in neither one transaction nor one transaction's compute budget.  The program
//! therefore works in the way the [`ZK ElGamal proof`] program does, with two additions for
//! the size of the proof:
//!
//! 1. The proof is written, a chunk per transaction, into a *proof buffer* account.
//! 2. Verification runs in *steps*, one transaction each.  A step does a bounded amount of
//!    work and saves what the next step needs in the buffer.
//!
//! When the last step succeeds, the program stores the verified statement in a *context
//! state* account, which other programs read as a receipt, exactly as they read the context
//! state of the ZK ElGamal proof program.
//!
//! This crate holds the instruction types, the account layouts and the statement.  The
//! processor is in the program crate, and the verifier it runs in the verifier crate.
//!
//! [`solana-ed25519-pokos-prover`]: https://github.com/solana-program/ed25519-pokos-program/tree/main/prover
//! [`ZK ElGamal proof`]: https://github.com/solana-program/zk-elgamal-proof

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod error;
pub mod instruction;
pub mod proof_data;
pub mod state;
pub mod transaction;

use solana_address::Address;

/// The address of the program.
///
/// This is a development address.  A deployment uses the address of its own program key.
pub const ID: Address = Address::from_str_const("6HSAon87h7LnQkpEVi4pYJdpkzvWZntE9c1gw8EG1NB2");

/// Returns `true` if `address` is the address of the program.
pub fn check_id(address: &Address) -> bool {
    address == &ID
}
