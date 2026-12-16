//! What the tests of the program share.

#![allow(dead_code)]

use mollusk_svm::Mollusk;
use mollusk_svm::result::Check;
use solana_account::Account;
use solana_ed25519_pokos_interface::ID;
use solana_ed25519_pokos_interface::error::ProofError;
use solana_ed25519_pokos_interface::proof_data::Ed25519PokosStatement;
use solana_ed25519_pokos_interface::state::{ProofBuffer, ProofBufferHeader};
use solana_program_error::ProgramError;

#[path = "../../../verifier/tests/common/mod.rs"]
mod verifier_fixture;

/// The real proof of the verifier tests, with the statement it proves.
pub struct Proof {
    pub statement: Ed25519PokosStatement,
    pub bytes: Vec<u8>,
}

/// The header of the initialized proof buffer `account`.
pub fn header(account: &Account) -> &ProofBufferHeader {
    ProofBuffer::try_from_bytes(&account.data).unwrap().header
}

/// The space of the proof in the initialized proof buffer `account`.
pub fn proof_space(account: &Account) -> &[u8] {
    ProofBuffer::try_from_bytes(&account.data).unwrap().proof
}

pub fn real_proof() -> Proof {
    let fixture = verifier_fixture::fixture();
    Proof {
        statement: Ed25519PokosStatement {
            commit_of_seed: fixture.commit_of_seed,
            public_key: fixture.public_key,
            context: fixture.context,
        },
        bytes: fixture.proof,
    }
}

/// The program, loaded from `target/deploy` with the default compute budget.
pub fn mollusk() -> Mollusk {
    // SAFETY: every test sets the same value before any thread reads it for the binary.
    unsafe {
        std::env::set_var(
            "SBF_OUT_DIR",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy"),
        );
    }
    Mollusk::new(&ID, "solana_ed25519_pokos_program")
}

/// An account of the program that holds `data`.
pub fn owned_with(data: Vec<u8>) -> Account {
    Account {
        lamports: 1_000_000,
        data,
        owner: ID,
        ..Account::default()
    }
}

/// An account of the program that holds `len` zero bytes.
pub fn owned(len: usize) -> Account {
    owned_with(vec![0; len])
}

/// The check that the program fails with `error`.
pub fn custom(error: ProofError) -> Check<'static> {
    Check::err(ProgramError::Custom(error.code()))
}
