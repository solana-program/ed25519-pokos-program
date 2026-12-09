//! The opening argument of a real proof, step by step on the real SBF binary, under the
//! compute budget and heap of one transaction.
//!
//! Run `cargo build-sbf` first so that the binary is in `target/deploy`.

use mollusk_svm::Mollusk;
use mollusk_svm::result::Check;
use solana_account::Account;
use solana_ed25519_pokos_interface::ID;
use solana_ed25519_pokos_interface::error::ProofError;
use solana_ed25519_pokos_interface::instruction::{
    STEP_COMPUTE_UNIT_LIMIT, STEP_HEAP_BYTES, VERIFY_STEPS, initialize_proof_buffer, verify,
    write_proof,
};
use solana_ed25519_pokos_interface::proof_data::Ed25519PokosStatement;
use solana_ed25519_pokos_interface::state::{BufferStatus, ProofBufferHeader, proof_buffer_len};
use solana_program_error::ProgramError;
use solana_pubkey::Pubkey;

/// The steps that check the opening argument.
const OPENING_STEPS: u16 = solana_ed25519_pokos_verifier::staged::STEPS as u16;

struct Proof {
    statement: Ed25519PokosStatement,
    bytes: Vec<u8>,
}

fn real_proof() -> Proof {
    let envelope = include_bytes!("../../verifier/tests/data/proof_seed7_ctx3.bin");
    let len = u64::from_be_bytes(envelope[136..144].try_into().unwrap()) as usize;
    Proof {
        statement: Ed25519PokosStatement {
            commit_of_seed: envelope[8..72].try_into().unwrap(),
            public_key: envelope[72..104].try_into().unwrap(),
            context: envelope[104..136].try_into().unwrap(),
        },
        bytes: envelope[144..144 + len].to_vec(),
    }
}

fn mollusk() -> Mollusk {
    // SAFETY: every test sets the same value before any thread reads it for the binary.
    unsafe {
        std::env::set_var(
            "SBF_OUT_DIR",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy"),
        );
    }
    let mut mollusk = Mollusk::new(&ID, "solana_ed25519_pokos_program");
    let mut budget = *mollusk.compute_budget();
    budget.compute_unit_limit = u64::from(STEP_COMPUTE_UNIT_LIMIT);
    budget.heap_size = STEP_HEAP_BYTES;
    mollusk.set_compute_budget(budget);
    mollusk
}

/// The accounts after the proof has been uploaded to a buffer.
fn uploaded(mollusk: &Mollusk, proof: &Proof) -> (Pubkey, Vec<(Pubkey, Account)>) {
    let (buffer, authority) = (Pubkey::new_unique(), Pubkey::new_unique());
    let mut accounts = vec![
        (
            buffer,
            Account {
                lamports: 1_000_000,
                data: vec![0; proof_buffer_len(proof.bytes.len())],
                owner: ID,
                ..Account::default()
            },
        ),
        (authority, Account::default()),
    ];
    let init = initialize_proof_buffer(
        &buffer,
        &authority,
        proof.statement,
        proof.bytes.len() as u32,
    );
    accounts = mollusk
        .process_and_validate_instruction(&init, &accounts, &[Check::success()])
        .resulting_accounts;
    for ix in write_proof(&buffer, &authority, &proof.bytes) {
        accounts = mollusk
            .process_and_validate_instruction(&ix, &accounts, &[Check::success()])
            .resulting_accounts;
    }
    (buffer, accounts)
}

#[test]
fn the_opening_argument_of_a_real_proof_verifies_within_one_transaction_per_step() {
    let mollusk = mollusk();
    let proof = real_proof();
    let (buffer, mut accounts) = uploaded(&mollusk, &proof);

    let mut most = 0;
    for step in 0..OPENING_STEPS {
        let result = mollusk.process_and_validate_instruction(
            &verify(&buffer, step, None),
            &accounts,
            &[Check::success()],
        );
        most = most.max(result.compute_units_consumed);
        accounts = result.resulting_accounts;
    }
    println!("most compute units in a step: {most}");
    assert!(most <= u64::from(STEP_COMPUTE_UNIT_LIMIT));

    let header: &ProofBufferHeader =
        bytemuck::from_bytes(&accounts[0].1.data[..ProofBufferHeader::LEN]);
    assert_eq!(header.status(), Some(BufferStatus::Verifying));
    assert_eq!(header.next_step(), OPENING_STEPS);

    // Nothing checks the AIR constraints yet, so the last step fails closed.
    mollusk.process_and_validate_instruction(
        &verify(&buffer, OPENING_STEPS, None),
        &accounts,
        &[Check::err(ProgramError::Custom(
            ProofError::ProofVerificationFailed.code(),
        ))],
    );
    assert_eq!(VERIFY_STEPS, OPENING_STEPS + 1);
}

#[test]
fn a_step_cannot_be_skipped() {
    let mollusk = mollusk();
    let proof = real_proof();
    let (buffer, accounts) = uploaded(&mollusk, &proof);
    mollusk.process_and_validate_instruction(
        &verify(&buffer, 1, None),
        &accounts,
        &[Check::err(ProgramError::Custom(
            ProofError::InvalidBufferState.code(),
        ))],
    );
}

#[test]
fn a_tampered_proof_is_rejected_by_some_step() {
    let mollusk = mollusk();
    let mut proof = real_proof();
    // A byte of the commit-phase openings, which only the last steps read in full.
    let at = proof.bytes.len() - 5_000;
    proof.bytes[at] ^= 1;
    let (buffer, mut accounts) = uploaded(&mollusk, &proof);

    let mut rejected = false;
    for step in 0..OPENING_STEPS {
        let result = mollusk.process_instruction(&verify(&buffer, step, None), &accounts);
        if result.program_result.is_err() {
            rejected = true;
            break;
        }
        accounts = result.resulting_accounts;
    }
    assert!(rejected);
}
