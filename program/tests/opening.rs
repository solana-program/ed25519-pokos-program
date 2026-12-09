//! A real proof, verified step by step on the real SBF binary, under the compute budget and
//! heap of one transaction.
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
use solana_ed25519_pokos_interface::state::{
    BufferStatus, ProofBufferHeader, ProofContextState, proof_buffer_len,
};
use solana_program_error::ProgramError;
use solana_pubkey::Pubkey;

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
    // POKOS_UNLIMITED=1 lifts the limit, to measure a step that does not fit yet.
    budget.compute_unit_limit = if std::env::var_os("POKOS_UNLIMITED").is_some() {
        10_000_000_000
    } else {
        u64::from(STEP_COMPUTE_UNIT_LIMIT)
    };
    budget.heap_size = STEP_HEAP_BYTES;
    mollusk.set_compute_budget(budget);
    mollusk
}

/// The accounts after the proof has been uploaded to a buffer.
fn uploaded(mollusk: &Mollusk, proof: &Proof) -> (Pubkey, Pubkey, Vec<(Pubkey, Account)>) {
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
    (buffer, authority, accounts)
}

#[test]
fn a_real_proof_verifies_within_one_transaction_per_step() {
    let mollusk = mollusk();
    let proof = real_proof();
    let (buffer, buffer_authority, mut accounts) = uploaded(&mollusk, &proof);
    let (state, authority) = (Pubkey::new_unique(), Pubkey::new_unique());
    accounts.push((
        state,
        Account {
            lamports: 1_000_000,
            data: vec![0; ProofContextState::LEN],
            owner: ID,
            ..Account::default()
        },
    ));
    accounts.push((authority, Account::default()));

    let mut most = 0;
    for step in 0..VERIFY_STEPS {
        let last = step + 1 == VERIFY_STEPS;
        let result = mollusk.process_and_validate_instruction(
            &verify(
                &buffer,
                &buffer_authority,
                step,
                last.then_some((&state, &authority)),
            ),
            &accounts,
            &[Check::success()],
        );
        println!("step {step}: {} CU", result.compute_units_consumed);
        most = most.max(result.compute_units_consumed);
        accounts = result.resulting_accounts;
    }
    println!("most compute units in a step: {most}");
    if std::env::var_os("POKOS_UNLIMITED").is_none() {
        assert!(most <= u64::from(STEP_COMPUTE_UNIT_LIMIT));
    }

    let header: &ProofBufferHeader =
        bytemuck::from_bytes(&accounts[0].1.data[..ProofBufferHeader::LEN]);
    assert_eq!(header.status(), Some(BufferStatus::Verified));
    let context = ProofContextState::try_from_bytes(&accounts[2].1.data).unwrap();
    assert_eq!(context.statement, proof.statement);
    assert_eq!(context.context_state_authority.as_ref(), authority.as_ref());
}

#[test]
fn a_step_cannot_be_skipped() {
    let mollusk = mollusk();
    let proof = real_proof();
    let (buffer, buffer_authority, accounts) = uploaded(&mollusk, &proof);
    mollusk.process_and_validate_instruction(
        &verify(&buffer, &buffer_authority, 1, None),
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
    let (buffer, buffer_authority, mut accounts) = uploaded(&mollusk, &proof);

    let mut rejected = false;
    for step in 0..VERIFY_STEPS {
        let result =
            mollusk.process_instruction(&verify(&buffer, &buffer_authority, step, None), &accounts);
        if result.program_result.is_err() {
            rejected = true;
            break;
        }
        accounts = result.resulting_accounts;
    }
    assert!(rejected);
}

#[test]
fn a_proof_is_frozen_once_the_first_step_ran() {
    let mollusk = mollusk();
    let proof = real_proof();
    let (buffer, authority, accounts) = uploaded(&mollusk, &proof);
    let accounts = mollusk
        .process_and_validate_instruction(
            &verify(&buffer, &authority, 0, None),
            &accounts,
            &[Check::success()],
        )
        .resulting_accounts;
    let write = write_proof(&buffer, &authority, &[0; 8]).remove(0);
    mollusk.process_and_validate_instruction(
        &write,
        &accounts,
        &[Check::err(ProgramError::Custom(
            ProofError::InvalidBufferState.code(),
        ))],
    );
    // Step 0 cannot run twice either.
    mollusk.process_and_validate_instruction(
        &verify(&buffer, &authority, 0, None),
        &accounts,
        &[Check::err(ProgramError::Custom(
            ProofError::UnexpectedStep.code(),
        ))],
    );
}

#[test]
fn the_context_state_must_be_empty() {
    let mollusk = mollusk();
    let proof = real_proof();
    let (buffer, buffer_authority, mut accounts) = uploaded(&mollusk, &proof);
    let (state, authority) = (Pubkey::new_unique(), Pubkey::new_unique());
    let mut used = vec![0; ProofContextState::LEN];
    used[0] = 1;
    accounts.push((
        state,
        Account {
            lamports: 1_000_000,
            data: used,
            owner: ID,
            ..Account::default()
        },
    ));
    accounts.push((authority, Account::default()));
    for step in 0..VERIFY_STEPS {
        let last = step + 1 == VERIFY_STEPS;
        let ix = verify(
            &buffer,
            &buffer_authority,
            step,
            last.then_some((&state, &authority)),
        );
        if last {
            mollusk.process_and_validate_instruction(
                &ix,
                &accounts,
                &[Check::err(ProgramError::InvalidAccountData)],
            );
        } else {
            accounts = mollusk
                .process_and_validate_instruction(&ix, &accounts, &[Check::success()])
                .resulting_accounts;
        }
    }
}
