//! A real proof, verified step by step on the real SBF binary, under the compute budget and
//! heap of one transaction.
//!
//! Run `cargo build-sbf` first so that the binary is in `target/deploy`.

use mollusk_svm::Mollusk;
use mollusk_svm::result::Check;
use solana_account::Account;
use solana_address::Address;
use solana_ed25519_pokos_interface::ID;
use solana_ed25519_pokos_interface::error::ProofError;
use solana_ed25519_pokos_interface::instruction::{
    ProofInstruction, VERIFY_STEPS, VerifyData, initialize_proof_buffer, verify, write_chunk,
};
use solana_ed25519_pokos_interface::state::{BufferStatus, ProofContextState, proof_buffer_len};
use solana_ed25519_pokos_interface::transaction::{
    STEP_COMPUTE_UNIT_LIMIT, STEP_HEAP_BYTES, UploadPlan, step_compute_unit_limit,
    upload_and_verify, write_proof,
};
use solana_ed25519_pokos_verifier::proof::claims_len;
use solana_ed25519_pokos_verifier::staged;
use solana_program_error::ProgramError;
use wincode::ZeroCopy;

mod common;

/// What a step may use: the limit less a margin of about 5%.
const MAX_STEP_COMPUTE_UNITS: u64 = 1_330_000;

use common::{Proof, custom, owned, owned_with, real_proof};

fn mollusk() -> Mollusk {
    let mut mollusk = common::mollusk();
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

/// The accounts of a buffer that is initialized for `proof`, with nothing uploaded.
fn initialized(mollusk: &Mollusk, proof: &Proof) -> (Address, Address, Vec<(Address, Account)>) {
    let (buffer, authority) = (Address::new_unique(), Address::new_unique());
    let mut accounts = vec![
        (buffer, owned(proof_buffer_len(proof.bytes.len()))),
        (authority, Account::default()),
    ];
    let init = initialize_proof_buffer(
        &buffer,
        &authority,
        proof.statement.clone(),
        proof.bytes.len() as u32,
    );
    accounts = mollusk
        .process_and_validate_instruction(&init, &accounts, &[Check::success()])
        .resulting_accounts;
    (buffer, authority, accounts)
}

/// The accounts after the proof has been uploaded to a buffer.
fn uploaded(mollusk: &Mollusk, proof: &Proof) -> (Address, Address, Vec<(Address, Account)>) {
    let (buffer, authority, mut accounts) = initialized(mollusk, proof);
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
    let (state, authority) = (Address::new_unique(), Address::new_unique());
    accounts.push((state, owned(ProofContextState::LEN)));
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
        // A step must keep some room under the limit, for changes of the runtime and of the
        // toolchain that cost more compute units.
        assert!(
            most <= MAX_STEP_COMPUTE_UNITS,
            "a step uses {most} compute units, over the {MAX_STEP_COMPUTE_UNITS} it may use"
        );
    }

    let header = common::header(&accounts[0].1);
    assert_eq!(header.status(), Some(BufferStatus::Verified));
    let context = ProofContextState::from_bytes(&accounts[2].1.data).unwrap();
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
        &[custom(ProofError::InvalidBufferState)],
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
fn an_uploaded_byte_cannot_be_overwritten_once_a_step_ran() {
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
        &[custom(ProofError::UnexpectedOffset)],
    );
    // Step 0 cannot run twice either.
    mollusk.process_and_validate_instruction(
        &verify(&buffer, &authority, 0, None),
        &accounts,
        &[custom(ProofError::UnexpectedStep)],
    );
}

#[test]
fn the_context_state_must_be_empty() {
    let mollusk = mollusk();
    let proof = real_proof();
    let (buffer, buffer_authority, mut accounts) = uploaded(&mollusk, &proof);
    let (state, authority) = (Address::new_unique(), Address::new_unique());
    let mut used = vec![0; ProofContextState::LEN];
    used[0] = 1;
    accounts.push((state, owned_with(used)));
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

#[test]
fn a_proof_verifies_while_it_is_uploaded() {
    let mollusk = mollusk();
    let proof = real_proof();
    let (buffer, authority) = (Address::new_unique(), Address::new_unique());
    let (state, state_authority) = (Address::new_unique(), Address::new_unique());
    let mut accounts = vec![
        (buffer, owned(proof_buffer_len(proof.bytes.len()))),
        (authority, Account::default()),
        (state, owned(ProofContextState::LEN)),
        (state_authority, Account::default()),
    ];
    let init = initialize_proof_buffer(
        &buffer,
        &authority,
        proof.statement.clone(),
        proof.bytes.len() as u32,
    );
    accounts = mollusk
        .process_and_validate_instruction(&init, &accounts, &[Check::success()])
        .resulting_accounts;

    let plan = UploadPlan {
        claims_steps: staged::CLAIMS_STEPS,
        claims_len: claims_len(&proof.bytes).unwrap(),
    };
    let transactions = upload_and_verify(
        &buffer,
        &authority,
        &state,
        &state_authority,
        &proof.bytes,
        plan,
    );
    let mut most = 0;
    for (i, ixs) in transactions.iter().enumerate() {
        // The compute budget instructions belong to the runtime, which Mollusk does not run.
        let ours: Vec<_> = ixs
            .iter()
            .filter(|ix| ix.program_id == ID)
            .cloned()
            .collect();
        let result = mollusk.process_instruction_chain(&ours, &accounts);
        assert!(
            result.program_result.is_ok(),
            "transaction {i}: {:?}",
            result.program_result
        );
        most = most.max(result.compute_units_consumed);
        // A transaction that runs a step asks for the budget of that step, and the writes
        // that share it must fit the same budget.
        let step = ours
            .iter()
            .find_map(|ix| match wincode::deserialize_exact(&ix.data[..1]) {
                Ok(ProofInstruction::Verify) => wincode::deserialize_exact(&ix.data[1..])
                    .ok()
                    .map(|VerifyData { step }| step),
                _ => None,
            });
        if let Some(step) = step {
            println!(
                "transaction {i}, step {step}: {} CU",
                result.compute_units_consumed
            );
            if std::env::var_os("POKOS_UNLIMITED").is_none() {
                assert!(
                    result.compute_units_consumed <= u64::from(step_compute_unit_limit(step)),
                    "step {step} needs {} compute units, over its limit {}",
                    result.compute_units_consumed,
                    step_compute_unit_limit(step)
                );
            }
        }
        accounts = result.resulting_accounts;
    }
    println!(
        "{} transactions, most compute units: {most}",
        transactions.len()
    );
    if std::env::var_os("POKOS_UNLIMITED").is_none() {
        assert!(most <= u64::from(STEP_COMPUTE_UNIT_LIMIT));
    }
    let header = common::header(&accounts[0].1);
    assert_eq!(header.status(), Some(BufferStatus::Verified));
    assert_eq!(header.written(), proof.bytes.len());
    let context = ProofContextState::from_bytes(&accounts[2].1.data).unwrap();
    assert_eq!(context.statement, proof.statement);
}

/// The accounts of a buffer that holds `bytes` of `proof`, the first bytes.
fn partly_uploaded(
    mollusk: &Mollusk,
    proof: &Proof,
    bytes: usize,
) -> (Address, Address, Vec<(Address, Account)>) {
    let (buffer, authority, mut accounts) = initialized(mollusk, proof);
    let ix = write_chunk(&buffer, &authority, 0, &proof.bytes[..bytes]);
    accounts = mollusk
        .process_and_validate_instruction(&ix, &accounts, &[Check::success()])
        .resulting_accounts;
    (buffer, authority, accounts)
}

#[test]
fn a_step_that_reads_the_openings_waits_for_them() {
    let mollusk = mollusk();
    let proof = real_proof();
    let claims = claims_len(&proof.bytes).unwrap();
    let (buffer, authority, mut accounts) = partly_uploaded(&mollusk, &proof, claims);
    for step in 0..staged::CLAIMS_STEPS {
        accounts = mollusk
            .process_and_validate_instruction(
                &verify(&buffer, &authority, step as u16, None),
                &accounts,
                &[Check::success()],
            )
            .resulting_accounts;
    }
    mollusk.process_and_validate_instruction(
        &verify(&buffer, &authority, staged::CLAIMS_STEPS as u16, None),
        &accounts,
        &[custom(ProofError::ProofIncomplete)],
    );
}

#[test]
fn a_step_cannot_run_before_the_head_and_the_tail_are_there() {
    let mollusk = mollusk();
    let proof = real_proof();
    let claims = claims_len(&proof.bytes).unwrap();
    let (buffer, authority, accounts) = partly_uploaded(&mollusk, &proof, claims - 1);
    mollusk.process_and_validate_instruction(
        &verify(&buffer, &authority, 0, None),
        &accounts,
        &[custom(ProofError::ProofIncomplete)],
    );
}

#[test]
fn openings_that_are_altered_after_the_claims_steps_are_rejected() {
    let mollusk = mollusk();
    let mut proof = real_proof();
    let claims = claims_len(&proof.bytes).unwrap();
    let (buffer, authority, mut accounts) = partly_uploaded(&mollusk, &proof, claims);
    for step in 0..staged::CLAIMS_STEPS {
        accounts = mollusk
            .process_and_validate_instruction(
                &verify(&buffer, &authority, step as u16, None),
                &accounts,
                &[Check::success()],
            )
            .resulting_accounts;
    }
    // The rest of the proof arrives, with a byte of a Merkle path changed.
    let at = proof.bytes.len() - 100;
    proof.bytes[at] ^= 1;
    let rest = write_chunk(&buffer, &authority, claims, &proof.bytes[claims..]);
    accounts = mollusk
        .process_instruction(&rest, &accounts)
        .resulting_accounts;
    let mut rejected = false;
    for step in staged::CLAIMS_STEPS..usize::from(VERIFY_STEPS) {
        let result =
            mollusk.process_instruction(&verify(&buffer, &authority, step as u16, None), &accounts);
        if result.program_result.is_err() {
            rejected = true;
            break;
        }
        accounts = result.resulting_accounts;
    }
    assert!(rejected);
}

#[test]
fn a_chunk_must_continue_the_upload() {
    let mollusk = mollusk();
    let proof = real_proof();
    let (buffer, authority, accounts) = partly_uploaded(&mollusk, &proof, 100);
    for offset in [0, 50, 101, 200] {
        let ix = write_chunk(&buffer, &authority, offset, &[7; 10]);
        mollusk.process_and_validate_instruction(
            &ix,
            &accounts,
            &[custom(ProofError::UnexpectedOffset)],
        );
    }
}
