mod common;

use solana_ed25519_pokos_verifier::scratch;
use solana_ed25519_pokos_verifier::staged::{self, STEPS};

fn run_all(f: &common::Fixture, proof: &[u8]) -> Result<(), (usize, staged::Error)> {
    let mut scratch = vec![0u8; scratch::LEN];
    for step in 0..STEPS {
        staged::run(
            &f.commit_of_seed,
            &f.public_key,
            &f.context,
            proof,
            &mut scratch,
            step,
        )
        .map_err(|e| (step, e))?;
    }
    Ok(())
}

#[test]
fn every_step_of_a_real_proof_passes() {
    let f = common::fixture();
    run_all(&f, &f.proof).unwrap();
}

#[test]
fn a_wrong_statement_fails_at_the_transcript() {
    let mut f = common::fixture();
    f.context[0] ^= 1;
    let (step, _) = run_all(&f, &f.proof).unwrap_err();
    assert!(step < staged::PLAN_STEPS);
}

#[test]
fn a_flipped_byte_is_caught_by_some_step() {
    let f = common::fixture();
    // Positions across the proof: commitments, opened values, openings, siblings, final poly.
    for at in (0..f.proof.len()).step_by(f.proof.len() / 97) {
        let mut proof = f.proof.clone();
        proof[at] ^= 0x01;
        assert!(run_all(&f, &proof).is_err(), "byte {at} went unnoticed");
    }
}

#[test]
fn a_wrong_accumulator_fails_the_final_comparison() {
    use p3_field::PrimeCharacteristicRing;
    use solana_ed25519_pokos_verifier::config::Challenge;
    use solana_ed25519_pokos_verifier::scratch::{Slot, read_challenge, write_challenge};

    let f = common::fixture();
    let mut scratch = vec![0u8; scratch::LEN];
    let run = |scratch: &mut Vec<u8>, step| {
        staged::run(
            &f.commit_of_seed,
            &f.public_key,
            &f.context,
            &f.proof,
            scratch,
            step,
        )
    };
    for step in 0..=staged::AIR_FINAL_STEP - 1 {
        run(&mut scratch, step).unwrap();
    }
    let accumulator = read_challenge(&scratch, Slot::Accumulator).unwrap();
    write_challenge(
        &mut scratch,
        Slot::Accumulator,
        &(accumulator + Challenge::ONE),
    )
    .unwrap();
    assert_eq!(
        run(&mut scratch, staged::AIR_FINAL_STEP),
        Err(staged::Error::Rejected)
    );
}

#[test]
fn a_tampered_row_fails_the_merkle_check_of_its_round() {
    use p3_field::PrimeCharacteristicRing;
    use solana_ed25519_pokos_verifier::config::Challenge;

    let f = common::fixture();
    let mut scratch = vec![0u8; scratch::LEN];
    let run = |scratch: &mut Vec<u8>, step| {
        staged::run(
            &f.commit_of_seed,
            &f.public_key,
            &f.context,
            &f.proof,
            scratch,
            step,
        )
    };
    // The last step checks the Merkle multi-proof of the last round of folding alone.
    let last = STEPS - 1;
    for step in 0..last {
        run(&mut scratch, step).unwrap();
    }
    let round = staged::ROUNDS - 1;
    let (group_index, row) = scratch::read_row(&scratch, 0, round, 1).unwrap();
    scratch::write_row(
        &mut scratch,
        0,
        round,
        group_index,
        &[row[0] + Challenge::ONE],
    )
    .unwrap();
    assert_eq!(run(&mut scratch, last), Err(staged::Error::Rejected));
}
