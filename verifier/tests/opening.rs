mod common;

use solana_ed25519_pokos_verifier::config::setup_config;
use solana_ed25519_pokos_verifier::opening::{NUM_QUOTIENT_CHUNKS, verify_openings};
use solana_ed25519_pokos_verifier::proof::decode_proof;

#[test]
fn the_real_proof_opens() {
    let f = common::fixture();
    let proof = decode_proof(&f.proof).expect("the proof decodes");
    assert_eq!(
        proof.opened_values.quotient_chunks.len(),
        NUM_QUOTIENT_CHUNKS
    );
    let config = setup_config(&f.context);
    let public_values =
        solana_ed25519_pokos_air::public_values_from_statement(&f.commit_of_seed, &f.public_key);
    verify_openings(&config, &proof, &public_values).expect("the openings verify");
}

#[test]
fn a_proof_for_another_context_does_not_open() {
    let f = common::fixture();
    let proof = decode_proof(&f.proof).unwrap();
    let config = setup_config(&[4; 32]);
    let public_values =
        solana_ed25519_pokos_air::public_values_from_statement(&f.commit_of_seed, &f.public_key);
    assert!(verify_openings(&config, &proof, &public_values).is_err());
}

#[test]
fn each_merkle_check_can_run_alone() {
    use solana_ed25519_pokos_verifier::config::setup_gated_config;
    use solana_ed25519_pokos_verifier::gate::Gate;

    let f = common::fixture();
    let public_values =
        solana_ed25519_pokos_air::public_values_from_statement(&f.commit_of_seed, &f.public_key);

    // Count the checks with a gate that runs none.
    let counter = Gate::only(usize::MAX - 1);
    let proof = decode_proof(&f.proof).unwrap();
    verify_openings(
        &setup_gated_config(&f.context, counter.clone()),
        &proof,
        &public_values,
    )
    .unwrap();
    let checks = counter.calls();
    assert!(checks >= 4, "{checks}");

    for check in 0..checks {
        let gate = Gate::only(check);
        verify_openings(
            &setup_gated_config(&f.context, gate),
            &proof,
            &public_values,
        )
        .unwrap_or_else(|e| panic!("check {check}: {e:?}"));
    }

    // A forged Merkle path of the trace commitment is caught by the check of that
    // commitment alone.
    let mut forged = decode_proof(&f.proof).unwrap();
    forged.opening_proof.1.input_openings[1]
        .opening_proof
        .1
        .sibling_hashes[0][0] ^= 1;
    let failing: Vec<usize> = (0..checks)
        .filter(|&check| {
            let gate = Gate::only(check);
            verify_openings(
                &setup_gated_config(&f.context, gate),
                &forged,
                &public_values,
            )
            .is_err()
        })
        .collect();
    assert_eq!(failing, vec![1]);
}

#[test]
fn every_length_is_two_bytes() {
    let f = common::fixture();
    // The proof begins with the trace commitment: a cap of one digest.
    assert_eq!(f.proof[..2], [1, 0]);
    assert!(decode_proof(&f.proof).is_some());

    // The same length as the eight bytes of `wincode`'s default encoding.
    let mut wide = f.proof.clone();
    wide.splice(2..2, [0; 6]);
    assert!(decode_proof(&wide).is_none());
}

#[test]
fn a_length_that_does_not_match_the_items_is_rejected() {
    let f = common::fixture();

    for prefix in [[0, 0], [2, 0], [0, 1], [0xff, 0xff]] {
        let mut tampered = f.proof.clone();
        tampered[..2].copy_from_slice(&prefix);
        assert!(decode_proof(&tampered).is_none(), "prefix {prefix:?}");
    }
}
