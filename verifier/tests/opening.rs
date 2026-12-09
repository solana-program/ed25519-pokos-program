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
        ed25519_pokos_air::public_values_from_statement(&f.commit_of_seed, &f.public_key);
    verify_openings(&config, &proof, &public_values).expect("the openings verify");
}

#[test]
fn a_proof_for_another_context_does_not_open() {
    let f = common::fixture();
    let proof = decode_proof(&f.proof).unwrap();
    let config = setup_config(&[4; 32]);
    let public_values =
        ed25519_pokos_air::public_values_from_statement(&f.commit_of_seed, &f.public_key);
    assert!(verify_openings(&config, &proof, &public_values).is_err());
}
