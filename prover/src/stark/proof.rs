//! Proves and verifies the seed chain with Plonky3.

use super::{
    air::{
        DIGEST_LIMBS, PUBLIC_VALUE_COUNT, SeedChainAir, build_seed_chain_trace, public_key_values,
        state_public_values,
    },
    config::{Blinding, ProofSettings, meets_minimum_verifier_policy, setup_config},
    encoding::{deserialize_seed_chain_proof, serialize_seed_chain_proof},
    sha512::INITIAL_STATE,
};
use crate::{Context, ProveError, Seed, SeedChainStatement};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use p3_uni_stark::{prove, verify};

/// Proves the seed chain of `seed`, bound to `context`, under [`ProofSettings::active`].
///
/// Returns the encoded proof.
pub(crate) fn prove_seed_chain(seed: &Seed, context: Context) -> Result<Vec<u8>, ProveError> {
    prove_seed_chain_with_settings(seed, context, ProofSettings::active())
}

/// Proves the seed chain of `seed`, bound to `context`, under `settings`.
///
/// Fails if the Plonky3 prover fails or the proof cannot be encoded.
///
/// # Panics
///
/// If `settings` are below the minimum the verifier accepts: no proof made under them
/// would verify.
pub(crate) fn prove_seed_chain_with_settings(
    seed: &Seed,
    context: Context,
    settings: ProofSettings,
) -> Result<Vec<u8>, ProveError> {
    assert!(
        meets_minimum_verifier_policy(settings),
        "proof settings are below the minimum verifier policy"
    );
    let chain = build_seed_chain_trace(seed);
    let config = setup_config(settings, Blinding::Fresh, &context);
    let proof = prove(
        &config,
        &SeedChainAir::seed_chain(),
        chain.trace,
        &chain.public_values,
    )
    .map_err(|e| ProveError::Prover(e.to_string()))?;
    serialize_seed_chain_proof(&proof).map_err(|e| ProveError::Encoding(e.to_string()))
}

/// Verifies an encoded proof against `statement` under [`ProofSettings::active`].
pub(crate) fn verify_seed_chain(proof: &[u8], statement: &SeedChainStatement) -> bool {
    verify_seed_chain_with_settings(proof, statement, ProofSettings::active())
}

/// Verifies an encoded proof against `statement` under `settings`.
///
/// Returns `false` if `settings` are below the minimum verifier policy, if the proof does
/// not decode, or if the Plonky3 verifier rejects it.  A proof made under other settings
/// or for another context is rejected, because both shape the transcript.
///
/// The verifier needs no key: the AIR, including its periodic columns, is fixed by the
/// protocol and rebuilt locally.
pub(crate) fn verify_seed_chain_with_settings(
    proof: &[u8],
    statement: &SeedChainStatement,
    settings: ProofSettings,
) -> bool {
    if !meets_minimum_verifier_policy(settings) {
        return false;
    }
    let Some(proof) = deserialize_seed_chain_proof(proof) else {
        return false;
    };
    let config = setup_config(settings, Blinding::Public, &statement.context);

    verify(
        &config,
        &SeedChainAir::seed_chain(),
        &proof,
        &public_values_from_statement(statement),
    )
    .is_ok()
}

/// The public values of the AIR that `statement` stands for.
pub(crate) fn public_values_from_statement(
    statement: &SeedChainStatement,
) -> [KoalaBear; PUBLIC_VALUE_COUNT] {
    // The proof exposes the pre-feed-forward SHA-512 round state at row 80, while the
    // public statement exposes the post-feed-forward digest. Reconstruct the former by
    // subtracting the standard initial chaining value word-by-word modulo 2^64.
    let mut state = [0_u64; 8];
    for (i, chunk) in statement
        .commit_of_seed
        .as_chunks::<8>()
        .0
        .iter()
        .enumerate()
    {
        state[i] = u64::from_be_bytes(*chunk).wrapping_sub(INITIAL_STATE[i]);
    }

    let mut values = [KoalaBear::ZERO; PUBLIC_VALUE_COUNT];
    let (commit_values, key_values) = values.split_at_mut(DIGEST_LIMBS);
    commit_values.copy_from_slice(&state_public_values(&state));
    key_values.copy_from_slice(&public_key_values(&statement.public_key));
    values
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statement_from_seed;
    use p3_field::PrimeField32;
    use p3_uni_stark::StarkGenericConfig;

    const SEED: Seed = [7_u8; 32];
    const CONTEXT: Context = [3_u8; 32];

    fn statement() -> SeedChainStatement {
        statement_from_seed(&SEED, CONTEXT)
    }

    #[test]
    fn proof_round_trip_verifies() {
        let proof = prove_seed_chain(&SEED, CONTEXT).unwrap();

        assert!(verify_seed_chain(&proof, &statement()));
    }

    #[test]
    #[ignore = "proving under the default settings needs about 6 GB; run with --ignored"]
    fn default_settings_round_trip() {
        let settings = ProofSettings::default();
        let proof = prove_seed_chain_with_settings(&SEED, CONTEXT, settings).unwrap();

        assert!(verify_seed_chain_with_settings(
            &proof,
            &statement(),
            settings
        ));
    }

    #[test]
    fn config_is_zero_knowledge() {
        let config = setup_config(ProofSettings::default(), Blinding::Fresh, &CONTEXT);

        assert_eq!(config.is_zk(), 1);
    }

    #[test]
    fn proofs_of_the_same_seed_are_randomized() {
        let first = prove_seed_chain(&SEED, CONTEXT).unwrap();
        let second = prove_seed_chain(&SEED, CONTEXT).unwrap();

        assert_ne!(first, second);
        assert!(verify_seed_chain(&first, &statement()));
        assert!(verify_seed_chain(&second, &statement()));
    }

    #[test]
    fn rejects_tampered_and_malformed_proofs() {
        let proof = prove_seed_chain(&SEED, CONTEXT).unwrap();

        let mut tampered = proof.clone();
        tampered[0] ^= 1;
        assert!(!verify_seed_chain(&tampered, &statement()));

        let mut extended = proof.clone();
        extended.push(0);
        assert!(!verify_seed_chain(&extended, &statement()));

        assert!(!verify_seed_chain(&proof[..proof.len() - 1], &statement()));
        assert!(!verify_seed_chain(&[], &statement()));
    }

    #[test]
    fn rejects_proof_made_under_other_settings() {
        let proof = prove_seed_chain(&SEED, CONTEXT).unwrap();
        let mut settings = ProofSettings::active();
        settings.num_queries += 1;
        assert!(!verify_seed_chain_with_settings(
            &proof,
            &statement(),
            settings
        ));

        let mut settings = ProofSettings::active();
        settings.rng_seed += 1;
        assert!(!verify_seed_chain_with_settings(
            &proof,
            &statement(),
            settings
        ));
    }

    #[test]
    fn rejects_wrong_context() {
        let proof = prove_seed_chain(&SEED, CONTEXT).unwrap();

        for byte in [0, 31] {
            let mut wrong = statement();
            wrong.context[byte] ^= 1;
            assert!(!verify_seed_chain(&proof, &wrong));
        }
    }

    #[test]
    fn rejects_wrong_commitment() {
        let proof = prove_seed_chain(&SEED, CONTEXT).unwrap();
        let mut wrong = statement();
        wrong.commit_of_seed[0] ^= 1;

        assert!(!verify_seed_chain(&proof, &wrong));
    }

    #[test]
    fn rejects_wrong_public_key() {
        let proof = prove_seed_chain(&SEED, CONTEXT).unwrap();

        // Any other y, and the other parity of x.
        for (byte, flip) in [(0, 1), (31, 0x80)] {
            let mut wrong = statement();
            wrong.public_key[byte] ^= flip;
            assert!(!verify_seed_chain(&proof, &wrong));
        }
    }

    #[test]
    fn rejects_digest_shifted_by_field_modulus() {
        let proof = prove_seed_chain(&SEED, CONTEXT).unwrap();
        let modulus = u64::from(KoalaBear::ORDER_U32);

        // A word that moves by the field modulus keeps its residue, so only a limb-wise
        // binding of the digest tells the two statements apart.
        for word in 0..8 {
            let mut shifted = statement();
            let bytes = &mut shifted.commit_of_seed[word * 8..(word + 1) * 8];
            let value = u64::from_be_bytes((&*bytes).try_into().unwrap());
            bytes.copy_from_slice(&value.wrapping_add(modulus).to_be_bytes());

            assert!(!verify_seed_chain(&proof, &shifted));
        }
    }

    #[test]
    fn statement_public_values_match_the_trace() {
        assert_eq!(
            public_values_from_statement(&statement()),
            build_seed_chain_trace(&SEED).public_values
        );
    }

    /// Detect complete raw private values appearing as consecutive 16-bit limbs
    /// in the inspected serialized proof openings. Out-of-domain and FRI openings contain
    /// polynomial evaluations, not raw trace rows, so these scanners can pass
    /// even with a non-hiding configuration. This regression detects direct raw
    /// disclosure, not whether cryptographic hiding works.
    #[test]
    fn serialized_proof_openings_omit_raw_private_limbs() {
        use crate::stark::TRACE_COLS;
        use crate::stark::config::{Challenge, Val};
        use p3_field::BasedVectorSpace;
        use sha2::{Digest, Sha512};
        use solana_ed25519::ed_sigs::{SigningKey, VerificationKeyBytes};

        fn limbs(bytes: &[u8; 32]) -> Vec<Val> {
            bytes
                .as_chunks::<8>()
                .0
                .iter()
                .flat_map(|word| {
                    let word = u64::from_be_bytes(*word);
                    (0..4).map(move |limb| Val::from_u32(((word >> (16 * limb)) & 0xffff) as u32))
                })
                .collect()
        }

        fn ood_exposes(proof: &crate::stark::config::SeedChainStarkProof, value: &[Val]) -> bool {
            let next = proof
                .opened_values
                .trace_next
                .as_ref()
                .expect("missing next row");
            [&proof.opened_values.trace_local, next]
                .into_iter()
                .any(|row| {
                    row.windows(value.len()).any(|window| {
                        window.iter().zip(value).all(|(coordinate, expected)| {
                            let basis: &[Val] = coordinate.as_basis_coefficients_slice();
                            basis[0] == *expected
                                && basis[1..].iter().all(|part| *part == Val::ZERO)
                        })
                    })
                })
        }

        fn fri_exposes(proof: &crate::stark::config::SeedChainStarkProof, value: &[Val]) -> bool {
            proof.opening_proof.1.input_openings[1]
                .opened_values
                .iter()
                .flat_map(|query| query.iter())
                .any(|row| row.windows(value.len()).any(|window| window == value))
        }

        let fixtures: [Seed; 3] = [
            [0; 32],
            [0xff; 32],
            core::array::from_fn(|i| (i as u8).wrapping_mul(0x9d).wrapping_add(0x3b)),
        ];
        for (case, seed) in fixtures.into_iter().enumerate() {
            let digest = Sha512::digest(seed);
            let mut expansion = [0_u8; 32];
            expansion.copy_from_slice(&digest[..32]);
            let mut scalar = expansion;
            scalar[0] &= 248;
            scalar[31] &= 63;
            scalar[31] |= 64;
            let private_values = [limbs(&seed), limbs(&expansion), limbs(&scalar)];
            assert!(private_values.iter().all(|value| value.len() == 16));

            let expected_key: crate::PublicKeyBytes =
                VerificationKeyBytes::from(&SigningKey::from(seed)).into();
            let envelope = crate::gen_pokos(&seed, CONTEXT).unwrap();
            let serialized = crate::serialize_proof(&envelope);
            let decoded = crate::deserialize_proof(&serialized).unwrap();
            assert_eq!(
                crate::verify_pokos(&decoded, &expected_key, &CONTEXT),
                Ok(())
            );
            assert!(!decoded.proof.is_empty());
            let mut proof = deserialize_seed_chain_proof(&decoded.proof).unwrap();

            // The OOD rows have the AIR width. Plonky3's ZK opening order is
            // randomization, trace, quotient; hiding PCS adds four columns.
            let trace_width = build_seed_chain_trace(&seed).trace.width;
            assert_eq!(trace_width, TRACE_COLS);
            assert!(trace_width >= 16);
            assert_eq!(proof.opened_values.trace_local.len(), trace_width);
            assert_eq!(
                proof.opened_values.trace_next.as_ref().unwrap().len(),
                trace_width
            );
            assert_eq!(proof.opening_proof.1.input_openings.len(), 3);
            let trace_batch = &proof.opening_proof.1.input_openings[1];
            assert_eq!(
                trace_batch.opened_values.len(),
                ProofSettings::active().num_queries
            );
            for query in &trace_batch.opened_values {
                assert_eq!(query.len(), 1, "main trace matrix missing");
                assert_eq!(
                    query[0].len(),
                    trace_width + 4,
                    "unexpected hiding row width"
                );
            }

            for (name, value) in ["seed", "expansion", "scalar"]
                .into_iter()
                .zip(&private_values)
            {
                assert!(
                    !ood_exposes(&proof, value),
                    "case {case}: {name} in OOD opening"
                );
                assert!(
                    !fri_exposes(&proof, value),
                    "case {case}: {name} in FRI opening"
                );
            }

            if case == fixtures.len() - 1 {
                // Test-only mutations show both scanners detect a full private value.
                let original_ood = proof.opened_values.trace_local.clone();
                for (coordinate, limb) in proof.opened_values.trace_local[trace_width - 16..]
                    .iter_mut()
                    .zip(&private_values[0])
                {
                    *coordinate = Challenge::from(*limb);
                }
                assert!(
                    ood_exposes(&proof, &private_values[0]),
                    "OOD control undetected"
                );
                proof.opened_values.trace_local = original_ood;

                let row = &mut proof.opening_proof.1.input_openings[1].opened_values[0][0];
                row[trace_width - 16..trace_width].copy_from_slice(&private_values[1]);
                assert!(
                    fri_exposes(&proof, &private_values[1]),
                    "FRI control undetected"
                );
            }
        }
    }
}
