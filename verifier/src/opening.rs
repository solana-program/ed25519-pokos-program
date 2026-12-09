//! The part of the verification that checks the polynomial commitments.
//!
//! It replays the Fiat-Shamir transcript up to the out-of-domain point `zeta` and verifies
//! the opening argument (FRI) of every committed polynomial at `zeta` and at its next point.
//! It mirrors `p3_uni_stark::verify`, minus the evaluation of the AIR: the opening claims
//! do not depend on the periodic columns, so the two halves can run apart.
//!
//! The AIR half is [`crate::constraints`], which takes the `alpha` and `zeta` returned here.

use alloc::vec;
use alloc::vec::Vec;

use p3_commit::{Pcs, PolynomialSpace, UnivariateStarkPcs};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_uni_stark::{
    Domain, InvalidProofShapeError, StarkGenericConfig, StarkOpeningLayout, StarkShape,
    StarkVerifierTranscript, VerificationError, validate_degree_bits,
};

use crate::config::{Challenge, Challenger, Pcs as ConfigPcs, SeedChainStarkConfig, Val};
use crate::proof::SeedChainStarkProof;

/// The base-2 logarithm of the number of rows of the trace.
pub const LOG_TRACE_ROWS: usize = 10;
/// The number of chunks the quotient polynomial is split into.
pub const NUM_QUOTIENT_CHUNKS: usize = 8;

type Error = VerificationError<<ConfigPcs as Pcs<Challenge, Challenger>>::Error>;

fn natural_domain(pcs: &ConfigPcs, size: usize) -> Domain<SeedChainStarkConfig> {
    <ConfigPcs as Pcs<Challenge, Challenger>>::natural_domain_for_degree(pcs, size)
}

/// The challenges the opening phase derives, which the AIR phase needs.
#[derive(Clone, Copy, Debug)]
pub struct Challenges {
    /// Folds the constraints.
    pub alpha: Challenge,
    /// The out-of-domain point.
    pub zeta: Challenge,
}

/// Checks the shape of `proof`, replays the transcript and verifies the opening argument.
pub fn verify_openings(
    config: &SeedChainStarkConfig,
    proof: &SeedChainStarkProof,
    public_values: &[Val],
) -> Result<Challenges, Error> {
    let pcs = config.pcs();
    let degree_bits = proof.degree_bits;
    let (base_degree_bits, degree) = validate_degree_bits(
        None,
        degree_bits,
        config.is_zk(),
        <ConfigPcs as UnivariateStarkPcs<Challenge, Challenger>>::log_min_trace_height(pcs),
        <ConfigPcs as UnivariateStarkPcs<Challenge, Challenger>>::log_max_trace_height(pcs),
    )?;
    if base_degree_bits != LOG_TRACE_ROWS
        || public_values.len() != ed25519_pokos_air::PUBLIC_VALUE_COUNT
    {
        return Err(InvalidProofShapeError::OpenedValuesDimensionMismatch.into());
    }
    let trace_domain: Domain<SeedChainStarkConfig> = natural_domain(pcs, degree);
    let init_trace_domain = natural_domain(pcs, degree >> config.is_zk());

    let base_degree = 1usize << base_degree_bits;
    let log_chunks = NUM_QUOTIENT_CHUNKS.trailing_zeros() as usize - config.is_zk();
    let quotient_domain = trace_domain
        .try_create_disjoint_domain(1 << (degree_bits + log_chunks))
        .ok_or(InvalidProofShapeError::QuotientDomainTooLarge {
            air: None,
            maximum: <ConfigPcs as UnivariateStarkPcs<Challenge, Challenger>>::log_max_trace_height(
                pcs,
            ),
            got: degree_bits + log_chunks,
        })?;
    let _ = base_degree;
    let chunk_domains: Vec<_> = quotient_domain
        .split_domains(NUM_QUOTIENT_CHUNKS)
        .iter()
        .map(|domain| natural_domain(pcs, domain.size() << config.is_zk()))
        .collect();

    let opened = &proof.opened_values;
    let (Some(random_commit), Some(random_values), Some(trace_next)) = (
        proof.commitments.random.as_ref(),
        opened.random.as_ref(),
        opened.trace_next.as_ref(),
    ) else {
        return Err(VerificationError::RandomizationError);
    };
    if opened.preprocessed.is_some()
        || opened.trace_local.len() != ed25519_pokos_air::TRACE_COLS
        || trace_next.len() != ed25519_pokos_air::TRACE_COLS
        || opened.quotient_chunks.len() != NUM_QUOTIENT_CHUNKS
        || opened.quotient_chunks.iter().any(|chunk| chunk.len() != 4)
        || random_values.len() != 4
    {
        return Err(InvalidProofShapeError::OpenedValuesDimensionMismatch.into());
    }
    if config.ood_proof_of_work_bits() == 0 && proof.ood_pow_witness != Val::ZERO {
        return Err(InvalidProofShapeError::NonCanonicalOodPowWitness.into());
    }

    let mut challenger = config.initialise_challenger();
    let mut transcript = StarkVerifierTranscript::<_, Val, Challenge>::new(
        &mut challenger,
        StarkShape {
            log_ext_degree: degree_bits,
            log_degree: base_degree_bits,
            main_width: ed25519_pokos_air::TRACE_COLS,
            preprocessed_width: 0,
            num_public_values: ed25519_pokos_air::PUBLIC_VALUE_COUNT,
            num_periodic_columns: ed25519_pokos_air::PERIODIC_COLS,
            num_quotient_chunks: NUM_QUOTIENT_CHUNKS,
            opens_main_next_row: true,
            opens_preprocessed_next_row: false,
            has_randomization: true,
            ood_pow_bits: config.ood_proof_of_work_bits(),
        },
    );
    let alpha =
        transcript.constraint_phase(proof.commitments.trace.clone(), None, public_values)?;
    let zeta = transcript.ood_phase(
        proof.commitments.quotient_chunks.clone(),
        proof.commitments.random.clone(),
        proof.ood_pow_witness,
    )?;

    // The opening at zeta divides by the vanishing polynomial of the trace domain.
    if init_trace_domain.vanishing_poly_at_point(zeta).is_zero() {
        return Err(VerificationError::OodPointInDomain);
    }
    let zeta_next = init_trace_domain
        .next_point(zeta)
        .ok_or(VerificationError::NextPointUnavailable)?;

    let claims = vec![
        (
            random_commit.clone(),
            vec![(trace_domain, vec![(zeta, random_values.clone())])],
        ),
        (
            proof.commitments.trace.clone(),
            vec![(
                trace_domain,
                vec![
                    (zeta, opened.trace_local.clone()),
                    (zeta_next, trace_next.clone()),
                ],
            )],
        ),
        (
            proof.commitments.quotient_chunks.clone(),
            chunk_domains
                .iter()
                .zip(&opened.quotient_chunks)
                .map(|(domain, values)| (*domain, vec![(zeta, values.clone())]))
                .collect(),
        ),
    ];
    let preprocessed_index: Option<usize> = None;
    let _ = StarkOpeningLayout::new(true);

    let checked: Result<(), Error> = transcript.delegate(|challenger| {
        <ConfigPcs as UnivariateStarkPcs<Challenge, Challenger>>::verify_with_preprocessing(
            pcs,
            claims.into_iter().map(Into::into).collect(),
            &proof.opening_proof,
            challenger,
            preprocessed_index,
        )
        .map_err(VerificationError::InvalidOpeningArgument)
    });
    transcript.finish();
    checked?;
    Ok(Challenges { alpha, zeta })
}

/// Decodes `proof` and verifies its openings against the statement.
///
/// Returns `None` if the proof does not decode or does not verify.
pub fn verify_encoded(
    commit_of_seed: &[u8; 64],
    public_key: &[u8; 32],
    context: &[u8; 32],
    proof: &[u8],
) -> Option<Challenges> {
    let proof = crate::proof::decode_proof(proof)?;
    let config = crate::config::setup_config(context);
    let public_values = ed25519_pokos_air::public_values_from_statement(commit_of_seed, public_key);
    verify_openings(&config, &proof, &public_values).ok()
}
