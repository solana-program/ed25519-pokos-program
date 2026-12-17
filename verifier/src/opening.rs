//! The part of the verification that checks the polynomial commitments.
//!
//! It replays the Fiat-Shamir transcript up to the out-of-domain point `zeta` and verifies
//! the opening argument (FRI) of every committed polynomial at `zeta` and at its next point.
//! It mirrors `p3_uni_stark::verify`, minus the evaluation of the AIR: the opening claims
//! do not depend on the periodic columns, so the two halves can run apart.
//!
//! The AIR half is [`crate::air`], which takes the `alpha` and `zeta` returned here.

use alloc::vec;
use alloc::vec::Vec;

use p3_commit::{
    CommitmentOpening, MatrixOpening, Pcs, PointOpening, PolynomialSpace, UnivariateStarkPcs,
};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing};
use p3_uni_stark::{
    Com, Domain, InvalidProofShapeError, StarkGenericConfig, StarkShape, StarkVerifierTranscript,
    VerificationError, validate_degree_bits,
};

use crate::config::{Challenge, Challenger, Pcs as ConfigPcs, SeedChainStarkConfig, Val};
use crate::proof::SeedChainStarkProof;

/// The base-2 logarithm of the number of rows of the trace.
pub const LOG_TRACE_ROWS: usize = solana_ed25519_pokos_air::TRACE_ROWS.trailing_zeros() as usize;
const _: () = assert!(solana_ed25519_pokos_air::TRACE_ROWS == 1 << LOG_TRACE_ROWS);

/// The values a quotient chunk and the randomization polynomial are each opened to: the
/// coefficients of one extension element.
const EXT_DEGREE: usize = <Challenge as BasedVectorSpace<Val>>::DIMENSION;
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

/// The domains the proof's polynomials live on, derived from its claimed height.
pub struct Geometry {
    /// The trace domain, extended for zero knowledge.
    pub trace_domain: Domain<SeedChainStarkConfig>,
    /// The trace domain before the extension: the one the AIR is evaluated over.
    pub init_trace_domain: Domain<SeedChainStarkConfig>,
    /// The domain of each quotient chunk, extended for zero knowledge.
    pub chunk_domains: Vec<Domain<SeedChainStarkConfig>>,
    /// The domain of each quotient chunk before the extension, which the quotient is
    /// recomposed over.
    pub quotient_domains: Vec<Domain<SeedChainStarkConfig>>,
}

/// The commitments of the proof with the points they are opened at and the claimed values.
pub type Claims =
    Vec<CommitmentOpening<Challenge, Com<SeedChainStarkConfig>, Domain<SeedChainStarkConfig>>>;

/// Checks the shape of `proof`, and derives its domains.
pub fn geometry(
    config: &SeedChainStarkConfig,
    proof: &SeedChainStarkProof,
    public_values: &[Val],
) -> Result<Geometry, Error> {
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
        || public_values.len() != solana_ed25519_pokos_air::PUBLIC_VALUE_COUNT
    {
        return Err(InvalidProofShapeError::OpenedValuesDimensionMismatch.into());
    }
    let trace_domain = natural_domain(pcs, degree);
    let init_trace_domain = natural_domain(pcs, degree >> config.is_zk());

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
    let quotient_domains = quotient_domain.split_domains(NUM_QUOTIENT_CHUNKS);
    let chunk_domains = quotient_domains
        .iter()
        .map(|domain| natural_domain(pcs, domain.size() << config.is_zk()))
        .collect();

    let opened = &proof.opened_values;
    let (Some(_), Some(random_values), Some(trace_next)) = (
        proof.commitments.random.as_ref(),
        opened.random.as_ref(),
        opened.trace_next.as_ref(),
    ) else {
        return Err(VerificationError::RandomizationError);
    };
    if opened.preprocessed.is_some()
        || opened.trace_local.len() != solana_ed25519_pokos_air::TRACE_COLS
        || trace_next.len() != solana_ed25519_pokos_air::TRACE_COLS
        || opened.quotient_chunks.len() != NUM_QUOTIENT_CHUNKS
        || opened
            .quotient_chunks
            .iter()
            .any(|chunk| chunk.len() != EXT_DEGREE)
        || random_values.len() != EXT_DEGREE
    {
        return Err(InvalidProofShapeError::OpenedValuesDimensionMismatch.into());
    }
    if config.ood_proof_of_work_bits() == 0 && proof.ood_pow_witness != Val::ZERO {
        return Err(InvalidProofShapeError::NonCanonicalOodPowWitness.into());
    }
    Ok(Geometry {
        trace_domain,
        init_trace_domain,
        chunk_domains,
        quotient_domains,
    })
}

/// The description of the transcript of the STARK.
pub fn stark_shape(config: &SeedChainStarkConfig, proof: &SeedChainStarkProof) -> StarkShape {
    StarkShape {
        log_ext_degree: proof.degree_bits,
        log_degree: LOG_TRACE_ROWS,
        main_width: solana_ed25519_pokos_air::TRACE_COLS,
        preprocessed_width: 0,
        num_public_values: solana_ed25519_pokos_air::PUBLIC_VALUE_COUNT,
        num_periodic_columns: solana_ed25519_pokos_air::PERIODIC_COLS,
        num_quotient_chunks: NUM_QUOTIENT_CHUNKS,
        opens_main_next_row: true,
        opens_preprocessed_next_row: false,
        has_randomization: true,
        ood_pow_bits: config.ood_proof_of_work_bits(),
    }
}

/// The claims of the proof at the out-of-domain point `zeta`.
///
/// The proof must have passed [`geometry`].
pub fn claims(
    proof: &SeedChainStarkProof,
    geometry: &Geometry,
    zeta: Challenge,
) -> Result<Claims, Error> {
    // The opening at zeta divides by the vanishing polynomial of the trace domain.
    if geometry
        .init_trace_domain
        .vanishing_poly_at_point(zeta)
        .is_zero()
    {
        return Err(VerificationError::OodPointInDomain);
    }
    let zeta_next = geometry
        .init_trace_domain
        .next_point(zeta)
        .ok_or(VerificationError::NextPointUnavailable)?;
    let opened = &proof.opened_values;
    let (Some(random_commit), Some(random_values), Some(trace_next)) = (
        proof.commitments.random.as_ref(),
        opened.random.as_ref(),
        opened.trace_next.as_ref(),
    ) else {
        return Err(VerificationError::RandomizationError);
    };
    let trace_domain = geometry.trace_domain;
    Ok(vec![
        CommitmentOpening {
            commitment: random_commit.clone(),
            matrices: vec![MatrixOpening {
                domain: trace_domain,
                points: vec![PointOpening {
                    point: zeta,
                    values: random_values.clone(),
                }],
            }],
        },
        CommitmentOpening {
            commitment: proof.commitments.trace.clone(),
            matrices: vec![MatrixOpening {
                domain: trace_domain,
                points: vec![
                    PointOpening {
                        point: zeta,
                        values: opened.trace_local.clone(),
                    },
                    PointOpening {
                        point: zeta_next,
                        values: trace_next.clone(),
                    },
                ],
            }],
        },
        CommitmentOpening {
            commitment: proof.commitments.quotient_chunks.clone(),
            matrices: geometry
                .chunk_domains
                .iter()
                .zip(&opened.quotient_chunks)
                .map(|(domain, values)| MatrixOpening {
                    domain: *domain,
                    points: vec![PointOpening {
                        point: zeta,
                        values: values.clone(),
                    }],
                })
                .collect(),
        },
    ])
}

/// Checks the shape of `proof`, replays the transcript and verifies the opening argument.
///
/// The Merkle verifications run as `config` says; see [`crate::gate`].
pub fn verify_openings(
    config: &SeedChainStarkConfig,
    proof: &SeedChainStarkProof,
    public_values: &[Val],
) -> Result<Challenges, Error> {
    let pcs = config.pcs();
    let geometry = geometry(config, proof, public_values)?;

    let mut challenger = config.initialise_challenger();
    let mut transcript = StarkVerifierTranscript::<_, Val, Challenge>::new(
        &mut challenger,
        stark_shape(config, proof),
    );
    let alpha =
        transcript.constraint_phase(proof.commitments.trace.clone(), None, public_values)?;
    let zeta = transcript.ood_phase(
        proof.commitments.quotient_chunks.clone(),
        proof.commitments.random.clone(),
        proof.ood_pow_witness,
    )?;
    let claims = claims(proof, &geometry, zeta)?;

    let checked: Result<(), Error> = transcript.delegate(|challenger| {
        <ConfigPcs as UnivariateStarkPcs<Challenge, Challenger>>::verify_with_preprocessing(
            pcs,
            claims,
            &proof.opening_proof,
            challenger,
            None,
        )
        .map_err(VerificationError::InvalidOpeningArgument)
    });
    transcript.finish();
    checked?;
    Ok(Challenges { alpha, zeta })
}

/// Decodes `proof` and verifies its openings against the statement, running the Merkle
/// verification `merkle` names, or none of them if it is `None`.
///
/// Returns `None` if the proof does not decode or does not verify.
pub fn verify_encoded(
    commit_of_seed: &[u8; 64],
    public_key: &[u8; 32],
    context: &[u8; 32],
    proof: &[u8],
    merkle: Option<usize>,
) -> Option<Challenges> {
    let proof = crate::proof::decode_proof(proof)?;
    let gate = merkle.map_or_else(crate::gate::Gate::none, crate::gate::Gate::only);
    let config = crate::config::setup_gated_config(context, gate);
    let public_values =
        solana_ed25519_pokos_air::public_values_from_statement(commit_of_seed, public_key);
    verify_openings(&config, &proof, &public_values).ok()
}
