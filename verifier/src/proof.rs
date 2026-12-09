//! Decoding of a proof from its wire encoding.
//!
//! The wire types mirror the encoder of the prover (`stark/encoding.rs` in the
//! cryptography repository) field by field.  A field element is its canonical `u32`, a
//! digest is 32 bytes, and every vector has a `u64` little-endian length.
//!
//! TODO: share these types with the prover's encoder once the prover moves into this
//! repository.

use alloc::vec::Vec;

use p3_field::BasedVectorSpace;
use p3_field::integers::QuotientMap;
use p3_fri::{BatchMultiOpening, CommitPhaseMultiStep, FriProof};
use p3_merkle_tree::PrunedMerklePaths;
use p3_symmetric::MerkleCap;
use p3_uni_stark::{Commitments, OpenedValues, Proof};
use wincode::{SchemaRead, SchemaWrite};

use crate::config::{Challenge, DIGEST_BYTES, SeedChainStarkConfig, Val};

/// Largest encoded proof the verifier decodes.
pub const MAX_PROOF_BYTES: usize = 1 << 20;

/// A proof under the configuration of the seed chain.
pub type SeedChainStarkProof = Proof<SeedChainStarkConfig>;

/// A base-field element, as its canonical value.
type WireVal = u32;
/// An extension-field element, as the canonical values of its coefficients.
type WireChallenge = [u32; 4];
/// A Merkle digest.
type WireDigest = [u8; DIGEST_BYTES];
/// A Merkle cap: a power-of-two number of digests.
type WireCap = Vec<WireDigest>;

/// The wire form of a seed-chain proof.
#[derive(SchemaWrite, SchemaRead)]
pub(crate) struct WireProof {
    trace_commitment: WireCap,
    quotient_commitment: WireCap,
    random_commitment: WireCap,
    trace_local: Vec<WireChallenge>,
    trace_next: Vec<WireChallenge>,
    quotient_chunks: Vec<Vec<WireChallenge>>,
    random: Vec<WireChallenge>,
    /// Openings of the random codewords the hiding commitment scheme adds.
    hidden_openings: Vec<Vec<Vec<Vec<WireChallenge>>>>,
    batch_pow_witness: WireVal,
    commit_phase_commits: Vec<WireCap>,
    commit_pow_witnesses: Vec<WireVal>,
    input_openings: Vec<WireInputOpening>,
    commit_phase_openings: Vec<WireCommitPhaseStep>,
    final_poly: Vec<WireChallenge>,
    query_pow_witness: WireVal,
    degree_bits: u8,
    ood_pow_witness: WireVal,
}

/// The rows of one commitment that the queries open, with their Merkle proof.
#[derive(SchemaWrite, SchemaRead)]
pub(crate) struct WireInputOpening {
    opened_values: Vec<Vec<Vec<WireVal>>>,
    salts: Vec<Vec<Vec<WireVal>>>,
    siblings: Vec<WireDigest>,
}

/// What the queries open of one FRI folding round, with their Merkle proof.
#[derive(SchemaWrite, SchemaRead)]
pub(crate) struct WireCommitPhaseStep {
    sibling_values: Vec<Vec<WireChallenge>>,
    salts: Vec<Vec<Vec<WireVal>>>,
    siblings: Vec<WireDigest>,
}

/// Decodes a proof from untrusted bytes.
///
/// Returns `None` if the bytes are too long, are not the encoding of a proof, carry
/// trailing bytes, or hold a value that is not canonical.
pub fn decode_proof(bytes: &[u8]) -> Option<SeedChainStarkProof> {
    if bytes.len() > MAX_PROOF_BYTES {
        return None;
    }
    from_wire(wincode::deserialize_exact(bytes).ok()?)
}

fn from_wire(wire: WireProof) -> Option<SeedChainStarkProof> {
    let fri = FriProof {
        batch_pow_witness: val_from_wire(&wire.batch_pow_witness)?,
        commit_phase_commits: try_map(&wire.commit_phase_commits, cap_from_wire)?,
        commit_pow_witnesses: try_map(&wire.commit_pow_witnesses, val_from_wire)?,
        input_openings: try_map(&wire.input_openings, |opening| {
            Some(BatchMultiOpening {
                opened_values: try_map3(&opening.opened_values, val_from_wire)?,
                opening_proof: (
                    try_map3(&opening.salts, val_from_wire)?,
                    PrunedMerklePaths {
                        sibling_hashes: opening.siblings.clone(),
                    },
                ),
            })
        })?,
        commit_phase_openings: try_map(&wire.commit_phase_openings, |step| {
            Some(CommitPhaseMultiStep {
                sibling_values: try_map2(&step.sibling_values, challenge_from_wire)?,
                opening_proof: (
                    try_map3(&step.salts, val_from_wire)?,
                    PrunedMerklePaths {
                        sibling_hashes: step.siblings.clone(),
                    },
                ),
            })
        })?,
        final_poly: try_map(&wire.final_poly, challenge_from_wire)?,
        query_pow_witness: val_from_wire(&wire.query_pow_witness)?,
    };

    Some(SeedChainStarkProof {
        commitments: Commitments {
            trace: cap_from_wire(&wire.trace_commitment)?,
            quotient_chunks: cap_from_wire(&wire.quotient_commitment)?,
            random: Some(cap_from_wire(&wire.random_commitment)?),
        },
        opened_values: OpenedValues {
            trace_local: try_map(&wire.trace_local, challenge_from_wire)?,
            trace_next: Some(try_map(&wire.trace_next, challenge_from_wire)?),
            preprocessed: None,
            quotient_chunks: try_map2(&wire.quotient_chunks, challenge_from_wire)?,
            random: Some(try_map(&wire.random, challenge_from_wire)?),
        },
        opening_proof: (
            try_map(&wire.hidden_openings, |round| {
                try_map3(round, challenge_from_wire)
            })?,
            fri,
        ),
        degree_bits: usize::from(wire.degree_bits),
        ood_pow_witness: val_from_wire(&wire.ood_pow_witness)?,
    })
}

/// A field element from its canonical value.  Any other value of the `u32` is rejected,
/// so a proof has one encoding.
fn val_from_wire(value: &WireVal) -> Option<Val> {
    Val::from_canonical_checked(*value)
}

fn challenge_from_wire(value: &WireChallenge) -> Option<Challenge> {
    let coefficients = [
        val_from_wire(&value[0])?,
        val_from_wire(&value[1])?,
        val_from_wire(&value[2])?,
        val_from_wire(&value[3])?,
    ];
    Challenge::from_basis_coefficients_slice(&coefficients)
}

fn cap_from_wire(cap: &WireCap) -> Option<MerkleCap<Val, WireDigest>> {
    // Plonky3 panics on a cap that is not a full tree layer.
    cap.len()
        .is_power_of_two()
        .then(|| MerkleCap::new(cap.clone()))
}

fn try_map<A, B>(items: &[A], f: impl Fn(&A) -> Option<B>) -> Option<Vec<B>> {
    items.iter().map(f).collect()
}

fn try_map2<A, B>(items: &[Vec<A>], f: impl Fn(&A) -> Option<B> + Copy) -> Option<Vec<Vec<B>>> {
    try_map(items, |inner| try_map(inner, f))
}

fn try_map3<A, B>(
    items: &[Vec<Vec<A>>],
    f: impl Fn(&A) -> Option<B> + Copy,
) -> Option<Vec<Vec<Vec<B>>>> {
    try_map(items, |inner| try_map2(inner, f))
}
