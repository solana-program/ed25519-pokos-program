//! The wire format of a proof, shared by the prover and the verifier.
//!
//! A proof is the `wincode` encoding of [`WireProof`].  The types mirror the Plonky3 proof
//! field by field, so the format is spelled out here and does not follow Plonky3's internal
//! representation.  A field element is its canonical `u32`, a digest is 32 bytes, and every
//! vector has a `u64` little-endian length.
//!
//! The encoding of a struct is the encoding of its fields one after the other, so a proof is
//! the head, the tail and then the openings.  What the transcript and the AIR need is the
//! head and the tail, a few kilobytes, and the openings are most of a proof.  With the
//! openings last, a client uploads the head and the tail first and the steps of the on-chain
//! verifier that need nothing else can run while the openings are still being uploaded.

use alloc::vec::Vec;

use wincode::{SchemaRead, SchemaWrite};

use crate::settings::DIGEST_BYTES;

/// Largest encoded proof the verifier decodes, about fifteen times a default proof.
///
/// Decoding allocates what the bytes ask for, so the limit keeps untrusted input from
/// asking for much.
pub const MAX_PROOF_BYTES: usize = 1 << 20;

/// A base-field element, as its canonical value.
pub type WireVal = u32;
/// An extension-field element, as the canonical values of its coefficients.
pub type WireChallenge = [u32; 4];
/// A Merkle digest.
pub type WireDigest = [u8; DIGEST_BYTES];
/// A Merkle cap: a power-of-two number of digests.
pub type WireCap = Vec<WireDigest>;

/// The wire form of a proof.
#[derive(SchemaWrite, SchemaRead)]
pub struct WireProof {
    pub head: WireHead,
    pub tail: WireTail,
    pub input_openings: Vec<WireInputOpening>,
    pub commit_phase_openings: Vec<WireCommitPhaseStep>,
}

/// The commitments and the claimed values, up to the commitments of the folding rounds.
#[derive(SchemaWrite, SchemaRead)]
pub struct WireHead {
    pub trace_commitment: WireCap,
    pub quotient_commitment: WireCap,
    pub random_commitment: WireCap,
    pub trace_local: Vec<WireChallenge>,
    pub trace_next: Vec<WireChallenge>,
    pub quotient_chunks: Vec<Vec<WireChallenge>>,
    pub random: Vec<WireChallenge>,
    /// Openings of the random codewords the hiding commitment scheme adds.
    pub hidden_openings: Vec<Vec<Vec<Vec<WireChallenge>>>>,
    pub batch_pow_witness: WireVal,
    pub commit_phase_commits: Vec<WireCap>,
    pub commit_pow_witnesses: Vec<WireVal>,
}

/// What follows the openings in a Plonky3 proof, and precedes them here.
#[derive(SchemaWrite, SchemaRead)]
pub struct WireTail {
    pub final_poly: Vec<WireChallenge>,
    pub query_pow_witness: WireVal,
    pub degree_bits: u8,
    pub ood_pow_witness: WireVal,
}

/// The rows of one commitment that the queries open, with their Merkle proof.
#[derive(SchemaWrite, SchemaRead)]
pub struct WireInputOpening {
    pub opened_values: Vec<Vec<Vec<WireVal>>>,
    pub salts: Vec<Vec<Vec<WireVal>>>,
    pub siblings: Vec<WireDigest>,
}

/// The beginning of [`WireInputOpening`]: the rows alone.
#[derive(SchemaRead)]
pub struct WireInputRows {
    pub opened_values: Vec<Vec<Vec<WireVal>>>,
}

/// What the queries open of one FRI folding round, with their Merkle proof.
#[derive(SchemaWrite, SchemaRead)]
pub struct WireCommitPhaseStep {
    pub sibling_values: Vec<Vec<WireChallenge>>,
    pub salts: Vec<Vec<Vec<WireVal>>>,
    pub siblings: Vec<WireDigest>,
}

/// The beginning of [`WireCommitPhaseStep`]: the sibling values alone.
#[derive(SchemaRead)]
pub struct WireStepSiblings {
    pub sibling_values: Vec<Vec<WireChallenge>>,
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn proof() -> WireProof {
        WireProof {
            head: WireHead {
                trace_commitment: vec![[1; DIGEST_BYTES]],
                quotient_commitment: vec![[2; DIGEST_BYTES]],
                random_commitment: vec![[3; DIGEST_BYTES]],
                trace_local: vec![[4; 4]],
                trace_next: vec![[5; 4]],
                quotient_chunks: vec![vec![[6; 4]]],
                random: vec![[7; 4]],
                hidden_openings: vec![vec![vec![vec![[8; 4]]]]],
                batch_pow_witness: 9,
                commit_phase_commits: vec![vec![[10; DIGEST_BYTES]]],
                commit_pow_witnesses: vec![11],
            },
            tail: WireTail {
                final_poly: vec![[12; 4]],
                query_pow_witness: 13,
                degree_bits: 14,
                ood_pow_witness: 15,
            },
            input_openings: vec![WireInputOpening {
                opened_values: vec![vec![vec![16, 17]]],
                salts: vec![vec![vec![18]]],
                siblings: vec![[19; DIGEST_BYTES]],
            }],
            commit_phase_openings: vec![WireCommitPhaseStep {
                sibling_values: vec![vec![[20; 4]]],
                salts: vec![vec![vec![21]]],
                siblings: vec![[22; DIGEST_BYTES]],
            }],
        }
    }

    /// The verifier reads the head and the tail before the openings are there, and reads an
    /// opening by itself.
    #[test]
    fn a_proof_is_its_parts_one_after_the_other() {
        let proof = proof();
        let mut parts = wincode::serialize(&proof.head).unwrap();
        parts.extend(wincode::serialize(&proof.tail).unwrap());
        parts.extend(wincode::serialize(&proof.input_openings).unwrap());
        parts.extend(wincode::serialize(&proof.commit_phase_openings).unwrap());

        assert_eq!(wincode::serialize(&proof).unwrap(), parts);
    }

    #[test]
    fn the_beginning_of_an_opening_decodes_by_itself() {
        let proof = proof();
        let input = wincode::serialize(&proof.input_openings[0]).unwrap();
        let rows: WireInputRows = wincode::deserialize(&input).unwrap();
        assert_eq!(rows.opened_values, proof.input_openings[0].opened_values);

        let step = wincode::serialize(&proof.commit_phase_openings[0]).unwrap();
        let siblings: WireStepSiblings = wincode::deserialize(&step).unwrap();
        assert_eq!(
            siblings.sibling_values,
            proof.commit_phase_openings[0].sibling_values
        );
    }
}
