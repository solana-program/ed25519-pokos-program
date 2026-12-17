//! The byte encoding of a seed-chain STARK proof.
//!
//! A proof is encoded with `wincode`, through the wire types of the air crate, which the
//! verifier decodes too.  They mirror the Plonky3 proof field by field, so a change to the
//! shape of a Plonky3 proof fails to compile here.

use p3_field::integers::QuotientMap;
use p3_field::{BasedVectorSpace, PrimeField32};
use p3_fri::{BatchMultiOpening, CommitPhaseMultiStep, FriProof};
use p3_merkle_tree::PrunedMerklePaths;
use p3_symmetric::MerkleCap;
use p3_uni_stark::{Commitments, OpenedValues};
use solana_ed25519_pokos_air::wire::{
    MAX_PROOF_BYTES, WireCap, WireChallenge, WireCommitPhaseStep, WireDigest, WireHead,
    WireInputOpening, WireProof, WireTail, WireVal,
};

use super::config::{Challenge, SeedChainStarkProof, Val};

/// Why a proof could not be encoded.
#[derive(Debug)]
pub(crate) enum EncodeError {
    /// The proof lacks a part that every proof of this crate's configuration has.
    UnexpectedShape,
    /// The proof is larger than the verifier would decode.
    TooLarge,
    /// The encoder failed.
    Wincode(wincode::WriteError),
}

impl core::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnexpectedShape => f.write_str("the proof does not have the expected shape"),
            Self::TooLarge => write!(f, "the proof is larger than {MAX_PROOF_BYTES} bytes"),
            Self::Wincode(error) => write!(f, "{error}"),
        }
    }
}

/// Encodes a proof.  Fails if the proof is larger than the verifier would decode.
pub(crate) fn serialize_seed_chain_proof(
    proof: &SeedChainStarkProof,
) -> Result<Vec<u8>, EncodeError> {
    let wire = to_wire(proof).ok_or(EncodeError::UnexpectedShape)?;
    let bytes = wincode::serialize(&wire).map_err(EncodeError::Wincode)?;
    if bytes.len() > MAX_PROOF_BYTES {
        return Err(EncodeError::TooLarge);
    }
    Ok(bytes)
}

/// Decodes a proof from untrusted bytes.
///
/// Returns `None` if the bytes are too long, are not the encoding of a proof, carry
/// trailing bytes, or hold a value that is not canonical.
pub(crate) fn deserialize_seed_chain_proof(bytes: &[u8]) -> Option<SeedChainStarkProof> {
    if bytes.len() > MAX_PROOF_BYTES {
        return None;
    }
    from_wire(wincode::deserialize_exact(bytes).ok()?)
}

// ─── Proof to wire ───────────────────────────────────────────────────────────

fn to_wire(proof: &SeedChainStarkProof) -> Option<WireProof> {
    let SeedChainStarkProof {
        commitments,
        opened_values,
        opening_proof: (hidden_openings, fri),
        degree_bits,
        ood_pow_witness,
    } = proof;
    // This crate's AIR has no preprocessed columns: its public columns are periodic.
    if opened_values.preprocessed.is_some() {
        return None;
    }

    Some(WireProof {
        head: WireHead {
            trace_commitment: cap_to_wire(&commitments.trace),
            quotient_commitment: cap_to_wire(&commitments.quotient_chunks),
            random_commitment: cap_to_wire(commitments.random.as_ref()?),
            trace_local: map(&opened_values.trace_local, challenge_to_wire),
            trace_next: map(opened_values.trace_next.as_ref()?, challenge_to_wire),
            quotient_chunks: map2(&opened_values.quotient_chunks, challenge_to_wire),
            random: map(opened_values.random.as_ref()?, challenge_to_wire),
            hidden_openings: map(hidden_openings, |round| map3(round, challenge_to_wire)),
            batch_pow_witness: val_to_wire(&fri.batch_pow_witness),
            commit_phase_commits: map(&fri.commit_phase_commits, cap_to_wire),
            commit_pow_witnesses: map(&fri.commit_pow_witnesses, val_to_wire),
        },
        tail: WireTail {
            final_poly: map(&fri.final_poly, challenge_to_wire),
            query_pow_witness: val_to_wire(&fri.query_pow_witness),
            degree_bits: u8::try_from(*degree_bits).ok()?,
            ood_pow_witness: val_to_wire(ood_pow_witness),
        },
        input_openings: map(&fri.input_openings, |opening| {
            let (salts, paths) = &opening.opening_proof;
            WireInputOpening {
                opened_values: map3(&opening.opened_values, val_to_wire),
                salts: map3(salts, val_to_wire),
                siblings: paths.sibling_hashes.clone(),
            }
        }),
        commit_phase_openings: map(&fri.commit_phase_openings, |step| {
            let (salts, paths) = &step.opening_proof;
            WireCommitPhaseStep {
                sibling_values: map2(&step.sibling_values, challenge_to_wire),
                salts: map3(salts, val_to_wire),
                siblings: paths.sibling_hashes.clone(),
            }
        }),
    })
}

fn val_to_wire(value: &Val) -> WireVal {
    value.as_canonical_u32()
}

fn challenge_to_wire(value: &Challenge) -> WireChallenge {
    let coefficients: &[Val] = value.as_basis_coefficients_slice();
    core::array::from_fn(|i| val_to_wire(&coefficients[i]))
}

fn cap_to_wire(cap: &MerkleCap<Val, WireDigest>) -> WireCap {
    cap.roots().to_vec()
}

fn map<A, B>(items: &[A], f: impl Fn(&A) -> B) -> Vec<B> {
    items.iter().map(f).collect()
}

fn map2<A, B>(items: &[Vec<A>], f: impl Fn(&A) -> B + Copy) -> Vec<Vec<B>> {
    map(items, |inner| map(inner, f))
}

fn map3<A, B>(items: &[Vec<Vec<A>>], f: impl Fn(&A) -> B + Copy) -> Vec<Vec<Vec<B>>> {
    map(items, |inner| map2(inner, f))
}

// ─── Wire to proof ───────────────────────────────────────────────────────────

fn from_wire(wire: WireProof) -> Option<SeedChainStarkProof> {
    let WireProof {
        head,
        tail,
        input_openings,
        commit_phase_openings,
    } = wire;
    let fri = FriProof {
        batch_pow_witness: val_from_wire(&head.batch_pow_witness)?,
        commit_phase_commits: try_map(&head.commit_phase_commits, cap_from_wire)?,
        commit_pow_witnesses: try_map(&head.commit_pow_witnesses, val_from_wire)?,
        input_openings: try_map(&input_openings, |opening| {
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
        commit_phase_openings: try_map(&commit_phase_openings, |step| {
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
        final_poly: try_map(&tail.final_poly, challenge_from_wire)?,
        query_pow_witness: val_from_wire(&tail.query_pow_witness)?,
    };

    Some(SeedChainStarkProof {
        commitments: Commitments {
            trace: cap_from_wire(&head.trace_commitment)?,
            quotient_chunks: cap_from_wire(&head.quotient_commitment)?,
            random: Some(cap_from_wire(&head.random_commitment)?),
        },
        opened_values: OpenedValues {
            trace_local: try_map(&head.trace_local, challenge_from_wire)?,
            trace_next: Some(try_map(&head.trace_next, challenge_from_wire)?),
            preprocessed: None,
            quotient_chunks: try_map2(&head.quotient_chunks, challenge_from_wire)?,
            random: Some(try_map(&head.random, challenge_from_wire)?),
        },
        opening_proof: (
            try_map(&head.hidden_openings, |round| {
                try_map3(round, challenge_from_wire)
            })?,
            fri,
        ),
        degree_bits: usize::from(tail.degree_bits),
        ood_pow_witness: val_from_wire(&tail.ood_pow_witness)?,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stark::config::DIGEST_BYTES;
    use crate::stark::proof::prove_seed_chain;
    use p3_field::PrimeField32;

    fn proof_bytes() -> Vec<u8> {
        prove_seed_chain(&[7; 32], [3; 32]).unwrap()
    }

    fn reencode(bytes: &[u8], tamper: impl FnOnce(&mut WireProof)) -> Vec<u8> {
        let mut wire: WireProof = wincode::deserialize_exact(bytes).unwrap();
        tamper(&mut wire);
        wincode::serialize(&wire).unwrap()
    }

    #[test]
    fn encoding_round_trips() {
        let bytes = proof_bytes();
        let proof = deserialize_seed_chain_proof(&bytes).unwrap();

        assert_eq!(serialize_seed_chain_proof(&proof).unwrap(), bytes);
    }

    #[test]
    fn rejects_non_canonical_field_elements() {
        let bytes = proof_bytes();
        let modulus = Val::ORDER_U32;

        // The value zero, written as the modulus: the same element, another encoding.
        let tampered = [
            reencode(&bytes, |wire| wire.tail.ood_pow_witness = modulus),
            reencode(&bytes, |wire| wire.head.trace_local[0][3] = u32::MAX),
            reencode(&bytes, |wire| {
                wire.input_openings[0].opened_values[0][0][0] = modulus
            }),
            reencode(&bytes, |wire| wire.tail.final_poly[0][0] = modulus),
        ];
        for bytes in tampered {
            assert!(deserialize_seed_chain_proof(&bytes).is_none());
        }
    }

    #[test]
    fn rejects_a_cap_that_is_not_a_tree_layer() {
        let bytes = proof_bytes();

        for len in [0, 3] {
            let tampered = reencode(&bytes, |wire| {
                wire.head.trace_commitment = vec![[0; DIGEST_BYTES]; len]
            });
            assert!(deserialize_seed_chain_proof(&tampered).is_none());
        }
    }

    #[test]
    fn rejects_trailing_and_missing_bytes() {
        let bytes = proof_bytes();
        let mut extended = bytes.clone();
        extended.push(0);

        assert!(deserialize_seed_chain_proof(&extended).is_none());
        assert!(deserialize_seed_chain_proof(&bytes[..bytes.len() - 1]).is_none());
        assert!(deserialize_seed_chain_proof(&[]).is_none());
        assert!(deserialize_seed_chain_proof(&vec![0; MAX_PROOF_BYTES + 1]).is_none());
    }
}
