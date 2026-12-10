//! Decoding of a proof from its wire encoding.
//!
//! The wire types mirror the encoder of the prover (`stark/encoding.rs` in the
//! cryptography repository) field by field.  A field element is its canonical `u32`, a
//! digest is 32 bytes, and every vector has a `u64` little-endian length.
//!
//! The prover writes the head, the openings and then the tail.  This crate reads another
//! order, the upload layout: the head, the tail and then the openings.  What the transcript
//! and the AIR need is the head and the tail, a few kilobytes, so a client uploads them
//! first and the steps that need nothing else can run while the openings are still being
//! uploaded.  [`to_upload_layout`] converts the prover's encoding.
//!
//! TODO: share these types with the prover's encoder, and let it write the upload layout,
//! once the prover moves into this repository.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use p3_field::BasedVectorSpace;
use p3_field::integers::QuotientMap;
use p3_fri::{BatchMultiOpening, CommitPhaseMultiStep, FriProof};
use p3_merkle_tree::PrunedMerklePaths;
use p3_symmetric::MerkleCap;
use p3_uni_stark::{Commitments, OpenedValues, Proof};
use wincode::SchemaRead;

use crate::config::{Challenge, ChallengeMmcs, DIGEST_BYTES, SeedChainStarkConfig, Val};

/// Largest encoded proof the verifier decodes.
pub const MAX_PROOF_BYTES: usize = 1 << 20;

/// The input commitments of a proof: the random codewords, the trace and the quotient.
pub const INPUT_BATCHES: usize = 3;
/// The rounds of FRI folding of a proof.
pub const ROUNDS: usize = 2;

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

/// The part of the wire form that comes before the openings of the input commitments.
#[derive(SchemaRead)]
struct WireHead {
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
}

/// The part of the wire form that follows the openings of the folding rounds.
#[derive(SchemaRead)]
struct WireTail {
    final_poly: Vec<WireChallenge>,
    query_pow_witness: WireVal,
    degree_bits: u8,
    ood_pow_witness: WireVal,
}

/// The rows of one commitment that the queries open, with their Merkle proof.
#[derive(SchemaRead)]
struct WireInputOpening {
    opened_values: Vec<Vec<Vec<WireVal>>>,
    salts: Vec<Vec<Vec<WireVal>>>,
    siblings: Vec<WireDigest>,
}

/// The beginning of [`WireInputOpening`]: the rows alone.
#[derive(SchemaRead)]
struct WireInputRows {
    opened_values: Vec<Vec<Vec<WireVal>>>,
}

/// What the queries open of one FRI folding round, with their Merkle proof.
#[derive(SchemaRead)]
struct WireCommitPhaseStep {
    sibling_values: Vec<Vec<WireChallenge>>,
    salts: Vec<Vec<Vec<WireVal>>>,
    siblings: Vec<WireDigest>,
}

/// The beginning of [`WireCommitPhaseStep`]: the sibling values alone.
#[derive(SchemaRead)]
struct WireStepSiblings {
    sibling_values: Vec<Vec<WireChallenge>>,
}

/// The parts of a proof a step reads.
///
/// Decoding costs compute units in proportion to what it decodes, and most of a proof is
/// the openings, so a step decodes what it uses.  The parts left out are empty in the result.
/// A step that reads a part checks it, so every part is checked by some step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// The commitments and the claimed values, with no opening of any commitment.
    Claims,
    /// The claimed values, the rows that the queries `first..end` opened and their sibling
    /// values in every folding round, with no Merkle proof.  The other queries' rows are
    /// left empty.
    Queries { first: usize, end: usize },
    /// The claimed values and one input commitment's rows and Merkle proof.
    InputBatch(usize),
    /// The claimed values and one folding round's sibling values and Merkle proof.
    Round(usize),
    /// Everything.
    All,
}

/// Decodes a whole proof from untrusted bytes.
///
/// Returns `None` if the bytes are too long, are not the encoding of a proof, carry
/// trailing bytes, or hold a value that is not canonical.
pub fn decode_proof(bytes: &[u8]) -> Option<SeedChainStarkProof> {
    decode_parts(bytes, Need::All)
}

/// Where the openings of the input commitments and of the folding rounds are, each as the
/// range of its bytes.
type Spans = (Vec<Range<usize>>, Vec<Range<usize>>);

/// A cursor that measures the wire form without reading it.
struct Walker<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Walker<'_> {
    fn skip(&mut self, len: usize) -> Option<()> {
        let end = self.at.checked_add(len)?;
        (end <= self.bytes.len()).then(|| self.at = end)
    }

    fn len(&mut self) -> Option<usize> {
        let bytes = self.bytes.get(self.at..self.at.checked_add(8)?)?;
        self.at += 8;
        let len = usize::try_from(u64::from_le_bytes(bytes.try_into().ok()?)).ok()?;
        // An item is at least a byte, so no length exceeds what is left.
        (len <= self.bytes.len() - self.at).then_some(len)
    }

    /// Skips the head: three caps, the opened values, the hidden openings, the witness, the
    /// commitments of the folding rounds and their witnesses.
    fn skip_head(&mut self) -> Option<()> {
        for _ in 0..3 {
            self.skip_vecs(1, DIGEST_BYTES)?;
        }
        self.skip_vecs(1, 16)?;
        self.skip_vecs(1, 16)?;
        self.skip_vecs(2, 16)?;
        self.skip_vecs(1, 16)?;
        self.skip_vecs(4, 16)?;
        self.skip(4)?;
        self.skip_vecs(2, DIGEST_BYTES)?;
        self.skip_vecs(1, 4)
    }

    /// Skips the tail: the final polynomial, the witness of the queries, the degree and the
    /// witness of the out-of-domain point.
    fn skip_tail(&mut self) -> Option<()> {
        self.skip_vecs(1, 16)?;
        self.skip(4 + 1 + 4)
    }

    /// Skips the openings of the input commitments and then of the folding rounds, and
    /// returns where each starts and ends.  There must be as many as a proof has.
    fn skip_openings(&mut self) -> Option<Spans> {
        let mut inputs = Vec::new();
        if self.len()? != INPUT_BATCHES {
            return None;
        }
        for _ in 0..INPUT_BATCHES {
            let start = self.at;
            self.skip_vecs(3, 4)?;
            self.skip_vecs(3, 4)?;
            self.skip_vecs(1, DIGEST_BYTES)?;
            inputs.push(start..self.at);
        }
        let mut rounds = Vec::new();
        if self.len()? != ROUNDS {
            return None;
        }
        for _ in 0..ROUNDS {
            let start = self.at;
            self.skip_vecs(2, 16)?;
            self.skip_vecs(3, 4)?;
            self.skip_vecs(1, DIGEST_BYTES)?;
            rounds.push(start..self.at);
        }
        Some((inputs, rounds))
    }

    /// Skips `depth` nested vectors of items of `item_len` bytes.
    fn skip_vecs(&mut self, depth: usize, item_len: usize) -> Option<()> {
        let len = self.len()?;
        if depth == 1 {
            return self.skip(len.checked_mul(item_len)?);
        }
        (0..len).try_for_each(|_| self.skip_vecs(depth - 1, item_len))
    }
}

/// Converts a proof from the encoding of the prover to the upload layout.
///
/// Returns `None` if the bytes are not the encoding of a proof.
pub fn to_upload_layout(prover: &[u8]) -> Option<Vec<u8>> {
    if prover.len() > MAX_PROOF_BYTES {
        return None;
    }
    let mut walker = Walker {
        bytes: prover,
        at: 0,
    };
    walker.skip_head()?;
    let head_end = walker.at;
    walker.skip_openings()?;
    let tail_start = walker.at;
    walker.skip_tail()?;
    if walker.at != prover.len() {
        return None;
    }
    let mut out = Vec::with_capacity(prover.len());
    out.extend_from_slice(&prover[..head_end]);
    out.extend_from_slice(&prover[tail_start..]);
    out.extend_from_slice(&prover[head_end..tail_start]);
    Some(out)
}

/// How many bytes of a proof in the upload layout the steps that need the claims alone read:
/// the head and the tail.  Those bytes must be uploaded before such a step runs.
///
/// Returns `None` if the bytes do not begin with a head and a tail.
pub fn claims_len(upload: &[u8]) -> Option<usize> {
    let mut walker = Walker {
        bytes: upload,
        at: 0,
    };
    walker.skip_head()?;
    walker.skip_tail()?;
    Some(walker.at)
}

/// Decodes the parts of a proof in the upload layout that `need` names from untrusted bytes.
///
/// For [`Need::Claims`] only the head and the tail are measured, and `bytes` may end after
/// them.  For any other need the whole of the bytes is measured and so checked to be one
/// proof's encoding, but only the named parts are read.  `None` as for [`decode_proof`], for
/// the parts read.
pub fn decode_parts(bytes: &[u8], need: Need) -> Option<SeedChainStarkProof> {
    if bytes.len() > MAX_PROOF_BYTES {
        return None;
    }
    let mut walker = Walker { bytes, at: 0 };
    walker.skip_head()?;
    let head_end = walker.at;
    walker.skip_tail()?;
    let tail_end = walker.at;

    // The openings of the input commitments and of the folding rounds: where each starts.
    // A step that needs the claims alone leaves them, which may not be uploaded yet.
    let (input_spans, round_spans) = if need == Need::Claims {
        (vec![0..0; INPUT_BATCHES], vec![0..0; ROUNDS])
    } else {
        let spans = walker.skip_openings()?;
        if walker.at != bytes.len() {
            return None;
        }
        spans
    };

    let head: WireHead = wincode::deserialize_exact(&bytes[..head_end]).ok()?;
    let tail: WireTail = wincode::deserialize_exact(&bytes[head_end..tail_end]).ok()?;

    let empty_opening = || BatchMultiOpening {
        opened_values: Vec::new(),
        opening_proof: (
            Vec::new(),
            PrunedMerklePaths {
                sibling_hashes: Vec::new(),
            },
        ),
    };
    let input_openings = input_spans
        .iter()
        .enumerate()
        .map(|(batch, span)| {
            let wire = &bytes[span.clone()];
            Some(match need {
                Need::All => {
                    let opening: WireInputOpening = wincode::deserialize_exact(wire).ok()?;
                    BatchMultiOpening {
                        opened_values: try_map3(&opening.opened_values, val_from_wire)?,
                        opening_proof: (
                            try_map3(&opening.salts, val_from_wire)?,
                            PrunedMerklePaths {
                                sibling_hashes: opening.siblings,
                            },
                        ),
                    }
                }
                Need::InputBatch(wanted) if wanted == batch => {
                    let opening: WireInputOpening = wincode::deserialize_exact(wire).ok()?;
                    BatchMultiOpening {
                        opened_values: try_map3(&opening.opened_values, val_from_wire)?,
                        opening_proof: (
                            try_map3(&opening.salts, val_from_wire)?,
                            PrunedMerklePaths {
                                sibling_hashes: opening.siblings,
                            },
                        ),
                    }
                }
                Need::Queries { first, end } => {
                    let rows: WireInputRows = wincode::deserialize(wire).ok()?;
                    BatchMultiOpening {
                        opened_values: pick(&rows.opened_values, first..end, |matrices| {
                            try_map2(matrices, val_from_wire)
                        })?,
                        ..empty_opening()
                    }
                }
                _ => empty_opening(),
            })
        })
        .collect::<Option<Vec<_>>>()?;

    let commit_phase_openings = round_spans
        .iter()
        .enumerate()
        .map(|(round, span)| {
            let wire = &bytes[span.clone()];
            let empty = CommitPhaseMultiStep {
                sibling_values: Vec::new(),
                opening_proof: (
                    Vec::new(),
                    PrunedMerklePaths {
                        sibling_hashes: Vec::new(),
                    },
                ),
            };
            Some(match need {
                Need::All => full_round(wire)?,
                Need::Round(wanted) if wanted == round => full_round(wire)?,
                Need::Queries { first, end } => {
                    let step: WireStepSiblings = wincode::deserialize(wire).ok()?;
                    CommitPhaseMultiStep {
                        sibling_values: pick(&step.sibling_values, first..end, |row| {
                            try_map(row, challenge_from_wire)
                        })?,
                        ..empty
                    }
                }
                _ => empty,
            })
        })
        .collect::<Option<Vec<_>>>()?;

    let fri = FriProof {
        batch_pow_witness: val_from_wire(&head.batch_pow_witness)?,
        commit_phase_commits: try_map(&head.commit_phase_commits, cap_from_wire)?,
        commit_pow_witnesses: try_map(&head.commit_pow_witnesses, val_from_wire)?,
        input_openings,
        commit_phase_openings,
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

fn full_round(wire: &[u8]) -> Option<CommitPhaseMultiStep<Challenge, ChallengeMmcs>> {
    let step: WireCommitPhaseStep = wincode::deserialize_exact(wire).ok()?;
    Some(CommitPhaseMultiStep {
        sibling_values: try_map2(&step.sibling_values, challenge_from_wire)?,
        opening_proof: (
            try_map3(&step.salts, val_from_wire)?,
            PrunedMerklePaths {
                sibling_hashes: step.siblings,
            },
        ),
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

/// Converts the items of `items` in `wanted` with `f` and leaves the others empty, so that the
/// result still has an item for every query.
fn pick<A, B: Default>(
    items: &[A],
    wanted: core::ops::Range<usize>,
    f: impl Fn(&A) -> Option<B>,
) -> Option<Vec<B>> {
    items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            if wanted.contains(&i) {
                f(item)
            } else {
                Some(B::default())
            }
        })
        .collect()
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
