//! What the steps of the verification pass on to one another.
//!
//! The scratch area of the proof buffer holds it.  Only the program writes the area, and
//! only after step `0` has frozen the proof, so a later step can rely on what an earlier one
//! left, as it relies on its own variables.  Every number is little-endian, and every field
//! element is its canonical `u32`.

use alloc::vec::Vec;

use p3_field::integers::QuotientMap;
use p3_field::{BasedVectorSpace, PrimeField32};

use crate::config::{Challenge, Val, settings};
use crate::staged::Error;

/// The most rounds of FRI folding the scratch area has room for.
pub const MAX_ROUNDS: usize = 4;
/// The most values in a row of a folding round: the arity.
const MAX_ARITY: usize = 1 << settings::MAX_LOG_ARITY;

const CHALLENGE_LEN: usize = 16;
const ZETA: usize = 0;
const ALPHA_STARK: usize = ZETA + CHALLENGE_LEN;
const ALPHA: usize = ALPHA_STARK + CHALLENGE_LEN;
const BETAS: usize = ALPHA + CHALLENGE_LEN;
const INDICES: usize = BETAS + MAX_ROUNDS * CHALLENGE_LEN;
const ROWS: usize = (INDICES + 4 * settings::NUM_QUERIES).next_multiple_of(8);
/// One row of one round of one query: its group index, then the values.
const SLOT_LEN: usize = 4 + MAX_ARITY * CHALLENGE_LEN;

/// The bytes the scratch area must have.
pub const LEN: usize = ROWS + settings::NUM_QUERIES * MAX_ROUNDS * SLOT_LEN;

/// The challenges that the transcript yields, which every later step needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The out-of-domain point.
    pub zeta: Challenge,
    /// Folds the AIR constraints.
    pub alpha_stark: Challenge,
    /// Batches the claimed openings.
    pub alpha: Challenge,
    /// The folding challenge of each round.
    pub betas: Vec<Challenge>,
    /// The index of each query.
    pub indices: Vec<usize>,
}

fn put_challenge(out: &mut [u8], value: &Challenge) {
    let coefficients: &[Val] = value.as_basis_coefficients_slice();
    for (chunk, coefficient) in out.chunks_exact_mut(4).zip(coefficients) {
        chunk.copy_from_slice(&coefficient.as_canonical_u32().to_le_bytes());
    }
}

fn get_challenge(bytes: &[u8]) -> Result<Challenge, Error> {
    let mut coefficients = [Val::new(0); 4];
    for (coefficient, chunk) in coefficients.iter_mut().zip(bytes.chunks_exact(4)) {
        let value = u32::from_le_bytes(chunk.try_into().map_err(|_| Error::Scratch)?);
        *coefficient = Val::from_canonical_checked(value).ok_or(Error::Scratch)?;
    }
    Challenge::from_basis_coefficients_slice(&coefficients).ok_or(Error::Scratch)
}

impl Plan {
    /// Saves the plan.  The area must be [`LEN`] bytes.
    pub fn write(&self, scratch: &mut [u8]) -> Result<(), Error> {
        if scratch.len() < LEN || self.betas.len() > MAX_ROUNDS {
            return Err(Error::Scratch);
        }
        put_challenge(&mut scratch[ZETA..], &self.zeta);
        put_challenge(&mut scratch[ALPHA_STARK..], &self.alpha_stark);
        put_challenge(&mut scratch[ALPHA..], &self.alpha);
        for (i, beta) in self.betas.iter().enumerate() {
            put_challenge(&mut scratch[BETAS + i * CHALLENGE_LEN..], beta);
        }
        for (i, &index) in self.indices.iter().enumerate() {
            let index = u32::try_from(index).map_err(|_| Error::Scratch)?;
            scratch[INDICES + 4 * i..][..4].copy_from_slice(&index.to_le_bytes());
        }
        Ok(())
    }

    /// Reads the plan back, for a proof of `rounds` rounds of folding.
    pub fn read(scratch: &[u8], rounds: usize) -> Result<Self, Error> {
        if scratch.len() < LEN || rounds > MAX_ROUNDS {
            return Err(Error::Scratch);
        }
        Ok(Self {
            zeta: get_challenge(&scratch[ZETA..])?,
            alpha_stark: get_challenge(&scratch[ALPHA_STARK..])?,
            alpha: get_challenge(&scratch[ALPHA..])?,
            betas: (0..rounds)
                .map(|i| get_challenge(&scratch[BETAS + i * CHALLENGE_LEN..]))
                .collect::<Result<_, _>>()?,
            indices: (0..settings::NUM_QUERIES)
                .map(|i| {
                    let bytes = scratch[INDICES + 4 * i..][..4].try_into().unwrap();
                    Ok(u32::from_le_bytes(bytes) as usize)
                })
                .collect::<Result<_, Error>>()?,
        })
    }
}

fn slot(query: usize, round: usize) -> usize {
    ROWS + (query * MAX_ROUNDS + round) * SLOT_LEN
}

/// Saves the row of `round` that `query` opened, and the index of its group.
pub fn write_row(
    scratch: &mut [u8],
    query: usize,
    round: usize,
    group_index: usize,
    row: &[Challenge],
) -> Result<(), Error> {
    if scratch.len() < LEN
        || round >= MAX_ROUNDS
        || query >= settings::NUM_QUERIES
        || row.len() > MAX_ARITY
    {
        return Err(Error::Scratch);
    }
    let group_index = u32::try_from(group_index).map_err(|_| Error::Scratch)?;
    let at = slot(query, round);
    scratch[at..at + 4].copy_from_slice(&group_index.to_le_bytes());
    for (i, value) in row.iter().enumerate() {
        put_challenge(&mut scratch[at + 4 + i * CHALLENGE_LEN..], value);
    }
    Ok(())
}

/// Reads the row of `round` that `query` opened, of `arity` values, and its group index.
pub fn read_row(
    scratch: &[u8],
    query: usize,
    round: usize,
    arity: usize,
) -> Result<(usize, Vec<Challenge>), Error> {
    if scratch.len() < LEN
        || round >= MAX_ROUNDS
        || query >= settings::NUM_QUERIES
        || arity > MAX_ARITY
    {
        return Err(Error::Scratch);
    }
    let at = slot(query, round);
    let group_index = u32::from_le_bytes(scratch[at..at + 4].try_into().unwrap()) as usize;
    let row = (0..arity)
        .map(|i| get_challenge(&scratch[at + 4 + i * CHALLENGE_LEN..]))
        .collect::<Result<_, _>>()?;
    Ok((group_index, row))
}
