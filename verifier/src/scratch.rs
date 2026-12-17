//! What the steps of the verification pass on to one another.
//!
//! The scratch area of the proof buffer holds it.  Only the program writes the area, and a
//! byte of the proof never changes once written, so a later step can rely on what an earlier
//! one left, as it relies on its own variables (see `staged::run`).  Every number is little-endian, and every field
//! element is its canonical `u32`.

use alloc::vec::Vec;

use p3_field::integers::QuotientMap;
use p3_field::{BasedVectorSpace, PrimeField32};

use crate::challenger::ByteChallenger;
use crate::config::{Challenge, Val, settings};
use crate::raw::read_u32;
use crate::raw_air::RawExt;
use crate::staged::Error;

/// The most rounds of FRI folding the scratch area has room for.
pub const MAX_ROUNDS: usize = 4;
/// The most values in a row of a folding round: the arity.
const MAX_ARITY: usize = 1 << settings::MAX_LOG_ARITY;

const CHALLENGE_LEN: usize = 16;
const ZETA: usize = 0;
const ALPHA_STARK: usize = ZETA + CHALLENGE_LEN;
const ALPHA: usize = ALPHA_STARK + CHALLENGE_LEN;
const ACCUMULATOR: usize = ALPHA + CHALLENGE_LEN;
const BETAS: usize = ACCUMULATOR + CHALLENGE_LEN;
const INDICES: usize = BETAS + MAX_ROUNDS * CHALLENGE_LEN;
/// Room for the saved state of one challenger, with its length.
const SNAPSHOT_LEN: usize = 256;
const SNAPSHOTS: usize = (INDICES + 4 * settings::NUM_QUERIES).next_multiple_of(8);
const ROWS: usize = SNAPSHOTS + 2 * SNAPSHOT_LEN;
/// One row of one round of one query: its group index, then the values.
const SLOT_LEN: usize = 4 + MAX_ARITY * CHALLENGE_LEN;

/// The Lagrange weights of the trace rows at `zeta`.
const WEIGHTS: usize = ROWS + settings::NUM_QUERIES * MAX_ROUNDS * SLOT_LEN;
/// The periodic columns at `zeta`.
const PERIODIC: usize = WEIGHTS + solana_ed25519_pokos_air::TRACE_ROWS * CHALLENGE_LEN;

/// The bytes the scratch area must have.
pub const LEN: usize = PERIODIC + solana_ed25519_pokos_air::PERIODIC_COLS * CHALLENGE_LEN;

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
    for (chunk, coefficient) in out.as_chunks_mut::<4>().0.iter_mut().zip(coefficients) {
        *chunk = coefficient.as_canonical_u32().to_le_bytes();
    }
}

fn get_challenge(bytes: &[u8]) -> Result<Challenge, Error> {
    let mut coefficients = [Val::new(0); 4];
    for (coefficient, chunk) in coefficients.iter_mut().zip(bytes.as_chunks::<4>().0) {
        let value = u32::from_le_bytes(*chunk);
        *coefficient = Val::from_canonical_checked(value).ok_or(Error::Scratch)?;
    }
    Challenge::from_basis_coefficients_slice(&coefficients).ok_or(Error::Scratch)
}

/// A challenge that a step saves.
#[derive(Clone, Copy, Debug)]
pub enum Slot {
    /// The out-of-domain point.
    Zeta,
    /// Folds the AIR constraints.
    AlphaStark,
    /// Batches the claimed openings.
    Alpha,
    /// The running sum of the folded AIR constraints.
    Accumulator,
}

impl Slot {
    fn offset(self) -> usize {
        match self {
            Self::Zeta => ZETA,
            Self::AlphaStark => ALPHA_STARK,
            Self::Alpha => ALPHA,
            Self::Accumulator => ACCUMULATOR,
        }
    }
}

/// Saves a challenge.
pub fn write_challenge(scratch: &mut [u8], slot: Slot, value: &Challenge) -> Result<(), Error> {
    if scratch.len() < LEN {
        return Err(Error::Scratch);
    }
    put_challenge(&mut scratch[slot.offset()..], value);
    Ok(())
}

/// Reads a challenge back.
pub fn read_challenge(scratch: &[u8], slot: Slot) -> Result<Challenge, Error> {
    if scratch.len() < LEN {
        return Err(Error::Scratch);
    }
    get_challenge(&scratch[slot.offset()..])
}

/// Saves the folding challenges and the query indices.
pub fn write_folding(
    scratch: &mut [u8],
    betas: &[Challenge],
    indices: &[usize],
) -> Result<(), Error> {
    if scratch.len() < LEN || betas.len() > MAX_ROUNDS || indices.len() != settings::NUM_QUERIES {
        return Err(Error::Scratch);
    }
    for (i, beta) in betas.iter().enumerate() {
        put_challenge(&mut scratch[BETAS + i * CHALLENGE_LEN..], beta);
    }
    for (i, &index) in indices.iter().enumerate() {
        let index = u32::try_from(index).map_err(|_| Error::Scratch)?;
        scratch[INDICES + 4 * i..][..4].copy_from_slice(&index.to_le_bytes());
    }
    Ok(())
}

/// The saved states of the challenger, one for each layer of the transcript that a later
/// step resumes after.
#[derive(Clone, Copy, Debug)]
pub enum Snapshot {
    /// Inside the opening argument of the STARK, before the polynomial commitment scheme.
    Stark,
    /// Inside the polynomial commitment scheme, before FRI.
    Pcs,
}

/// Saves the state of a challenger.
pub fn write_snapshot(
    scratch: &mut [u8],
    which: Snapshot,
    challenger: &ByteChallenger,
) -> Result<(), Error> {
    let at = SNAPSHOTS + which as usize * SNAPSHOT_LEN;
    let bytes = challenger.export().ok_or(Error::Scratch)?;
    let area = scratch
        .get_mut(at..at + SNAPSHOT_LEN)
        .ok_or(Error::Scratch)?;
    area.get_mut(..bytes.len())
        .ok_or(Error::Scratch)?
        .copy_from_slice(&bytes);
    Ok(())
}

/// Reads the state of a challenger back.
pub fn read_snapshot(scratch: &[u8], which: Snapshot) -> Result<ByteChallenger, Error> {
    let at = SNAPSHOTS + which as usize * SNAPSHOT_LEN;
    let area = scratch.get(at..at + SNAPSHOT_LEN).ok_or(Error::Scratch)?;
    ByteChallenger::import(area)
        .map(|(challenger, _)| challenger)
        .ok_or(Error::Scratch)
}

impl Plan {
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
                .map(|i| read_u32(scratch, INDICES + 4 * i) as usize)
                .collect(),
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
    let group_index = read_u32(scratch, at) as usize;
    let row = (0..arity)
        .map(|i| get_challenge(&scratch[at + 4 + i * CHALLENGE_LEN..]))
        .collect::<Result<_, _>>()?;
    Ok((group_index, row))
}

/// Saves the Lagrange weights of the trace rows.
pub fn write_weights(scratch: &mut [u8], weights: &[[u32; 4]]) -> Result<(), Error> {
    if scratch.len() < LEN || weights.len() != solana_ed25519_pokos_air::TRACE_ROWS {
        return Err(Error::Scratch);
    }
    for (i, weight) in weights.iter().enumerate() {
        for (j, coefficient) in weight.iter().enumerate() {
            let at = WEIGHTS + i * CHALLENGE_LEN + 4 * j;
            scratch[at..at + 4].copy_from_slice(&coefficient.to_le_bytes());
        }
    }
    Ok(())
}

/// The saved weights as bytes: the four canonical coefficients of each row.
pub fn weight_bytes(scratch: &[u8]) -> Result<&[u8], Error> {
    scratch
        .get(WEIGHTS..PERIODIC)
        .filter(|_| scratch.len() >= LEN)
        .ok_or(Error::Scratch)
}

/// Saves the value of periodic column `column` at `zeta`.
pub fn write_periodic(scratch: &mut [u8], column: usize, value: &Challenge) -> Result<(), Error> {
    if scratch.len() < LEN || column >= solana_ed25519_pokos_air::PERIODIC_COLS {
        return Err(Error::Scratch);
    }
    put_challenge(&mut scratch[PERIODIC + column * CHALLENGE_LEN..], value);
    Ok(())
}

/// Reads the values of all the periodic columns at `zeta` back, as canonical coefficients.
///
/// Only the program writes them, as canonical values, so they are not checked again.
pub fn read_periodics(scratch: &[u8]) -> Result<Vec<RawExt>, Error> {
    let area = scratch
        .get(PERIODIC..PERIODIC + solana_ed25519_pokos_air::PERIODIC_COLS * CHALLENGE_LEN)
        .filter(|_| scratch.len() >= LEN)
        .ok_or(Error::Scratch)?;
    Ok(area
        .as_chunks::<CHALLENGE_LEN>()
        .0
        .iter()
        .map(|value| RawExt(core::array::from_fn(|i| read_u32(value, 4 * i))))
        .collect())
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeCharacteristicRing;

    use super::*;

    #[test]
    fn a_challenge_needs_the_whole_area() {
        let mut scratch = alloc::vec![0u8; LEN - 1];
        assert_eq!(
            write_challenge(&mut scratch, Slot::Zeta, &Challenge::ONE),
            Err(Error::Scratch)
        );
        assert_eq!(read_challenge(&scratch, Slot::Zeta), Err(Error::Scratch));

        let mut scratch = alloc::vec![0u8; LEN];
        write_challenge(&mut scratch, Slot::Accumulator, &Challenge::TWO).unwrap();
        assert_eq!(
            read_challenge(&scratch, Slot::Accumulator),
            Ok(Challenge::TWO)
        );
    }
}
