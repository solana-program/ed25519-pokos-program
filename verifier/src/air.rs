//! The AIR half of the verification: the constraints at the out-of-domain point.
//!
//! It mirrors `p3_uni_stark::verify_constraints`, with the evaluation cut into the sections
//! of [`solana_ed25519_pokos_air::eval_section`].  The folder's accumulator is the only state the
//! sections share, so a caller can run them in different transactions and carry it.

use alloc::vec::Vec;

use p3_air::RowWindow;
use p3_commit::PolynomialSpace;
use p3_field::PrimeCharacteristicRing;
use p3_uni_stark::recompose_quotient_from_chunks;
use solana_ed25519_pokos_air::eval_section;

use crate::config::{Challenge, SeedChainStarkConfig, Val};
use crate::opening::Geometry;
use crate::proof::SeedChainStarkProof;
use crate::raw_air::{RawExt, RawFolder};

/// Why the constraints do not hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The proof's opened values do not have the shape of the AIR.
    Shape,
    /// The folded constraints do not match the quotient.
    Mismatch,
}

/// What the evaluation of a section needs.
pub struct Inputs<'a> {
    pub proof: &'a SeedChainStarkProof,
    pub geometry: &'a Geometry,
    pub public_values: &'a [Val],
    /// The periodic columns at `zeta`.
    pub periodic: &'a [RawExt],
    pub zeta: Challenge,
    pub alpha: Challenge,
}

/// Folds the constraints of `sections` into `accumulator`, and returns the new accumulator.
pub fn eval_sections(
    inputs: &Inputs<'_>,
    accumulator: Challenge,
    sections: core::ops::Range<usize>,
) -> Result<Challenge, Error> {
    let opened = &inputs.proof.opened_values;
    let local = &opened.trace_local;
    let next = opened.trace_next.as_deref().ok_or(Error::Shape)?;
    if local.len() != solana_ed25519_pokos_air::TRACE_COLS
        || next.len() != local.len()
        || inputs.periodic.len() != solana_ed25519_pokos_air::PERIODIC_COLS
        || sections.end > solana_ed25519_pokos_air::EVAL_SECTIONS
    {
        return Err(Error::Shape);
    }
    let selectors = inputs
        .geometry
        .init_trace_domain
        .selectors_at_point(inputs.zeta);
    let convert =
        |row: &[Challenge]| -> Vec<RawExt> { row.iter().map(RawExt::from_challenge).collect() };
    let (local, next) = (convert(local), convert(next));
    let mut folder = RawFolder {
        main: RowWindow::from_two_rows(&local, &next),
        empty: RowWindow::from_two_rows(&[], &[]),
        periodic: inputs.periodic,
        public_values: inputs.public_values,
        is_first_row: RawExt::from_challenge(&selectors.is_first_row),
        is_last_row: RawExt::from_challenge(&selectors.is_last_row),
        is_transition: RawExt::from_challenge(&selectors.is_transition),
        alpha: RawExt::from_challenge(&inputs.alpha),
        accumulator: RawExt::from_challenge(&accumulator),
    };
    for section in sections {
        eval_section(&mut folder, section);
    }
    Ok(folder.accumulator.to_challenge())
}

/// Checks that the folded constraints are the quotient times the vanishing polynomial.
pub fn finish(inputs: &Inputs<'_>, accumulator: Challenge) -> Result<(), Error> {
    let quotient = recompose_quotient_from_chunks::<SeedChainStarkConfig>(
        &inputs.geometry.quotient_domains,
        &inputs.proof.opened_values.quotient_chunks,
        inputs.zeta,
    )
    .map_err(|_| Error::Shape)?;
    let selectors = inputs
        .geometry
        .init_trace_domain
        .selectors_at_point(inputs.zeta);
    if accumulator * selectors.inv_vanishing == quotient {
        Ok(())
    } else {
        Err(Error::Mismatch)
    }
}

/// The accumulator of a fresh evaluation.
pub fn start() -> Challenge {
    Challenge::ZERO
}
