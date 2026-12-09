//! The AIR half of the verification: the constraints at the out-of-domain point.
//!
//! It mirrors `p3_uni_stark::verify_constraints`, with the evaluation cut into the sections
//! of [`ed25519_pokos_air::eval_section`].  The folder's accumulator is the only state the
//! sections share, so a caller can run them in different transactions and carry it.

use ed25519_pokos_air::eval_section;
use p3_air::RowWindow;
use p3_commit::PolynomialSpace;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrixView;
use p3_matrix::stack::VerticalPair;
use p3_uni_stark::{VerifierConstraintFolder, recompose_quotient_from_chunks};

use crate::config::{Challenge, SeedChainStarkConfig, Val};
use crate::opening::Geometry;
use crate::proof::SeedChainStarkProof;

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
    pub periodic: &'a [Challenge],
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
    if local.len() != ed25519_pokos_air::TRACE_COLS
        || next.len() != local.len()
        || inputs.periodic.len() != ed25519_pokos_air::PERIODIC_COLS
        || sections.end > ed25519_pokos_air::EVAL_SECTIONS
    {
        return Err(Error::Shape);
    }
    let selectors = inputs
        .geometry
        .init_trace_domain
        .selectors_at_point(inputs.zeta);
    let empty = || RowMajorMatrixView::new(&[], 0);
    let mut folder = VerifierConstraintFolder::<SeedChainStarkConfig> {
        main: VerticalPair::new(
            RowMajorMatrixView::new_row(local),
            RowMajorMatrixView::new_row(next),
        ),
        preprocessed: VerticalPair::new(empty(), empty()),
        preprocessed_window: RowWindow::from_two_rows(&[], &[]),
        periodic_values: inputs.periodic,
        public_values: inputs.public_values,
        is_first_row: selectors.is_first_row,
        is_last_row: selectors.is_last_row,
        is_transition: selectors.is_transition,
        alpha: inputs.alpha,
        accumulator,
    };
    for section in sections {
        eval_section(&mut folder, section);
    }
    Ok(folder.accumulator)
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
