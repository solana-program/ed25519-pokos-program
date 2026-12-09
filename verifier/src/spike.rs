//! Measurement spike: how many compute units the AIR evaluation takes on SBF.

use alloc::vec::Vec;

use ed25519_pokos_air::{PERIODIC_COLS, PUBLIC_VALUE_COUNT, TRACE_COLS};
use p3_air::RowWindow;
use p3_commit::PolynomialSpace;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrixView;
use p3_matrix::stack::VerticalPair;
use p3_uni_stark::VerifierConstraintFolder;

use crate::config::{Challenge, SeedChainStarkConfig, Val};

fn ext(seed: u32) -> Challenge {
    <Challenge as BasedVectorSpace<Val>>::from_basis_coefficients_fn(|i| {
        Val::from_u32(seed.wrapping_mul(2654435761).wrapping_add(i as u32 * 97) % Val::ORDER_U32)
    })
}

/// Evaluates the constraints at a made-up point.  The result is meaningless.
pub fn eval_spike(log_size: usize, stage: u8) -> bool {
    let local: Vec<Challenge> = (0..TRACE_COLS as u32).map(ext).collect();
    let next: Vec<Challenge> = (1000..1000 + TRACE_COLS as u32).map(ext).collect();
    let periodic: Vec<Challenge> = (5000..5000 + PERIODIC_COLS as u32).map(ext).collect();
    let public = [Val::ONE; PUBLIC_VALUE_COUNT];
    if stage == 0 {
        return local.len() + next.len() + periodic.len() > 0;
    }
    let domain = TwoAdicMultiplicativeCoset::new(Val::ONE, log_size).unwrap();
    let zeta = ext(777);
    let sels = domain.selectors_at_point(zeta);
    let main = VerticalPair::new(
        RowMajorMatrixView::new_row(&local),
        RowMajorMatrixView::new_row(&next),
    );
    let preprocessed = VerticalPair::new(
        RowMajorMatrixView::new(&[], 0),
        RowMajorMatrixView::new(&[], 0),
    );
    let preprocessed_window =
        RowWindow::from_two_rows(preprocessed.top.values, preprocessed.bottom.values);
    let mut folder = VerifierConstraintFolder::<SeedChainStarkConfig> {
        main,
        preprocessed,
        preprocessed_window,
        periodic_values: &periodic,
        public_values: &public,
        is_first_row: sels.is_first_row,
        is_last_row: sels.is_last_row,
        is_transition: sels.is_transition,
        alpha: ext(888),
        accumulator: Challenge::ZERO,
    };
    if stage as usize <= ed25519_pokos_air::EVAL_SECTIONS {
        ed25519_pokos_air::eval_section(&mut folder, stage as usize - 1);
    }
    folder.accumulator * sels.inv_vanishing == ext(999)
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spike_runs_natively() {
        std::println!("{}", eval_spike(10, 1));
    }
}
