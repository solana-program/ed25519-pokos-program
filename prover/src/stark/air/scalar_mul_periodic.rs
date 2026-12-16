//! The periodic columns of the scalar multiplication, which need the base-point table.
//!
//! The layout they follow is in [`solana_ed25519_pokos_air::scalar_mul`].

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use solana_ed25519_pokos_air::scalar_mul::{
    FINAL_X_ROW, FINAL_Y_ROW, FIRST_ROW, NIBBLES, PERIODIC_DIGIT_WEIGHT, PERIODIC_FINAL_X,
    PERIODIC_FINAL_Y, PERIODIC_LAST_STEP, PERIODIC_LIMB_CHECK_BASE, PERIODIC_LIMB_START,
    PERIODIC_PHASE_BASE, PERIODIC_START, PERIODIC_TABLE_P_BASE, PERIODIC_TABLE_Q_BASE,
    PHASE_CHECK_T, PHASE_T, PHASE_X_IN, PHASE_Y_IN, STEP_ROWS, STEPS_PER_LIMB, digit_weight,
    step_limb, table_col,
};

use crate::curve::{WINDOW_COUNT, base_table};

/// The nibbles of a field element as field elements, least significant first.
pub(super) fn nibbles_of(value: &num_bigint::BigUint) -> [KoalaBear; NIBBLES] {
    core::array::from_fn(|nibble| {
        let digit = (0..4).fold(0, |digit, bit| {
            digit | u32::from(value.bit((4 * nibble + bit) as u64)) << bit
        });
        KoalaBear::from_u32(digit)
    })
}

/// [`balanced_of`], as field elements.
pub(super) fn balanced_digits_of(value: &num_bigint::BigUint) -> [KoalaBear; NIBBLES] {
    crate::curve::balanced_digits(value).map(|digit| KoalaBear::from_i32(i32::from(digit)))
}

/// Fills the periodic columns of the scalar multiplication.
pub(super) fn fill_periodic_columns(columns: &mut [Vec<KoalaBear>]) {
    columns[PERIODIC_START][FIRST_ROW] = KoalaBear::ONE;
    columns[PERIODIC_FINAL_X][FINAL_X_ROW] = KoalaBear::ONE;
    columns[PERIODIC_FINAL_Y][FINAL_Y_ROW] = KoalaBear::ONE;

    for step in 0..WINDOW_COUNT {
        let first_row = FIRST_ROW + step * STEP_ROWS;
        for phase in 0..STEP_ROWS {
            if first_row + phase != FINAL_X_ROW {
                columns[PERIODIC_PHASE_BASE + phase][first_row + phase] = KoalaBear::ONE;
            }
        }

        let position = step % STEPS_PER_LIMB;
        if position == 0 {
            columns[PERIODIC_LIMB_START][first_row + PHASE_T] = KoalaBear::ONE;
        }
        if position == STEPS_PER_LIMB - 1 {
            columns[PERIODIC_LIMB_CHECK_BASE + step_limb(step)][first_row + PHASE_CHECK_T] =
                KoalaBear::ONE;
        }
        columns[PERIODIC_DIGIT_WEIGHT][first_row + PHASE_T] =
            KoalaBear::from_u32(digit_weight(step));
        if step + 1 == WINDOW_COUNT {
            columns[PERIODIC_LAST_STEP][first_row + PHASE_T] = KoalaBear::ONE;
        }

        // The magnitudes `1` to `8`; the neutral element has no columns.
        for (entry, point) in base_table()[step].iter().skip(1).enumerate() {
            // `D` and `X` are negated with the sign of the digit, so they take balanced digits.
            let (x, y) = (
                balanced_digits_of(&point.point.x),
                nibbles_of(&point.point.y),
            );
            for (phase, slot, constant) in [
                (
                    PHASE_T,
                    PERIODIC_TABLE_P_BASE,
                    balanced_digits_of(&point.dxy),
                ),
                (PHASE_X_IN, PERIODIC_TABLE_P_BASE, y),
                (PHASE_X_IN, PERIODIC_TABLE_Q_BASE, x),
                (PHASE_Y_IN, PERIODIC_TABLE_P_BASE, x),
                (PHASE_Y_IN, PERIODIC_TABLE_Q_BASE, y),
            ] {
                for (nibble, value) in constant.into_iter().enumerate() {
                    columns[table_col(slot, entry, nibble)][first_row + phase] = value;
                }
            }
        }
    }
}
