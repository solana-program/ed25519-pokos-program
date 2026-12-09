//! The periodic columns of the AIR, evaluated at the out-of-domain point.
//!
//! Every periodic column has one value per row of the trace, so its value at `zeta` is
//! `sum_r column[r] * L_r(zeta)` for the Lagrange basis `L_r` of the trace domain.  The
//! columns are sparse, so the sum skips the zeros.  The base-point table dominates: its
//! columns hold the nibbles of the table points, and [`DATA`] keeps the points as bytes
//! instead.  The layout of [`DATA`] is described by the exporter in the prover crate.

use alloc::vec::Vec;
use core::ops::Range;

use ed25519_pokos_air::scalar_mul::{
    FIRST_ROW, NIBBLES, PERIODIC_TABLE_P_BASE, PERIODIC_TABLE_Q_BASE, PHASE_T, PHASE_X_IN,
    PHASE_Y_IN, STEP_ROWS, step_window, table_col,
};
use ed25519_pokos_air::{TRACE_ROWS, WINDOW_COUNT, WINDOW_ENTRIES};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField};

use crate::config::{Challenge, Val};
use crate::raw;

/// The periodic columns in the compact form of the prover crate's exporter.
const DATA: &[u8] = include_bytes!("../data/periodic.bin");

/// Bytes of one table point: `x`, `y` and `d*x*y`, 32 little-endian bytes each.
const POINT_LEN: usize = 96;
/// Bytes of one sparse entry: column and row as `u16`, then the value as `u32`.
const SPARSE_LEN: usize = 8;
/// Bytes of the weight of one row: the four canonical coefficients.
pub const WEIGHT_LEN: usize = 16;

/// The columns before the table, which the sparse entries cover.
pub const SPARSE_COLUMNS: usize = PERIODIC_TABLE_P_BASE;

fn parts() -> (&'static [u8], &'static [u8]) {
    let count = u32::from_le_bytes(DATA[..4].try_into().unwrap()) as usize;
    DATA[4..].split_at(count * SPARSE_LEN)
}

/// The Lagrange weights `L_r(zeta)` of the trace domain `shift * <g>`, for every row `r`, as
/// the four canonical coefficients each.
///
/// `L_r(z) = x_r (z^n - s^n) / (n s^n (z - x_r))` for the point `x_r = s g^r`.  Returns
/// `None` when `zeta` is on the domain.
pub fn weights(shift: Val, zeta: Challenge) -> Option<Vec<[u32; 4]>> {
    let generator = Val::two_adic_generator(TRACE_ROWS.trailing_zeros() as usize);
    let n = Val::from_usize(TRACE_ROWS);
    let shift_n = shift.exp_u64(TRACE_ROWS as u64);
    let scale = (zeta.exp_u64(TRACE_ROWS as u64) - shift_n) * (n * shift_n).try_inverse()?;
    let (scale, zeta_raw) = (raw::from_challenge(&scale), raw::from_challenge(&zeta));

    // The rows' points `x_r`, and the denominators `zeta - x_r`.
    let mut points = Vec::with_capacity(TRACE_ROWS);
    let mut point = shift;
    for _ in 0..TRACE_ROWS {
        points.push(u64::from(point.as_canonical_u32()));
        point *= generator;
    }
    let denominators: Vec<raw::Ext> = points
        .iter()
        .map(|&x| raw::sub(zeta_raw, [x, 0, 0, 0]))
        .collect();

    // One inversion for all the denominators, by the running product.
    let mut prefix = Vec::with_capacity(TRACE_ROWS);
    let mut product = [1, 0, 0, 0];
    for &denominator in &denominators {
        product = raw::mul(product, denominator);
        prefix.push(product);
    }
    let mut inverse = raw::from_challenge(&raw::to_challenge(product).try_inverse()?);
    let mut weights = alloc::vec![[0u32; 4]; TRACE_ROWS];
    for row in (0..TRACE_ROWS).rev() {
        let before = if row == 0 {
            [1, 0, 0, 0]
        } else {
            prefix[row - 1]
        };
        let weight = raw::mul(raw::mul_base(scale, points[row]), raw::mul(inverse, before));
        weights[row] = weight.map(|coefficient| coefficient as u32);
        inverse = raw::mul(inverse, denominators[row]);
    }
    Some(weights)
}

/// The values of the columns before the table at `zeta`, given the weights of the rows.
///
/// `weights` holds the [`WEIGHT_LEN`] bytes of the weight of every row.
pub fn sparse_values(weights: &[u8]) -> Vec<Challenge> {
    let mut values = alloc::vec![[0u64; 4]; SPARSE_COLUMNS];
    let (sparse, _) = parts();
    for entry in sparse.as_chunks::<SPARSE_LEN>().0 {
        let column = u16::from_le_bytes([entry[0], entry[1]]) as usize;
        let row = u16::from_le_bytes([entry[2], entry[3]]) as usize;
        let value = u64::from(u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]));
        let weight = raw_weight(weights, row);
        // Each product is below 2^62, and the sum is reduced after every term.
        for (sum, weight) in values[column].iter_mut().zip(weight) {
            *sum = (*sum + value * weight) % raw::P;
        }
    }
    values.into_iter().map(raw::to_challenge).collect()
}

/// The coefficients of a weight as integers.
fn raw_weight(weights: &[u8], row: usize) -> [u64; 4] {
    let at = row * WEIGHT_LEN;
    core::array::from_fn(|i| {
        u64::from(u32::from_le_bytes(
            weights[at + 4 * i..at + 4 * i + 4].try_into().unwrap(),
        ))
    })
}

fn reduce(sum: [u64; 4]) -> Challenge {
    Challenge::from_basis_coefficients_fn(|i| Val::from_u64(sum[i]))
}

/// The weights of the three rows of one step that carry table constants: [`PHASE_T`],
/// [`PHASE_X_IN`] and [`PHASE_Y_IN`].
type StepWeights = [[u64; 4]; 3];

/// The values at `zeta` of the table columns of the points `entries`, with the columns.
///
/// `weights` holds the [`WEIGHT_LEN`] bytes of the weight of every row.
///
/// A column is `sum_step constant * weight`, with a nibble for a constant and a weight of
/// four coefficients.  A nibble is below 16 and a coefficient below 2^31, so the sums of the
/// 192 terms of a column stay far below 2^64 and are reduced only at the end.  The loop runs
/// over the steps of one column at a time, so that the sums stay in registers, over the
/// constants of a point that were gathered into one buffer, and the weights were expanded
/// once: it is the hot loop of the whole evaluation.
pub fn table_values(weights: &[u8], entries: Range<usize>) -> Vec<(usize, Challenge)> {
    let (_, table) = parts();
    let steps: Vec<StepWeights> = (0..WINDOW_COUNT)
        .map(|step| {
            let first_row = FIRST_ROW + step * STEP_ROWS;
            [PHASE_T, PHASE_X_IN, PHASE_Y_IN].map(|phase| raw_weight(weights, first_row + phase))
        })
        .collect();
    let mut points = alloc::vec![[0u8; POINT_LEN]; WINDOW_COUNT];
    let mut values = Vec::with_capacity(2 * NIBBLES * entries.len());
    for entry in entries {
        for (step, point) in points.iter_mut().enumerate() {
            let at = (step_window(step) * WINDOW_ENTRIES + entry) * POINT_LEN;
            point.copy_from_slice(&table[at..at + POINT_LEN]);
        }
        for nibble in 0..NIBBLES {
            let (byte, shift) = (nibble / 2, 4 * (nibble % 2));
            let (mut p, mut q) = ([0u64; 4], [0u64; 4]);
            for (point, [at_t, at_x, at_y]) in points.iter().zip(&steps) {
                let digit = |field: usize| u64::from((point[32 * field + byte] >> shift) & 0xf);
                let (x, y, dxy) = (digit(0), digit(1), digit(2));
                for i in 0..4 {
                    p[i] += dxy * at_t[i] + y * at_x[i] + x * at_y[i];
                    q[i] += x * at_x[i] + y * at_y[i];
                }
            }
            values.push((table_col(PERIODIC_TABLE_P_BASE, entry, nibble), reduce(p)));
            values.push((table_col(PERIODIC_TABLE_Q_BASE, entry, nibble), reduce(q)));
        }
    }
    values
}

/// The number of table points in [`DATA`].
pub const fn table_entries() -> usize {
    WINDOW_ENTRIES
}
