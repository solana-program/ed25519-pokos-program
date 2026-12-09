//! The periodic columns of the AIR, evaluated at the out-of-domain point.
//!
//! Every periodic column has one value per row of the trace, so its value at `zeta` is
//! `sum_r column[r] * L_r(zeta)` for the Lagrange basis `L_r` of the trace domain.  The
//! columns are sparse, so the sum skips the zeros.  The base-point table dominates: its
//! columns hold the nibbles of the table points, and [`DATA`] keeps the points as bytes
//! instead.  The layout of [`DATA`] is described by the exporter in the prover crate.

use alloc::vec::Vec;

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

/// Adds the nibbles of `value` times `weight` to the running sums of the nibble columns.
///
/// A nibble is below 16 and a coefficient below 2^31, so the sums of the 192 terms that
/// reach one column stay far below 2^64 and need no reduction until the end.  The loop
/// takes a byte, so two nibbles, at a time, and keeps the weight in registers: it is the
/// hot loop of the whole evaluation.
#[inline(always)]
fn add_nibbles(sums: &mut [[u64; 4]], value: &[u8], weight: [u64; 4]) {
    let [w0, w1, w2, w3] = weight;
    for (byte, [first, second]) in value.iter().zip(sums.as_chunks_mut::<2>().0) {
        let (low, high) = (u64::from(byte & 0xf), u64::from(byte >> 4));
        first[0] += low * w0;
        first[1] += low * w1;
        first[2] += low * w2;
        first[3] += low * w3;
        second[0] += high * w0;
        second[1] += high * w1;
        second[2] += high * w2;
        second[3] += high * w3;
    }
}

fn reduce(sum: [u64; 4]) -> Challenge {
    Challenge::from_basis_coefficients_fn(|i| Val::from_u64(sum[i]))
}

/// The values at `zeta` of the table columns of the point `entry`, with the columns.
///
/// `weights` holds the [`WEIGHT_LEN`] bytes of the weight of every row.
pub fn table_values(weights: &[u8], entry: usize) -> Vec<(usize, Challenge)> {
    let (_, table) = parts();
    let mut values = Vec::with_capacity(2 * NIBBLES);
    {
        // On the heap: both would overflow the 4 KB stack frame of SBF.
        let mut p = alloc::vec![[0u64; 4]; NIBBLES];
        let mut q = alloc::vec![[0u64; 4]; NIBBLES];
        for step in 0..WINDOW_COUNT {
            let first_row = FIRST_ROW + step * STEP_ROWS;
            let at = (step_window(step) * WINDOW_ENTRIES + entry) * POINT_LEN;
            let (x, rest) = table[at..at + POINT_LEN].split_at(32);
            let (y, dxy) = rest.split_at(32);
            let weight = |phase: usize| raw_weight(weights, first_row + phase);
            add_nibbles(&mut p, dxy, weight(PHASE_T));
            add_nibbles(&mut p, y, weight(PHASE_X_IN));
            add_nibbles(&mut q, x, weight(PHASE_X_IN));
            add_nibbles(&mut p, x, weight(PHASE_Y_IN));
            add_nibbles(&mut q, y, weight(PHASE_Y_IN));
        }
        for nibble in 0..NIBBLES {
            values.push((
                table_col(PERIODIC_TABLE_P_BASE, entry, nibble),
                reduce(p[nibble]),
            ));
            values.push((
                table_col(PERIODIC_TABLE_Q_BASE, entry, nibble),
                reduce(q[nibble]),
            ));
        }
    }
    values
}

/// The number of table points in [`DATA`].
pub const fn table_entries() -> usize {
    WINDOW_ENTRIES
}
