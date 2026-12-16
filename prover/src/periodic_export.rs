//! The periodic columns in a compact form, for a verifier that cannot rebuild the table.
//!
//! The table columns hold the nibbles of every point of the base-point table, which are
//! far larger than the table itself.  So the export keeps the columns that do not hold the
//! table as sparse entries and the table as bytes; the function below gives the layout.

use p3_field::PrimeField32;
use solana_ed25519_pokos_air::scalar_mul::PERIODIC_TABLE_P_BASE;

use crate::curve::{balanced_digits, base_table};
use crate::stark::seed_chain_periodic_columns;

/// Bytes of one field element of the table.
const FIELD_BYTES: usize = 32;

/// Offset that makes a balanced digit, which lies in `[-7, 8]`, a nibble.
pub const BALANCED_OFFSET: u8 = 7;

/// Appends `value` as `FIELD_BYTES` little-endian bytes.
fn push_field(out: &mut Vec<u8>, value: &num_bigint::BigUint) {
    let bytes = value.to_bytes_le();
    out.extend_from_slice(&bytes);
    out.extend(core::iter::repeat_n(0, FIELD_BYTES - bytes.len()));
}

/// Appends the balanced digits of `value`, each as a nibble after adding [`BALANCED_OFFSET`],
/// two to a byte, the lower digit first.
fn push_balanced(out: &mut Vec<u8>, value: &num_bigint::BigUint) {
    let digits = balanced_digits(value);
    for pair in digits.chunks(2) {
        let nibble = |digit: i8| (digit + BALANCED_OFFSET as i8) as u8;
        out.push(nibble(pair[0]) | nibble(pair[1]) << 4);
    }
}

/// Encodes the periodic columns of the seed-chain AIR.
///
/// Layout, all integers little-endian:
/// - `u32` number of sparse entries, then each as `u16` column, `u16` row, `u32` value, in
///   column-major order.  They cover the columns before the table and no zero value.
/// - `WINDOW_COUNT` × `TABLE_ENTRIES` table points in window-major order, the multiples `1`
///   to `8` of the window's base, each as 32 bytes of `x`, of `y` and of `d·x·y`.  `y` is its
///   little-endian bytes, which are its nibbles.  `x` and `d·x·y` are their balanced digits
///   plus `BALANCED_OFFSET`, two to a byte: the AIR negates them with the sign of the digit.
pub fn export_periodic_columns() -> Vec<u8> {
    let columns = seed_chain_periodic_columns();
    let mut sparse = Vec::new();
    for (col, column) in columns[..PERIODIC_TABLE_P_BASE].iter().enumerate() {
        for (row, value) in column.iter().enumerate() {
            let value = value.as_canonical_u32();
            if value != 0 {
                sparse.push((col as u16, row as u16, value));
            }
        }
    }

    let mut out = Vec::new();
    out.extend_from_slice(&(sparse.len() as u32).to_le_bytes());
    for (col, row, value) in sparse {
        out.extend_from_slice(&col.to_le_bytes());
        out.extend_from_slice(&row.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }
    for window in base_table() {
        for entry in &window[1..] {
            push_balanced(&mut out, &entry.point.x);
            push_field(&mut out, &entry.point.y);
            push_balanced(&mut out, &entry.dxy);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeCharacteristicRing;
    use p3_koala_bear::KoalaBear;
    use solana_ed25519_pokos_air::scalar_mul::{
        FIRST_ROW, NIBBLES, PERIODIC_TABLE_Q_BASE, PERIODIC_WIDTH, PHASE_T, PHASE_X_IN, PHASE_Y_IN,
        STEP_ROWS, TABLE_ENTRIES, table_col,
    };
    use solana_ed25519_pokos_air::{TRACE_ROWS, WINDOW_COUNT};

    use super::*;

    /// Bytes of one table point in the export: `x`, `y` and `d·x·y`.
    const POINT_LEN: usize = 3 * FIELD_BYTES;

    /// Rebuilds the periodic columns from the export, the way a verifier lays them out.
    fn decode(bytes: &[u8]) -> Vec<Vec<KoalaBear>> {
        let mut columns = vec![vec![KoalaBear::ZERO; TRACE_ROWS]; PERIODIC_WIDTH];
        let count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
        let (sparse, table) = bytes[4..].split_at(count * 8);
        for entry in sparse.as_chunks::<8>().0 {
            let col = u16::from_le_bytes([entry[0], entry[1]]) as usize;
            let row = u16::from_le_bytes([entry[2], entry[3]]) as usize;
            let value = u32::from_le_bytes(entry[4..8].try_into().unwrap());
            columns[col][row] = KoalaBear::new(value);
        }
        for step in 0..WINDOW_COUNT {
            let first_row = FIRST_ROW + step * STEP_ROWS;
            for entry in 0..TABLE_ENTRIES {
                let at = (step * TABLE_ENTRIES + entry) * POINT_LEN;
                // `offset` is what the export added to each digit.
                let nibbles = |field: usize, offset: i32| -> Vec<KoalaBear> {
                    let from = at + FIELD_BYTES * field;
                    let field_bytes = &table[from..from + FIELD_BYTES];
                    (0..NIBBLES)
                        .map(|k| {
                            let nibble = (field_bytes[k / 2] >> (4 * (k % 2))) & 0xf;
                            KoalaBear::from_i32(i32::from(nibble) - offset)
                        })
                        .collect()
                };
                let balanced = i32::from(BALANCED_OFFSET);
                let (x, y, dxy) = (nibbles(0, balanced), nibbles(1, 0), nibbles(2, balanced));
                for (phase, base, constant) in [
                    (PHASE_T, PERIODIC_TABLE_P_BASE, &dxy),
                    (PHASE_X_IN, PERIODIC_TABLE_P_BASE, &y),
                    (PHASE_X_IN, PERIODIC_TABLE_Q_BASE, &x),
                    (PHASE_Y_IN, PERIODIC_TABLE_P_BASE, &x),
                    (PHASE_Y_IN, PERIODIC_TABLE_Q_BASE, &y),
                ] {
                    for (k, &value) in constant.iter().enumerate() {
                        columns[table_col(base, entry, k)][first_row + phase] = value;
                    }
                }
            }
        }
        columns
    }

    #[test]
    fn the_export_rebuilds_the_periodic_columns_of_the_prover() {
        let rebuilt = decode(&export_periodic_columns());
        let real = seed_chain_periodic_columns();
        assert_eq!(rebuilt.len(), real.len());
        for (col, (a, b)) in rebuilt.iter().zip(real).enumerate() {
            assert_eq!(a, b, "periodic column {col} differs");
        }
    }
}
