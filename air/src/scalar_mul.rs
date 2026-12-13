//! Layout and arithmetic of the rows that prove `pk = scalar · B`.
//!
//! The scalar multiplication follows the two SHA-512 segments and reuses their columns.
//! It is a fixed-base window method: the scalar is read four bits at a time, and each of
//! the [`WINDOW_COUNT`] steps adds one point of a public table to an affine accumulator
//! `(x, y)`, with the complete twisted Edwards addition law.  Writing `(X, Y)` for the
//! table point, `D = d·X·Y` for its table constant and `t = x·y`, one step proves four
//! identities modulo `q = 2²⁵⁵ − 19`:
//!
//! ```text
//! w          = D·t
//! x'·(1 + w) = x·Y + y·X
//! y'·(1 − w) = y·Y + x·X
//! t'         = x'·y'
//! ```
//!
//! ## Rows
//!
//! A row holds one 255-bit value as bits, or the carries of one identity.  A step takes
//! [`STEP_ROWS`] rows, one per phase:
//!
//! | Phase | Bits | Work |
//! |---|---|---|
//! | [`PHASE_T`] | `t` | closes `t = x·y`, starts `w = D·t` |
//! | [`PHASE_CHECK_T`] | carries | checks `t = x·y` |
//! | [`PHASE_W`] | `w` | closes `w = D·t` |
//! | [`PHASE_CHECK_W`] | carries | checks `w = D·t` |
//! | [`PHASE_X_IN`] | `x` | starts both right-hand sides |
//! | [`PHASE_Y_IN`] | `y` | completes both right-hand sides |
//! | [`PHASE_X_OUT`] | `x'` | closes the identity for `x'` |
//! | [`PHASE_CHECK_X`] | carries | checks the identity for `x'` |
//! | [`PHASE_Y_OUT`] | `y'` | closes the identity for `y'` |
//! | [`PHASE_CHECK_Y`] | carries | checks the identity for `y'` |
//! | [`PHASE_XY`] | `x'` | starts `t' = x'·y'` |
//!
//! The last step has no [`PHASE_XY`] row.  Two final rows take its place: they show that
//! the accumulator is reduced modulo `q` and bind it to the public key.
//!
//! ## Checking an identity
//!
//! An identity is checked as an integer equation `terms = quotient · q`.  Its terms are
//! collected in an accumulator of [`ACC_GROUPS`] registers, one per group of
//! [`GROUP_BITS`] bits of the result: the bit at position `j` of a term goes to group
//! `j / GROUP_BITS` with weight `2^(j % GROUP_BITS)`, and a position past bit 254 folds
//! back to the bottom with weight 19, because `2²⁵⁵ ≡ 19`.  A product of two values takes
//! one of them as bits and the other as [`NIBBLES`] four-bit digits, so every coefficient
//! stays small enough for a group to fit a field element.  The check row then holds the
//! quotient and the carry out of every group as bits, and requires each group to carry
//! exactly into the next.  See [`CarryShape`] for the bounds that make this sound.
//!
//! ## Registers
//!
//! Values that outlive their row travel in registers, which are ordinary columns copied
//! from row to row:
//!
//! * the nibble register: the digits of `w`, then of `y'`, taken from their bit rows;
//! * two accumulators, each shared by two identities that are never open together;
//! * two buses, which tie the rows that hold `x` and `y` as bits to one another;
//! * the digit register, which ties the window digits to the scalar.
//!
//! The scalar is the first half of the key-expansion digest.  It sits in the payload
//! register as sixteen 16-bit limbs; four consecutive steps consume one limb.

use alloc::vec::Vec;

use p3_field::{Algebra, PrimeCharacteristicRing};
use p3_koala_bear::KoalaBear;

use crate::columns::{
    LIMB_BASE, PAYLOAD_BASE, PERIODIC_SHA_WIDTH, SCALAR_MUL_EXTRA_BASE, SCALAR_MUL_EXTRA_COLS,
    SEGMENT_ROWS,
};
use crate::{FIELD_BITS, SEGMENT_COUNT, WINDOW_COUNT};

// ─── Rows ────────────────────────────────────────────────────────────────────

/// Number of rows a step takes.
pub const STEP_ROWS: usize = 11;

/// Number of rows of the scalar multiplication: every step, with the last step's
/// [`PHASE_XY`] row replaced by the two final rows.
pub const SCALAR_MUL_ROWS: usize = WINDOW_COUNT * STEP_ROWS + 1;

/// First row of the scalar multiplication.
pub const FIRST_ROW: usize = SEGMENT_COUNT * SEGMENT_ROWS;

/// Row that shows the final `x` is reduced and binds its parity.
pub const FINAL_X_ROW: usize = FIRST_ROW + WINDOW_COUNT * STEP_ROWS - 1;

/// Row that shows the final `y` is reduced and binds it.
pub const FINAL_Y_ROW: usize = FINAL_X_ROW + 1;

/// Row holding `t = x·y` of the accumulator, as bits.
pub const PHASE_T: usize = 0;
/// Carry row of `t = x·y`.
pub const PHASE_CHECK_T: usize = 1;
/// Row holding `w = D·t`, as bits.
pub const PHASE_W: usize = 2;
/// Carry row of `w = D·t`.
pub const PHASE_CHECK_W: usize = 3;
/// Row holding the accumulator's `x`, as bits.
pub const PHASE_X_IN: usize = 4;
/// Row holding the accumulator's `y`, as bits.
pub const PHASE_Y_IN: usize = 5;
/// Row holding the sum's `x'`, as bits.
pub const PHASE_X_OUT: usize = 6;
/// Carry row of the identity for `x'`.
pub const PHASE_CHECK_X: usize = 7;
/// Row holding the sum's `y'`, as bits.
pub const PHASE_Y_OUT: usize = 8;
/// Carry row of the identity for `y'`.
pub const PHASE_CHECK_Y: usize = 9;
/// Row holding `x'` as bits again, beside the nibbles of `y'`.
pub const PHASE_XY: usize = 10;

// ─── Columns ─────────────────────────────────────────────────────────────────

/// A value row holds its value in the first [`FIELD_BITS`] columns, least significant first.
pub const VALUE_BITS: usize = FIELD_BITS;

/// First of the carry bits of the addition `value + 19` that a final row performs.
pub const CANONICAL_CARRY_BASE: usize = VALUE_BITS;

/// Number of magnitudes a signed window digit takes: `0` to `8`.
pub const DIGIT_MAGNITUDES: usize = 9;

/// Number of table points a window holds: the multiples `1` to `8` of its base.  The
/// magnitude `0` selects the neutral element, whose constants are not stored.
pub const TABLE_ENTRIES: usize = DIGIT_MAGNITUDES - 1;

/// First of the [`DIGIT_MAGNITUDES`] one-hot bits that select a positive digit's magnitude,
/// and with it the table point.  The next [`DIGIT_MAGNITUDES`] columns, from [`HOT_NEG_BASE`],
/// do the same for a negative digit, so that exactly one of the 18 bits is set, and the sign
/// is the sum of the second nine.
///
/// The bits sit past the carry bits of the product rows, so the rows from [`PHASE_T`] to
/// [`PHASE_Y_IN`], which carry them, can hold those too.  Their columns are bit columns,
/// which the AIR constrains to bits on every row.  Keeping the sign in the selection, rather
/// than in a column of its own that multiplies the table constants, is what keeps the degree
/// of the constraints down: a constant is selected by `Σ (pos - neg) · column`.
pub const HOT_BASE: usize = PRODUCT_SHAPE.bits();

/// First of the one-hot bits that select a negative digit's magnitude.
pub const HOT_NEG_BASE: usize = HOT_BASE + DIGIT_MAGNITUDES;

/// The carry the recoding takes from the window below, kept from the row of [`PHASE_T`] to the
/// row of [`PHASE_XY`].  It sits past the carry bits of every row, in the bit columns.
pub const CARRY_IN_COL: usize = X_SHAPE.bits();

/// The carry the recoding hands to the window above.
pub const CARRY_OUT_COL: usize = CARRY_IN_COL + 1;

/// Number of bits that carry what clamping drops from the first and the last window.
pub const JUNK_BITS: usize = 4;

/// First of the [`JUNK_BITS`] bits that hold the raw digit of the first and the last window,
/// on their [`PHASE_T`] row, which has free bit columns after its value.
///
/// Clamping keeps only part of the hash nibble in those two windows, so the raw nibble is
/// not a function of the signed digit.  These bits are the raw nibble, least significant
/// first, and the constraints tie the clamped part of them to the digit.
pub const JUNK_BASE: usize = VALUE_BITS;

const _: () = {
    assert!(JUNK_BASE + JUNK_BITS <= HOT_BASE);
    assert!(HOT_NEG_BASE + DIGIT_MAGNITUDES <= CARRY_IN_COL);
    assert!(Y_SHAPE.bits() == X_SHAPE.bits());
    assert!(CARRY_OUT_COL < LIMB_BASE);
};

/// Number of four-bit digits of a field element.
pub const NIBBLES: usize = FIELD_BITS.div_ceil(4);

/// First column of the nibble register.
pub const NIBBLE_BASE: usize = LIMB_BASE;

/// Number of bits of an identity that one accumulator register collects.
pub const GROUP_BITS: usize = 14;

/// Number of registers of an accumulator.
pub const ACC_GROUPS: usize = FIELD_BITS.div_ceil(GROUP_BITS);

/// First column of each accumulator.
///
/// The first serves `t = x·y` and the identity for `x'`; the second serves `w = D·t` and
/// the identity for `y'`.
pub const ACC_BASE: [usize; 2] = [NIBBLE_BASE + NIBBLES, NIBBLE_BASE + NIBBLES + ACC_GROUPS];

/// Number of bits in a bus limb.  The canonical-form check adds a carry bit on top of a limb
/// (`limb + carry · 2^width`), and that sum must stay below the field modulus, or the check
/// wraps and accepts a second decomposition of the same value.
pub const BUS_LIMB_BITS: usize = 29;

/// Number of limbs of a bus.
pub const BUS_LIMBS: usize = FIELD_BITS.div_ceil(BUS_LIMB_BITS);

/// First column of the bus that holds the accumulator's `x`.
pub const BUS_X_BASE: usize = ACC_BASE[1] + ACC_GROUPS;

/// Column of the digit register.
pub const DIGITS_COL: usize = BUS_X_BASE + BUS_LIMBS;

/// Columns of the bus that holds the accumulator's `y`: what is left before the payload
/// register, then the columns the scalar multiplication adds to the trace.
pub const BUS_Y_COLS: [usize; BUS_LIMBS] = {
    let mut cols = [0; BUS_LIMBS];
    let mut i = 0;
    while i < BUS_LIMBS {
        let before_payload = PAYLOAD_BASE - (DIGITS_COL + 1);
        cols[i] = if i < before_payload {
            DIGITS_COL + 1 + i
        } else {
            SCALAR_MUL_EXTRA_BASE + i - before_payload
        };
        i += 1;
    }
    cols
};

const _: () = {
    assert!(PAYLOAD_BASE - (DIGITS_COL + 1) + SCALAR_MUL_EXTRA_COLS == BUS_LIMBS);
    assert!(CANONICAL_CARRY_BASE + BUS_LIMBS <= HOT_BASE);
    // The canonical-form check sums below `2^(BUS_LIMB_BITS + 1)`, which must not reach p.
    assert!(1_u64 << (BUS_LIMB_BITS + 1) < 2_130_706_433);
};

// ─── Periodic columns ────────────────────────────────────────────────────────

/// 1 on the first row of the scalar multiplication, 0 elsewhere.
pub const PERIODIC_START: usize = PERIODIC_SHA_WIDTH;

/// First of [`STEP_ROWS`] selectors: selector `i` is 1 on the rows of phase `i`.
pub const PERIODIC_PHASE_BASE: usize = PERIODIC_START + 1;

/// 1 on [`FINAL_X_ROW`], 0 elsewhere.
pub const PERIODIC_FINAL_X: usize = PERIODIC_PHASE_BASE + STEP_ROWS;

/// 1 on [`FINAL_Y_ROW`], 0 elsewhere.
pub const PERIODIC_FINAL_Y: usize = PERIODIC_FINAL_X + 1;

/// 1 on the [`PHASE_T`] row of a step that starts a scalar limb, 0 elsewhere.
pub const PERIODIC_LIMB_START: usize = PERIODIC_FINAL_Y + 1;

/// First of [`SCALAR_LIMBS`] selectors: selector `i` is 1 on the [`PHASE_CHECK_T`] row of
/// the step that completes scalar limb `i`.
pub const PERIODIC_LIMB_CHECK_BASE: usize = PERIODIC_LIMB_START + 1;

/// On the [`PHASE_T`] row of each step, the weight of the step's raw nibble in its scalar
/// limb; see [`digit_weight`].  0 elsewhere.
pub const PERIODIC_DIGIT_WEIGHT: usize = PERIODIC_LIMB_CHECK_BASE + SCALAR_LIMBS;

/// 1 on the [`PHASE_T`] row of the last step, 0 elsewhere.
pub const PERIODIC_LAST_STEP: usize = PERIODIC_DIGIT_WEIGHT + 1;

/// First column of the first table slot; see [`table_col`].
///
/// A slot holds one constant of every table point of the row's step, as nibbles:
/// `D` on [`PHASE_T`], `Y` on [`PHASE_X_IN`] and `X` on [`PHASE_Y_IN`].  The points are the
/// multiples `1` to `8` of the window's base; the neutral element has no columns, because
/// its constants are `0` and `1` and the AIR writes them down itself.
pub const PERIODIC_TABLE_P_BASE: usize = PERIODIC_LAST_STEP + 1;

/// First column of the second table slot: `X` on [`PHASE_X_IN`] and `Y` on [`PHASE_Y_IN`].
pub const PERIODIC_TABLE_Q_BASE: usize = PERIODIC_TABLE_P_BASE + TABLE_ENTRIES * NIBBLES;

/// Total number of periodic columns.
pub const PERIODIC_WIDTH: usize = PERIODIC_TABLE_Q_BASE + TABLE_ENTRIES * NIBBLES;

/// The periodic column of `nibble` of table point `entry`, in the slot starting at `base`.
/// Table point `entry` is the multiple `entry + 1` of the window's base.
pub fn table_col(base: usize, entry: usize, nibble: usize) -> usize {
    base + entry * NIBBLES + nibble
}

// ─── Scalar windows ──────────────────────────────────────────────────────────

/// Number of 16-bit limbs of the scalar in the payload register.
pub const SCALAR_LIMBS: usize = 16;

/// Number of steps that consume one scalar limb.
pub const STEPS_PER_LIMB: usize = WINDOW_COUNT / SCALAR_LIMBS;

/// The scalar window that step `step` adds, counted from the least significant.
///
/// The steps run from the least significant window up, because the recoding of a window
/// takes a carry from the one below.
pub const fn step_window(step: usize) -> usize {
    step
}

/// The scalar limb that step `step` completes or contributes to.
///
/// The payload register holds the digest as big-endian words of four limbs, least
/// significant limb first, while the scalar reads the same bytes little-endian: the four
/// windows of a limb are the two bytes `2g` and `2g + 1` of the digest, and limb `g` of the
/// scalar order is limb `3 - g % 4` of word `g / 4`.
pub const fn step_limb(step: usize) -> usize {
    let group = step / STEPS_PER_LIMB;
    4 * (group / 4) + 3 - group % 4
}

/// The weight of a step's raw nibble in its limb.
///
/// A limb is `byte(2g) · 256 + byte(2g + 1)`, and the windows of the four steps are the low
/// and the high nibble of the first byte, then of the second.
pub const fn digit_weight(step: usize) -> u32 {
    [256, 4096, 1, 16][step % STEPS_PER_LIMB]
}

// ─── Carry rows ──────────────────────────────────────────────────────────────

/// How a check row stores the quotient and the carries of its identity.
///
/// Each is a field of `width` bits holding its value plus `offset`, so it ranges over
/// `[−offset, 2^width − offset)`.  The fields follow one another from column 0: the carry
/// out of each group but the last, then the quotient.
///
/// Soundness needs the two sides of every carry equation to differ by less than the field
/// modulus over these ranges, so that an equation holding in the field holds over the
/// integers.  A unit test checks that against the coefficient bounds of each identity.
#[derive(Clone, Copy, Debug)]
pub struct CarryShape {
    pub width: usize,
    pub offset: u32,
}

impl CarryShape {
    /// Number of bit columns the shape takes.
    pub const fn bits(self) -> usize {
        ACC_GROUPS * self.width
    }
}

/// Number of carries of an identity: one out of every group but the last.
pub const CARRIES: usize = ACC_GROUPS - 1;

/// Largest coefficient a product of bits and nibbles puts on one bit position, after folding.
pub const PRODUCT_BOUND: u32 = 15 * 19 * NIBBLES as u32;

/// The same for a product of bits and the balanced digits of a table constant that the sign
/// of the window digit negates, which lie in `[-7, 8]`.  The sign flips the product, so its
/// coefficients range over `[-SIGNED_PRODUCT_BOUND, SIGNED_PRODUCT_BOUND]`.
pub const SIGNED_PRODUCT_BOUND: u32 = 8 * 19 * NIBBLES as u32;

/// Slack the offsets leave below the smallest coefficient, for the quotient's own terms.
const SHAPE_SLACK: u32 = 512;

/// Shape for `t = x·y` and `w = D·t`: one product, minus a value.  The product of the second
/// identity is signed.
pub const PRODUCT_SHAPE: CarryShape = CarryShape {
    width: 15,
    offset: SIGNED_PRODUCT_BOUND + 1 + SHAPE_SLACK,
};

/// Shape for `x' + x'·w − x·Y ∓ y·X`, with the sign of the digit on the last product.
pub const X_SHAPE: CarryShape = CarryShape {
    width: 16,
    offset: PRODUCT_BOUND + SIGNED_PRODUCT_BOUND + SHAPE_SLACK,
};

/// Shape for `y' − y'·w − y·Y ∓ x·X`, with the sign of the digit on the last product.
pub const Y_SHAPE: CarryShape = CarryShape {
    width: 16,
    offset: 2 * PRODUCT_BOUND + SIGNED_PRODUCT_BOUND + SHAPE_SLACK,
};

/// Group that takes the `−quotient · 2²⁵⁵` term of `quotient · q`.
pub const QUOTIENT_GROUP: usize = FIELD_BITS / GROUP_BITS;

/// Weight of the quotient within [`QUOTIENT_GROUP`].
pub const QUOTIENT_WEIGHT: u32 = 1 << (FIELD_BITS % GROUP_BITS);

// ─── Arithmetic shared by the constraints and the trace builder ──────────────

/// One accumulator's worth of values.
pub type Groups<R> = [R; ACC_GROUPS];

/// `Σ bits[i] · 2^i`.
pub fn pack<R: PrimeCharacteristicRing>(bits: &[R]) -> R {
    let mut value = R::ZERO;
    for (i, bit) in bits.iter().enumerate() {
        value += bit.clone() * R::from_u32(1 << i);
    }
    value
}

/// The `width`-bit digits of a value given as bits, least significant first.
pub fn digits<R: PrimeCharacteristicRing>(bits: &[R], width: usize) -> Vec<R> {
    bits.chunks(width).map(pack).collect()
}

/// The accumulator terms of a value given as bits.
pub fn value_groups<R: PrimeCharacteristicRing>(bits: &[R]) -> Groups<R> {
    value_groups_in(bits, 0..ACC_GROUPS)
}

/// [`value_groups`] for the groups in `wanted` only: the others are zero.
pub fn value_groups_in<R: PrimeCharacteristicRing>(
    bits: &[R],
    wanted: core::ops::Range<usize>,
) -> Groups<R> {
    core::array::from_fn(|group| {
        if wanted.contains(&group) {
            pack(&bits[group * GROUP_BITS..bits.len().min((group + 1) * GROUP_BITS)])
        } else {
            R::ZERO
        }
    })
}

/// The accumulator terms of the product of a value given as bits and a value given as nibbles.
pub fn product_groups<R: Algebra<KoalaBear>>(bits: &[R], nibbles: &[R]) -> Groups<R> {
    product_groups_in(bits, nibbles, 0..ACC_GROUPS)
}

/// The highest position a nibble's product reaches is `254 + 4 · (NIBBLES − 1)`, which folds
/// to position `FOLD_REACH − 1`; a group that starts at or beyond `FOLD_REACH` has no folded
/// terms.
const FOLD_REACH: usize = 4 * (NIBBLES - 1);

/// [`product_groups`] for the groups in `wanted` only: the others are zero.
///
/// Each group costs about the same, so a verifier with little room can take the groups in
/// turn.
///
/// The product's term for group `g` is `sum_n nibbles[n] * S(n, g)`, where `S(n, g)` adds
/// the bits whose product with nibble `n` lands in group `g`, each with its weight.  The
/// weights are consecutive powers of two, so `S(n, g)` is a window of 14 consecutive bits
/// read as a number, and the bits that fold past bit 254 form a second window that comes
/// in times 19.  Every window is a difference of two suffix sums of the bits, which are
/// computed once, so the products of two field elements are the 64 of each group instead of
/// one for every bit.
pub fn product_groups_in<R: Algebra<KoalaBear>>(
    bits: &[R],
    nibbles: &[R],
    wanted: core::ops::Range<usize>,
) -> Groups<R> {
    let len = bits.len();
    // `suffix[j] = sum_{i >= j} 2^(i - j) bits[i]`, so that `suffix[len]` is zero.
    let mut suffix = alloc::vec![R::ZERO; len + 1];
    for j in (0..len).rev() {
        suffix[j] = bits[j].clone() + suffix[j + 1].double();
    }
    // The powers of two the windows scale by: up to the number of bits, and the shifts of the
    // windows that start before the first bit.
    let mut powers = Vec::with_capacity(len + 4 * NIBBLES);
    let mut power = KoalaBear::ONE;
    for _ in 0..len + 4 * NIBBLES {
        powers.push(power);
        power = power.double();
    }
    let two_to = |power: usize| powers[power];
    // `sum_{k < length} 2^k bits[start + k]`, for the bits that exist.
    let window = |start: isize, length: usize| -> R {
        let first = start.max(0) as usize;
        let end = (start + length as isize).clamp(0, len as isize) as usize;
        if first >= end {
            return R::ZERO;
        }
        let sum = suffix[first].clone() - suffix[end].clone() * two_to(end - first);
        if start < 0 {
            sum * two_to((-start) as usize)
        } else {
            sum
        }
    };

    // The pairs of a group and a nibble that start at the same bit share the window, as a
    // start is `14 g - 4 n`, so the windows are cached by their start.  A start is at least
    // `-4 (NIBBLES - 1)` and, folded, at most `FIELD_BITS + 14 (ACC_GROUPS - 1)`.
    let lowest = 4 * (NIBBLES as isize - 1);
    let slots = (lowest as usize) + FIELD_BITS + GROUP_BITS * ACC_GROUPS + 1;
    let mut direct_cache: Vec<Option<R>> = alloc::vec![None; slots];
    let mut folded_cache: Vec<Option<R>> = alloc::vec![None; slots];

    let mut groups: Groups<R> = core::array::from_fn(|_| R::ZERO);
    for group in wanted {
        // Group `g` holds positions `14 g ..` of the sum, fewer in the last group.
        let direct_length = GROUP_BITS.min(FIELD_BITS - group * GROUP_BITS);
        // Only the last group is shorter, and it has no folded part.
        let cacheable = direct_length == GROUP_BITS;
        for (n, nibble) in nibbles.iter().enumerate() {
            let start = (group * GROUP_BITS) as isize - 4 * n as isize;
            let slot = (start + lowest) as usize;
            let mut terms = if cacheable {
                direct_cache[slot]
                    .get_or_insert_with(|| window(start, direct_length))
                    .clone()
            } else {
                window(start, direct_length)
            };
            // The folded bits sit 255 further on, and a position past bit 254 is worth 19
            // times its place; the last group has none.
            if group * GROUP_BITS < FOLD_REACH {
                let folded = folded_cache[slot]
                    .get_or_insert_with(|| window(start + FIELD_BITS as isize, GROUP_BITS))
                    .clone();
                terms += folded * KoalaBear::new(19);
            }
            groups[group] += nibble.clone() * terms;
        }
    }
    groups
}

/// The straightforward form of [`product_groups_in`], for the tests to compare it with.
#[cfg(test)]
fn product_groups_reference<R: PrimeCharacteristicRing>(bits: &[R], nibbles: &[R]) -> Groups<R> {
    let scaled = |factor: u32| -> Vec<[R; GROUP_BITS]> {
        nibbles
            .iter()
            .map(|nibble| {
                core::array::from_fn(|shift| nibble.clone() * R::from_u32(factor << shift))
            })
            .collect()
    };
    let (direct, folded) = (scaled(1), scaled(19));
    let mut groups: Groups<R> = core::array::from_fn(|_| R::ZERO);
    for (i, bit) in bits.iter().enumerate() {
        let mut partial: Groups<R> = core::array::from_fn(|_| R::ZERO);
        for nibble in 0..nibbles.len() {
            let position = i + 4 * nibble;
            let (position, terms) = if position < FIELD_BITS {
                (position, &direct)
            } else {
                (position - FIELD_BITS, &folded)
            };
            partial[position / GROUP_BITS] += terms[nibble][position % GROUP_BITS].clone();
        }
        for (group, partial) in groups.iter_mut().zip(partial) {
            *group += bit.clone() * partial;
        }
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeField32;

    #[test]
    fn product_groups_match_the_straightforward_form() {
        // Arbitrary field elements stand in for bits and nibbles: the identity is
        // polynomial, so it holds for any values.
        let mut state = 0x9e37_79b9_u32;
        let mut next = || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            KoalaBear::from_u32(state >> 1)
        };
        let bits: Vec<KoalaBear> = (0..VALUE_BITS).map(|_| next()).collect();
        let nibbles: Vec<KoalaBear> = (0..NIBBLES).map(|_| next()).collect();
        let reference = product_groups_reference(&bits, &nibbles);
        assert_eq!(product_groups(&bits, &nibbles), reference);
        // Taking the groups in turn gives the same terms.
        for wanted in [0..5, 5..10, 10..15, 15..ACC_GROUPS] {
            let part = product_groups_in(&bits, &nibbles, wanted.clone());
            for group in 0..ACC_GROUPS {
                let expected = if wanted.contains(&group) {
                    reference[group]
                } else {
                    KoalaBear::ZERO
                };
                assert_eq!(part[group], expected, "group {group} of {wanted:?}");
            }
        }
    }

    #[test]
    fn steps_cover_every_limb_once_and_weigh_its_nibbles() {
        let mut seen = [0; SCALAR_LIMBS];
        for step in 0..WINDOW_COUNT {
            seen[step_limb(step)] += 1;
        }
        assert!(seen.iter().all(|&steps| steps == STEPS_PER_LIMB));

        // The weights of the four steps of a limb are the four nibbles of 16 bits.
        for first in (0..WINDOW_COUNT).step_by(STEPS_PER_LIMB) {
            let mut weights: Vec<u32> = (first..first + STEPS_PER_LIMB).map(digit_weight).collect();
            weights.sort_unstable();
            assert_eq!(weights, [1, 16, 256, 4096]);
        }
    }

    /// Every carry equation reads `group + carry_in = 2^GROUP_BITS · carry_out`.  Over the
    /// ranges the bit columns allow, the two sides must differ by less than the field
    /// modulus, and the honest carries and quotient must fit their fields.
    #[test]
    fn carry_shapes_are_sound_and_complete() {
        let product = i64::from(PRODUCT_BOUND);
        let signed = i64::from(SIGNED_PRODUCT_BOUND);
        // Per bit position: the smallest and largest coefficient of each identity.
        for (shape, lowest, highest) in [
            (PRODUCT_SHAPE, -signed - 1, product),
            (X_SHAPE, -product - signed, product + signed + 1),
            (Y_SHAPE, -2 * product - signed, signed + 1),
        ] {
            let offset = i64::from(shape.offset);
            let (field_min, field_max) = (-offset, (1_i64 << shape.width) - 1 - offset);
            // The quotient's own terms: 19 times it in the lowest group, and its weight
            // in the group that holds bit 255.
            let quotient_terms = 19 * field_min.abs().max(field_max);
            let weight = (1_i64 << GROUP_BITS) - 1;
            let (group_min, group_max) = (
                lowest * weight - quotient_terms,
                highest * weight + quotient_terms,
            );

            let most_negative = group_min + field_min - (field_max << GROUP_BITS);
            let most_positive = group_max + field_max - (field_min << GROUP_BITS);
            let modulus = i64::from(KoalaBear::ORDER_U32);
            assert!(most_positive < modulus && -most_negative < modulus);

            // An honest carry or quotient is at most one coefficient, plus a little for
            // the quotient's terms.
            let slack = i64::from(SHAPE_SLACK) / 2;
            assert!(lowest - slack >= field_min && highest + slack <= field_max);
        }
    }

    /// The scalars that the windows of the constraints add up to for a digest, as 16-bit
    /// digits with the carry that is left, so that equal scalars compare equal.
    ///
    /// A window `u = d + 16·c_out − c_in` with `|d| <= 8` must meet the limb check, which
    /// weighs the raw nibbles of a limb by [`digit_weight`], and the clamping of the first and
    /// the last window.  With `pinned`, the carry out is the one the constraints fix: set
    /// exactly when the digit is negative, or zero below a carry.
    fn allowed_scalars(digest: &[u8; 32], pinned: bool) -> alloc::collections::BTreeSet<Vec<i64>> {
        use alloc::collections::BTreeMap;
        use alloc::collections::BTreeSet;
        use alloc::vec;

        let raw: Vec<i64> = digest
            .iter()
            .flat_map(|&b| [i64::from(b & 15), i64::from(b >> 4)])
            .collect();
        let limb_of = |g: usize| i64::from(digest[2 * g]) * 256 + i64::from(digest[2 * g + 1]);
        let mut clamped = raw.clone();
        clamped[0] &= 8;
        clamped[WINDOW_COUNT - 1] = (raw[WINDOW_COUNT - 1] & 3) | 4;

        // (carry in, carry of the sum so far) -> digits so far.
        let mut states: BTreeMap<(i64, i64), BTreeSet<Vec<i64>>> = BTreeMap::new();
        states.insert((0, 0), BTreeSet::from([vec![]]));
        for g in 0..SCALAR_LIMBS {
            // Every way the four windows of limb `g` can go, from a carry in.
            let mut next: BTreeMap<(i64, i64), BTreeSet<Vec<i64>>> = BTreeMap::new();
            for ((cin0, sum_carry), prefixes) in &states {
                let mut ways = vec![(*cin0, 0_i64, 0_i64)];
                for k in 0..STEPS_PER_LIMB {
                    let i = STEPS_PER_LIMB * g + k;
                    let mut more = Vec::new();
                    for &(cin, limb, value) in &ways {
                        for d in -8..=8_i64 {
                            for cout in 0..=1_i64 {
                                let rule = i64::from(d < 0) | (i64::from(d == 0) & cin);
                                if (pinned && cout != rule) || (i == WINDOW_COUNT - 1 && cout == 1)
                                {
                                    continue;
                                }
                                let u = d + 16 * cout - cin;
                                if (i == 0 || i == WINDOW_COUNT - 1) && u != clamped[i] {
                                    continue;
                                }
                                let digit = if i == 0 || i == WINDOW_COUNT - 1 {
                                    raw[i]
                                } else {
                                    u
                                };
                                let weight = i64::from(digit_weight(i));
                                more.push((cout, limb + weight * digit, value + (u << (4 * k))));
                            }
                        }
                    }
                    ways = more;
                }
                for (cout, limb, value) in ways {
                    if limb != limb_of(g) {
                        continue;
                    }
                    let total = value + sum_carry;
                    let key = (cout, total.div_euclid(1 << 16));
                    for prefix in prefixes {
                        let mut digits = prefix.clone();
                        digits.push(total.rem_euclid(1 << 16));
                        next.entry(key).or_default().insert(digits);
                    }
                }
            }
            states = next;
        }
        states
            .into_iter()
            .filter(|((cout, _), _)| *cout == 0)
            .flat_map(|((_, carry), set)| {
                set.into_iter().map(move |mut digits| {
                    digits.push(carry);
                    digits
                })
            })
            .collect()
    }

    /// The windows of the constraints stand for one scalar, the clamped one.  Without the rule
    /// that fixes the carry out, a window could leave `[0, 15]` and move value from one byte
    /// of a limb to the other.
    #[test]
    fn the_windows_leave_no_slack_in_the_scalar() {
        let digests: [[u8; 32]; 3] = [
            core::array::from_fn(|i| (i * 37 + 11) as u8),
            core::array::from_fn(|i| (i * 91 + 200) as u8),
            [0xff; 32],
        ];
        for digest in digests {
            assert_eq!(allowed_scalars(&digest, true).len(), 1, "{digest:?}");
            assert!(allowed_scalars(&digest, false).len() > 1, "{digest:?}");
        }
    }
}
