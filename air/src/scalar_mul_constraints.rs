//! Constraints of the scalar-multiplication rows.  The `scalar_mul` module describes the
//! rows, the registers and the identities these constraints enforce.

use alloc::vec::Vec;

use p3_air::{AirBuilder, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;

use crate::columns::PAYLOAD_BASE;
use crate::scalar_mul::{
    ACC_BASE, ACC_GROUPS, BUS_LIMB_BITS, BUS_LIMBS, BUS_X_BASE, BUS_Y_COLS, CANONICAL_CARRY_BASE,
    CARRIES, CARRY_IN_COL, CARRY_OUT_COL, CarryShape, DIGIT_MAGNITUDES, DIGITS_COL, GROUP_BITS,
    Groups, HOT_BASE, HOT_NEG_BASE, JUNK_BASE, JUNK_BITS, NIBBLE_BASE, NIBBLES,
    PERIODIC_DIGIT_WEIGHT, PERIODIC_FINAL_X, PERIODIC_FINAL_Y, PERIODIC_LAST_STEP,
    PERIODIC_LIMB_CHECK_BASE, PERIODIC_LIMB_START, PERIODIC_PHASE_BASE, PERIODIC_START,
    PERIODIC_TABLE_P_BASE, PERIODIC_TABLE_Q_BASE, PHASE_CHECK_T, PHASE_CHECK_W, PHASE_CHECK_X,
    PHASE_CHECK_Y, PHASE_T, PHASE_W, PHASE_X_IN, PHASE_X_OUT, PHASE_XY, PHASE_Y_IN, PHASE_Y_OUT,
    PRODUCT_SHAPE, QUOTIENT_GROUP, QUOTIENT_WEIGHT, SCALAR_LIMBS, STEP_ROWS, VALUE_BITS, X_SHAPE,
    Y_SHAPE, digits, pack, product_groups_in, table_col, value_groups_in,
};

/// Number of public values that bind the public key: the limbs of `y`, then the parity of `x`.
pub const PUBLIC_KEY_VALUES: usize = BUS_LIMBS + 1;

/// Number of sections [`eval_scalar_mul_section`] splits the constraints into: the pieces of
/// the next-accumulator constraints, then four more.
pub const SCALAR_MUL_SECTIONS: usize = ACCUMULATOR_PIECES + 4;

/// A group of accumulator terms that a next-accumulator constraint adds.
#[derive(Clone, Copy)]
enum Term {
    /// The current value of accumulator `slot`.
    Acc(usize),
    /// The row's value, as accumulator groups.
    Value,
    /// The product of the row's value and the nibble register.
    ByNibbles,
    /// The product of the row's value and the selected constant of the first table slot.
    ByP,
    /// [`Term::ByP`] for a constant that the sign of the digit negates.
    ByPSigned,
    /// The product of the row's value and the selected constant of the second table slot.
    ByQ,
    /// [`Term::ByQ`] for a constant that the sign of the digit negates.
    ByQSigned,
}

/// A constraint that gives an accumulator its value on the row after a phase: `(phase, slot,
/// signed terms)`.
type NextAccumulator = (usize, usize, &'static [(i32, Term)]);

/// The next-accumulator constraints, in the order they are folded.
///
/// The entries that need the same product are next to one another, so that one piece
/// computes the product once for all of them: the product of the row's value and a table
/// slot costs far more than the rest of an entry.
const NEXT_ACCUMULATORS: [NextAccumulator; 13] = [
    // The entries without a product.
    // t = x·y closes; w = D·t closes.
    (PHASE_T, 0, &[(1, Term::Acc(0)), (-1, Term::Value)]),
    (PHASE_CHECK_T, 1, &[(1, Term::Acc(1))]),
    (PHASE_W, 1, &[(1, Term::Acc(1)), (-1, Term::Value)]),
    (PHASE_X_OUT, 1, &[(1, Term::Acc(1))]),
    (PHASE_CHECK_X, 1, &[(1, Term::Acc(1))]),
    // The entries by the first table slot, as the sign of the digit negates it: w = D·t
    // opens, and the `X` of y·X.
    (PHASE_T, 1, &[(1, Term::ByPSigned)]),
    (PHASE_Y_IN, 0, &[(1, Term::Acc(0)), (-1, Term::ByPSigned)]),
    // The `Y` of x·Y, which the sign leaves.
    (PHASE_X_IN, 0, &[(-1, Term::ByP)]),
    // The `X` of x·X, which the sign negates, and the `Y` of y·Y, which it leaves.
    (PHASE_X_IN, 1, &[(-1, Term::ByQSigned)]),
    (PHASE_Y_IN, 1, &[(1, Term::Acc(1)), (-1, Term::ByQ)]),
    // The entries by the nibbles: x' + x'·w and y' − y'·w close the right-hand sides, and
    // t' = x'·y' opens.
    (
        PHASE_X_OUT,
        0,
        &[(1, Term::Acc(0)), (1, Term::Value), (1, Term::ByNibbles)],
    ),
    (
        PHASE_Y_OUT,
        1,
        &[(1, Term::Acc(1)), (1, Term::Value), (-1, Term::ByNibbles)],
    ),
    (PHASE_XY, 0, &[(1, Term::ByNibbles)]),
];

/// How the entries of [`NEXT_ACCUMULATORS`] are cut into pieces, in order: the first entry,
/// the number of entries, and whether the piece is cut by groups.
///
/// The entries without a product stay whole in one piece.  Each product is shared by the
/// entries of its piece, so the piece computes it once, and is cut into [`GROUP_CHUNKS`]
/// pieces of groups.  The cut changes the order the constraints are folded in (a chunk adds
/// its groups of every entry before the next chunk starts), but not the set of constraints;
/// the prover and the verifier both fold in the order of the sections.  Every chunk of a product piece computes the selected table
/// constants again, so fewer chunks cost less, and more chunks take less memory.
const PIECE_PLAN: [(usize, usize, bool); 6] = [
    (0, 5, false),
    (5, 2, true),
    (7, 1, true),
    (8, 1, true),
    (9, 1, true),
    (10, 3, true),
];

/// The groups of one chunk of a product entry.
const GROUP_CHUNK: usize = ACC_GROUPS.div_ceil(GROUP_CHUNKS);
/// The pieces a product entry is cut into.
const GROUP_CHUNKS: usize = 2;

/// The number of pieces of the next-accumulator constraints.
const ACCUMULATOR_PIECES: usize = {
    let mut pieces = 0;
    let mut i = 0;
    while i < PIECE_PLAN.len() {
        pieces += if PIECE_PLAN[i].2 { GROUP_CHUNKS } else { 1 };
        i += 1;
    }
    pieces
};

// The plan must cut the entries into consecutive runs that cover every entry once.
const _: () = {
    let mut next = 0;
    let mut i = 0;
    while i < PIECE_PLAN.len() {
        assert!(
            PIECE_PLAN[i].0 == next,
            "a piece must start where the last one ended"
        );
        assert!(PIECE_PLAN[i].1 > 0, "a piece must have an entry");
        next += PIECE_PLAN[i].1;
        i += 1;
    }
    assert!(
        next == NEXT_ACCUMULATORS.len(),
        "the pieces must cover every next-accumulator constraint"
    );
};

/// The entries and the groups that piece `piece` of the next-accumulator constraints adds.
fn accumulator_piece(piece: usize) -> (core::ops::Range<usize>, core::ops::Range<usize>) {
    let mut first_piece = 0;
    for &(first, count, chunked) in &PIECE_PLAN {
        let pieces = if chunked { GROUP_CHUNKS } else { 1 };
        if piece < first_piece + pieces {
            let chunk = piece - first_piece;
            let groups = if chunked {
                chunk * GROUP_CHUNK..((chunk + 1) * GROUP_CHUNK).min(ACC_GROUPS)
            } else {
                0..ACC_GROUPS
            };
            return (first..first + count, groups);
        }
        first_piece += pieces;
    }
    panic!("there is no such piece of the next-accumulator constraints");
}

fn phase<AB: AirBuilder<F = KoalaBear>>(builder: &AB, phase: usize) -> AB::Expr {
    builder.periodic_values()[PERIODIC_PHASE_BASE + phase].into()
}

fn phases<AB: AirBuilder<F = KoalaBear>>(builder: &AB, phases: &[usize]) -> AB::Expr {
    phases.iter().map(|&p| phase(builder, p)).sum()
}

fn all_phases_but<AB: AirBuilder<F = KoalaBear>>(builder: &AB, skipped: usize) -> AB::Expr {
    (0..STEP_ROWS)
        .filter(|&p| p != skipped)
        .map(|p| phase(builder, p))
        .sum()
}

fn periodic<AB: AirBuilder<F = KoalaBear>>(builder: &AB, col: usize) -> AB::Expr {
    builder.periodic_values()[col].into()
}

/// The cells `cols` of `row`, as expressions.
fn exprs<AB: AirBuilder<F = KoalaBear>>(
    row: &[AB::Var],
    cols: core::ops::Range<usize>,
) -> Vec<AB::Expr> {
    cols.map(|col| row[col].into()).collect()
}

/// The selected table point's constant in a slot, as nibbles, before the sign of the digit.
///
/// `hot` selects a magnitude, and the table holds the points of the magnitudes `1` to `8`.
/// The neutral element, magnitude `0`, has the constants `D = 0`, `X = 0` and `Y = 1`, so the
/// slot that reads `Y` holds a one in its lowest nibble on `identity_phase`.
fn selected<AB: AirBuilder<F = KoalaBear>>(
    builder: &AB,
    hot: &[AB::Expr],
    slot: usize,
    identity_phase: usize,
) -> Vec<AB::Expr> {
    (0..NIBBLES)
        .map(|nibble| {
            let table: AB::Expr = hot[1..]
                .iter()
                .enumerate()
                .map(|(entry, hot)| hot.clone() * periodic(builder, table_col(slot, entry, nibble)))
                .sum();
            if nibble == 0 {
                table + hot[0].clone() * phase(builder, identity_phase)
            } else {
                table
            }
        })
        .collect()
}

/// The one-hot bits that select a magnitude, for a constant that is `sign`-ed or not: a
/// constant that the sign of the digit negates is selected with the positive bits minus the
/// negative ones, and one that it leaves is selected with their sum.
fn selection<AB: AirBuilder<F = KoalaBear>>(local: &[AB::Var], negated: bool) -> Vec<AB::Expr> {
    (0..DIGIT_MAGNITUDES)
        .map(|magnitude| {
            let (pos, neg): (AB::Expr, AB::Expr) = (
                local[HOT_BASE + magnitude].into(),
                local[HOT_NEG_BASE + magnitude].into(),
            );
            if negated { pos - neg } else { pos + neg }
        })
        .collect()
}

/// Accumulator `slot` of the row, as groups.
fn acc<AB: AirBuilder<F = KoalaBear>>(local: &[AB::Var], slot: usize) -> Groups<AB::Expr> {
    core::array::from_fn(|group| local[ACC_BASE[slot] + group].into())
}

/// Adds the constraints of one section of the scalar multiplication, in the order of the
/// whole: the next-accumulator constraints in pieces, the carry chains, the
/// registers, the table selection with the scalar, and the first and final rows.
///
/// `public_key` holds the [`PUBLIC_KEY_VALUES`] public values of the key.
///
/// # Panics
///
/// If `section` is not below [`SCALAR_MUL_SECTIONS`].
pub fn eval_scalar_mul_section<AB: AirBuilder<F = KoalaBear>>(
    builder: &mut AB,
    section: usize,
    public_key: &[AB::PublicVar],
) {
    match section {
        s if s < ACCUMULATOR_PIECES => {
            let (entries, groups) = accumulator_piece(s);
            eval_accumulators(builder, entries, groups);
        }
        s => match s - ACCUMULATOR_PIECES {
            0 => eval_carry_chains(builder),
            1 => eval_registers(builder),
            2 => eval_table_selection(builder),
            3 => eval_first_and_final_rows(builder, public_key),
            _ => panic!("there is no such section of the scalar multiplication"),
        },
    }
}

/// The accumulator groups of the products a piece needs, each computed on first use.
struct Products<AB: AirBuilder<F = KoalaBear>> {
    value: Option<Groups<AB::Expr>>,
    by_nibbles: Option<Groups<AB::Expr>>,
    by_slot_p: Option<Groups<AB::Expr>>,
    by_slot_p_signed: Option<Groups<AB::Expr>>,
    by_slot_q: Option<Groups<AB::Expr>>,
    by_slot_q_signed: Option<Groups<AB::Expr>>,
}

#[inline(never)]
fn eval_accumulators<AB: AirBuilder<F = KoalaBear>>(
    builder: &mut AB,
    entries: core::ops::Range<usize>,
    groups: core::ops::Range<usize>,
) {
    let main = builder.main();
    let (local, next) = (main.current_slice(), main.next_slice());
    let bits = exprs::<AB>(local, 0..VALUE_BITS);
    let (hot, hot_signed) = (selection::<AB>(local, false), selection::<AB>(local, true));

    let mut products = Products::<AB> {
        value: None,
        by_nibbles: None,
        by_slot_p: None,
        by_slot_p_signed: None,
        by_slot_q: None,
        by_slot_q_signed: None,
    };
    for &(on, slot, terms) in &NEXT_ACCUMULATORS[entries] {
        for &(_, term) in terms {
            match term {
                Term::Value if products.value.is_none() => {
                    products.value = Some(value_groups_in(&bits, groups.clone()));
                }
                Term::ByNibbles if products.by_nibbles.is_none() => {
                    let nibbles = exprs::<AB>(local, NIBBLE_BASE..NIBBLE_BASE + NIBBLES);
                    products.by_nibbles = Some(product_groups_in(&bits, &nibbles, groups.clone()));
                }
                Term::ByP if products.by_slot_p.is_none() => {
                    let slot = selected(builder, &hot, PERIODIC_TABLE_P_BASE, PHASE_X_IN);
                    products.by_slot_p = Some(product_groups_in(&bits, &slot, groups.clone()));
                }
                Term::ByPSigned if products.by_slot_p_signed.is_none() => {
                    let slot = selected(builder, &hot_signed, PERIODIC_TABLE_P_BASE, PHASE_X_IN);
                    products.by_slot_p_signed =
                        Some(product_groups_in(&bits, &slot, groups.clone()));
                }
                Term::ByQ if products.by_slot_q.is_none() => {
                    let slot = selected(builder, &hot, PERIODIC_TABLE_Q_BASE, PHASE_Y_IN);
                    products.by_slot_q = Some(product_groups_in(&bits, &slot, groups.clone()));
                }
                Term::ByQSigned if products.by_slot_q_signed.is_none() => {
                    let slot = selected(builder, &hot_signed, PERIODIC_TABLE_Q_BASE, PHASE_Y_IN);
                    products.by_slot_q_signed =
                        Some(product_groups_in(&bits, &slot, groups.clone()));
                }
                _ => {}
            }
        }

        let on = phase(builder, on);
        let mut rows = builder.when(on);
        for group in groups.clone() {
            let expected: AB::Expr = terms
                .iter()
                .map(|&(sign, term)| {
                    let value: AB::Expr = match term {
                        Term::Acc(slot) => local[ACC_BASE[slot] + group].into(),
                        Term::Value => products.value.as_ref().unwrap()[group].clone(),
                        Term::ByNibbles => products.by_nibbles.as_ref().unwrap()[group].clone(),
                        Term::ByP => products.by_slot_p.as_ref().unwrap()[group].clone(),
                        Term::ByPSigned => {
                            products.by_slot_p_signed.as_ref().unwrap()[group].clone()
                        }
                        Term::ByQ => products.by_slot_q.as_ref().unwrap()[group].clone(),
                        Term::ByQSigned => {
                            products.by_slot_q_signed.as_ref().unwrap()[group].clone()
                        }
                    };
                    value * KoalaBear::from_i32(sign)
                })
                .sum();
            rows.assert_eq(next[ACC_BASE[slot] + group], expected);
        }
    }
}

/// An identity is a multiple of the field modulus on its check row.
#[inline(never)]
fn eval_carry_chains<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let local = main.current_slice();
    for (on, slot, shape) in [
        (PHASE_CHECK_T, 0, PRODUCT_SHAPE),
        (PHASE_CHECK_W, 1, PRODUCT_SHAPE),
        (PHASE_CHECK_X, 0, X_SHAPE),
        (PHASE_CHECK_Y, 1, Y_SHAPE),
    ] {
        let on = phase(builder, on);
        assert_carry_chain(builder, on, local, acc::<AB>(local, slot), shape);
    }
}

/// The nibble register and the buses.
#[inline(never)]
fn eval_registers<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let (local, next) = (main.current_slice(), main.next_slice());
    let bits = exprs::<AB>(local, 0..VALUE_BITS);

    // The nibble register takes the digits of `w` and of `y'` from their bit rows, and
    // keeps them until the last row that multiplies by them.
    let value_nibbles = digits(&bits, 4);
    let load_nibbles = phases(builder, &[PHASE_W, PHASE_Y_OUT]);
    let keep_nibbles = phases(
        builder,
        &[
            PHASE_CHECK_W,
            PHASE_X_IN,
            PHASE_Y_IN,
            PHASE_X_OUT,
            PHASE_CHECK_X,
            PHASE_CHECK_Y,
        ],
    );
    for (nibble, digit) in value_nibbles.into_iter().enumerate() {
        let col = NIBBLE_BASE + nibble;
        builder
            .when(load_nibbles.clone())
            .assert_eq(next[col], digit);
        builder
            .when(keep_nibbles.clone())
            .assert_eq(next[col], local[col]);
    }

    // A bus takes the limbs of the sum, keeps them, and every later row that holds the
    // same coordinate as bits must agree with it.
    let bus_x_cols: [usize; BUS_LIMBS] = core::array::from_fn(|limb| BUS_X_BASE + limb);
    let value_limbs = digits(&bits, BUS_LIMB_BITS);
    let final_x: AB::Expr = periodic(builder, PERIODIC_FINAL_X);
    for (cols, load, keep, read) in [
        (
            &bus_x_cols[..],
            phase(builder, PHASE_X_OUT),
            all_phases_but(builder, PHASE_X_OUT),
            phases(builder, &[PHASE_X_IN, PHASE_XY]),
        ),
        (
            &BUS_Y_COLS[..],
            phase(builder, PHASE_Y_OUT),
            all_phases_but(builder, PHASE_Y_OUT) + final_x,
            phase(builder, PHASE_Y_IN),
        ),
    ] {
        for (&col, limb) in cols.iter().zip(&value_limbs) {
            builder
                .when(load.clone())
                .assert_eq(next[col], limb.clone());
            builder.when(keep.clone()).assert_eq(next[col], local[col]);
            builder
                .when(read.clone())
                .assert_eq(local[col], limb.clone());
        }
    }
}

/// One table point is selected per step, and the digit register assembles the scalar.
///
/// The scalar is recoded into signed digits `d_i` in `[-8, 8]`, one per window, so that
/// `u_i = d_i + 16·c_out_i − c_in_i` for the clamped window `u_i`, with `c_in` of a window the
/// `c_out` of the one below it and `c_in = 0` at the bottom, and `c_out = 0` at the top.  The
/// sum `Σ u_i·16^i` then equals `Σ d_i·16^i`, whatever the carries are, which is all the
/// scalar multiplication needs.  The carries need to be bits, which every column of the
/// selection block is, and the two ends need to be pinned: `c_in = 0` at the bottom and
/// `c_out = 0` at the top, since a carry that enters or leaves the scalar there would make
/// `Σ u_i·16^i` differ from `Σ d_i·16^i`.
#[inline(never)]
fn eval_table_selection<AB: AirBuilder<F = KoalaBear>>(builder: &mut AB) {
    let main = builder.main();
    let (local, next) = (main.current_slice(), main.next_slice());
    let (hot, hot_signed) = (selection::<AB>(local, false), selection::<AB>(local, true));

    // One magnitude with one sign is selected per step, and stays selected while its constants
    // are read.
    let on = phase(builder, PHASE_T);
    builder
        .when(on)
        .assert_one(hot.iter().cloned().sum::<AB::Expr>());
    let keep_selection = phases(
        builder,
        &[PHASE_T, PHASE_CHECK_T, PHASE_W, PHASE_CHECK_W, PHASE_X_IN],
    );
    for col in HOT_BASE..HOT_NEG_BASE + DIGIT_MAGNITUDES {
        builder
            .when(keep_selection.clone())
            .assert_eq(next[col], local[col]);
    }

    // The carries stay for the whole step, and the carry out of a step is the carry in of
    // the next.
    let keep_carries = all_phases_but(builder, PHASE_XY);
    for col in [CARRY_IN_COL, CARRY_OUT_COL] {
        builder
            .when(keep_carries.clone())
            .assert_eq(next[col], local[col]);
    }
    let on = phase(builder, PHASE_XY);
    builder
        .when(on)
        .assert_eq(next[CARRY_IN_COL], local[CARRY_OUT_COL]);

    // The carry out is fixed by the digit and the carry in: it is set exactly when the digit is
    // negative, or zero below a carry.  That keeps the clamped window `d + 16·c_out − c_in`
    // within `[0, 15]`, as a nibble must be: the limb check weighs the windows of a limb
    // otherwise than the scalar does, so a window that left its range could move value from one
    // byte of a limb to the other and change the scalar the table points are added up for.
    let negative: AB::Expr = (1..DIGIT_MAGNITUDES)
        .map(|magnitude| AB::Expr::from(local[HOT_NEG_BASE + magnitude]))
        .sum();
    let zero: AB::Expr = AB::Expr::from(local[HOT_BASE]) + local[HOT_NEG_BASE];
    let on = phase(builder, PHASE_T);
    builder
        .when(on)
        .assert_eq(local[CARRY_OUT_COL], negative + zero * local[CARRY_IN_COL]);

    // The clamped window the signed digit stands for.
    let digit: AB::Expr = hot_signed
        .iter()
        .enumerate()
        .map(|(magnitude, hot)| hot.clone() * KoalaBear::from_usize(magnitude))
        .sum();
    let window = digit + local[CARRY_OUT_COL] * KoalaBear::from_u32(16) - local[CARRY_IN_COL];

    // Clamping keeps only part of the raw nibble in the first and the last window.  The raw
    // nibble is given by the junk bits there, and the clamped window must be what they leave:
    // `8·b3` in the first window, and `4 + b0 + 2·b1` in the last.  The last window also has
    // no carry out.
    let junk: Vec<AB::Expr> = exprs::<AB>(local, JUNK_BASE..JUNK_BASE + JUNK_BITS);
    let raw_junk = pack(&junk);
    let first = periodic::<AB>(builder, PERIODIC_START);
    let last = periodic::<AB>(builder, PERIODIC_LAST_STEP);
    builder
        .assert_zero(first.clone() * (window.clone() - junk[3].clone() * KoalaBear::from_u32(8)));
    builder.assert_zero(
        last.clone()
            * (window.clone()
                - KoalaBear::from_u32(4)
                - junk[0].clone()
                - junk[1].clone() * KoalaBear::from_u32(2)),
    );
    builder.assert_zero(last.clone() * local[CARRY_OUT_COL]);

    // The digit register assembles the raw nibbles of the steps of a limb, each by its
    // weight, and the limb must be the payload's.
    let raw = (AB::Expr::ONE - first.clone() - last.clone()) * window + (first + last) * raw_junk;
    let continues = AB::Expr::ONE - periodic(builder, PERIODIC_LIMB_START);
    let weight: AB::Expr = periodic(builder, PERIODIC_DIGIT_WEIGHT);
    let on = phase(builder, PHASE_T);
    builder.when(on).assert_eq(
        next[DIGITS_COL],
        continues * local[DIGITS_COL] + weight * raw,
    );
    let on = all_phases_but(builder, PHASE_T);
    builder
        .when(on)
        .assert_eq(next[DIGITS_COL], local[DIGITS_COL]);
    let limb_checks: AB::Expr = (0..SCALAR_LIMBS)
        .map(|limb| {
            periodic(builder, PERIODIC_LIMB_CHECK_BASE + limb)
                * (local[DIGITS_COL] - local[PAYLOAD_BASE + limb])
        })
        .sum();
    builder.assert_zero(limb_checks);
}

/// The first row, the final rows and the public key.
#[inline(never)]
fn eval_first_and_final_rows<AB: AirBuilder<F = KoalaBear>>(
    builder: &mut AB,
    public_key: &[AB::PublicVar],
) {
    let main = builder.main();
    let local = main.current_slice();
    let bits = exprs::<AB>(local, 0..VALUE_BITS);
    let bus_x_cols: [usize; BUS_LIMBS] = core::array::from_fn(|limb| BUS_X_BASE + limb);
    let value_limbs = digits(&bits, BUS_LIMB_BITS);

    // The accumulator starts at the neutral element (0, 1), whose `t` is 0.
    let on = periodic(builder, PERIODIC_START);
    let mut start = builder.when(on);
    for group in 0..ACC_GROUPS {
        start.assert_zero(local[ACC_BASE[0] + group]);
    }
    start.assert_zero(local[CARRY_IN_COL]);
    for limb in 0..BUS_LIMBS {
        start.assert_zero(local[bus_x_cols[limb]]);
        start.assert_eq(local[BUS_Y_COLS[limb]], KoalaBear::from_bool(limb == 0));
    }

    // A final row holds `coordinate + 19` as 255 bits, which only a coordinate below the
    // modulus allows.  That pins the encoding the public key is compared with.
    for (on, cols) in [
        (periodic(builder, PERIODIC_FINAL_X), &bus_x_cols[..]),
        (periodic(builder, PERIODIC_FINAL_Y), &BUS_Y_COLS[..]),
    ] {
        let mut row = builder.when(on);
        let mut carry_in = AB::Expr::ZERO;
        for (limb, (&col, sum)) in cols.iter().zip(&value_limbs).enumerate() {
            let width = BUS_LIMB_BITS.min(VALUE_BITS - limb * BUS_LIMB_BITS);
            let carry_out: AB::Expr = local[CANONICAL_CARRY_BASE + limb].into();
            let addend = KoalaBear::from_u32(if limb == 0 { 19 } else { 0 });
            row.assert_eq(
                sum.clone() + carry_out.clone() * KoalaBear::from_u32(1 << width),
                local[col] + addend + carry_in,
            );
            carry_in = carry_out;
        }
        row.assert_zero(carry_in);
    }

    // The public key is `y` with the parity of `x` on top.  The row for `x` holds `x + 19`,
    // whose lowest bit is the opposite of the parity.
    let on = periodic(builder, PERIODIC_FINAL_X);
    builder
        .when(on)
        .assert_eq(public_key[BUS_LIMBS], AB::Expr::ONE - bits[0].clone());
    let on = periodic(builder, PERIODIC_FINAL_Y);
    let mut y_row = builder.when(on);
    for limb in 0..BUS_LIMBS {
        y_row.assert_eq(public_key[limb], local[BUS_Y_COLS[limb]]);
    }
}

/// Requires the accumulator `acc` to be a multiple of the field modulus, on the rows `on`
/// selects.
///
/// The row holds the quotient and the carry out of each group, as [`CarryShape`] lays them
/// out.  With `q = 2²⁵⁵ − 19`, subtracting `quotient · q` adds `19 · quotient` to the lowest
/// group and takes `quotient` away at bit 255; what remains must carry out to nothing.
fn assert_carry_chain<AB: AirBuilder<F = KoalaBear>>(
    builder: &mut AB,
    on: AB::Expr,
    local: &[AB::Var],
    acc: Groups<AB::Expr>,
    shape: CarryShape,
) {
    let field = |index: usize| -> AB::Expr {
        let bits: Vec<AB::Expr> = (0..shape.width)
            .map(|bit| local[index * shape.width + bit].into())
            .collect();
        pack(&bits) - KoalaBear::from_u32(shape.offset)
    };
    let quotient = field(CARRIES);

    let mut rows = builder.when(on);
    let mut carry_in = AB::Expr::ZERO;
    for (group, terms) in acc.into_iter().enumerate() {
        let mut sum = terms + carry_in;
        if group == 0 {
            sum += quotient.clone() * KoalaBear::from_u32(19);
        }
        if group == QUOTIENT_GROUP {
            sum -= quotient.clone() * KoalaBear::from_u32(QUOTIENT_WEIGHT);
        }
        let carry_out = if group < CARRIES {
            field(group)
        } else {
            AB::Expr::ZERO
        };
        rows.assert_eq(
            sum,
            carry_out.clone() * KoalaBear::from_u32(1 << GROUP_BITS),
        );
        carry_in = carry_out;
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use p3_air::RowWindow;
    use p3_field::PrimeField32;

    use super::*;
    use crate::columns::AIR_WIDTH;
    use crate::scalar_mul::PERIODIC_WIDTH;

    /// A builder over random values that records the value of every asserted constraint.
    struct Recorder<'a> {
        rows: (&'a [KoalaBear], &'a [KoalaBear]),
        no_columns: RowWindow<'a, KoalaBear>,
        periodic: &'a [KoalaBear],
        values: Vec<u32>,
    }

    impl<'a> AirBuilder for Recorder<'a> {
        type F = KoalaBear;
        type Expr = KoalaBear;
        type Var = KoalaBear;
        type PreprocessedWindow = RowWindow<'a, KoalaBear>;
        type MainWindow = RowWindow<'a, KoalaBear>;
        type PublicVar = KoalaBear;
        type PeriodicVar = KoalaBear;

        fn main(&self) -> Self::MainWindow {
            RowWindow::from_two_rows(self.rows.0, self.rows.1)
        }
        fn preprocessed(&self) -> &Self::PreprocessedWindow {
            &self.no_columns
        }
        fn is_first_row(&self) -> Self::Expr {
            KoalaBear::ZERO
        }
        fn is_last_row(&self) -> Self::Expr {
            KoalaBear::ZERO
        }
        fn is_transition(&self) -> Self::Expr {
            KoalaBear::ONE
        }
        fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
            self.values.push(x.into().as_canonical_u32());
        }
        fn public_values(&self) -> &[Self::PublicVar] {
            &[]
        }
        fn periodic_values(&self) -> &[Self::PeriodicVar] {
            self.periodic
        }
    }

    /// The sorted values of the constraints of the given entries and groups, on random rows.
    fn constraint_values(
        pieces: impl IntoIterator<Item = (core::ops::Range<usize>, core::ops::Range<usize>)>,
    ) -> Vec<u32> {
        let mut state = 0x2545_f491_u32;
        let mut random = |count: usize| -> Vec<KoalaBear> {
            (0..count)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    KoalaBear::from_u32(state >> 1)
                })
                .collect()
        };
        let (local, next, periodic) =
            (random(AIR_WIDTH), random(AIR_WIDTH), random(PERIODIC_WIDTH));
        let mut recorder = Recorder {
            rows: (&local, &next),
            no_columns: RowWindow::from_two_rows(&[], &[]),
            periodic: &periodic,
            values: vec![],
        };
        for (entries, groups) in pieces {
            eval_accumulators(&mut recorder, entries, groups);
        }
        recorder.values.sort_unstable();
        recorder.values
    }

    /// The pieces together add exactly the constraints of the entries evaluated whole.
    #[test]
    fn accumulator_pieces_add_the_constraints_of_the_whole() {
        let whole = constraint_values([(0..NEXT_ACCUMULATORS.len(), 0..ACC_GROUPS)]);
        let pieces = constraint_values((0..ACCUMULATOR_PIECES).map(accumulator_piece));
        assert_eq!(whole.len(), NEXT_ACCUMULATORS.len() * ACC_GROUPS);
        assert_eq!(pieces, whole);
    }
}
