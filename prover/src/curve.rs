//! Reference Ed25519 arithmetic for the scalar multiplication the AIR proves.
//!
//! The AIR computes `pk = scalar · B` with a fixed-base window method: the clamped scalar
//! is read four bits at a time, and each window adds one point of a public table to an
//! accumulator.  This module is the plain-integer model of that computation.  It supplies
//! the table, which becomes periodic columns, and the affine addition the trace builder
//! runs to produce the witness.
//!
//! Nothing here is constant time.  It runs on the prover, which already holds the seed.

use std::sync::LazyLock;
use zeroize::{DefaultIsZeroes, Zeroizing};

use num_bigint::BigUint;

pub(crate) use solana_ed25519_pokos_air::{FIELD_BITS, WINDOW_BITS, WINDOW_COUNT};

/// Number of magnitudes of a signed window digit, which run from `0` to `8`.  The table holds
/// the multiple of the window's base for each.
pub(crate) const TABLE_MAGNITUDES: usize = (1 << (WINDOW_BITS - 1)) + 1;

/// The balanced digits of a field element, least significant first, in `[-7, 8]`.
///
/// They stand for the integer `value`, not for its residue: `Σ digit_n · 16^n = value`.  The
/// constants of a table point that the sign of a window digit negates take these digits, so
/// that the negated product is the product with the negated digits and each coefficient of
/// the product stays in a range that is small and symmetric.
pub(crate) fn balanced_digits(value: &BigUint) -> [i8; FIELD_BITS.div_ceil(4)] {
    let mut carry = 0_i8;
    core::array::from_fn(|nibble| {
        let digit = (0..4).fold(0_i8, |digit, bit| {
            digit | i8::from(value.bit((4 * nibble + bit) as u64)) << bit
        }) + carry;
        carry = i8::from(digit > 8);
        // The top nibble is at most 7, so the last digit never wraps.
        digit - 16 * carry
    })
}

/// The base field modulus `2²⁵⁵ − 19`.
pub(crate) fn modulus() -> &'static BigUint {
    static MODULUS: LazyLock<BigUint> =
        LazyLock::new(|| (BigUint::from(1_u8) << FIELD_BITS) - BigUint::from(19_u8));
    &MODULUS
}

/// The curve constant `d = −121665 / 121666`.
fn curve_d() -> &'static BigUint {
    static D: LazyLock<BigUint> = LazyLock::new(|| {
        let numerator = modulus() - BigUint::from(121_665_u32);
        mul(&numerator, &invert(&BigUint::from(121_666_u32)))
    });
    &D
}

/// `a · b` in the base field.
pub(crate) fn mul(a: &BigUint, b: &BigUint) -> BigUint {
    a * b % modulus()
}

/// `a + b` in the base field.
fn add(a: &BigUint, b: &BigUint) -> BigUint {
    (a + b) % modulus()
}

/// `a − b` in the base field, for reduced operands.
fn sub(a: &BigUint, b: &BigUint) -> BigUint {
    (a + modulus() - b) % modulus()
}

/// `1 / a` in the base field.
fn invert(a: &BigUint) -> BigUint {
    a.modpow(&(modulus() - BigUint::from(2_u8)), modulus())
}

/// A point of the twisted Edwards curve `−x² + y² = 1 + d·x²·y²`, in affine coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AffinePoint {
    pub(crate) x: BigUint,
    pub(crate) y: BigUint,
}

impl AffinePoint {
    /// The neutral element `(0, 1)`.
    pub(crate) fn identity() -> Self {
        Self {
            x: BigUint::ZERO,
            y: BigUint::from(1_u8),
        }
    }

    /// The Ed25519 base point: `y = 4/5`, with the even `x`.
    fn base() -> Self {
        let y = mul(&BigUint::from(4_u8), &invert(&BigUint::from(5_u8)));
        let x = BigUint::parse_bytes(
            b"15112221349535400772501151409588531511454012693041857206046113283949847762202",
            10,
        )
        .expect("the base point x coordinate is a decimal literal");
        Self { x, y }
    }

    /// `self + other`, by the complete addition law:
    ///
    /// ```text
    /// w  = d·x1·x2·y1·y2
    /// x3 = (x1·y2 + y1·x2) / (1 + w)
    /// y3 = (y1·y2 + x1·x2) / (1 − w)
    /// ```
    ///
    /// Neither denominator vanishes for points on the curve, so there are no special cases.
    pub(crate) fn add(&self, other: &Self) -> Self {
        let one = BigUint::from(1_u8);
        let w = mul(
            curve_d(),
            &mul(&mul(&self.x, &other.x), &mul(&self.y, &other.y)),
        );
        let x_denominator = add(&one, &w);
        let y_denominator = sub(&one, &w);
        // One inversion serves both denominators.
        let inverse = invert(&mul(&x_denominator, &y_denominator));
        let x_numerator = add(&mul(&self.x, &other.y), &mul(&self.y, &other.x));
        let y_numerator = add(&mul(&self.y, &other.y), &mul(&self.x, &other.x));
        Self {
            x: mul(&x_numerator, &mul(&inverse, &y_denominator)),
            y: mul(&y_numerator, &mul(&inverse, &x_denominator)),
        }
    }

    /// The 32-byte Ed25519 encoding: `y` little-endian, with the parity of `x` in the top bit.
    #[cfg(test)]
    pub(crate) fn compress(&self) -> [u8; 32] {
        let mut bytes = [0_u8; 32];
        let y = self.y.to_bytes_le();
        bytes[..y.len()].copy_from_slice(&y);
        bytes[31] |= u8::from(self.x.bit(0)) << 7;
        bytes
    }
}

/// A table point, with the constant the addition law multiplies by.
#[derive(Clone, Debug)]
pub(crate) struct TableEntry {
    pub(crate) point: AffinePoint,
    /// `d·x·y` of the point: `w = dxy · (x1·y1)` in [`AffinePoint::add`].
    pub(crate) dxy: BigUint,
}

/// The fixed-base table: entry `[window][magnitude]` is `magnitude · 16^window · B`, for the
/// magnitudes `0` to `8` of a signed digit.
pub(crate) fn base_table() -> &'static [Vec<TableEntry>] {
    static TABLE: LazyLock<Vec<Vec<TableEntry>>> = LazyLock::new(|| {
        let mut table = Vec::with_capacity(WINDOW_COUNT);
        let mut window_base = AffinePoint::base();
        for _ in 0..WINDOW_COUNT {
            let mut multiples = vec![AffinePoint::identity()];
            for magnitude in 1..TABLE_MAGNITUDES {
                multiples.push(multiples[magnitude - 1].add(&window_base));
            }
            window_base = multiples[TABLE_MAGNITUDES - 1].add(&multiples[TABLE_MAGNITUDES - 1]);
            table.push(multiples.into_iter().map(TableEntry::of).collect());
        }
        table
    });
    &TABLE
}

impl TableEntry {
    fn of(point: AffinePoint) -> Self {
        let dxy = mul(curve_d(), &mul(&point.x, &point.y));
        Self { point, dxy }
    }

    /// The entry of the negated point: `-(x, y) = (-x, y)`, whose constant `d·x·y` is negated
    /// as well.
    pub(crate) fn negated(&self) -> Self {
        let negate = |value: &BigUint| {
            if value.bits() == 0 {
                BigUint::ZERO
            } else {
                modulus() - value
            }
        };
        Self {
            point: AffinePoint {
                x: negate(&self.point.x),
                y: self.point.y.clone(),
            },
            dxy: negate(&self.dxy),
        }
    }
}

/// The scalar windows of a key-expansion digest, least significant first, before clamping.
pub(crate) fn scalar_windows(digest: &[u8; 32]) -> Zeroizing<[usize; WINDOW_COUNT]> {
    let mut windows = Zeroizing::new([0; WINDOW_COUNT]);
    for (window, digit) in windows.iter_mut().enumerate() {
        let byte = digest[window / 2];
        *digit = usize::from(if window % 2 == 0 {
            byte & 0xf
        } else {
            byte >> 4
        });
    }
    windows
}

/// One window of the scalar as the AIR walks it: the clamped window as a signed digit.
// No `Debug`: a window is a piece of the secret scalar and must not reach logs or panics.
#[derive(Clone, Copy, Default)]
pub(crate) struct SignedWindow {
    /// The nibble of the hash, before clamping.
    pub(crate) raw: usize,
    /// The magnitude of the signed digit, from `0` to `8`.
    pub(crate) magnitude: usize,
    /// Whether the digit is negative.
    pub(crate) negative: bool,
    /// The carry the recoding takes from the window below.
    pub(crate) carry_in: bool,
    /// The carry the recoding hands to the window above.
    pub(crate) carry_out: bool,
}

impl DefaultIsZeroes for SignedWindow {}

/// Ed25519 clamps the scalar before use: it clears the three lowest bits and bit 255, and
/// sets bit 254.  As a window of the scalar, that clears the three lowest bits of the first
/// window and keeps the two lowest bits of the last while setting its bit 2 and clearing its
/// bit 3.
fn clamp(window: usize, raw: usize) -> usize {
    match window {
        0 => raw & 0b1000,
        w if w == WINDOW_COUNT - 1 => (raw & 0b0011) | 0b0100,
        _ => raw,
    }
}

/// Recodes the clamped scalar of a key-expansion digest into signed digits.
///
/// Window `i` is `u_i = d_i + 16·carry_out_i − carry_in_i`, with `d_i` in `[-8, 8]`, and the
/// carry out of a window is the carry in of the next.  Then `Σ u_i·16^i = Σ d_i·16^i`.
pub(crate) fn signed_windows(digest: &[u8; 32]) -> Zeroizing<[SignedWindow; WINDOW_COUNT]> {
    let raw = scalar_windows(digest);
    let mut carry = false;
    Zeroizing::new(core::array::from_fn(|window| {
        let carry_in = carry;
        let sum = clamp(window, raw[window]) + usize::from(carry_in);
        // The last window never carries: its clamped value is at most 7.
        let carry_out = sum >= TABLE_MAGNITUDES - 1 && window + 1 < WINDOW_COUNT;
        carry = carry_out;
        let digit = sum as i64 - if carry_out { 16 } else { 0 };
        SignedWindow {
            raw: raw[window],
            magnitude: digit.unsigned_abs() as usize,
            negative: digit < 0,
            carry_in,
            carry_out,
        }
    }))
}

/// The table entry that a window adds: the point of its magnitude, negated for a negative digit.
pub(crate) fn window_entry(window: usize, digit: &SignedWindow) -> TableEntry {
    let entry = &base_table()[window][digit.magnitude];
    if digit.negative {
        entry.negated()
    } else {
        entry.clone()
    }
}

/// The Ed25519 public key for the first half of a key-expansion digest: the clamped scalar
/// times the base point, computed the way the AIR does.
#[cfg(test)]
pub(crate) fn public_key_from_digest(digest: &[u8; 32]) -> [u8; 32] {
    let mut point = AffinePoint::identity();
    for (window, digit) in signed_windows(digest).iter().enumerate() {
        point = point.add(&window_entry(window, digit).point);
    }
    point.compress()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha512};
    use solana_ed25519::ed_sigs::{SigningKey, VerificationKeyBytes};

    #[test]
    fn base_point_is_on_the_curve() {
        let base = AffinePoint::base();
        let (xx, yy) = (mul(&base.x, &base.x), mul(&base.y, &base.y));
        let lhs = sub(&yy, &xx);
        let rhs = add(&BigUint::from(1_u8), &mul(curve_d(), &mul(&xx, &yy)));

        assert_eq!(lhs, rhs);
        assert!(!base.x.bit(0));
    }

    /// The compressed Edwards encoding of a point: `y` little-endian, with the parity of `x`
    /// on top.
    fn compress(point: &AffinePoint) -> [u8; 32] {
        let mut bytes = [0; 32];
        let y = point.y.to_bytes_le();
        bytes[..y.len()].copy_from_slice(&y);
        bytes[31] |= u8::from(point.x.bit(0)) << 7;
        bytes
    }

    /// Every entry of the table is `magnitude · 16^window · B`, by an independent
    /// implementation of the curve.
    #[test]
    fn base_table_matches_an_independent_implementation() {
        use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, scalar::Scalar};

        let mut window_base = ED25519_BASEPOINT_POINT;
        for entries in base_table() {
            assert_eq!(entries.len(), TABLE_MAGNITUDES);
            for (magnitude, entry) in entries.iter().enumerate() {
                let expected = window_base * Scalar::from(magnitude as u64);
                assert_eq!(compress(&entry.point), expected.compress().to_bytes());
                let (x, y) = (&entry.point.x, &entry.point.y);
                assert_eq!(entry.dxy, mul(curve_d(), &mul(x, y)));
            }
            window_base *= Scalar::from(16_u64);
        }
    }

    #[test]
    fn signed_windows_add_up_to_the_clamped_scalar() {
        use num_bigint::BigInt;

        let digests = (0..300_u32)
            .map(|i| {
                let hash = Sha512::digest(i.to_le_bytes());
                <[u8; 32]>::try_from(&hash[..32]).unwrap()
            })
            .chain([[0; 32], [0xff; 32], [0x77; 32], [0x88; 32]]);
        let (mut negative, mut eight, mut carried) = (false, false, false);
        for digest in digests {
            let mut clamped = digest;
            clamped[0] &= 248;
            clamped[31] = (clamped[31] & 127) | 64;
            let scalar = BigInt::from(BigUint::from_bytes_le(&clamped));

            let windows = signed_windows(&digest);
            let sum = windows
                .iter()
                .enumerate()
                .fold(BigInt::ZERO, |sum, (i, w)| {
                    let digit = BigInt::from(w.magnitude) * if w.negative { -1 } else { 1 };
                    sum + (digit << (WINDOW_BITS * i))
                });
            assert_eq!(sum, scalar);
            for (i, w) in windows.iter().enumerate() {
                assert!(w.magnitude < TABLE_MAGNITUDES);
                assert_eq!(w.carry_in, i > 0 && windows[i - 1].carry_out);
                (negative, eight, carried) = (
                    negative || w.negative,
                    eight || w.magnitude == 8,
                    carried || w.carry_out,
                );
            }
            assert!(!windows[0].carry_in && !windows[WINDOW_COUNT - 1].carry_out);
            assert!(!windows[WINDOW_COUNT - 1].negative);
        }
        assert!(negative && eight && carried, "the sample misses a case");
    }

    #[test]
    fn balanced_digits_stand_for_the_value() {
        let top = (BigUint::from(1_u8) << 255) - BigUint::from(1_u8);
        for value in [BigUint::ZERO, top, modulus() - BigUint::from(1_u8)] {
            let digits = balanced_digits(&value);
            assert!(digits.iter().all(|d| (-7..=8).contains(d)));
            let sum = digits
                .iter()
                .enumerate()
                .fold(num_bigint::BigInt::ZERO, |sum, (i, &d)| {
                    sum + (num_bigint::BigInt::from(d) << (4 * i))
                });
            assert_eq!(sum, num_bigint::BigInt::from(value));
        }
    }

    #[test]
    fn window_method_matches_the_ed25519_implementation() {
        for seed in [
            [0_u8; 32],
            [7; 32],
            [0xff; 32],
            core::array::from_fn(|i| i as u8),
        ] {
            let digest = Sha512::digest(seed);
            let expected = VerificationKeyBytes::from(&SigningKey::from(seed));

            assert_eq!(
                public_key_from_digest(digest[..32].try_into().unwrap()),
                <[u8; 32]>::from(expected)
            );
        }
    }
}
