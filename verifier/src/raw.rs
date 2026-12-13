//! Arithmetic of the degree-4 extension of KoalaBear on canonical coefficients.
//!
//! The extension is `F[x] / (x^4 - 3)`.  A product of two coefficients is below 2^62, so
//! the sums of up to four fit in a `u64` and each output coefficient takes one reduction
//! instead of one for every product.  On SBF that costs about a third of what the generic
//! Plonky3 multiplication does, so the hot loops that do not go through the AIR builder use
//! it.

use p3_field::{BasedVectorSpace, PrimeField32};

use crate::config::{Challenge, Val};

/// The modulus of KoalaBear.
pub const P: u64 = 0x7f00_0001;

/// An element of the extension: four canonical coefficients, lowest degree first.
pub type Ext = [u64; 4];

/// `a + b`.
#[inline(always)]
pub fn add(a: Ext, b: Ext) -> Ext {
    core::array::from_fn(|i| {
        let sum = a[i] + b[i];
        if sum >= P { sum - P } else { sum }
    })
}

/// `a - b`.
#[inline(always)]
pub fn sub(a: Ext, b: Ext) -> Ext {
    core::array::from_fn(|i| {
        if a[i] >= b[i] {
            a[i] - b[i]
        } else {
            a[i] + P - b[i]
        }
    })
}

/// `a * b` for a base field element `b`.
#[inline(always)]
pub fn mul_base(a: Ext, b: u64) -> Ext {
    core::array::from_fn(|i| a[i] * b % P)
}

/// `a * b`.
#[inline(always)]
pub fn mul(a: Ext, b: Ext) -> Ext {
    // The terms of `x^4 = 3` are reduced before they are tripled.
    let t0 = (a[1] * b[3] + a[2] * b[2] + a[3] * b[1]) % P;
    let t1 = (a[2] * b[3] + a[3] * b[2]) % P;
    let t2 = (a[3] * b[3]) % P;
    [
        (a[0] * b[0] + 3 * t0) % P,
        (a[0] * b[1] + a[1] * b[0] + 3 * t1) % P,
        (a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + 3 * t2) % P,
        (a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0]) % P,
    ]
}

/// The little-endian `u32` at `at` in `bytes`, which must hold four bytes there.
///
/// Callers read inside areas whose length is fixed at compile time.  Taking the four bytes as
/// one chunk keeps this as cheap as a direct conversion, which matters in the hot loops.
#[inline(always)]
pub fn read_u32(bytes: &[u8], at: usize) -> u32 {
    bytes[at..]
        .first_chunk::<4>()
        .map_or(0, |b| u32::from_le_bytes(*b))
}

/// The coefficients of a challenge.
pub fn from_challenge(value: &Challenge) -> Ext {
    let coefficients: &[Val] = value.as_basis_coefficients_slice();
    core::array::from_fn(|i| u64::from(coefficients[i].as_canonical_u32()))
}

/// The challenge with these coefficients, which must be canonical.
pub fn to_challenge(value: Ext) -> Challenge {
    Challenge::from_basis_coefficients_fn(|i| Val::new(value[i] as u32))
}
