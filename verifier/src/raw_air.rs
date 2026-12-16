//! The AIR builder of the verifier over the raw extension arithmetic of [`crate::raw`].
//!
//! `p3_uni_stark::VerifierConstraintFolder` evaluates the constraints with the generic
//! extension field of Plonky3, whose multiplication costs three times what [`raw::mul`]
//! does on SBF.  [`RawFolder`] folds the same constraints, in the same order, with the
//! same formula, over [`RawExt`], so the accumulators of the two agree.

use core::fmt;
use core::iter::{Product, Sum};
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use p3_air::{AirBuilder, RowWindow};
use p3_field::{Algebra, PrimeCharacteristicRing, PrimeField32};

use crate::config::{Challenge, Val};
use crate::raw::{self, P};

/// An element of the extension, as four canonical `u32` coefficients.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct RawExt(pub [u32; 4]);

impl fmt::Debug for RawExt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RawExt({:?})", self.0)
    }
}

const MODULUS: u32 = P as u32;

impl RawExt {
    fn wide(self) -> raw::Ext {
        self.0.map(u64::from)
    }

    fn narrow(value: raw::Ext) -> Self {
        Self(value.map(|coefficient| coefficient as u32))
    }

    /// The same element as a challenge.
    pub fn to_challenge(self) -> Challenge {
        raw::to_challenge(self.wide())
    }

    /// The same element from a challenge.
    pub fn from_challenge(value: &Challenge) -> Self {
        Self::narrow(raw::from_challenge(value))
    }

    fn base(value: Val) -> Self {
        Self([value.as_canonical_u32(), 0, 0, 0])
    }
}

impl Add for RawExt {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| {
            let sum = self.0[i] + rhs.0[i];
            if sum >= MODULUS { sum - MODULUS } else { sum }
        }))
    }
}

impl Sub for RawExt {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| {
            if self.0[i] >= rhs.0[i] {
                self.0[i] - rhs.0[i]
            } else {
                self.0[i] + MODULUS - rhs.0[i]
            }
        }))
    }
}

impl Neg for RawExt {
    type Output = Self;
    #[inline(always)]
    fn neg(self) -> Self {
        Self(self.0.map(|c| if c == 0 { 0 } else { MODULUS - c }))
    }
}

impl Mul for RawExt {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        Self::narrow(raw::mul(self.wide(), rhs.wide()))
    }
}

impl AddAssign for RawExt {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}
impl SubAssign for RawExt {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}
impl MulAssign for RawExt {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

impl Sum for RawExt {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, |a, b| a + b)
    }
}
impl Product for RawExt {
    fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ONE, |a, b| a * b)
    }
}

impl From<Val> for RawExt {
    fn from(value: Val) -> Self {
        Self::base(value)
    }
}

impl Add<Val> for RawExt {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: Val) -> Self {
        let mut out = self;
        let sum = self.0[0] + rhs.as_canonical_u32();
        out.0[0] = if sum >= MODULUS { sum - MODULUS } else { sum };
        out
    }
}
impl Sub<Val> for RawExt {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: Val) -> Self {
        let mut out = self;
        let rhs = rhs.as_canonical_u32();
        out.0[0] = if self.0[0] >= rhs {
            self.0[0] - rhs
        } else {
            self.0[0] + MODULUS - rhs
        };
        out
    }
}
impl Mul<Val> for RawExt {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Val) -> Self {
        Self::narrow(raw::mul_base(
            self.wide(),
            u64::from(rhs.as_canonical_u32()),
        ))
    }
}
impl AddAssign<Val> for RawExt {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Val) {
        *self = *self + rhs;
    }
}
impl SubAssign<Val> for RawExt {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: Val) {
        *self = *self - rhs;
    }
}
impl MulAssign<Val> for RawExt {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Val) {
        *self = *self * rhs;
    }
}

impl PrimeCharacteristicRing for RawExt {
    type PrimeSubfield = Val;

    const ZERO: Self = Self([0; 4]);
    const ONE: Self = Self([1, 0, 0, 0]);
    const TWO: Self = Self([2, 0, 0, 0]);
    const NEG_ONE: Self = Self([MODULUS - 1, 0, 0, 0]);

    fn from_prime_subfield(f: Val) -> Self {
        Self::base(f)
    }
}

impl Algebra<Val> for RawExt {}

/// A constraint folder that accumulates `accumulator = accumulator * alpha + constraint`, as
/// the folder of Plonky3 does, over [`RawExt`].
pub struct RawFolder<'a> {
    pub main: RowWindow<'a, RawExt>,
    pub empty: RowWindow<'a, RawExt>,
    pub periodic: &'a [RawExt],
    pub public_values: &'a [Val],
    pub is_first_row: RawExt,
    pub is_last_row: RawExt,
    pub is_transition: RawExt,
    pub alpha: RawExt,
    pub accumulator: RawExt,
}

impl<'a> AirBuilder for RawFolder<'a> {
    type F = Val;
    type Expr = RawExt;
    type Var = RawExt;
    type PreprocessedWindow = RowWindow<'a, RawExt>;
    type MainWindow = RowWindow<'a, RawExt>;
    type PublicVar = Val;
    type PeriodicVar = RawExt;

    fn main(&self) -> Self::MainWindow {
        self.main
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.empty
    }

    fn is_first_row(&self) -> Self::Expr {
        self.is_first_row
    }

    fn is_last_row(&self) -> Self::Expr {
        self.is_last_row
    }

    fn is_transition(&self) -> Self::Expr {
        self.is_transition
    }

    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        self.accumulator = self.accumulator * self.alpha + x.into();
    }

    fn public_values(&self) -> &[Self::PublicVar] {
        self.public_values
    }

    fn periodic_values(&self) -> &[Self::PeriodicVar] {
        self.periodic
    }
}
