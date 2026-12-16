//! Plonky3 AIR definition for the seed chain: two SHA-512 compressions, then the
//! scalar multiplication that turns the last digest into the public key.
//!
//! The layout and the constraints live in the `no_std` crate [`solana_ed25519_pokos_air`], which
//! the on-chain verifier shares.  This module adds what only the prover needs: the periodic
//! columns and the trace builders.  The documentation of the layout is in that crate.
//!
//! The prover and the verifier therefore prove and check the same constraints: `eval`
//! here only forwards to [`SeedChainConstraints`].  The trace assembly of the seed chain is
//! in `air/seed_chain.rs`, and the SHA-512 rows are built by `air/trace_builder.rs`.

mod scalar_mul_periodic;
mod scalar_mul_trace;
mod seed_chain;
mod trace_builder;

use std::borrow::Cow;
use std::sync::LazyLock;

use p3_air::{Air, AirBuilder, BaseAir};
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use solana_ed25519_pokos_air::SeedChainConstraints;
use solana_ed25519_pokos_air::columns::AIR_WIDTH;
use solana_ed25519_pokos_air::scalar_mul::PERIODIC_WIDTH;

pub(crate) use solana_ed25519_pokos_air::PUBLIC_VALUE_COUNT;
pub use solana_ed25519_pokos_air::{TRACE_COLS, TRACE_ROWS};

/// The Plonky3 AIR for the seed chain.
///
/// `SeedChainAir` implements the [`Air`] trait and holds the periodic columns: the 80
/// round constants, the fixed block words of each segment, the base-point table and
/// selector metadata.  All of it is public and fixed by the protocol, so the prover and
/// the verifier build the same AIR without exchanging anything.
#[derive(Clone, Debug)]
pub(crate) struct SeedChainAir {
    periodic: &'static [Vec<KoalaBear>],
}

impl SeedChainAir {
    /// The AIR that proves the seed chain.
    ///
    /// The periodic columns are built once per process: the base-point table makes them
    /// too costly to rebuild for every proof.
    pub(crate) fn seed_chain() -> Self {
        static PERIODIC: LazyLock<Vec<Vec<KoalaBear>>> =
            LazyLock::new(seed_chain::build_periodic_columns);
        Self {
            periodic: &PERIODIC,
        }
    }
}

impl BaseAir<KoalaBear> for SeedChainAir {
    fn width(&self) -> usize {
        AIR_WIDTH
    }

    fn num_periodic_columns(&self) -> usize {
        PERIODIC_WIDTH
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<KoalaBear>]> {
        Cow::Borrowed(self.periodic)
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_VALUE_COUNT
    }
}

impl<AB> Air<AB> for SeedChainAir
where
    AB: AirBuilder<F = KoalaBear>,
{
    fn eval(&self, builder: &mut AB) {
        SeedChainConstraints.eval(builder);
    }
}

/// The trace of one seed chain, and the public values it leads to.
pub(crate) struct SeedChainTrace {
    pub(crate) trace: RowMajorMatrix<KoalaBear>,
    pub(crate) public_values: [KoalaBear; PUBLIC_VALUE_COUNT],
}

pub(crate) use seed_chain::build_seed_chain_trace;

/// The periodic columns of the seed-chain AIR.
pub(crate) fn seed_chain_periodic_columns() -> &'static [Vec<KoalaBear>] {
    SeedChainAir::seed_chain().periodic
}
