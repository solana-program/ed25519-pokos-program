use p3_commit::{PeriodicColumns, PolynomialSpace};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, extension::BinomialExtensionField};
use p3_koala_bear::KoalaBear;
use p3_uni_stark::StarkGenericConfig;
use solana_ed25519_pokos_air::scalar_mul::{
    FIRST_ROW, NIBBLES, PERIODIC_TABLE_P_BASE, PERIODIC_TABLE_Q_BASE, PERIODIC_WIDTH, PHASE_T,
    PHASE_X_IN, PHASE_Y_IN, STEP_ROWS, TABLE_ENTRIES, table_col,
};
use solana_ed25519_pokos_air::{TRACE_ROWS, WINDOW_COUNT};
use solana_ed25519_pokos_verifier::config::{Challenge, Challenger, Val, setup_config};
use solana_ed25519_pokos_verifier::periodic;

const DATA: &[u8] = include_bytes!("../data/periodic.bin");

/// The periodic columns, rebuilt from the compact data the way the prover lays them out.
fn columns() -> Vec<Vec<Val>> {
    let mut columns = vec![vec![Val::ZERO; TRACE_ROWS]; PERIODIC_WIDTH];
    let count = u32::from_le_bytes(DATA[..4].try_into().unwrap()) as usize;
    let (sparse, table) = DATA[4..].split_at(count * 8);
    for e in sparse.as_chunks::<8>().0 {
        let col = u16::from_le_bytes([e[0], e[1]]) as usize;
        let row = u16::from_le_bytes([e[2], e[3]]) as usize;
        columns[col][row] = Val::new(u32::from_le_bytes(e[4..8].try_into().unwrap()));
    }
    for step in 0..WINDOW_COUNT {
        let first_row = FIRST_ROW + step * STEP_ROWS;
        for entry in 0..TABLE_ENTRIES {
            let at = (step * TABLE_ENTRIES + entry) * 96;
            // The digits of `x` and `d*x*y` are balanced and offset by 7 in the data.
            let digits = |field: usize, offset: i32| -> Vec<Val> {
                let bytes = &table[at + 32 * field..at + 32 * field + 32];
                (0..NIBBLES)
                    .map(|k| {
                        let nibble = i32::from((bytes[k / 2] >> (4 * (k % 2))) & 0xf);
                        Val::from_i32(nibble - offset)
                    })
                    .collect()
            };
            let (x, y, dxy) = (digits(0, 7), digits(1, 0), digits(2, 7));
            for (phase, base, constant) in [
                (PHASE_T, PERIODIC_TABLE_P_BASE, &dxy),
                (PHASE_X_IN, PERIODIC_TABLE_P_BASE, &y),
                (PHASE_X_IN, PERIODIC_TABLE_Q_BASE, &x),
                (PHASE_Y_IN, PERIODIC_TABLE_P_BASE, &x),
                (PHASE_Y_IN, PERIODIC_TABLE_Q_BASE, &y),
            ] {
                for (k, &v) in constant.iter().enumerate() {
                    columns[table_col(base, entry, k)][first_row + phase] = v;
                }
            }
        }
    }
    columns
}

#[test]
fn periodic_values_match_plonky3() {
    let config = setup_config(&[3; 32]);
    let domain = <_ as p3_commit::Pcs<Challenge, Challenger>>::natural_domain_for_degree(
        config.pcs(),
        TRACE_ROWS,
    );
    let columns = columns();
    let zeta = BinomialExtensionField::<KoalaBear, 4>::from_basis_coefficients_fn(|i| {
        KoalaBear::from_u32(1_000_003 + 7919 * i as u32)
    });

    let reference: Vec<Challenge> = domain
        .evaluate_periodic_columns_at(PeriodicColumns::new(&columns, TRACE_ROWS).unwrap(), zeta);

    let weights = periodic::weights(domain.shift(), zeta).unwrap();
    let raw: Vec<u8> = weights
        .iter()
        .flatten()
        .flat_map(|coefficient| coefficient.to_le_bytes())
        .collect();
    let mut mine: Vec<Challenge> = periodic::sparse_values(&raw);
    mine.resize(PERIODIC_WIDTH, Challenge::ZERO);
    for entry in 0..periodic::table_entries() {
        for (col, value) in periodic::table_values(&raw, entry..entry + 1) {
            mine[col] = value;
        }
    }
    assert_eq!(mine, reference);
}

#[test]
fn raw_extension_arithmetic_matches_plonky3() {
    use solana_ed25519_pokos_verifier::raw;
    let mut state = 0x1234_5678_u64;
    let mut next = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 33) % raw::P
    };
    for _ in 0..1000 {
        let (a, b): (raw::Ext, raw::Ext) = (
            core::array::from_fn(|_| next()),
            core::array::from_fn(|_| next()),
        );
        let (ca, cb) = (raw::to_challenge(a), raw::to_challenge(b));
        assert_eq!(raw::to_challenge(raw::mul(a, b)), ca * cb);
        assert_eq!(raw::to_challenge(raw::add(a, b)), ca + cb);
        assert_eq!(raw::to_challenge(raw::sub(a, b)), ca - cb);
        assert_eq!(raw::from_challenge(&ca), a);
    }
}
