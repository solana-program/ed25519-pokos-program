use ed25519_pokos_air::scalar_mul::{
    FIRST_ROW, NIBBLES, PERIODIC_TABLE_P_BASE, PERIODIC_TABLE_Q_BASE, PERIODIC_WIDTH, PHASE_T,
    PHASE_X_IN, PHASE_Y_IN, STEP_ROWS, step_window, table_col,
};
use ed25519_pokos_air::{TRACE_ROWS, WINDOW_COUNT, WINDOW_ENTRIES};
use p3_commit::{PeriodicColumns, PolynomialSpace};
use p3_field::{
    BasedVectorSpace, PrimeCharacteristicRing, PrimeField32, extension::BinomialExtensionField,
};
use p3_koala_bear::KoalaBear;
use p3_uni_stark::StarkGenericConfig;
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
        for entry in 0..WINDOW_ENTRIES {
            let at = (step_window(step) * WINDOW_ENTRIES + entry) * 96;
            let nibbles = |field: usize| -> Vec<Val> {
                let bytes = &table[at + 32 * field..at + 32 * field + 32];
                (0..NIBBLES)
                    .map(|k| Val::from_u32(u32::from((bytes[k / 2] >> (4 * (k % 2))) & 0xf)))
                    .collect()
            };
            let (x, y, dxy) = (nibbles(0), nibbles(1), nibbles(2));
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
    let mut mine: Vec<Challenge> = periodic::sparse_values(&weights);
    mine.resize(PERIODIC_WIDTH, Challenge::ZERO);
    let mut raw = Vec::new();
    for w in &weights {
        let coefficients: &[Val] = w.as_basis_coefficients_slice();
        for c in coefficients {
            raw.extend_from_slice(&c.as_canonical_u32().to_le_bytes());
        }
    }
    for entry in 0..periodic::table_entries() {
        for (col, value) in periodic::table_values(&raw, entry) {
            mine[col] = value;
        }
    }
    assert_eq!(mine, reference);
}
