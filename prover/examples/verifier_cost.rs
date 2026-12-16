//! Estimates what a verifier spends, by source: constraint evaluation per section, the
//! periodic columns at the out-of-domain point, and the hashing of the FRI openings.
//!
//! The counts are operation counts, not time.  `ext*ext` is a product of two non-constant
//! expressions, which at the out-of-domain point is a product in the degree-4 extension;
//! `scale` is a product with a base-field constant.  Shared subexpressions are counted once.

use std::collections::HashSet;
use std::sync::Arc;

use p3_air::symbolic::{AirLayout, BaseLeaf, SymbolicAirBuilder, SymbolicExpr};
use p3_koala_bear::KoalaBear;
use solana_ed25519_pokos_air::columns::AIR_WIDTH;
use solana_ed25519_pokos_air::scalar_mul::PERIODIC_TABLE_P_BASE;
use solana_ed25519_pokos_air::settings::{LOG_BLOWUP, NUM_QUERIES};
use solana_ed25519_pokos_air::{EVAL_SECTIONS, PERIODIC_COLS, TRACE_ROWS, eval_section};

type Expr = SymbolicExpr<BaseLeaf<KoalaBear>>;

#[derive(Default, Clone, Copy)]
struct Counts {
    constraints: usize,
    ext_mul: usize,
    scale: usize,
    add: usize,
}

fn is_const(e: &Expr) -> bool {
    matches!(e, SymbolicExpr::Leaf(BaseLeaf::Constant(_)))
}

fn walk(e: &Arc<Expr>, seen: &mut HashSet<*const Expr>, c: &mut Counts) {
    if !seen.insert(Arc::as_ptr(e)) {
        return;
    }
    match &**e {
        SymbolicExpr::Leaf(_) => {}
        SymbolicExpr::Neg { x, .. } => {
            c.add += 1;
            walk(x, seen, c);
        }
        SymbolicExpr::Add { x, y, .. } | SymbolicExpr::Sub { x, y, .. } => {
            c.add += 1;
            walk(x, seen, c);
            walk(y, seen, c);
        }
        SymbolicExpr::Mul { x, y, .. } => {
            if is_const(x) || is_const(y) {
                c.scale += 1;
            } else {
                c.ext_mul += 1;
            }
            walk(x, seen, c);
            walk(y, seen, c);
        }
    }
}

fn main() {
    std::thread::Builder::new()
        .stack_size(512 << 20)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

fn run() {
    let layout = AirLayout {
        main_width: AIR_WIDTH,
        num_public_values: solana_ed25519_pokos_air::PUBLIC_VALUE_COUNT,
        num_periodic_columns: PERIODIC_COLS,
        ..Default::default()
    };

    println!("== constraint evaluation, per section ==");
    let mut total = Counts::default();
    for section in 0..EVAL_SECTIONS {
        let mut builder = SymbolicAirBuilder::<KoalaBear>::new(layout);
        eval_section(&mut builder, section);
        let constraints = builder.base_constraints();
        let mut seen = HashSet::new();
        let mut c = Counts {
            constraints: constraints.len(),
            ..Default::default()
        };
        // Keep every root alive: a freed root's address would be reused and mistaken for a
        // node already seen.
        let roots: Vec<Arc<Expr>> = constraints.into_iter().map(Arc::new).collect();
        for root in &roots {
            walk(root, &mut seen, &mut c);
        }
        println!(
            "section {section:2}: {:5} constraints  {:7} ext*ext  {:7} scale  {:7} add",
            c.constraints, c.ext_mul, c.scale, c.add
        );
        total.constraints += c.constraints;
        total.ext_mul += c.ext_mul;
        total.scale += c.scale;
        total.add += c.add;
    }
    println!(
        "total      : {:5} constraints  {:7} ext*ext  {:7} scale  {:7} add",
        total.constraints, total.ext_mul, total.scale, total.add
    );
    println!(
        "  + one alpha fold per constraint: {} ext*ext",
        total.constraints
    );

    println!("\n== periodic columns at the out-of-domain point ==");
    let bytes = solana_ed25519_pokos_prover::export_periodic_columns();
    let sparse = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
    let table = &bytes[4 + 8 * sparse..];
    // Each field of a point is stored as 32 bytes, i.e. 64 nibbles; D appears once and X, Y
    // twice each in the table columns.
    let mut table_nonzero = 0_usize;
    for (i, field) in table.chunks(32).enumerate() {
        let nonzero = field
            .iter()
            .map(|b| usize::from(b & 0xf != 0) + usize::from(b >> 4 != 0))
            .sum::<usize>();
        table_nonzero += nonzero * if i % 3 == 2 { 1 } else { 2 };
    }
    println!("columns                    : {PERIODIC_COLS}");
    println!("  before the table         : {PERIODIC_TABLE_P_BASE}, {sparse} nonzero entries");
    println!(
        "  table columns            : {}",
        PERIODIC_COLS - PERIODIC_TABLE_P_BASE
    );
    println!("  table nonzero entries    : {table_nonzero}");
    println!(
        "base*ext mults to evaluate every column by its nonzero rows: {}",
        sparse + table_nonzero
    );

    println!("\n== openings ==");
    let depth = TRACE_ROWS.trailing_zeros() as usize + LOG_BLOWUP;
    println!("trace rows {TRACE_ROWS}, Merkle depth of the main tree {depth}");
    println!(
        "per query: hash a leaf of {AIR_WIDTH} columns (+ salt) and {depth} path nodes; \
         {NUM_QUERIES} queries"
    );
    println!(
        "main-tree leaf bytes over all queries: {}",
        NUM_QUERIES * (AIR_WIDTH * 4 + 20)
    );
}
