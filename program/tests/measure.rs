//! Temporary: CU of every verification step on the real proof.
use mollusk_svm::Mollusk;
use solana_account::Account;
use solana_ed25519_pokos_interface::ID;
use solana_ed25519_pokos_interface::instruction::*;
use solana_ed25519_pokos_interface::proof_data::Ed25519PokosStatement;
use solana_ed25519_pokos_interface::state::proof_buffer_len;
use solana_pubkey::Pubkey;

#[test]
fn measure() {
    unsafe {
        std::env::set_var(
            "SBF_OUT_DIR",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy"),
        )
    };
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../verifier/tests/data/proof_seed7_ctx3.bin"
    ))
    .unwrap();
    let len = u64::from_be_bytes(bytes[136..144].try_into().unwrap()) as usize;
    let proof = &bytes[144..144 + len];
    let statement = Ed25519PokosStatement {
        commit_of_seed: bytes[8..72].try_into().unwrap(),
        public_key: bytes[72..104].try_into().unwrap(),
        context: bytes[104..136].try_into().unwrap(),
    };
    let mut mollusk = Mollusk::new(&ID, "solana_ed25519_pokos_program");
    let mut budget = mollusk.compute_budget().clone();
    budget.compute_unit_limit = 100_000_000;
    budget.heap_size = 256 * 1024;
    mollusk.set_compute_budget(budget);
    let (buffer, authority) = (Pubkey::new_unique(), Pubkey::new_unique());
    let mut accounts = vec![
        (
            buffer,
            Account {
                lamports: 1,
                data: vec![0; proof_buffer_len(len)],
                owner: ID,
                ..Account::default()
            },
        ),
        (authority, Account::default()),
    ];
    accounts = mollusk
        .process_instruction(
            &initialize_proof_buffer(&buffer, &authority, statement, len as u32),
            &accounts,
        )
        .resulting_accounts;
    for ix in write_proof(&buffer, &authority, proof) {
        accounts = mollusk
            .process_instruction(&ix, &accounts)
            .resulting_accounts;
    }
    for step in 0..VERIFY_STEPS {
        let r = mollusk.process_instruction(&verify(&buffer, step, None), &accounts);
        println!(
            "STEP {step} {:?} cu {}",
            r.program_result, r.compute_units_consumed
        );
        accounts = r.resulting_accounts;
    }
}
