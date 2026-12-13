//! Upload and close paths of the program, run on the real SBF binary.
//!
//! Run `cargo build-sbf` first so that the binary is in `target/deploy`.

use mollusk_svm::Mollusk;
use mollusk_svm::result::Check;
use solana_account::Account;
use solana_ed25519_pokos_interface::error::ProofError;
use solana_ed25519_pokos_interface::instruction::{
    MAX_CHUNK_LEN, close_context_state, close_proof_buffer, initialize_proof_buffer, verify,
    write_proof,
};
use solana_ed25519_pokos_interface::proof_data::Ed25519PokosStatement;
use solana_ed25519_pokos_interface::state::{
    BufferStatus, ProofBufferHeader, ProofContextState, SCRATCH_LEN, proof_buffer_len,
};
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_pubkey::Pubkey;

mod common;

use common::{custom, mollusk, owned};

const PROOF_LEN: usize = 2_000;

fn statement() -> Ed25519PokosStatement {
    Ed25519PokosStatement {
        commit_of_seed: [1; 64],
        public_key: [2; 32],
        context: [3; 32],
    }
}

fn wallet() -> Account {
    Account {
        lamports: 1_000_000,
        owner: Pubkey::default(),
        ..Account::default()
    }
}

fn header(account: &Account) -> &ProofBufferHeader {
    bytemuck::from_bytes(&account.data[..ProofBufferHeader::LEN])
}

struct Fixture {
    mollusk: Mollusk,
    buffer: Pubkey,
    authority: Pubkey,
}

impl Fixture {
    fn new() -> Self {
        Self {
            mollusk: mollusk(),
            buffer: Pubkey::new_unique(),
            authority: Pubkey::new_unique(),
        }
    }

    /// Runs `ix` against `accounts`, which must hold every account it names.
    fn run(
        &self,
        ix: &Instruction,
        accounts: &[(Pubkey, Account)],
        checks: &[Check],
    ) -> mollusk_svm::result::InstructionResult {
        self.mollusk
            .process_and_validate_instruction(ix, accounts, checks)
    }

    fn initialized(&self) -> Vec<(Pubkey, Account)> {
        let ix =
            initialize_proof_buffer(&self.buffer, &self.authority, statement(), PROOF_LEN as u32);
        let result = self.run(
            &ix,
            &[
                (self.buffer, owned(proof_buffer_len(PROOF_LEN))),
                (self.authority, wallet()),
            ],
            &[Check::success()],
        );
        result.resulting_accounts
    }
}

#[test]
fn initialize_records_the_statement() {
    let f = Fixture::new();
    let accounts = f.initialized();
    let header = header(&accounts[0].1);
    assert_eq!(header.authority.to_bytes(), f.authority.to_bytes());
    assert_eq!(header.statement, statement());
    assert_eq!(header.proof_len(), PROOF_LEN);
    assert_eq!(header.status(), Some(BufferStatus::Uploading));
    assert_eq!(header.next_step(), 0);
}

#[test]
fn initialize_needs_the_authority_to_sign() {
    let f = Fixture::new();
    let mut ix = initialize_proof_buffer(&f.buffer, &f.authority, statement(), PROOF_LEN as u32);
    ix.accounts[1].is_signer = false;
    f.run(
        &ix,
        &[
            (f.buffer, owned(proof_buffer_len(PROOF_LEN))),
            (f.authority, wallet()),
        ],
        &[Check::err(ProgramError::MissingRequiredSignature)],
    );
}

#[test]
fn initialize_rejects_a_dirty_scratch_area() {
    let f = Fixture::new();
    let ix = initialize_proof_buffer(&f.buffer, &f.authority, statement(), PROOF_LEN as u32);
    let mut dirty = owned(proof_buffer_len(PROOF_LEN));
    dirty.data[ProofBufferHeader::LEN + SCRATCH_LEN - 1] = 1;
    f.run(
        &ix,
        &[(f.buffer, dirty), (f.authority, wallet())],
        &[custom(ProofError::InvalidBufferState)],
    );
}

#[test]
fn initialize_twice_fails() {
    let f = Fixture::new();
    let accounts = f.initialized();
    let ix = initialize_proof_buffer(&f.buffer, &f.authority, statement(), PROOF_LEN as u32);
    f.run(&ix, &accounts, &[custom(ProofError::InvalidBufferState)]);
}

#[test]
fn initialize_rejects_a_wrong_size_and_a_foreign_owner() {
    let f = Fixture::new();
    let ix = initialize_proof_buffer(&f.buffer, &f.authority, statement(), PROOF_LEN as u32);
    f.run(
        &ix,
        &[
            (f.buffer, owned(proof_buffer_len(PROOF_LEN) + 1)),
            (f.authority, wallet()),
        ],
        &[Check::err(ProgramError::InvalidAccountData)],
    );
    let mut foreign = owned(proof_buffer_len(PROOF_LEN));
    foreign.owner = Pubkey::new_unique();
    f.run(
        &ix,
        &[(f.buffer, foreign), (f.authority, wallet())],
        &[Check::err(ProgramError::InvalidAccountOwner)],
    );
}

#[test]
fn chunks_land_at_their_offsets() {
    let f = Fixture::new();
    let mut accounts = f.initialized();
    let proof: Vec<u8> = (0..PROOF_LEN).map(|i| (i % 251) as u8).collect();
    for ix in write_proof(&f.buffer, &f.authority, &proof).iter() {
        accounts = f.run(ix, &accounts, &[Check::success()]).resulting_accounts;
    }
    let start = ProofBufferHeader::LEN + SCRATCH_LEN;
    assert_eq!(&accounts[0].1.data[start..], &proof[..]);
}

#[test]
fn a_chunk_past_the_end_or_from_a_stranger_is_rejected() {
    let f = Fixture::new();
    let accounts = f.initialized();
    let long = write_proof(&f.buffer, &f.authority, &vec![0; PROOF_LEN + 1]).remove(0);
    f.run(&long, &accounts, &[custom(ProofError::ChunkOutOfBounds)]);

    let stranger = Pubkey::new_unique();
    let ix = write_proof(&f.buffer, &stranger, &[0; 10]).remove(0);
    let mut accounts = accounts;
    accounts[1] = (stranger, wallet());
    f.run(
        &ix,
        &accounts,
        &[Check::err(ProgramError::IncorrectAuthority)],
    );
}

#[test]
fn a_step_out_of_order_or_range_is_rejected() {
    let f = Fixture::new();
    let accounts = f.initialized();
    f.run(
        &verify(&f.buffer, &f.authority, 1, None),
        &accounts,
        &[custom(ProofError::InvalidBufferState)],
    );
    f.run(
        &verify(&f.buffer, &f.authority, u16::MAX, None),
        &accounts,
        &[custom(ProofError::UnexpectedStep)],
    );
}

#[test]
fn close_returns_lamports_to_the_destination() {
    let f = Fixture::new();
    let mut accounts = f.initialized();
    let destination = Pubkey::new_unique();
    accounts.push((destination, wallet()));
    let ix = close_proof_buffer(&f.buffer, &destination, &f.authority);
    // Account order for the instruction is buffer, destination, authority.
    let ordered = vec![
        accounts[0].clone(),
        accounts[2].clone(),
        accounts[1].clone(),
    ];
    let result = f.run(&ix, &ordered, &[Check::success()]);
    let buffer = &result.resulting_accounts[0].1;
    assert_eq!(buffer.lamports, 0);
    assert_eq!(result.resulting_accounts[1].1.lamports, 2_000_000);

    let stranger = Pubkey::new_unique();
    let ix = close_proof_buffer(&f.buffer, &destination, &stranger);
    let mut bad = ordered;
    bad[2] = (stranger, wallet());
    f.run(&ix, &bad, &[Check::err(ProgramError::IncorrectAuthority)]);
}

#[test]
fn context_state_closes_only_for_its_authority() {
    let f = Fixture::new();
    let state = Pubkey::new_unique();
    let destination = Pubkey::new_unique();
    let mut account = owned(ProofContextState::LEN);
    let record = ProofContextState::new(f.authority.to_bytes().into(), statement());
    account.data.copy_from_slice(bytemuck::bytes_of(&record));

    let ix = close_context_state(&state, &destination, &f.authority);
    let accounts = [
        (state, account.clone()),
        (destination, wallet()),
        (f.authority, wallet()),
    ];
    let result = f.run(&ix, &accounts, &[Check::success()]);
    assert_eq!(result.resulting_accounts[0].1.lamports, 0);

    let stranger = Pubkey::new_unique();
    let ix = close_context_state(&state, &destination, &stranger);
    let accounts = [
        (state, account),
        (destination, wallet()),
        (stranger, wallet()),
    ];
    f.run(
        &ix,
        &accounts,
        &[Check::err(ProgramError::IncorrectAuthority)],
    );
}

#[test]
fn only_the_authority_runs_a_step() {
    let f = Fixture::new();
    let mut accounts = f.initialized();
    let stranger = Pubkey::new_unique();
    accounts[1] = (stranger, wallet());
    f.run(
        &verify(&f.buffer, &stranger, 0, None),
        &accounts,
        &[Check::err(ProgramError::IncorrectAuthority)],
    );

    // The authority's address without its signature is not enough.
    let mut ix = verify(&f.buffer, &f.authority, 0, None);
    ix.accounts[1].is_signer = false;
    let accounts = f.initialized();
    f.run(
        &ix,
        &accounts,
        &[Check::err(ProgramError::MissingRequiredSignature)],
    );
}

#[test]
fn a_chunk_of_the_largest_size_is_written() {
    let f = Fixture::new();
    let proof_len = 2 * MAX_CHUNK_LEN + 1;
    let init = initialize_proof_buffer(&f.buffer, &f.authority, statement(), proof_len as u32);
    let accounts = f
        .run(
            &init,
            &[
                (f.buffer, owned(proof_buffer_len(proof_len))),
                (f.authority, wallet()),
            ],
            &[Check::success()],
        )
        .resulting_accounts;
    let proof: Vec<u8> = (0..proof_len).map(|i| (i % 253) as u8).collect();
    let writes = write_proof(&f.buffer, &f.authority, &proof);
    assert_eq!(writes.len(), 3);
    let mut accounts = accounts;
    for ix in &writes {
        accounts = f.run(ix, &accounts, &[Check::success()]).resulting_accounts;
    }
    let start = ProofBufferHeader::LEN + SCRATCH_LEN;
    assert_eq!(&accounts[0].1.data[start..], &proof[..]);
}
