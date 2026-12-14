//! Instructions of the program.
//!
//! The life of a proof, as the instructions follow it:
//!
//! 1. The client creates the proof buffer account with the System Program, owned by this
//!    program and sized by [`proof_buffer_len`](crate::state::proof_buffer_len), and sends
//!    [`InitializeProofBuffer`] in the same transaction ([`create_proof_buffer`] builds
//!    both).  Account creation and initialization must share a transaction: otherwise
//!    another party can initialize the account first.
//! 2. The client writes the proof with [`WriteProof`], a chunk of at most [`MAX_CHUNK_LEN`]
//!    bytes per transaction, front to back: a chunk begins where the written part ends.  The
//!    proof is in the upload layout of the verifier, which puts what the first steps read, the
//!    head and the tail, before the openings.
//! 3. The client sends [`Verify`] for steps `0` to `VERIFY_STEPS - 1`, in order, one per
//!    transaction.  Each transaction should request the compute budget and the heap that
//!    [`STEP_COMPUTE_UNIT_LIMIT`] and [`STEP_HEAP_BYTES`] name.  The first steps read the
//!    head and the tail alone, so they run while the openings are still being written, in
//!    the same transactions as the writes (see [`upload_and_verify`]); the others need the
//!    whole proof.  The last step needs a context state account, created beforehand and
//!    owned by this program, and stores the verified statement in it.  Every step needs the
//!    signature of the buffer's authority.
//! 4. The client closes the proof buffer with [`CloseProofBuffer`], which returns its
//!    lamports, and later closes the context state with [`CloseContextState`].
//!
//! [`MAX_CHUNK_LEN`]: crate::transaction::MAX_CHUNK_LEN
//! [`STEP_COMPUTE_UNIT_LIMIT`]: crate::transaction::STEP_COMPUTE_UNIT_LIMIT
//! [`STEP_HEAP_BYTES`]: crate::transaction::STEP_HEAP_BYTES
//! [`upload_and_verify`]: crate::transaction::upload_and_verify
//! [`InitializeProofBuffer`]: ProofInstruction::InitializeProofBuffer
//! [`WriteProof`]: ProofInstruction::WriteProof
//! [`Verify`]: ProofInstruction::Verify
//! [`CloseProofBuffer`]: ProofInstruction::CloseProofBuffer
//! [`CloseContextState`]: ProofInstruction::CloseContextState

use wincode::{SchemaRead, SchemaWrite};

use crate::proof_data::Ed25519PokosStatement;

/// The number of verification steps: step `0` to step `VERIFY_STEPS - 1`.
pub const VERIFY_STEPS: u16 = 14;

/// The last verification step, which records the receipt.
pub const LAST_STEP: u16 = VERIFY_STEPS - 1;

/// The instructions of the program.  The first byte of the instruction data is the
/// discriminator, which is the position of the instruction here; the data of the instruction
/// follows it.
#[repr(u8)]
#[derive(Clone, Debug, PartialEq, Eq, SchemaWrite, SchemaRead)]
#[wincode(tag_encoding = "u8")]
pub enum ProofInstruction {
    /// Close a context state account and return its lamports.
    ///
    /// Accounts:
    ///   0. `[writable]` The context state account to close.
    ///   1. `[writable]` The destination of its lamports.
    ///   2. `[signer]` The context state authority.
    ///
    /// Data: none.
    CloseContextState,

    /// Initialize a proof buffer, which is a zeroed account of the right size owned by
    /// this program.
    ///
    /// Accounts:
    ///   0. `[writable]` The proof buffer.
    ///   1. `[signer]` The authority, which will write the proof and close the buffer.
    ///
    /// Data: [`InitializeProofBufferData`].
    InitializeProofBuffer,

    /// Write a chunk of the proof into the buffer.
    ///
    /// Accounts:
    ///   0. `[writable]` The proof buffer.
    ///   1. `[signer]` The authority.
    ///
    /// Data: [`WriteProofData`], then the bytes of the chunk.
    WriteProof,

    /// Run one step of the verification.
    ///
    /// Accounts:
    ///   0. `[writable]` The proof buffer.
    ///   1. `[signer]` The buffer's authority.  Without this, anyone could run the last step
    ///      of somebody else's proof and choose the owner of its context state.
    ///
    /// The last step also takes
    ///   2. `[writable]` The context state account to fill in.
    ///   3. `[signer]` The context state authority.
    ///
    /// Data: [`VerifyData`].
    Verify,

    /// Close a proof buffer and return its lamports.
    ///
    /// Accounts:
    ///   0. `[writable]` The proof buffer.
    ///   1. `[writable]` The destination of its lamports.
    ///   2. `[signer]` The authority.
    ///
    /// Data: none.
    CloseProofBuffer,
}

/// The data of [`ProofInstruction::InitializeProofBuffer`].
#[derive(Clone, Debug, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct InitializeProofBufferData {
    /// The statement to verify the proof against.
    pub statement: Ed25519PokosStatement,
    /// Length of the proof, in bytes.
    pub proof_len: u32,
}

/// The data of [`ProofInstruction::WriteProof`] that comes before the bytes of the chunk.
#[derive(Clone, Debug, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct WriteProofData {
    /// Where the chunk begins in the proof.
    pub offset: u32,
}

impl WriteProofData {
    /// Byte length of the encoding.
    pub const LEN: usize = 4;
}

/// The data of [`ProofInstruction::Verify`].
#[derive(Clone, Debug, PartialEq, Eq, SchemaWrite, SchemaRead)]
pub struct VerifyData {
    /// The number of the step, which must be the buffer's next step.
    pub step: u16,
}

#[cfg(feature = "alloc")]
mod builders {
    use alloc::vec::Vec;

    use solana_address::Address;
    use solana_instruction::{AccountMeta, Instruction};
    use solana_system_interface::instruction::create_account;
    use wincode::config::DefaultConfig;

    use super::*;
    use crate::ID;
    use crate::state::{ProofContextState, proof_buffer_len};

    /// The instruction data: the discriminator, then `data`, then `tail` as it is.
    fn encode<D: SchemaWrite<DefaultConfig, Src = D>>(
        instruction: ProofInstruction,
        data: &D,
        tail: &[u8],
    ) -> Vec<u8> {
        let mut bytes = Vec::new();
        wincode::serialize_into(&mut bytes, &instruction).expect("a vector takes any length");
        wincode::serialize_into(&mut bytes, data).expect("a vector takes any length");
        bytes.extend_from_slice(tail);
        bytes
    }

    fn instruction(data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
        Instruction {
            program_id: ID,
            accounts,
            data,
        }
    }

    /// The instruction that initializes `buffer` for a proof of `proof_len` bytes.
    pub fn initialize_proof_buffer(
        buffer: &Address,
        authority: &Address,
        statement: Ed25519PokosStatement,
        proof_len: u32,
    ) -> Instruction {
        instruction(
            encode(
                ProofInstruction::InitializeProofBuffer,
                &InitializeProofBufferData {
                    statement,
                    proof_len,
                },
                &[],
            ),
            alloc::vec![
                AccountMeta::new(*buffer, false),
                AccountMeta::new_readonly(*authority, true),
            ],
        )
    }

    /// The instructions that create `buffer` and initialize it for a proof of `proof_len`
    /// bytes, in order: the System Program's `CreateAccount`, paid by `payer`, then
    /// [`initialize_proof_buffer`].  They must share a transaction, or another party can
    /// initialize the account first.  `lamports` is the rent-exempt minimum for
    /// [`proof_buffer_len`] bytes.  `payer`, `buffer` and `authority` sign.
    pub fn create_proof_buffer(
        payer: &Address,
        buffer: &Address,
        authority: &Address,
        lamports: u64,
        statement: Ed25519PokosStatement,
        proof_len: u32,
    ) -> [Instruction; 2] {
        [
            create_account(
                payer,
                buffer,
                lamports,
                proof_buffer_len(proof_len as usize) as u64,
                &ID,
            ),
            initialize_proof_buffer(buffer, authority, statement, proof_len),
        ]
    }

    /// The System Program instruction that creates the empty `context_state` account the
    /// last verification step fills in, paid by `payer`.  `lamports` is the rent-exempt
    /// minimum for [`ProofContextState::LEN`] bytes.  `payer` and `context_state` sign.
    pub fn create_context_state(
        payer: &Address,
        context_state: &Address,
        lamports: u64,
    ) -> Instruction {
        create_account(
            payer,
            context_state,
            lamports,
            ProofContextState::LEN as u64,
            &ID,
        )
    }

    /// The instruction that writes `chunk` at `offset` of the proof in `buffer`.  The chunk
    /// must begin where the uploaded part of the proof ends.
    pub fn write_chunk(
        buffer: &Address,
        authority: &Address,
        offset: usize,
        chunk: &[u8],
    ) -> Instruction {
        instruction(
            encode(
                ProofInstruction::WriteProof,
                &WriteProofData {
                    offset: offset as u32,
                },
                chunk,
            ),
            alloc::vec![
                AccountMeta::new(*buffer, false),
                AccountMeta::new_readonly(*authority, true),
            ],
        )
    }

    /// The instruction that runs `step`.  Pass the context state and its authority for the
    /// last step.
    pub fn verify(
        buffer: &Address,
        buffer_authority: &Address,
        step: u16,
        context_state: Option<(&Address, &Address)>,
    ) -> Instruction {
        let mut accounts = alloc::vec![
            AccountMeta::new(*buffer, false),
            AccountMeta::new_readonly(*buffer_authority, true),
        ];
        if let Some((state, authority)) = context_state {
            accounts.push(AccountMeta::new(*state, false));
            accounts.push(AccountMeta::new_readonly(*authority, true));
        }
        instruction(
            encode(ProofInstruction::Verify, &VerifyData { step }, &[]),
            accounts,
        )
    }

    /// The instruction that closes `buffer`.
    pub fn close_proof_buffer(
        buffer: &Address,
        destination: &Address,
        authority: &Address,
    ) -> Instruction {
        instruction(
            encode(ProofInstruction::CloseProofBuffer, &(), &[]),
            alloc::vec![
                AccountMeta::new(*buffer, false),
                AccountMeta::new(*destination, false),
                AccountMeta::new_readonly(*authority, true),
            ],
        )
    }

    /// The instruction that closes `context_state`.
    pub fn close_context_state(
        context_state: &Address,
        destination: &Address,
        authority: &Address,
    ) -> Instruction {
        instruction(
            encode(ProofInstruction::CloseContextState, &(), &[]),
            alloc::vec![
                AccountMeta::new(*context_state, false),
                AccountMeta::new(*destination, false),
                AccountMeta::new_readonly(*authority, true),
            ],
        )
    }
}

#[cfg(feature = "alloc")]
pub use builders::{
    close_context_state, close_proof_buffer, create_context_state, create_proof_buffer,
    initialize_proof_buffer, verify, write_chunk,
};

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use solana_address::Address;

    use super::*;

    #[test]
    fn the_discriminators_are_the_positions() {
        for (tag, ix) in [
            ProofInstruction::CloseContextState,
            ProofInstruction::InitializeProofBuffer,
            ProofInstruction::WriteProof,
            ProofInstruction::Verify,
            ProofInstruction::CloseProofBuffer,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(wincode::serialize(&ix).unwrap(), [tag as u8]);
            assert_eq!(wincode::deserialize_exact(&[tag as u8]).ok(), Some(ix));
        }
        assert!(wincode::deserialize_exact::<ProofInstruction>(&[5]).is_err());
    }

    #[test]
    fn the_data_follows_the_discriminator() {
        let [buffer, authority] = [1, 2].map(|i| Address::new_from_array([i; 32]));
        let statement = Ed25519PokosStatement {
            commit_of_seed: [1; 64],
            public_key: Address::new_from_array([2; 32]),
            context: [3; 32],
        };

        let ix = initialize_proof_buffer(&buffer, &authority, statement.clone(), 65_000);
        assert_eq!(ix.data.len(), 1 + 128 + 4);
        assert_eq!(
            (ix.data[0], ix.data[1], ix.data[65], ix.data[97]),
            (1, 1, 2, 3)
        );
        assert_eq!(ix.data[129..], 65_000u32.to_le_bytes());
        assert_eq!(
            wincode::deserialize_exact(&ix.data[1..]).ok(),
            Some(InitializeProofBufferData {
                statement: statement.clone(),
                proof_len: 65_000
            })
        );

        let ix = write_chunk(&buffer, &authority, 900, &[7; 10]);
        assert_eq!(ix.data[0], 2);
        assert_eq!(ix.data[1..1 + WriteProofData::LEN], 900u32.to_le_bytes());
        assert_eq!(ix.data[1 + WriteProofData::LEN..], [7; 10]);

        let ix = verify(&buffer, &authority, 3, None);
        assert_eq!(ix.data, [3, 3, 0]);

        let payer = Address::new_from_array([5; 32]);
        let [create, initialize] =
            create_proof_buffer(&payer, &buffer, &authority, 42, statement.clone(), 65_000);
        assert_eq!(
            create,
            solana_system_interface::instruction::create_account(
                &payer,
                &buffer,
                42,
                crate::state::proof_buffer_len(65_000) as u64,
                &crate::ID
            )
        );
        assert_eq!(
            initialize,
            initialize_proof_buffer(&buffer, &authority, statement.clone(), 65_000)
        );

        let destination = Address::new_from_array([4; 32]);
        assert_eq!(
            close_proof_buffer(&buffer, &destination, &authority).data,
            [4]
        );
        assert_eq!(
            close_context_state(&buffer, &destination, &authority).data,
            [0]
        );
    }
}
