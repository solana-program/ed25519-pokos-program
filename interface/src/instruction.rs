//! Instructions of the program.
//!
//! The life of a proof, as the instructions follow it:
//!
//! 1. The client creates the proof buffer account with the System Program, owned by this
//!    program and sized by [`proof_buffer_len`], and sends [`InitializeProofBuffer`] in the
//!    same transaction.  Account creation and initialization must share a transaction:
//!    otherwise another party can initialize the account first.
//! 2. The client writes the proof with [`WriteProof`], a chunk of at most [`MAX_CHUNK_LEN`]
//!    bytes per transaction.  Chunks can go in any order, and in parallel.
//! 3. The client sends [`Verify`] for steps `0` to `VERIFY_STEPS - 1`, in order, one per
//!    transaction.  Each transaction should request the compute budget and the heap that
//!    [`STEP_COMPUTE_UNIT_LIMIT`] and [`STEP_HEAP_BYTES`] name.  Step `0` freezes the proof.
//!    The last step needs a context state account, created beforehand and owned by this
//!    program, and stores the verified statement in it.
//! 4. The client closes the proof buffer with [`CloseProofBuffer`], which returns its
//!    lamports, and later closes the context state with [`CloseContextState`].
//!
//! [`InitializeProofBuffer`]: ProofInstruction::InitializeProofBuffer
//! [`WriteProof`]: ProofInstruction::WriteProof
//! [`Verify`]: ProofInstruction::Verify
//! [`CloseProofBuffer`]: ProofInstruction::CloseProofBuffer
//! [`CloseContextState`]: ProofInstruction::CloseContextState

use alloc::vec::Vec;

use crate::proof_data::Ed25519PokosStatement;
use crate::state::proof_buffer_len;

/// The number of verification steps: step `0` to step `VERIFY_STEPS - 1`.
pub const VERIFY_STEPS: u16 = 25;

/// The compute budget each verification step is sized for.
pub const STEP_COMPUTE_UNIT_LIMIT: u32 = 1_400_000;

/// The heap each verification step needs, to be requested with `RequestHeapFrame`.
pub const STEP_HEAP_BYTES: u32 = 256 * 1024;

/// The largest transaction the network accepts: 4096 bytes, in the v1 transaction format
/// (SIMD-0296, active on mainnet since epoch 1035).  A legacy transaction is limited to
/// 1232 bytes, so the writes must be sent as v1 transactions, in base64.
pub const MAX_TRANSACTION_SIZE: usize = 4096;

/// What a `WriteProof` transaction takes besides the proof bytes, with room to spare: two
/// signatures, the message header and limits, four account keys, the blockhash, the
/// instruction header, the discriminator and the offset.
pub const WRITE_OVERHEAD: usize = 2 * 64 + 16 + 4 * 32 + 32 + 16 + 5 + 100;

/// The most proof bytes one [`ProofInstruction::WriteProof`] carries, so that the
/// transaction fits in [`MAX_TRANSACTION_SIZE`].
pub const MAX_CHUNK_LEN: usize = MAX_TRANSACTION_SIZE - WRITE_OVERHEAD;

/// The instructions of the program.  The first byte of the instruction data is the
/// discriminator.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    ///   1. `[]` The authority, which will write the proof and close the buffer.
    ///
    /// Data: the statement to verify the proof against, and the length of the proof.
    InitializeProofBuffer {
        statement: Ed25519PokosStatement,
        proof_len: u32,
    },

    /// Write a chunk of the proof into the buffer.
    ///
    /// Accounts:
    ///   0. `[writable]` The proof buffer.
    ///   1. `[signer]` The authority.
    ///
    /// Data: the offset in the proof, then the bytes.
    WriteProof { offset: u32, data: Vec<u8> },

    /// Run one step of the verification.
    ///
    /// Accounts:
    ///   0. `[writable]` The proof buffer.
    ///   1. `[signer]` The buffer's authority.  Without this, anyone could run the last step
    ///      of somebody else's proof and choose the owner of its context state.
    ///
    /// The last step also takes
    ///   2. `[writable]` The context state account to fill in.
    ///   3. `[]` The context state authority.
    ///
    /// Data: the number of the step, which must be the buffer's next step.
    Verify { step: u16 },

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

impl ProofInstruction {
    const CLOSE_CONTEXT_STATE: u8 = 0;
    const INITIALIZE_PROOF_BUFFER: u8 = 1;
    const WRITE_PROOF: u8 = 2;
    const VERIFY: u8 = 3;
    const CLOSE_PROOF_BUFFER: u8 = 4;

    /// The instruction data.
    pub fn pack(&self) -> Vec<u8> {
        let mut data = Vec::new();
        match self {
            Self::CloseContextState => data.push(Self::CLOSE_CONTEXT_STATE),
            Self::InitializeProofBuffer {
                statement,
                proof_len,
            } => {
                data.push(Self::INITIALIZE_PROOF_BUFFER);
                data.extend_from_slice(bytemuck::bytes_of(statement));
                data.extend_from_slice(&proof_len.to_le_bytes());
            }
            Self::WriteProof {
                offset,
                data: chunk,
            } => {
                data.push(Self::WRITE_PROOF);
                data.extend_from_slice(&offset.to_le_bytes());
                data.extend_from_slice(chunk);
            }
            Self::Verify { step } => {
                data.push(Self::VERIFY);
                data.extend_from_slice(&step.to_le_bytes());
            }
            Self::CloseProofBuffer => data.push(Self::CLOSE_PROOF_BUFFER),
        }
        data
    }

    /// The instruction `data` stands for, or `None` if it is not one.
    pub fn unpack(data: &[u8]) -> Option<Self> {
        let (&tag, rest) = data.split_first()?;
        Some(match tag {
            Self::CLOSE_CONTEXT_STATE if rest.is_empty() => Self::CloseContextState,
            Self::INITIALIZE_PROOF_BUFFER => {
                let statement_len = core::mem::size_of::<Ed25519PokosStatement>();
                if rest.len() != statement_len + 4 {
                    return None;
                }
                let (statement, proof_len) = rest.split_at(statement_len);
                Self::InitializeProofBuffer {
                    statement: bytemuck::pod_read_unaligned(statement),
                    proof_len: u32::from_le_bytes(proof_len.try_into().ok()?),
                }
            }
            Self::WRITE_PROOF => {
                let (offset, chunk) = rest.split_first_chunk::<4>()?;
                Self::WriteProof {
                    offset: u32::from_le_bytes(*offset),
                    data: chunk.to_vec(),
                }
            }
            Self::VERIFY => Self::Verify {
                step: u16::from_le_bytes(rest.try_into().ok()?),
            },
            Self::CLOSE_PROOF_BUFFER if rest.is_empty() => Self::CloseProofBuffer,
            _ => return None,
        })
    }
}

/// The length of the proof buffer account for a proof of `proof_len` bytes.
pub const fn buffer_account_len(proof_len: usize) -> usize {
    proof_buffer_len(proof_len)
}

#[cfg(feature = "std")]
mod builders {
    use solana_address::Address;
    use solana_instruction::{AccountMeta, Instruction};

    use super::*;
    use crate::ID;

    fn instruction(ix: &ProofInstruction, accounts: Vec<AccountMeta>) -> Instruction {
        Instruction {
            program_id: ID,
            accounts,
            data: ix.pack(),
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
            &ProofInstruction::InitializeProofBuffer {
                statement,
                proof_len,
            },
            alloc::vec![
                AccountMeta::new(*buffer, false),
                AccountMeta::new_readonly(*authority, false),
            ],
        )
    }

    /// The instructions that write `proof` into `buffer`, a chunk each.
    pub fn write_proof(buffer: &Address, authority: &Address, proof: &[u8]) -> Vec<Instruction> {
        proof
            .chunks(MAX_CHUNK_LEN)
            .enumerate()
            .map(|(i, chunk)| {
                instruction(
                    &ProofInstruction::WriteProof {
                        offset: (i * MAX_CHUNK_LEN) as u32,
                        data: chunk.to_vec(),
                    },
                    alloc::vec![
                        AccountMeta::new(*buffer, false),
                        AccountMeta::new_readonly(*authority, true),
                    ],
                )
            })
            .collect()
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
            accounts.push(AccountMeta::new_readonly(*authority, false));
        }
        instruction(&ProofInstruction::Verify { step }, accounts)
    }

    /// The Compute Budget program, which sets the limits of a transaction.
    const COMPUTE_BUDGET_ID: Address =
        Address::from_str_const("ComputeBudget111111111111111111111111111111");

    /// A Compute Budget instruction with a `u32` argument, which is all that the steps need.
    fn compute_budget(tag: u8, value: u32) -> Instruction {
        let mut data = alloc::vec![tag];
        data.extend_from_slice(&value.to_le_bytes());
        Instruction {
            program_id: COMPUTE_BUDGET_ID,
            accounts: Vec::new(),
            data,
        }
    }

    /// The instructions of the transaction that runs `step`: the compute unit limit and the
    /// heap size that a step needs, then the step itself.
    ///
    /// The last step needs the context state and its authority.  The buffer authority must
    /// sign the transaction.
    pub fn verify_step(
        buffer: &Address,
        buffer_authority: &Address,
        step: u16,
        context_state: Option<(&Address, &Address)>,
    ) -> Vec<Instruction> {
        alloc::vec![
            compute_budget(2, STEP_COMPUTE_UNIT_LIMIT),
            compute_budget(1, STEP_HEAP_BYTES),
            verify(buffer, buffer_authority, step, context_state),
        ]
    }

    /// The instructions of every verification transaction, in the order to send them.
    pub fn verify_steps(
        buffer: &Address,
        buffer_authority: &Address,
        context_state: &Address,
        context_state_authority: &Address,
    ) -> Vec<Vec<Instruction>> {
        (0..VERIFY_STEPS)
            .map(|step| {
                let last = step + 1 == VERIFY_STEPS;
                verify_step(
                    buffer,
                    buffer_authority,
                    step,
                    last.then_some((context_state, context_state_authority)),
                )
            })
            .collect()
    }

    /// The instruction that closes `buffer`.
    pub fn close_proof_buffer(
        buffer: &Address,
        destination: &Address,
        authority: &Address,
    ) -> Instruction {
        instruction(
            &ProofInstruction::CloseProofBuffer,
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
            &ProofInstruction::CloseContextState,
            alloc::vec![
                AccountMeta::new(*context_state, false),
                AccountMeta::new(*destination, false),
                AccountMeta::new_readonly(*authority, true),
            ],
        )
    }
}

#[cfg(feature = "std")]
pub use builders::{
    close_context_state, close_proof_buffer, initialize_proof_buffer, verify, verify_step,
    verify_steps, write_proof,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn statement() -> Ed25519PokosStatement {
        Ed25519PokosStatement {
            commit_of_seed: [1; 64],
            public_key: [2; 32],
            context: [3; 32],
        }
    }

    #[test]
    fn instructions_round_trip() {
        for ix in [
            ProofInstruction::CloseContextState,
            ProofInstruction::InitializeProofBuffer {
                statement: statement(),
                proof_len: 65_000,
            },
            ProofInstruction::WriteProof {
                offset: 900,
                data: alloc::vec![7; MAX_CHUNK_LEN],
            },
            ProofInstruction::Verify { step: 3 },
            ProofInstruction::CloseProofBuffer,
        ] {
            assert_eq!(ProofInstruction::unpack(&ix.pack()), Some(ix));
        }
    }

    #[test]
    fn malformed_data_is_rejected() {
        assert_eq!(ProofInstruction::unpack(&[]), None);
        assert_eq!(ProofInstruction::unpack(&[9]), None);
        assert_eq!(ProofInstruction::unpack(&[0, 0]), None);
        assert_eq!(ProofInstruction::unpack(&[3, 1]), None);
        assert_eq!(ProofInstruction::unpack(&[1, 0, 0]), None);
        assert_eq!(ProofInstruction::unpack(&[2, 0, 0, 0]), None);
    }

    #[cfg(feature = "std")]
    #[test]
    fn every_step_asks_for_the_budget_it_needs() {
        use solana_address::Address;

        let [buffer, authority, state, state_authority] =
            [1, 2, 3, 4].map(|i| Address::from([i; 32]));
        let steps = verify_steps(&buffer, &authority, &state, &state_authority);
        assert_eq!(steps.len(), usize::from(VERIFY_STEPS));
        for (i, ixs) in steps.iter().enumerate() {
            assert_eq!(ixs.len(), 3);
            assert_eq!(ixs[0].data[0], 2);
            assert_eq!(
                u32::from_le_bytes(ixs[0].data[1..].try_into().unwrap()),
                STEP_COMPUTE_UNIT_LIMIT
            );
            assert_eq!(ixs[1].data[0], 1);
            assert_eq!(
                u32::from_le_bytes(ixs[1].data[1..].try_into().unwrap()),
                STEP_HEAP_BYTES
            );
            let last = i + 1 == steps.len();
            assert_eq!(ixs[2].accounts.len(), if last { 4 } else { 2 });
            assert_eq!(
                ProofInstruction::unpack(&ixs[2].data),
                Some(ProofInstruction::Verify { step: i as u16 })
            );
        }
    }

    #[test]
    fn a_write_instruction_fits_a_transaction() {
        // The overhead covers two signatures, the message, four keys, a blockhash and the
        // instruction; it is counted again here without the spare room.
        let overhead = 2 * 64 + 16 + 4 * 32 + 32 + 16 + 5;
        assert!(MAX_CHUNK_LEN + overhead < MAX_TRANSACTION_SIZE);
        assert_eq!(MAX_CHUNK_LEN, 3_671);
    }
}
