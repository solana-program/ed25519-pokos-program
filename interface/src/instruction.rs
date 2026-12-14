//! Instructions of the program.
//!
//! The life of a proof, as the instructions follow it:
//!
//! 1. The client creates the proof buffer account with the System Program, owned by this
//!    program and sized by [`proof_buffer_len`](crate::state::proof_buffer_len), and sends [`InitializeProofBuffer`] in the
//!    same transaction.  Account creation and initialization must share a transaction:
//!    otherwise another party can initialize the account first.
//! 2. The client writes the proof with [`WriteProof`], a chunk of at most [`MAX_CHUNK_LEN`]
//!    bytes per transaction, front to back: a chunk begins where the written part ends.  The
//!    proof is in the upload layout of the verifier, which puts what the first steps read, the
//!    head and the tail, before the openings.
//! 3. The client sends [`Verify`] for steps `0` to `VERIFY_STEPS - 1`, in order, one per
//!    transaction.  Each transaction should request the compute budget and the heap that
//!    [`STEP_COMPUTE_UNIT_LIMIT`] and [`STEP_HEAP_BYTES`] name.  The first steps read the
//!    head and the tail alone, so they run while the openings are still being written, in
//!    the same transactions as the writes (see `upload_and_verify`); the others need the
//!    whole proof.  The last step needs a context state account, created beforehand and
//!    owned by this program, and stores the verified statement in it.  Every step needs the
//!    signature of the buffer's authority.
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

/// The number of verification steps: step `0` to step `VERIFY_STEPS - 1`.
pub const VERIFY_STEPS: u16 = 17;

/// The most compute units a transaction may use: the budget every verification step is sized
/// for.
pub const STEP_COMPUTE_UNIT_LIMIT: u32 = 1_400_000;

/// The compute unit limit each step requests, which is what the transaction pays its priority
/// fee on: the units the step used when measured, with a margin of about five percent and the writes
/// that share its transaction, rounded up to 10,000.  A test of the program runs every step
/// and fails if one needs more, so a change to the verifier must update this table.
pub const STEP_COMPUTE_UNIT_LIMITS: [u32; VERIFY_STEPS as usize] = [
    380_000, 1_160_000, 1_160_000, 1_350_000, 1_350_000, 1_230_000, 1_260_000, 1_190_000, 660_000,
    1_300_000, 1_300_000, 1_300_000, 1_300_000, 1_150_000, 1_310_000, 1_220_000, 350_000,
];

/// The compute unit limit that `step` requests.
///
/// A step past the last one gets the largest limit.
pub fn step_compute_unit_limit(step: u16) -> u32 {
    STEP_COMPUTE_UNIT_LIMITS
        .get(usize::from(step))
        .copied()
        .unwrap_or(STEP_COMPUTE_UNIT_LIMIT)
}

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

/// What a transaction that writes a chunk and runs a verification step takes besides the
/// proof bytes, beyond a plain write: the key of the Compute Budget program and its two
/// instructions, the step's instruction, and the context state and its authority that the
/// last step names.
pub const FUSED_EXTRA: usize = 32 + 2 * 8 + 10 + 2 * 32 + 4 + 36;

/// The most proof bytes a transaction carries when it also runs a verification step.
pub const MAX_FUSED_CHUNK_LEN: usize = MAX_CHUNK_LEN - FUSED_EXTRA;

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
    ///   1. `[signer]` The authority, which will write the proof and close the buffer.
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
    ///   3. `[signer]` The context state authority.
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
                AccountMeta::new_readonly(*authority, true),
            ],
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
            &ProofInstruction::WriteProof {
                offset: offset as u32,
                data: chunk.to_vec(),
            },
            alloc::vec![
                AccountMeta::new(*buffer, false),
                AccountMeta::new_readonly(*authority, true),
            ],
        )
    }

    /// The instructions that write `proof` into `buffer`, a chunk each, to send in order.
    pub fn write_proof(buffer: &Address, authority: &Address, proof: &[u8]) -> Vec<Instruction> {
        proof
            .chunks(MAX_CHUNK_LEN)
            .enumerate()
            .map(|(i, chunk)| write_chunk(buffer, authority, i * MAX_CHUNK_LEN, chunk))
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
            accounts.push(AccountMeta::new_readonly(*authority, true));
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
            compute_budget(2, step_compute_unit_limit(step)),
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

    /// Where the steps that read the proof stop needing more of it.
    #[derive(Clone, Copy, Debug)]
    pub struct UploadPlan {
        /// The leading steps that need only the first `claims_len` bytes of the proof.
        pub claims_steps: usize,
        /// The bytes those steps need: the head and the tail of the upload layout.
        pub claims_len: usize,
    }

    /// The instructions of every transaction that uploads `proof`, which is in the upload
    /// layout, and verifies it, in the order to send them.
    ///
    /// The steps that need the head and the tail alone run while the openings are still being
    /// uploaded, so a transaction writes a chunk and runs a step.  The first ones only write,
    /// up to the point where the head and the tail are there.
    ///
    /// The last step needs the context state and its authority.
    pub fn upload_and_verify(
        buffer: &Address,
        buffer_authority: &Address,
        context_state: &Address,
        context_state_authority: &Address,
        proof: &[u8],
        plan: UploadPlan,
    ) -> Vec<Vec<Instruction>> {
        let needs = |step: usize| {
            if step < plan.claims_steps {
                plan.claims_len.min(proof.len())
            } else {
                proof.len()
            }
        };
        let steps = usize::from(VERIFY_STEPS);
        let (mut written, mut step) = (0, 0);
        let mut transactions = Vec::new();
        while step < steps {
            let step_ix = |step: usize| {
                let last = step + 1 == steps;
                verify_step(
                    buffer,
                    buffer_authority,
                    step as u16,
                    last.then_some((context_state, context_state_authority)),
                )
            };
            let remaining = proof.len() - written;
            let mut ixs = Vec::new();
            let fused = remaining.min(MAX_FUSED_CHUNK_LEN);
            if written + fused >= needs(step) {
                // Writes the rest of what the step needs, or nothing, and runs the step.
                if fused > 0 {
                    ixs.push(write_chunk(
                        buffer,
                        buffer_authority,
                        written,
                        &proof[written..written + fused],
                    ));
                    written += fused;
                }
                ixs.extend(step_ix(step));
                step += 1;
            } else {
                let plain = remaining.min(MAX_CHUNK_LEN);
                ixs.push(write_chunk(
                    buffer,
                    buffer_authority,
                    written,
                    &proof[written..written + plain],
                ));
                written += plain;
            }
            transactions.push(ixs);
        }
        transactions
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
    UploadPlan, close_context_state, close_proof_buffer, initialize_proof_buffer,
    upload_and_verify, verify, verify_step, verify_steps, write_chunk, write_proof,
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
                step_compute_unit_limit(i as u16)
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

    #[cfg(feature = "std")]
    #[test]
    fn the_upload_schedule_writes_in_order_and_runs_the_steps_in_order() {
        use solana_address::Address;

        let [buffer, authority, state, state_authority] =
            [1, 2, 3, 4].map(|i| Address::from([i; 32]));
        let proof: Vec<u8> = (0..65_753).map(|i| i as u8).collect();
        let plan = UploadPlan {
            claims_steps: 17,
            claims_len: 18_000,
        };
        let transactions =
            upload_and_verify(&buffer, &authority, &state, &state_authority, &proof, plan);

        let (mut written, mut next_step) = (0, 0u16);
        for ixs in &transactions {
            let mut writes = 0;
            let mut steps = 0;
            for ix in ixs.iter().filter(|ix| ix.program_id == crate::ID) {
                match ProofInstruction::unpack(&ix.data).unwrap() {
                    ProofInstruction::WriteProof { offset, data } => {
                        assert_eq!(offset as usize, written);
                        written += data.len();
                        writes += data.len();
                    }
                    ProofInstruction::Verify { step } => {
                        assert_eq!(step, next_step);
                        // A step has what it reads.
                        let needs = if usize::from(step) < plan.claims_steps {
                            plan.claims_len
                        } else {
                            proof.len()
                        };
                        assert!(written >= needs, "step {step} ran with {written} bytes");
                        next_step += 1;
                        steps += 1;
                    }
                    other => panic!("unexpected {other:?}"),
                }
            }
            // A transaction that runs a step carries less, to leave room for the step.
            let limit = if steps > 0 {
                MAX_FUSED_CHUNK_LEN
            } else {
                MAX_CHUNK_LEN
            };
            assert!(writes <= limit);
            assert!(steps <= 1);
        }
        assert_eq!(written, proof.len());
        assert_eq!(next_step, VERIFY_STEPS);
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
