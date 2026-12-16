//! How the instructions are packed into transactions: the compute budget and heap each
//! verification step requests, how many proof bytes fit in a transaction, and the schedule
//! that uploads a proof while it verifies it.

#[cfg(doc)]
use crate::instruction::ProofInstruction;
use crate::instruction::VERIFY_STEPS;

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

#[cfg(feature = "alloc")]
mod builders {
    use alloc::vec::Vec;

    use solana_address::Address;
    use solana_instruction::Instruction;

    use super::*;
    use crate::instruction::{verify, write_chunk};

    /// The instructions that write `proof` into `buffer`, a chunk each, to send in order.
    pub fn write_proof(buffer: &Address, authority: &Address, proof: &[u8]) -> Vec<Instruction> {
        proof
            .chunks(MAX_CHUNK_LEN)
            .enumerate()
            .map(|(i, chunk)| write_chunk(buffer, authority, i * MAX_CHUNK_LEN, chunk))
            .collect()
    }

    /// The Compute Budget program, which sets the limits of a transaction.
    const COMPUTE_BUDGET_ID: Address =
        Address::from_str_const("ComputeBudget111111111111111111111111111111");

    /// The tag of the Compute Budget instruction `RequestHeapFrame`.
    const REQUEST_HEAP_FRAME: u8 = 1;
    /// The tag of the Compute Budget instruction `SetComputeUnitLimit`.
    const SET_COMPUTE_UNIT_LIMIT: u8 = 2;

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
            compute_budget(SET_COMPUTE_UNIT_LIMIT, step_compute_unit_limit(step)),
            compute_budget(REQUEST_HEAP_FRAME, STEP_HEAP_BYTES),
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
}

#[cfg(feature = "alloc")]
pub use builders::{UploadPlan, upload_and_verify, verify_step, verify_steps, write_proof};

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "alloc")]
    use crate::instruction::{ProofInstruction, VerifyData, WriteProofData};

    /// The instruction and its data, as the program reads them.
    #[cfg(feature = "alloc")]
    fn decode(data: &[u8]) -> (ProofInstruction, &[u8]) {
        (wincode::deserialize_exact(&data[..1]).unwrap(), &data[1..])
    }

    #[cfg(feature = "alloc")]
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
            let (instruction, data) = decode(&ixs[2].data);
            assert_eq!(instruction, ProofInstruction::Verify);
            assert_eq!(
                wincode::deserialize_exact(data).ok(),
                Some(VerifyData { step: i as u16 })
            );
        }
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn the_upload_schedule_writes_in_order_and_runs_the_steps_in_order() {
        use alloc::vec::Vec;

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
                match decode(&ix.data) {
                    (ProofInstruction::WriteProof, data) => {
                        let (head, chunk) = data.split_at(WriteProofData::LEN);
                        let WriteProofData { offset } = wincode::deserialize_exact(head).unwrap();
                        assert_eq!(offset as usize, written);
                        written += chunk.len();
                        writes += chunk.len();
                    }
                    (ProofInstruction::Verify, data) => {
                        let VerifyData { step } = wincode::deserialize_exact(data).unwrap();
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
                    (other, _) => panic!("unexpected {other:?}"),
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
