//! `WriteProof`: appends a chunk to the uploaded part of the proof.

use pinocchio::error::ProgramError;
use pinocchio::{AccountView, Address, ProgramResult};
use solana_ed25519_pokos_interface::error::ProofError;
use solana_ed25519_pokos_interface::state::{BufferStatus, ProofBufferMut};

use super::{check_buffer_authority, custom, read_buffer_mut};

pub(super) fn write_proof(
    program_id: &Address,
    accounts: &mut [AccountView],
    offset: usize,
    chunk: &[u8],
) -> ProgramResult {
    let [buffer, authority, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_buffer_authority(program_id, buffer, authority)?;

    let mut data = buffer.try_borrow_mut()?;
    let ProofBufferMut { header, proof, .. } = read_buffer_mut(&mut data)?;
    // The proof grows while it is verified: the steps that need the head alone run while the
    // rest is uploaded.  Only the end of what is written is open to change.
    if !matches!(
        header.status(),
        Some(BufferStatus::Uploading | BufferStatus::Verifying)
    ) {
        return Err(custom(ProofError::InvalidBufferState));
    }
    if offset != header.written() {
        return Err(custom(ProofError::UnexpectedOffset));
    }
    let end = offset
        .checked_add(chunk.len())
        .filter(|&end| end <= header.proof_len())
        .ok_or(custom(ProofError::ChunkOutOfBounds))?;
    proof[offset..end].copy_from_slice(chunk);
    header.written = (end as u32).to_le_bytes();
    Ok(())
}
