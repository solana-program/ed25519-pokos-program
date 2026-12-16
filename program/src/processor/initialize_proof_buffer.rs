//! `InitializeProofBuffer`: binds an empty buffer to its authority and statement.

use pinocchio::error::ProgramError;
use pinocchio::{AccountView, Address, ProgramResult};
use solana_ed25519_pokos_interface::error::ProofError;
use solana_ed25519_pokos_interface::proof_data::Ed25519PokosStatement;
use solana_ed25519_pokos_interface::state::{
    BufferStatus, MAX_PROOF_LEN, ProofBufferHeader, SCRATCH_LEN, proof_buffer_len,
};

use super::{check_owner, check_signer, check_writable, custom, write_header};

pub(super) fn initialize_proof_buffer(
    program_id: &Address,
    accounts: &mut [AccountView],
    statement: Ed25519PokosStatement,
    proof_len: usize,
) -> ProgramResult {
    let [buffer, authority, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_owner(buffer, program_id)?;
    check_writable(buffer)?;
    // The authority consents to being named, so nobody can bind a buffer to another key.
    check_signer(authority)?;
    if proof_len == 0 || proof_len > MAX_PROOF_LEN {
        return Err(custom(ProofError::MalformedProof));
    }

    let mut data = buffer.try_borrow_mut()?;
    if data.len() != proof_buffer_len(proof_len) {
        return Err(ProgramError::InvalidAccountData);
    }
    // An account that is not all zeros was initialized already.
    if data[..ProofBufferHeader::LEN].iter().any(|&b| b != 0) {
        return Err(custom(ProofError::InvalidBufferState));
    }
    // The verifier trusts the scratch area to start as zeros.
    let scratch = &data[ProofBufferHeader::LEN..ProofBufferHeader::LEN + SCRATCH_LEN];
    if scratch
        .as_chunks::<8>()
        .0
        .iter()
        .any(|word| u64::from_le_bytes(*word) != 0)
    {
        return Err(custom(ProofError::InvalidBufferState));
    }
    let header = write_header(&mut data);
    header.authority = *authority.address();
    header.statement = statement;
    header.proof_len = (proof_len as u32).to_le_bytes();
    header.status = BufferStatus::Uploading as u8;
    Ok(())
}
