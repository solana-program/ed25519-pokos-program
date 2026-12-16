//! The processors of the instructions, one module each, and the account checks they share.

mod close;
mod initialize_proof_buffer;
mod verify;
mod write_proof;

use pinocchio::error::ProgramError;
use pinocchio::{AccountView, Address, ProgramResult};
use solana_ed25519_pokos_interface::error::ProofError;
use solana_ed25519_pokos_interface::instruction::ProofInstruction;
use solana_ed25519_pokos_interface::state::{ProofBufferHeader, proof_buffer_len};

use self::close::{close_context_state, close_proof_buffer};
use self::initialize_proof_buffer::initialize_proof_buffer;
use self::verify::verify;
use self::write_proof::write_proof;

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    match ProofInstruction::unpack(data).ok_or(ProgramError::InvalidInstructionData)? {
        ProofInstruction::InitializeProofBuffer {
            statement,
            proof_len,
        } => initialize_proof_buffer(program_id, accounts, statement, proof_len as usize),
        ProofInstruction::WriteProof { offset, data } => {
            write_proof(program_id, accounts, offset as usize, &data)
        }
        ProofInstruction::Verify { step } => verify(program_id, accounts, step),
        ProofInstruction::CloseProofBuffer => close_proof_buffer(program_id, accounts),
        ProofInstruction::CloseContextState => close_context_state(program_id, accounts),
    }
}

pub(super) fn custom(error: ProofError) -> ProgramError {
    ProgramError::Custom(error.code())
}

pub(super) fn check_owner(account: &AccountView, program_id: &Address) -> ProgramResult {
    if account.owned_by(program_id) {
        Ok(())
    } else {
        Err(ProgramError::InvalidAccountOwner)
    }
}

pub(super) fn check_writable(account: &AccountView) -> ProgramResult {
    if account.is_writable() {
        Ok(())
    } else {
        Err(ProgramError::InvalidArgument)
    }
}

pub(super) fn check_signer(account: &AccountView) -> ProgramResult {
    if account.is_signer() {
        Ok(())
    } else {
        Err(ProgramError::MissingRequiredSignature)
    }
}

/// The header of an initialized buffer, which also checks that the account has the length
/// the header declares.
pub(super) fn read_header(data: &[u8]) -> Result<&ProofBufferHeader, ProgramError> {
    let header_bytes = data
        .get(..ProofBufferHeader::LEN)
        .ok_or(ProgramError::InvalidAccountData)?;
    let header: &ProofBufferHeader =
        bytemuck::try_from_bytes(header_bytes).map_err(|_| ProgramError::InvalidAccountData)?;
    if data.len() != proof_buffer_len(header.proof_len()) {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(header)
}

/// Checks that `buffer` is a writable buffer of the program and that `authority`, which
/// signs, is the one it was initialized for.
pub(super) fn check_buffer_authority(
    program_id: &Address,
    buffer: &AccountView,
    authority: &AccountView,
) -> ProgramResult {
    check_owner(buffer, program_id)?;
    check_writable(buffer)?;
    check_signer(authority)?;
    if read_header(&buffer.try_borrow()?)?.authority != *authority.address() {
        return Err(ProgramError::IncorrectAuthority);
    }
    Ok(())
}

pub(super) fn write_header(data: &mut [u8]) -> &mut ProofBufferHeader {
    // The header has alignment 1 and the length was checked by `read_header`.
    bytemuck::from_bytes_mut(&mut data[..ProofBufferHeader::LEN])
}
