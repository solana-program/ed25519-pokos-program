//! The processors of the instructions, one module each, and the account checks they share.

mod close;
mod initialize_proof_buffer;
mod verify;
mod write_proof;

use pinocchio::error::ProgramError;
use pinocchio::{AccountView, Address, ProgramResult};
use solana_ed25519_pokos_interface::instruction::{
    InitializeProofBufferData, ProofInstruction, VerifyData, WriteProofData,
};
use solana_ed25519_pokos_interface::state::{ProofBuffer, ProofBufferMut};

use wincode::SchemaRead;
use wincode::config::DefaultConfig;

use self::close::{close_context_state, close_proof_buffer};
use self::initialize_proof_buffer::initialize_proof_buffer;
use self::verify::verify;
use self::write_proof::write_proof;

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    data: &[u8],
) -> ProgramResult {
    let (discriminator, data) = data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    match read_data(core::slice::from_ref(discriminator))? {
        ProofInstruction::InitializeProofBuffer => {
            let InitializeProofBufferData {
                statement,
                proof_len,
            } = read_data(data)?;
            initialize_proof_buffer(program_id, accounts, statement, proof_len as usize)
        }
        ProofInstruction::WriteProof => {
            let (head, chunk) = data
                .split_at_checked(WriteProofData::LEN)
                .ok_or(ProgramError::InvalidInstructionData)?;
            let WriteProofData { offset } = read_data(head)?;
            write_proof(program_id, accounts, offset as usize, chunk)
        }
        ProofInstruction::Verify => {
            let VerifyData { step } = read_data(data)?;
            verify(program_id, accounts, step)
        }
        ProofInstruction::CloseProofBuffer => {
            read_data::<()>(data)?;
            close_proof_buffer(program_id, accounts)
        }
        ProofInstruction::CloseContextState => {
            read_data::<()>(data)?;
            close_context_state(program_id, accounts)
        }
    }
}

/// Reads all of `data` as a `T`.
fn read_data<'a, T: SchemaRead<'a, DefaultConfig, Dst = T>>(
    data: &'a [u8],
) -> Result<T, ProgramError> {
    wincode::deserialize_exact(data).map_err(|_| ProgramError::InvalidInstructionData)
}

fn check_owner(account: &AccountView, program_id: &Address) -> ProgramResult {
    if account.owned_by(program_id) {
        Ok(())
    } else {
        Err(ProgramError::InvalidAccountOwner)
    }
}

fn check_writable(account: &AccountView) -> ProgramResult {
    if account.is_writable() {
        Ok(())
    } else {
        Err(ProgramError::InvalidArgument)
    }
}

fn check_signer(account: &AccountView) -> ProgramResult {
    if account.is_signer() {
        Ok(())
    } else {
        Err(ProgramError::MissingRequiredSignature)
    }
}

/// The parts of an initialized buffer, which also checks that the account has the length
/// its header declares.
fn read_buffer(data: &[u8]) -> Result<ProofBuffer<'_>, ProgramError> {
    ProofBuffer::try_from_bytes(data).ok_or(ProgramError::InvalidAccountData)
}

/// The parts of an initialized buffer to write to, with the check of [`read_buffer`].
fn read_buffer_mut(data: &mut [u8]) -> Result<ProofBufferMut<'_>, ProgramError> {
    ProofBufferMut::try_from_bytes(data).ok_or(ProgramError::InvalidAccountData)
}

/// Checks that `buffer` is a writable buffer of the program and that `authority`, which
/// signs, is the one it was initialized for.
fn check_buffer_authority(
    program_id: &Address,
    buffer: &AccountView,
    authority: &AccountView,
) -> ProgramResult {
    check_owner(buffer, program_id)?;
    check_writable(buffer)?;
    check_signer(authority)?;
    if read_buffer(&buffer.try_borrow()?)?.header.authority != *authority.address() {
        return Err(ProgramError::IncorrectAuthority);
    }
    Ok(())
}
