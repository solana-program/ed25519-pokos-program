//! The processor of the Ed25519 POKOS proof program.
//!
//! The instructions and account layouts are in the interface crate, and the verification
//! itself is in the verifier crate.  This crate checks accounts, keeps the proof buffer's
//! state machine and moves lamports.

extern crate alloc;

use pinocchio::error::ProgramError;
use pinocchio::{AccountView, Address, ProgramResult, program_entrypoint};
use solana_ed25519_pokos_interface::error::ProofError;
use solana_ed25519_pokos_interface::instruction::{ProofInstruction, VERIFY_STEPS};
use solana_ed25519_pokos_interface::proof_data::Ed25519PokosStatement;
use solana_ed25519_pokos_interface::state::{
    BufferStatus, MAX_PROOF_LEN, ProofBufferHeader, ProofContextState, SCRATCH_LEN,
    proof_buffer_len,
};
use solana_ed25519_pokos_verifier::{proof, staged};

pinocchio::default_panic_handler!();
#[cfg(any(target_os = "solana", test))]
mod allocator;

#[cfg(target_os = "solana")]
#[global_allocator]
static ALLOCATOR: allocator::HeapAllocator = unsafe {
    allocator::HeapAllocator::new(
        pinocchio::entrypoint::HEAP_START_ADDRESS as usize,
        pinocchio::entrypoint::MAX_HEAP_LENGTH as usize,
    )
};
program_entrypoint!(process_instruction);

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

fn custom(error: ProofError) -> ProgramError {
    ProgramError::Custom(error.code())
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

/// The header of an initialized buffer, which also checks that the account has the length
/// the header declares.
fn read_header(data: &[u8]) -> Result<&ProofBufferHeader, ProgramError> {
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
fn check_buffer_authority(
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

fn write_header(data: &mut [u8]) -> &mut ProofBufferHeader {
    // The header has alignment 1 and the length was checked by `read_header`.
    bytemuck::from_bytes_mut(&mut data[..ProofBufferHeader::LEN])
}

fn initialize_proof_buffer(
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

fn write_proof(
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
    let header = read_header(&data)?;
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
    let start = ProofBufferHeader::LEN + SCRATCH_LEN;
    data[start + offset..start + end].copy_from_slice(chunk);
    write_header(&mut data).written = (end as u32).to_le_bytes();
    Ok(())
}

fn verify(program_id: &Address, accounts: &mut [AccountView], step: u16) -> ProgramResult {
    let [buffer, buffer_authority, rest @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_buffer_authority(program_id, buffer, buffer_authority)?;
    if step >= VERIFY_STEPS {
        return Err(custom(ProofError::UnexpectedStep));
    }

    let mut data = buffer.try_borrow_mut()?;
    let header = read_header(&data)?;
    match header.status() {
        Some(BufferStatus::Uploading) if step == 0 => {}
        Some(BufferStatus::Verifying) => {}
        _ => return Err(custom(ProofError::InvalidBufferState)),
    }
    if header.next_step() != step {
        return Err(custom(ProofError::UnexpectedStep));
    }
    let statement = header.statement;
    let written = header.written();
    let is_last = step + 1 == VERIFY_STEPS;
    // The last step records the receipt, so its accounts are checked before the costly work.
    let context_state = if is_last {
        let [state, authority, ..] = rest else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        check_owner(state, program_id)?;
        check_writable(state)?;
        // The authority that may close the receipt must consent to being named.
        check_signer(authority)?;
        let state_data = state.try_borrow()?;
        if state_data.len() != ProofContextState::LEN || state_data.iter().any(|&b| b != 0) {
            return Err(ProgramError::InvalidAccountData);
        }
        drop(state_data);
        Some((state, authority))
    } else {
        None
    };
    // The steps from `CLAIMS_STEPS` on read the openings, which come last.
    if usize::from(step) >= staged::CLAIMS_STEPS {
        if written != header.proof_len() {
            return Err(custom(ProofError::ProofIncomplete));
        }
    } else if written < header.proof_len() {
        // The earlier steps read the head and the tail: if they are not all uploaded yet,
        // the proof is incomplete, not malformed.
        let uploaded = &data[ProofBufferHeader::LEN + SCRATCH_LEN..][..written];
        if proof::claims_len(uploaded).is_none() {
            return Err(custom(ProofError::ProofIncomplete));
        }
    }

    let (_, rest_of_buffer) = data.split_at_mut(ProofBufferHeader::LEN);
    let (scratch, proof) = rest_of_buffer.split_at_mut(SCRATCH_LEN);
    // A step sees the uploaded prefix, which no later write changes.
    run_verifier_step(&statement, scratch, &proof[..written], step)?;

    let header = write_header(&mut data);
    header.status = BufferStatus::Verifying as u8;
    header.next_step = (step + 1).to_le_bytes();
    if !is_last {
        return Ok(());
    }
    header.status = BufferStatus::Verified as u8;

    let Some((state, authority)) = context_state else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let mut state_data = state.try_borrow_mut()?;
    state_data.copy_from_slice(bytemuck::bytes_of(&ProofContextState::new(
        *authority.address(),
        statement,
    )));
    Ok(())
}

/// Runs one step of the verification.
///
/// The steps check the opening argument of the proof, then its AIR constraints.
fn run_verifier_step(
    statement: &Ed25519PokosStatement,
    scratch: &mut [u8],
    proof: &[u8],
    step: u16,
) -> ProgramResult {
    staged::run(
        &statement.commit_of_seed,
        &statement.public_key,
        &statement.context,
        proof,
        scratch,
        usize::from(step),
    )
    .map_err(|error| match error {
        staged::Error::Malformed => custom(ProofError::MalformedProof),
        staged::Error::Rejected | staged::Error::NoSuchStep => {
            custom(ProofError::ProofVerificationFailed)
        }
        staged::Error::Scratch => ProgramError::InvalidAccountData,
    })
}

const _: () = assert!(solana_ed25519_pokos_verifier::scratch::LEN <= SCRATCH_LEN);
const _: () = assert!(staged::STEPS == VERIFY_STEPS as usize);

/// Moves all lamports of `account` to `destination` and closes `account`.
fn close_account(account: &mut AccountView, destination: &mut AccountView) -> ProgramResult {
    let lamports = destination
        .lamports()
        .checked_add(account.lamports())
        .ok_or(ProgramError::ArithmeticOverflow)?;
    destination.set_lamports(lamports);
    account.set_lamports(0);
    account.close()
}

/// Closes `accounts[0]` into `accounts[1]`, if `accounts[2]` signs and is the authority that
/// `authority_of` reads from the account's data.
fn close_with_authority(
    program_id: &Address,
    accounts: &mut [AccountView],
    authority_of: fn(&[u8]) -> Result<Address, ProgramError>,
) -> ProgramResult {
    let [account, destination, authority, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_owner(account, program_id)?;
    check_writable(account)?;
    check_writable(destination)?;
    check_signer(authority)?;
    if account.address() == destination.address() {
        return Err(ProgramError::InvalidArgument);
    }
    if authority_of(&account.try_borrow()?)? != *authority.address() {
        return Err(ProgramError::IncorrectAuthority);
    }
    close_account(account, destination)
}

fn close_proof_buffer(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    close_with_authority(
        program_id,
        accounts,
        |data| Ok(read_header(data)?.authority),
    )
}

fn close_context_state(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    close_with_authority(program_id, accounts, |data| {
        ProofContextState::try_from_bytes(data)
            .map(|state| state.context_state_authority)
            .ok_or(ProgramError::InvalidAccountData)
    })
}
