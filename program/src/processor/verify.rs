//! `Verify`: runs one step of the verification, and records the receipt after the last.

use pinocchio::error::ProgramError;
use pinocchio::{AccountView, Address, ProgramResult};
use solana_ed25519_pokos_interface::error::ProofError;
use solana_ed25519_pokos_interface::instruction::{LAST_STEP, VERIFY_STEPS};
use solana_ed25519_pokos_interface::proof_data::Ed25519PokosStatement;
use solana_ed25519_pokos_interface::state::{
    BufferStatus, MAX_PROOF_LEN, ProofBufferHeader, ProofBufferMut, ProofContextState, SCRATCH_LEN,
};
use solana_ed25519_pokos_verifier::{proof, staged};
use wincode::ZeroCopy;

use super::{check_buffer_authority, check_owner, check_signer, check_writable, read_buffer_mut};

const _: () = assert!(solana_ed25519_pokos_verifier::scratch::LEN <= SCRATCH_LEN);
const _: () = assert!(staged::STEPS == VERIFY_STEPS as usize);
const _: () = assert!(proof::MAX_PROOF_BYTES == MAX_PROOF_LEN);

pub(super) fn verify(
    program_id: &Address,
    accounts: &mut [AccountView],
    step: u16,
) -> ProgramResult {
    let [buffer, buffer_authority, rest @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_buffer_authority(program_id, buffer, buffer_authority)?;

    let mut data = buffer.try_borrow_mut()?;
    let ProofBufferMut {
        header,
        scratch,
        proof,
    } = read_buffer_mut(&mut data)?;
    check_step_is_next(header, step)?;
    // The last step records the receipt, so its accounts are checked before the costly work.
    let receipt = if step == LAST_STEP {
        Some(empty_context_state(program_id, rest)?)
    } else {
        None
    };
    let uploaded = uploaded_proof(header, proof, step)?;

    run_verifier_step(&header.statement, scratch, uploaded, step)?;

    header.next_step = step.saturating_add(1).to_le_bytes();
    let Some((state, authority)) = receipt else {
        header.status = BufferStatus::Verifying as u8;
        return Ok(());
    };
    header.status = BufferStatus::Verified as u8;
    let mut data = state.try_borrow_mut()?;
    *ProofContextState::from_bytes_mut(&mut data)
        .map_err(|_| ProgramError::InvalidAccountData)? =
        ProofContextState::new(*authority.address(), header.statement.clone());
    Ok(())
}

/// Checks that `step` is the step the buffer's verification is at.
fn check_step_is_next(header: &ProofBufferHeader, step: u16) -> ProgramResult {
    if step >= VERIFY_STEPS {
        return Err(ProofError::UnexpectedStep.into());
    }
    match header.status() {
        Some(BufferStatus::Uploading) if step == 0 => {}
        Some(BufferStatus::Verifying) => {}
        _ => return Err(ProofError::InvalidBufferState.into()),
    }
    if header.next_step() != step {
        return Err(ProofError::UnexpectedStep.into());
    }
    Ok(())
}

/// The context state account and its authority, which are the first of `accounts`, after
/// checking that the account is an empty one of the program and that the authority signs.
fn empty_context_state<'a>(
    program_id: &Address,
    accounts: &'a mut [AccountView],
) -> Result<(&'a mut AccountView, &'a AccountView), ProgramError> {
    let [state, authority, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_owner(state, program_id)?;
    check_writable(state)?;
    // The authority that may close the receipt must consent to being named.
    check_signer(authority)?;
    let data = state.try_borrow()?;
    if data.len() != ProofContextState::LEN || data.iter().any(|&b| b != 0) {
        return Err(ProgramError::InvalidAccountData);
    }
    drop(data);
    Ok((state, authority))
}

/// The uploaded prefix of the proof, which no later write changes, after checking that it
/// holds what `step` reads.
fn uploaded_proof<'a>(
    header: &ProofBufferHeader,
    proof: &'a [u8],
    step: u16,
) -> Result<&'a [u8], ProgramError> {
    let uploaded = &proof[..header.written()];
    // The steps from `CLAIMS_STEPS` on read the openings, which come last.  The earlier steps
    // read the head and the tail: if they are not all uploaded yet, the proof is incomplete,
    // not malformed.
    let complete = if usize::from(step) >= staged::CLAIMS_STEPS {
        uploaded.len() == header.proof_len()
    } else {
        uploaded.len() == header.proof_len() || proof::claims_len(uploaded).is_some()
    };
    if complete {
        Ok(uploaded)
    } else {
        Err(ProofError::ProofIncomplete.into())
    }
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
        statement.public_key.as_array(),
        &statement.context,
        proof,
        scratch,
        usize::from(step),
    )
    .map_err(|error| match error {
        staged::Error::Malformed => ProofError::MalformedProof.into(),
        staged::Error::Rejected | staged::Error::NoSuchStep => {
            ProofError::ProofVerificationFailed.into()
        }
        staged::Error::Scratch => ProgramError::InvalidAccountData,
    })
}
