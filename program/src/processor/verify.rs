//! `Verify`: runs one step of the verification, and records the receipt after the last.

use pinocchio::error::ProgramError;
use pinocchio::{AccountView, Address, ProgramResult};
use solana_ed25519_pokos_interface::error::ProofError;
use solana_ed25519_pokos_interface::instruction::VERIFY_STEPS;
use solana_ed25519_pokos_interface::proof_data::Ed25519PokosStatement;
use solana_ed25519_pokos_interface::state::{
    BufferStatus, ProofBufferHeader, ProofContextState, SCRATCH_LEN,
};
use solana_ed25519_pokos_verifier::{proof, staged};

use super::{
    check_buffer_authority, check_owner, check_signer, check_writable, custom, read_header,
    write_header,
};

const _: () = assert!(solana_ed25519_pokos_verifier::scratch::LEN <= SCRATCH_LEN);
const _: () = assert!(staged::STEPS == VERIFY_STEPS as usize);

pub(super) fn verify(
    program_id: &Address,
    accounts: &mut [AccountView],
    step: u16,
) -> ProgramResult {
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
