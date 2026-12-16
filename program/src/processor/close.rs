//! `CloseProofBuffer` and `CloseContextState`: return an account's lamports.

use pinocchio::error::ProgramError;
use pinocchio::{AccountView, Address, ProgramResult};
use solana_ed25519_pokos_interface::state::ProofContextState;

use super::{check_owner, check_signer, check_writable, read_header};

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

pub(super) fn close_proof_buffer(
    program_id: &Address,
    accounts: &mut [AccountView],
) -> ProgramResult {
    close_with_authority(
        program_id,
        accounts,
        |data| Ok(read_header(data)?.authority),
    )
}

pub(super) fn close_context_state(
    program_id: &Address,
    accounts: &mut [AccountView],
) -> ProgramResult {
    close_with_authority(program_id, accounts, |data| {
        ProofContextState::try_from_bytes(data)
            .map(|state| state.context_state_authority)
            .ok_or(ProgramError::InvalidAccountData)
    })
}
