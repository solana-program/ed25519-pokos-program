//! The accounts of the program.
//!
//! Every layout is a plain sequence of bytes with alignment 1, so that an account's data
//! reads as the struct without copying.  Integers are little-endian.

use bytemuck_derive::{Pod, Zeroable};
use solana_address::Address;

use crate::proof_data::{Ed25519PokosStatement, ProofType};

/// The state of a proof buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BufferStatus {
    /// Not initialized: the account is all zeros.
    Uninitialized = 0,
    /// The proof is being written.
    Uploading = 1,
    /// The verification has begun: the proof can no longer change.
    Verifying = 2,
    /// Every step has succeeded.
    Verified = 3,
}

impl BufferStatus {
    /// The status with this tag.
    pub const fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Uninitialized),
            1 => Some(Self::Uploading),
            2 => Some(Self::Verifying),
            3 => Some(Self::Verified),
            _ => None,
        }
    }
}

/// The start of a proof buffer account.
///
/// The account is laid out as
///
/// ```text
/// [ ProofBufferHeader ][ scratch: SCRATCH_LEN bytes ][ proof: proof_len bytes ]
/// ```
///
/// The scratch area is where the verification keeps what its steps pass on to one another.
/// Its layout is the verifier's, and the program zeroes it when the buffer is initialized.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct ProofBufferHeader {
    /// The authority that writes the proof and closes the buffer.
    pub authority: Address,
    /// The statement the proof is to be verified against.
    pub statement: Ed25519PokosStatement,
    /// Length of the proof, in bytes.
    pub proof_len: [u8; 4],
    /// How many bytes of the proof are uploaded.  The proof is written front to back, and a
    /// byte below this mark never changes, so a verification step can rely on what it read.
    pub written: [u8; 4],
    /// A [`BufferStatus`].
    pub status: u8,
    /// The number of the next verification step.
    pub next_step: [u8; 2],
}

impl ProofBufferHeader {
    /// Byte length of the header.
    pub const LEN: usize = core::mem::size_of::<Self>();

    /// Length of the proof.
    pub fn proof_len(&self) -> usize {
        u32::from_le_bytes(self.proof_len) as usize
    }

    /// The uploaded prefix of the proof.
    pub fn written(&self) -> usize {
        u32::from_le_bytes(self.written) as usize
    }

    /// The next verification step.
    pub fn next_step(&self) -> u16 {
        u16::from_le_bytes(self.next_step)
    }

    /// The status, or `None` for a tag this crate does not know.
    pub fn status(&self) -> Option<BufferStatus> {
        BufferStatus::from_u8(self.status)
    }
}

/// Byte length of the scratch area of a proof buffer.
///
/// The verifier checks at compile time that its saved state fits.
pub const SCRATCH_LEN: usize = 96 * 1024;

/// Where the proof begins in a proof buffer account.
pub const PROOF_OFFSET: usize = ProofBufferHeader::LEN + SCRATCH_LEN;

/// Byte length of a proof buffer account for a proof of `proof_len` bytes.
pub const fn proof_buffer_len(proof_len: usize) -> usize {
    PROOF_OFFSET + proof_len
}

/// The data of a proof buffer account, as its three parts.
#[derive(Clone, Copy, Debug)]
pub struct ProofBuffer<'a> {
    /// The header.
    pub header: &'a ProofBufferHeader,
    /// The scratch area, of [`SCRATCH_LEN`] bytes.
    pub scratch: &'a [u8],
    /// The space of the proof, of which the header says how much is written.
    pub proof: &'a [u8],
}

impl<'a> ProofBuffer<'a> {
    /// Reads the data of an initialized buffer, or `None` if the account does not have the
    /// length its header declares.
    pub fn try_from_bytes(data: &'a [u8]) -> Option<Self> {
        let (header, rest) = data.split_at_checked(ProofBufferHeader::LEN)?;
        let (scratch, proof) = rest.split_at_checked(SCRATCH_LEN)?;
        let header: &ProofBufferHeader = bytemuck::try_from_bytes(header).ok()?;
        (proof.len() == header.proof_len()).then_some(Self {
            header,
            scratch,
            proof,
        })
    }
}

/// The data of a proof buffer account, as its three parts, to write to.
#[derive(Debug)]
pub struct ProofBufferMut<'a> {
    /// The header.
    pub header: &'a mut ProofBufferHeader,
    /// The scratch area, of [`SCRATCH_LEN`] bytes.
    pub scratch: &'a mut [u8],
    /// The space of the proof, of which the header says how much is written.
    pub proof: &'a mut [u8],
}

impl<'a> ProofBufferMut<'a> {
    /// Splits the data of a buffer that may not be initialized: the header is not read, so
    /// the proof is whatever follows the scratch area.  `None` if the data is too short.
    pub fn split(data: &'a mut [u8]) -> Option<Self> {
        let (header, rest) = data.split_at_mut_checked(ProofBufferHeader::LEN)?;
        let (scratch, proof) = rest.split_at_mut_checked(SCRATCH_LEN)?;
        Some(Self {
            header: bytemuck::try_from_bytes_mut(header).ok()?,
            scratch,
            proof,
        })
    }

    /// Reads the data of an initialized buffer, or `None` if the account does not have the
    /// length its header declares.
    pub fn try_from_bytes(data: &'a mut [u8]) -> Option<Self> {
        Self::split(data).filter(|buffer| buffer.proof.len() == buffer.header.proof_len())
    }
}

/// The most the buffer of one proof can hold: the length of the largest proof the verifier
/// accepts.
pub const MAX_PROOF_LEN: usize = 1 << 20;

/// The on-chain record of a verified statement.
///
/// A proof is discarded once verified, and only its statement is kept, in an account whose
/// layout this is.  It is the receipt other programs check: the account is owned by this
/// program, holds [`ProofType::Ed25519Pokos`], and states what was proven.  It mirrors
/// `ProofContextState` of the ZK ElGamal proof program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct ProofContextState {
    /// The authority that can close the account.
    pub context_state_authority: Address,
    /// A [`ProofType`].
    pub proof_type: u8,
    /// The statement the proof certified.
    pub statement: Ed25519PokosStatement,
}

impl ProofContextState {
    /// Byte length of the account.
    pub const LEN: usize = core::mem::size_of::<Self>();

    /// The state of a verified `statement`.
    pub fn new(context_state_authority: Address, statement: Ed25519PokosStatement) -> Self {
        Self {
            context_state_authority,
            proof_type: ProofType::Ed25519Pokos as u8,
            statement,
        }
    }

    /// The proof type, or `None` for a tag this crate does not know.
    pub fn proof_type(&self) -> Option<ProofType> {
        ProofType::from_u8(self.proof_type)
    }

    /// Reads the account data as a context state.
    pub fn try_from_bytes(data: &[u8]) -> Option<&Self> {
        bytemuck::try_from_bytes(data).ok()
    }
}
