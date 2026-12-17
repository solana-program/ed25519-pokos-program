//! Errors the program returns as custom program errors.

use solana_program_error::ProgramError;

/// The reasons the program rejects an instruction, beyond the standard program errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ProofError {
    /// The proof buffer is not in the state the instruction needs: a step runs before the
    /// first one, or a chunk is written to a verified buffer.
    InvalidBufferState = 0,
    /// The step is not the next step of the verification.
    UnexpectedStep = 1,
    /// A chunk would end past the proof the buffer was initialized for.
    ChunkOutOfBounds = 2,
    /// The proof does not verify for the statement.
    ProofVerificationFailed = 3,
    /// The proof is not encoded as a proof of this program must be.
    MalformedProof = 4,
    /// A chunk does not begin where the uploaded part of the proof ends.
    UnexpectedOffset = 5,
    /// The step reads the whole proof, and the proof is not all uploaded.
    ProofIncomplete = 6,
}

impl ProofError {
    /// The custom program error code.
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// The error with this custom program error code.
    pub const fn from_code(code: u32) -> Option<Self> {
        Some(match code {
            0 => Self::InvalidBufferState,
            1 => Self::UnexpectedStep,
            2 => Self::ChunkOutOfBounds,
            3 => Self::ProofVerificationFailed,
            4 => Self::MalformedProof,
            5 => Self::UnexpectedOffset,
            6 => Self::ProofIncomplete,
            _ => return None,
        })
    }
}

impl From<ProofError> for ProgramError {
    fn from(error: ProofError) -> Self {
        Self::Custom(error.code())
    }
}
