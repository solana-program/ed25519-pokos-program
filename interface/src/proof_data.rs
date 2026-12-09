//! The statement a proof certifies, and the kinds of proof a context state can hold.

use bytemuck_derive::{Pod, Zeroable};

/// Byte length of the commitment to the seed: a SHA-512 digest.
pub const COMMIT_OF_SEED_LEN: usize = 64;
/// Byte length of an Ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Byte length of the context a proof is bound to.
pub const CONTEXT_LEN: usize = 32;

/// The kind of proof a context state certifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProofType {
    /// The account holds no verified statement yet.
    Uninitialized = 0,
    /// A proof of knowledge of the seed of an Ed25519 key.
    Ed25519Pokos = 1,
}

impl ProofType {
    /// The proof type with this tag.
    pub const fn from_u8(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Uninitialized),
            1 => Some(Self::Ed25519Pokos),
            _ => None,
        }
    }
}

/// The public statement of a proof: "I know a seed that `commit_of_seed` commits to and
/// from which `public_key` derives, and I say so for `context`."
///
/// In zero-knowledge terms this is the *context* of the proof, as the ZK ElGamal proof
/// program calls the public part of a proof; this crate calls the third field the
/// `context` as well, because the prover does.  It is the bytes a proof is bound to, for
/// example a hash of the post-quantum public key that takes over the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Pod, Zeroable)]
#[repr(C)]
pub struct Ed25519PokosStatement {
    /// `SHA512("ed25519-pokos/commit/v1" || seed)`, zero-padded label first.
    pub commit_of_seed: [u8; COMMIT_OF_SEED_LEN],
    /// The Ed25519 public key whose secret key is the seed.
    pub public_key: [u8; PUBLIC_KEY_LEN],
    /// What the proof is bound to.  The consumer of a proof must check that it is the
    /// one it expects.
    pub context: [u8; CONTEXT_LEN],
}
