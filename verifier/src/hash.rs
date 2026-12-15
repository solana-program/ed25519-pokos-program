//! Keccak-256 through the runtime.
//!
//! The Merkle trees and the transcript of the proof hash with Keccak-256.  Running the
//! permutation in the program costs tens of thousands of compute units per block, while the
//! `sol_keccak256` syscall costs a few hundred, so the program hashes through the syscall.
//! Off chain the hasher is the one of the prover, which makes the two agree by construction.

use alloc::vec::Vec;

#[cfg(not(target_os = "solana"))]
use p3_keccak::Keccak256Hash;
use p3_symmetric::CryptographicHasher;

/// Keccak-256, computed by the runtime when the code runs on chain.
#[derive(Copy, Clone, Debug, Default)]
pub struct Keccak256;

/// The digest of the concatenation of `parts`.
#[cfg(target_os = "solana")]
fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    // SAFETY: `parts` is an array of (pointer, length) pairs, the layout the syscall reads,
    // and `out` has the 32 bytes it writes.
    unsafe {
        solana_define_syscall::definitions::sol_keccak256(
            parts.as_ptr().cast(),
            parts.len() as u64,
            out.as_mut_ptr(),
        );
    }
    out
}

#[cfg(not(target_os = "solana"))]
fn digest(parts: &[&[u8]]) -> [u8; 32] {
    Keccak256Hash.hash_iter_slices(parts.iter().copied())
}

impl CryptographicHasher<u8, [u8; 32]> for Keccak256 {
    fn hash_iter<I>(&self, input: I) -> [u8; 32]
    where
        I: IntoIterator<Item = u8>,
    {
        let bytes: Vec<u8> = input.into_iter().collect();
        digest(&[&bytes])
    }

    fn hash_iter_slices<'a, I>(&self, input: I) -> [u8; 32]
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let parts: Vec<&[u8]> = input.into_iter().collect();
        digest(&parts)
    }

    fn hash_slice(&self, input: &[u8]) -> [u8; 32] {
        digest(&[input])
    }
}

#[cfg(test)]
mod tests {
    use p3_keccak::Keccak256Hash;

    use super::*;

    #[test]
    fn agrees_with_the_prover_hasher() {
        let data: Vec<u8> = (0..=255).collect();
        assert_eq!(Keccak256.hash_slice(&data), Keccak256Hash.hash_slice(&data));
        assert_eq!(
            Keccak256.hash_iter_slices([&data[..10], &data[10..]]),
            Keccak256Hash.hash_slice(&data)
        );
        assert_eq!(
            Keccak256.hash_iter(data.iter().copied()),
            Keccak256Hash.hash_slice(&data)
        );
    }
}
