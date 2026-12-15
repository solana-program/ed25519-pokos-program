//! The byte challenger under the Fiat-Shamir transcript, whose state can be saved.
//!
//! It does what `p3_challenger::HashChallenger` does with Keccak-256: bytes observed are
//! buffered, a sample hashes the buffer and chains the digest, and samples are popped from
//! the back of the digest.  Unlike it, its state can be exported and imported.  A step of the
//! verification replays one layer of the transcript, saves the state and leaves the next layer
//! to the next step.
//!
//! The state is shared by a handle so that the code that drives the transcript, which owns the
//! challenger, can let the code around it read the state at a chosen point.

use alloc::sync::Arc;
use alloc::vec::Vec;

use p3_challenger::{ByteGrindingChallenger, CanObserve, CanSample};
use p3_symmetric::CryptographicHasher;
use spin::Mutex;

use crate::hash::Keccak256;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct State {
    /// Bytes observed since the last hash, behind the chained digest.
    input: Vec<u8>,
    /// The digest not yet sampled.
    output: Vec<u8>,
}

impl State {
    fn flush(&mut self) {
        let digest = Keccak256.hash_iter(self.input.drain(..));
        self.input.extend_from_slice(&digest);
        self.output.clear();
        self.output.extend_from_slice(&digest);
    }
}

/// A byte challenger over Keccak-256.
#[derive(Debug, Default)]
pub struct ByteChallenger {
    state: Arc<Mutex<State>>,
}

/// A clone is a copy with a state of its own.
impl Clone for ByteChallenger {
    fn clone(&self) -> Self {
        Self {
            state: Arc::new(Mutex::new(self.state.lock().clone())),
        }
    }
}

impl ByteChallenger {
    /// A challenger that starts from the bytes `seed`.
    pub fn new(seed: Vec<u8>) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                input: seed,
                output: Vec::new(),
            })),
        }
    }

    /// Another handle on the same state, not a copy of it.
    #[must_use]
    pub fn shared(&self) -> Self {
        Self {
            state: self.state.clone(),
        }
    }

    /// The state as bytes: the two buffers, each behind its `u16` length.
    ///
    /// Returns `None` if a buffer is too long for that.
    pub fn export(&self) -> Option<Vec<u8>> {
        let state = self.state.lock();
        let mut out = Vec::new();
        for buffer in [&state.input, &state.output] {
            out.extend_from_slice(&u16::try_from(buffer.len()).ok()?.to_le_bytes());
            out.extend_from_slice(buffer);
        }
        Some(out)
    }

    /// The challenger with the state that [`Self::export`] wrote, and the bytes it took.
    pub fn import(bytes: &[u8]) -> Option<(Self, usize)> {
        let mut at = 0;
        let mut buffers = [Vec::new(), Vec::new()];
        for buffer in &mut buffers {
            let len = usize::from(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
            at += 2;
            buffer.extend_from_slice(bytes.get(at..at + len)?);
            at += len;
        }
        let [input, output] = buffers;
        let state = State { input, output };
        Some((
            Self {
                state: Arc::new(Mutex::new(state)),
            },
            at,
        ))
    }
}

impl CanObserve<u8> for ByteChallenger {
    fn observe(&mut self, value: u8) {
        let mut state = self.state.lock();
        state.output.clear();
        state.input.push(value);
    }

    fn observe_slice(&mut self, values: &[u8]) {
        if !values.is_empty() {
            let mut state = self.state.lock();
            state.output.clear();
            state.input.extend_from_slice(values);
        }
    }
}

impl CanSample<u8> for ByteChallenger {
    fn sample(&mut self) -> u8 {
        let mut state = self.state.lock();
        if state.output.is_empty() {
            state.flush();
        }
        state.output.pop().expect("a flush fills the output")
    }
}

impl ByteGrindingChallenger for ByteChallenger {}

#[cfg(test)]
mod tests {
    use p3_challenger::HashChallenger;

    use super::*;

    #[test]
    fn matches_the_hash_challenger() {
        let mut ours = ByteChallenger::new(b"seed".to_vec());
        let mut theirs = HashChallenger::<u8, Keccak256, 32>::new(b"seed".to_vec(), Keccak256);
        for round in 0..5u8 {
            ours.observe_slice(&[round; 7]);
            theirs.observe_slice(&[round; 7]);
            ours.observe(round);
            theirs.observe(round);
            for _ in 0..(10 + usize::from(round) * 9) {
                assert_eq!(ours.sample(), theirs.sample());
            }
        }
    }

    #[test]
    fn an_exported_state_resumes_where_it_left_off() {
        let mut original = ByteChallenger::new(b"seed".to_vec());
        original.observe_slice(&[1, 2, 3]);
        let _: u8 = original.sample();
        let (mut resumed, taken) = ByteChallenger::import(&original.export().unwrap()).unwrap();
        assert_eq!(taken, original.export().unwrap().len());
        original.observe(9);
        resumed.observe(9);
        for _ in 0..70 {
            assert_eq!(original.sample(), resumed.sample());
        }
    }

    #[test]
    fn a_shared_handle_sees_the_state_and_a_clone_does_not() {
        let mut original = ByteChallenger::new(Vec::new());
        let handle = original.shared();
        let copy = original.clone();
        original.observe(5);
        assert_eq!(handle.export(), original.export());
        assert_ne!(copy.export(), original.export());
    }
}
