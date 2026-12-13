//! A Merkle scheme whose batch verifications can be run one at a time.
//!
//! The polynomial commitment verification of Plonky3 checks several Merkle multi-proofs in
//! a fixed order: one per input commitment, then one per round of FRI folding.  They are
//! most of the cost.  A [`Gate`] counts the checks as they come and lets a chosen one
//! through to the real scheme.  The others return success without looking.
//!
//! This lets one step of the verification replay the whole of the verification, which is
//! cheap next to the checks, and run a single check.  It is sound only when the steps
//! between them cover every check, and the program makes sure of that by running every step
//! in order.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use p3_commit::{BatchOpening, BatchOpeningRef, Mmcs};
use p3_matrix::{Dimensions, Matrix};

/// Which of the Merkle verifications run.
#[derive(Debug)]
pub struct Gate {
    /// The number of verifications requested so far.
    calls: AtomicUsize,
    /// The number of the one verification that runs, or [`Self::ALL`].
    only: usize,
}

impl Gate {
    const ALL: usize = usize::MAX;
    const NONE: usize = usize::MAX - 1;

    /// A gate that runs every verification.
    pub fn all() -> Arc<Self> {
        Self::only(Self::ALL)
    }

    /// A gate that runs no verification.
    pub fn none() -> Arc<Self> {
        Self::only(Self::NONE)
    }

    /// A gate that runs the verification that is requested `call`-th, counting from zero.
    pub fn only(call: usize) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            only: call,
        })
    }

    /// The number of verifications requested so far, run or not.
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }

    fn admit(&self) -> bool {
        let call = self.calls.fetch_add(1, Ordering::Relaxed);
        self.only == Self::ALL || self.only == call
    }
}

/// An Mmcs that forwards to `M`, except that [`Mmcs::verify_multi_batch`] obeys a [`Gate`].
#[derive(Clone, Debug)]
pub struct Gated<M> {
    inner: M,
    gate: Arc<Gate>,
}

impl<M> Gated<M> {
    pub fn new(inner: M, gate: Arc<Gate>) -> Self {
        Self { inner, gate }
    }
}

impl<T: Send + Sync + Clone, M: Mmcs<T>> Mmcs<T> for Gated<M> {
    type ProverData<Mat> = M::ProverData<Mat>;
    type Commitment = M::Commitment;
    type Proof = M::Proof;
    type MultiProof = M::MultiProof;
    type Error = M::Error;

    fn commit<Mat: Matrix<T>>(
        &self,
        inputs: Vec<Mat>,
    ) -> (Self::Commitment, Self::ProverData<Mat>) {
        self.inner.commit(inputs)
    }

    fn open_batch<Mat: Matrix<T>>(
        &self,
        index: usize,
        prover_data: &Self::ProverData<Mat>,
    ) -> BatchOpening<T, Self> {
        let (values, proof) = self.inner.open_batch(index, prover_data).unpack();
        BatchOpening::new(values, proof)
    }

    fn get_matrices<'a, Mat: Matrix<T>>(
        &self,
        prover_data: &'a Self::ProverData<Mat>,
    ) -> Vec<&'a Mat> {
        self.inner.get_matrices(prover_data)
    }

    fn verify_batch(
        &self,
        commit: &Self::Commitment,
        dimensions: &[Dimensions],
        index: usize,
        batch_opening: BatchOpeningRef<'_, T, Self>,
    ) -> Result<(), Self::Error> {
        self.inner.verify_batch(
            commit,
            dimensions,
            index,
            BatchOpeningRef::new(batch_opening.opened_values, batch_opening.opening_proof),
        )
    }

    fn open_multi_batch<Mat: Matrix<T>>(
        &self,
        indices: &[usize],
        prover_data: &Self::ProverData<Mat>,
    ) -> (Vec<Vec<Vec<T>>>, Self::MultiProof) {
        self.inner.open_multi_batch(indices, prover_data)
    }

    fn verify_multi_batch<R: AsRef<[T]> + PartialEq>(
        &self,
        commit: &Self::Commitment,
        dimensions: &[Dimensions],
        indices: &[usize],
        opened_values: &[Vec<R>],
        proof: &Self::MultiProof,
    ) -> Result<(), Self::Error> {
        if !self.gate.admit() {
            return Ok(());
        }
        self.inner
            .verify_multi_batch(commit, dimensions, indices, opened_values, proof)
    }
}
