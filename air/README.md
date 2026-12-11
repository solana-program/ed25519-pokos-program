# ed25519-pokos-air

The AIR of the Ed25519 proof of knowledge of a seed: the trace layout, the constraints, the
public values and the periodic-column layout.  It is `no_std`, so that the on-chain verifier
and the prover evaluate the very same constraints.

The prover (`prover/`) depends on this crate, so a change to the constraints needs no second
edit.  The proof fixture and the periodic data of the verifier must be regenerated; see the
README of the repository.
