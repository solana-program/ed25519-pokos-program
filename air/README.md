# ed25519-pokos-air

The AIR of the Ed25519 proof of knowledge of a seed: the trace layout, the constraints, the
public values and the periodic-column layout.  It is `no_std`, so that the on-chain verifier
and the prover evaluate the very same constraints.

The prover lives in the `cryptography` repository (`experimental/ed25519-pokos`), which
should depend on this crate once it moves here.  The crate was copied from that repository at
commit `6b9e527` (branch `pokos-onchain-air`).  Until the prover points here, a change to the
constraints must land in both places, and the proof fixture and the periodic data of the
verifier must be regenerated; see the README of the repository.
