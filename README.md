# ed25519-pokos-program

A Solana program that verifies ed25519-pokos proofs on chain: a post-quantum proof of
knowledge of the seed behind an Ed25519 public key.  The proof is a Plonky3 uni-stark proof
(hiding FRI, KoalaBear with a degree-4 extension, about 65.6 KB), so the program checks it
over several transactions and keeps the state between them in the proof buffer account.  The
layout follows [zk-elgamal-proof](https://github.com/solana-program/zk-elgamal-proof).

## Layout

| Crate | Role |
| --- | --- |
| `prover/` | The prover and an off-chain verifier of the proof (`ed25519-pokos`).  See its README. |
| `air/` | The AIR (trace layout, constraints, public values), shared with the prover. |
| `interface/` | Instructions, account state, errors, and client-side instruction builders. |
| `verifier/` | The staged verifier: the FRI opening and the AIR check, cut into steps. |
| `program/` | The on-chain processor, and the Mollusk tests that run it on SBF. |
| `cli/` | `solana-ed25519-pokos`: proves a seed and submits the proof to the program. |

## Life of a proof

1. `InitializeProofBuffer`, in the same transaction that creates the account, records the
   statement (public key, commitment, context) and the proof length.
2. `WriteProof` uploads the proof in chunks of at most `MAX_CHUNK_LEN` (3671) bytes, front to
   back: a chunk must begin where the written part ends, so a written byte never changes.
   The proof is in the upload layout (`verifier::proof::to_upload_layout` converts the
   prover's encoding): the head and the tail first, then the openings.
3. `Verify { step }` runs for `step = 0..VERIFY_STEPS` (17), strictly in order, one per
   transaction, signed by the buffer's authority.  Each requests its own compute unit limit from
   `STEP_COMPUTE_UNIT_LIMITS` (at most 1.4M, which the priority fee is paid on) and a 256 KB
   heap.  The first `CLAIMS_STEPS` (9) read the head and the tail alone, so they run in the
   same transactions that write the openings; the rest need the whole proof.  The last step compares the two sides of the AIR check, writes a `ProofContextState` and marks
   the buffer `Verified`.  `upload_and_verify` builds all these transactions.
4. `CloseProofBuffer` and, later, `CloseContextState` return the lamports.

In total that is about 28 transactions: the one that creates the buffer, 26 that upload
and verify, and the one that closes it.  The transaction size is the 4096 bytes of v1
transactions (SIMD-0296).  `interface/src/instruction.rs` has the budget arithmetic.

## Command line tool and demo

`solana-ed25519-pokos` (the `cli/` crate) runs the whole life of a proof against a cluster.
The seed is read from a file (`--keypair`, a `solana-keygen` file, or `--seed-file`, 64 hex
characters), never from an argument.  Transactions are v1 (4096 bytes), so the cluster must
have SIMD-0296 active.

```
solana-ed25519-pokos prove --keypair key.json --context <64 hex> --out proof.bin
solana-ed25519-pokos submit --proof proof.bin --payer payer.json -u <url>   # or --keypair, to prove first
solana-ed25519-pokos status <context-state> --public-key <pk> --context <64 hex> -u <url>
solana-ed25519-pokos close-context <context-state> --payer payer.json -u <url>
```

`scripts/demo.sh` does all of this on a local validator: it builds the program, starts the
validator, makes a key, proves, submits, checks the receipt and closes it.

## How the verification is cut up

`verifier/src/staged.rs` splits the work into units, and `UNITS_PER_STEP` maps units to steps
so that each step stays under 1.33M compute units, leaving room under the 1.4M limit:

* the transcript replay, 3 units;
* the periodic columns at the out-of-domain point: weights and sparse columns, then the
  compact base-point table, two of the eight multiples per unit, 5 units;
* the AIR constraints, in 24 sections grouped by `AIR_PLAN` into 4 units, the last one also
  finishing the comparison;
* the openings: the queries (2 per step), the three input batches and the two FRI rounds,
  10 units.

The first three kinds need the head and the tail of the proof only, which is what lets them
run while the openings are uploaded.

State travels in the scratch area of the buffer (`SCRATCH_LEN`, 96 KB): challenges,
accumulators, weights, periodic values, challenger snapshots and the opened rows.  A step
cannot be skipped, because `Verify` must name the buffer's next step.  A step reads only
bytes that are written, and a written byte never changes, so what a step read is what the
later steps read; a changed byte of the proof makes some step fail, because the Merkle and
FRI checks bind it.

Costs that shaped the code, measured on SBF: a plonky3 extension multiplication is about 174
compute units against 56 for the hand-written `raw::mul`, so the AIR folds over `RawExt`; the
stack frame is 4 KB, so large arrays live on the heap.

### Retuning

When the compute budget, the proof, or the AIR changes, run the end-to-end test with
`POKOS_UNLIMITED=1`, which prints the compute units of every step without enforcing the
limit, then edit `UNITS_PER_STEP`, `AIR_PLAN` and `VERIFY_STEPS` until every step fits.
Compile-time assertions keep `VERIFY_STEPS`, `UNITS_PER_STEP` and the steps of the verifier
in agreement.

## Regenerating the data

Two files come from the prover in `prover/`:

* `verifier/data/periodic.bin`, the compact periodic columns:
  `cargo run --release --example export_periodic -- <path>`;
* `verifier/tests/data/proof_seed7_ctx3.bin`, a proof of the seed `[7; 32]` with the context
  `[3; 32]`: `cargo run --release --example gen_test_proof -- <path>`.

The prover depends on the AIR in `air/`, so a change to the constraints is made once, followed
by regenerating both files.

## Development

```
make ci        # format, lint, docs, feature powerset, SBF build and tests of every package
make test-prover-default-settings   # the prover under the real proof settings, about 6 GB
make audit
make spellcheck
```

CI is the reusable workflow of `solana-program/actions` (`.github/workflows/main.yml`), which
calls the targets of the `Makefile`: `format-check-<package>`, `clippy-<package>`,
`build-doc-<package>`, `powerset-<package>`, `build-sbf-<package>`, `test-<package>`,
`check-no-std-alloc-<package>`, `audit` and `spellcheck`.  A package is named by its
directory.  The nightly toolchain of the format, lint and doc checks, and the Solana CLI
version, are set at the top of the `Makefile`.

Code and tests build with Rust 1.98.1 (`rust-toolchain.toml`) and the Agave 4.4.2
`cargo build-sbf`.  The program tests load `target/deploy/*.so`, so build the program first.
Tests run with `--release`: the debug build of the verifier is far too slow.  Words the
spellcheck does not know go to `scripts/pokos.dic`.

## Security notes

* A buffer is bound to its authority: only the authority writes, runs the steps and closes it,
  so nobody can take over the last step and pick the owner of the context state.
* The statement is fixed at initialization and the verifier derives the public values from
  it; the proof cannot choose them.
* Verification is only as sound as the parameters: 9 queries, 12 bits of proof of work and a
  blowup of 2^10.  The program does not change them.
* The program is not audited.
