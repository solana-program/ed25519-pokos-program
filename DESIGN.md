# Design: proof of knowledge of an Ed25519 seed, verified on Solana

This document describes the protocol end to end: what is proven, how the proof is built, and
how a Solana program checks it over several transactions.  The READMEs of the crates are the
reference for the details; this file explains how the parts fit and why they are cut as they
are.  If a number here disagrees with the code, the code is right.

## 1. Problem and goals

Solana accounts are controlled by Ed25519 keys.  A quantum computer that can compute discrete
logarithms on Edwards25519 can forge signatures for any account whose public key is known, so
accounts need a way to move to a post-quantum key without moving to a new address.

An Ed25519 key is derived from a 32-byte seed (RFC 8032).  The seed is a witness that only the
account owner holds, and it stays secret even after the public key is exposed.  A
post-quantum, non-interactive zero-knowledge proof of knowledge of that seed
([ePrint 2025/1368](https://eprint.iacr.org/2025/1368)) lets the owner authorize a new key
under the old identity without revealing the seed.

Goals:

- **Works for existing accounts.**  The seed is the secret behind an ordinary Ed25519 key, so
  no account has to be prepared in advance.
- **Post-quantum.**  The proof is a hash-based STARK; nothing in its soundness depends on the
  discrete logarithm.
- **Zero knowledge.**  The proof reveals neither the seed nor the secret scalar.
- **Reusable seed.**  The seed, or a commitment to it, is meant to root a separate key
  derivation for post-quantum keys.  So the proof constrains the whole derivation path, not
  only the final Ed25519 key.
- **Verifiable on chain.**  A Solana program checks the proof itself, under the compute limits
  of a transaction.

Non-goals:

- The protocol does not define what a verified proof authorizes.  It produces a receipt that
  names a statement and a context; the consumer of the receipt decides what that grants.
- It does not hide the public key, which is public input.
- It does not protect a prover's machine.  See [section 7](#7-security-model).

## 2. The statement

The public statement is `(commit_of_seed, public_key, context)`.  The prover holds the secret
`seed` and proves this chain:

```text
commit_of_seed = SHA512("ed25519-pokos/commit/v1" || seed)
scalar         = clamp(SHA512(seed)[0..32])
public_key     = scalar · B
```

- The commit line hashes a 64-byte message, the domain label padded to 32 bytes followed by
  the seed, in a single SHA-512 block.
- The last two lines are Ed25519 key generation as RFC 8032 defines it, with `B` the base
  point.
- `commit_of_seed` is the value a post-quantum scheme can reuse to bind to the same seed.

One proof covers the whole chain.  The proof itself binds the commitment to the public key;
nothing else authenticates that link.

### Context binding

A proof is bound to a 32-byte `context`.  The context seeds the Fiat-Shamir transcript, so
every challenge depends on it, and a proof made for one context does not verify under another.
The derivation chain does not use it.

The context says what the proof authorizes.  Without it, anyone who sees a proof could replay
it for a purpose of their own.  It is meant to hold a hash of the post-quantum public key that
takes over the account.  Today the crate treats the bytes as opaque.

## 3. The proof system

### 3.1 One STARK for the chain

A single Plonky3 uni-stark proof, over KoalaBear with a degree-4 extension and hiding FRI,
covers all three lines of the chain.  The trace has 1024 rows and 457 columns:

| Rows | What they hold |
| --- | --- |
| 0 to 80 | SHA-512 compression of the commit block |
| 81 to 161 | SHA-512 compression of the expand block |
| 162 to 866 | Fixed-base scalar multiplication: 64 steps of 11 rows, then the final `x` and `y` rows |
| 867 to 1023 | Padding, with nothing constrained |

The AIR lives in `air/`, a `no_std` crate that the prover and the on-chain verifier both
depend on, so the two evaluate the same constraints.  `air/README.md` maps the columns and
the constraint sections.

### 3.2 Making the scalar multiplication affordable

Ed25519 works in a 255-bit field and the proof in a 31-bit one, so the scalar multiplication
dominates the cost.  Four choices keep it in reach:

- **Fixed base.**  The scalar is read in 64 windows of four bits.  Each window adds one entry
  of a public table of base-point multiples to an affine accumulator, so there are no
  doublings.  The table is a set of periodic columns, so it is never committed, and Ed25519's
  clamping is folded into it.
- **Signed windows.**  The scalar is recoded into signed digits in `[-8, 8]` with carries, so
  the table holds eight multiples per window instead of fifteen.  The AIR pins the carry in at
  the bottom and the carry out at the top to zero, so the recoded sum equals the scalar.
- **Complete addition.**  Each step uses the complete twisted Edwards law, with no special
  cases.  It proves four multiplications modulo `2^255 - 19`.
- **Shared columns.**  A modular multiplication is checked as an integer equation with one
  operand as bits, the other as four-bit digits, and the quotient and carries as bits.  These
  rows reuse the SHA-512 columns, so the trace grows in height and by only five columns in
  width.

The final accumulator is shown to be reduced modulo `2^255 - 19`, so only the canonical
encoding of the public key verifies.

### 3.3 Public data that is not committed

The round constants, the fixed message words, the base-point table and the row selectors are
periodic columns.  The prover and the verifier each evaluate them from the AIR, so nothing
public is committed.  The public values are the 32 limbs of the commit state, the 9 limbs of
the public key and one parity bit.

### 3.4 Zero knowledge

The STARK runs in Plonky3's zero-knowledge mode: `HidingFriPcs` over a salted
`MerkleTreeHidingMmcs`.  Private commitments carry random codewords and salted leaves, the
trace is randomized before the quotient is computed, and the prover draws all of it from
operating-system entropy, so two proofs of the same seed differ.

### 3.5 Parameters and cost

| Parameter | Value |
| --- | --- |
| Log blowup | 10 |
| FRI queries | 9 |
| Grinding | 12 bits per site, at most |
| Conjectured security | 100 bits, as Plonky3's estimator computes it |
| Proof size | about 66 KB |
| Proving | about 1.8 s and 5.6 GB of memory on an M-series laptop |
| Off-chain verification | about 75 ms |

A larger blowup buys fewer queries at the price of prover memory, which doubles with each step
of blowup.  The settings are fixed by the crate and a proof does not carry them: a proof made
under other settings does not verify.

### 3.6 Wire format

`serialize_proof` produces a versioned sequence: the magic `EPKOS001`, the 64-byte
`commit_of_seed`, the 32-byte `public_key`, the 32-byte `context`, a big-endian `u64` length,
and the proof.  Every field element is its canonical little-endian `u32` and every digest is 32
bytes.  A non-canonical value is rejected, so a proof has one encoding.  The decoder takes at
most 1 MiB and rejects trailing bytes.

## 4. Verification on Solana

A transaction cannot hold a 66 KB proof, and verifying one costs more than the compute limit of
a single transaction.  So the proof is uploaded into an account and checked in steps, with the
state kept in that account between transactions.

### 4.1 Crates

| Crate | Role |
| --- | --- |
| `prover/` | Builds the proof, and verifies it off chain. |
| `air/` | The AIR, shared by the prover and the verifier. |
| `interface/` | Instructions, account state, errors and client-side builders. |
| `verifier/` | The staged verifier: the FRI opening and the AIR check, cut into steps. |
| `program/` | The on-chain processor, and the tests that run it on SBF. |

### 4.2 Life of a proof

```text
Initialize ──▶ WriteProof × n ──▶ Verify 0 … 16 ──▶ context state ──▶ close
 (buffer)       (chunks)           (one per tx)       (receipt)
```

1. **`InitializeProofBuffer`**, in the transaction that creates the account, records the
   statement and the proof length.  The buffer is bound to its authority.
2. **`WriteProof`** uploads the proof front to back in chunks.  A chunk must begin where the
   written part ends, so a written byte never changes.  The proof is in an upload layout: the
   head and the tail first, then the openings.
3. **`Verify { step }`** runs for steps 0 to 13, strictly in order, one per transaction, signed
   by the authority.  Each requests its own compute budget, at most 1.4M units.  The last step
   writes the receipt, a `ProofContextState`, and marks the buffer `Verified`.
4. **`CloseProofBuffer`** and, later, **`CloseContextState`** return the lamports.

The buffer is a small state machine: `Uninitialized`, `Uploading`, `Verifying`, `Verified`.
`Verify` must name the buffer's next step, so no step is skipped or repeated.

In total a proof takes about 25 transactions: one to create the buffer, 23 that upload and
verify, and one to close it.

### 4.3 Cutting the verification into steps

`verifier/src/staged.rs` splits the work into units, and a table maps units to steps so that
each step stays under 1.33M compute units, leaving room under the 1.4M limit:

| Units | Work |
| --- | --- |
| 3 | Transcript replay |
| 5 | Periodic columns at the out-of-domain point: weights, sparse columns, the base-point table |
| 4 | The 24 sections of AIR constraints, ending with the comparison of the two sides |
| 7 | The openings: the queries (5 per unit, their rows reduced in one call), the three input batches (the first, the cheapest, last) and the two FRI rounds |

The first three kinds need the head and the tail of the proof only, so the first 9 steps run in
the same transactions that upload the openings.  The remaining steps need the whole proof.

State travels in a 96 KB scratch area of the buffer: challenges, accumulators, weights,
periodic values, challenger snapshots and opened rows.

### 4.4 Why a split verification is sound

- A step reads only bytes that are written, and a written byte never changes, so what one step
  read is what every later step reads.
- A changed byte of the proof makes some step fail, because the Merkle and FRI checks bind it.
- Steps run in order and each is named by the buffer's next step, so the verifier cannot be
  driven out of order.
- The statement is fixed when the buffer is initialized and the verifier derives the public
  values from it.  The proof cannot choose them.

### 4.5 The receipt

The last step writes a `ProofContextState` holding the statement and a context-state authority.
That authority is the only key that can close the receipt.  It must sign the last step, so the
submitter cannot name a key that did not consent.  The last step checks the receipt account
before it runs the verifier, so a wrong account fails early and cheaply.

A downstream program reads the receipt to learn that a proof for this statement was verified.
What the receipt authorizes is up to that program and to the context.

## 5. Costs that shaped the design

Measured on SBF:

- A Plonky3 extension multiplication costs about 174 compute units, against 56 for a
  hand-written one, so the AIR folds over a raw extension type.
- The stack frame is 4 KB, so large arrays live on the heap.
- The 96 KB scratch area keeps the state between steps, and the proof is capped at 1 MiB.
- The 4096-byte transaction of SIMD-0296 limits the chunk of an upload to 3671 bytes.

When the budget, the proof or the AIR changes, the step plan is retuned: run the end-to-end
test with `POKOS_UNLIMITED=1`, read the compute units of every step, and edit the plan until
each fits.  Compile-time assertions keep the plan and the verifier in agreement.

## 6. Alternatives considered

| Option | Why not |
| --- | --- |
| Prove only the Ed25519 key, not the seed derivation | The seed has to be reusable for post-quantum keys, so the commitment to it must be part of the statement. |
| Variable-base scalar multiplication | It needs doublings.  A fixed-base table of public points needs none. |
| Upload the whole proof, then verify | The early steps would wait for the upload.  The claims-only steps now run while the openings upload. |

## 7. Security model

- **Soundness** depends on the parameters: 9 queries, 12 bits of grinding and blowup `2^10`,
  about 100 bits conjectured.  The program does not change them.
- **Zero knowledge** relies on the hiding PCS and on prover entropy.
- **Authority.**  A buffer is bound to its authority.  Only the authority writes, runs steps
  and closes it, and the receipt authority must sign the last step.
- **Replay.**  The context seeds the transcript, so a proof does not carry over to another
  context.  This is only as strong as the content that the caller puts in the context.
- **Malformed input.**  The decoder rejects non-canonical field elements, trailing bytes and
  anything over 1 MiB.  An unfinished upload and a malformed proof return different errors.
- **Prover secrets.**  The witness arithmetic uses `num-bigint`, which is not constant time
  and does not wipe its memory.  The Plonky3 prover copies and extends the trace, and those
  buffers, several gigabytes derived from the seed, are freed without being wiped.  A process
  that proves should be short-lived and should not share its address space with untrusted
  code.
- **Status.**  The construction and the program are not audited.

## 8. Open questions

- The context is a placeholder.  The format of the post-quantum key hash that it carries, and
  the program that consumes the receipt, are not defined here.
- The receipt carries no slot or expiry.  Whether a consumer needs freshness is open.
- The cost is about 25 transactions per proof.  A cheaper opening argument, or a cheaper AIR,
  would reduce it.
- The 100-bit security target is conjectured, not proven.  Whether to raise it, at the price of
  proof size, is a decision for the first deployment.
