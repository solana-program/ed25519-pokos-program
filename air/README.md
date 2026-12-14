# solana-ed25519-pokos-air

The AIR of the Ed25519 proof of knowledge of a seed: the trace layout, the constraints, the
public values and the periodic-column layout.  It is `no_std`, so that the on-chain verifier
and the prover evaluate the very same constraints.

The prover (`prover/`) depends on this crate, so a change to the constraints needs no second
edit.  The proof fixture and the periodic data of the verifier must be regenerated; see the
README of the repository.

This file is the map of the AIR.  The numbers below are the values of the constants in
`src/columns.rs` and `src/scalar_mul.rs`, which stay the source of truth: if they disagree,
the code is right and this file is stale.

## What is proven

For a statement `(commit_of_seed, public_key)`, the prover knows a 32-byte `seed` with

```text
commit_of_seed = SHA-512 of the commit block      (segment 0, "commit")
scalar         = first half of the SHA-512 digest of the expand block   (segment 1, "expand")
public_key     = encode(scalar · B)               (scalar multiplication)
```

where `B` is the Ed25519 base point.  Each block holds the seed in its four payload words and
fixed domain and padding words around it; the fixed words are periodic columns, which differ
per segment.  The trace is the two SHA-512 compressions followed by a fixed-base scalar
multiplication that reads the scalar from the second digest.  The seed is private; the commit
state and the public key are public values.

## Dimensions

| Constant | Value | Meaning |
|---|---|---|
| `TRACE_COLS` (`AIR_WIDTH`) | 457 | Committed columns |
| `TRACE_ROWS` | 1024 | Power-of-two height |
| `PERIODIC_COLS` | 1076 | Public columns, never committed |
| `PUBLIC_VALUE_COUNT` | 42 | 32 commit-state limbs, 9 public-key limbs, 1 parity bit |
| `EVAL_SECTIONS` | 24 | Groups of constraints, see [Constraint sections](#constraint-sections) |

## Rows

```text
row   0 ..  80   segment 0 (commit):  rounds 0..79, then the post-round-80 state
row  81 .. 161   segment 1 (expand):  rounds 0..79, then the post-round-80 state
row 162 .. 865   scalar multiplication: 64 steps × 11 rows, the last row of the last step
                 replaced by the final x row (865) …
row 866          … and the final y row
row 867 .. 1023  padding: no selector is set, nothing is constrained
```

`SEGMENT_ROWS` is 81, `FIRST_ROW` is 162, `SCALAR_MUL_ROWS` is 64 · 11 + 1 = 705, and the
used rows end at 866, so the trace pads from 867 to 1024.

## Columns

The first 436 columns are laid out for SHA-512.  The scalar multiplication reuses them with
other roles, and adds 5 columns of its own.

| Columns | Count | Name | Role on a SHA-512 row |
|---|---|---|---|
| 0 – 63 | 64 | `BIT_A_BASE` | `a` as bits |
| 64 – 127 | 64 | `BIT_B_BASE` | `b` as bits, equal to the previous row's `a` |
| 128 – 191 | 64 | `BIT_E_BASE` | `e` as bits |
| 192 – 255 | 64 | `BIT_F_BASE` | `f` as bits, equal to the previous row's `e` |
| 256 – 319 | 64 | `BIT_W_BASE` | message word `W[i]` as bits |
| 320 – 343 | 24 | `LIMB_BASE` | 4 limbs of 16 bits for each of `c`, `d`, `g`, `h`, `Maj`, `Ch` |
| 344 – 403 | 60 | `SCHED_BASE` | 15 pipeline stages × 4 limbs of the message schedule |
| 404 – 415 | 12 | `CARRY_A_BIT_BASE` | 3 carry bits × 4 limbs of the addition that gives the next `a` |
| 416 – 427 | 12 | `CARRY_E_BIT_BASE` | the same for the next `e` |
| 428 – 435 | 8 | `CARRY_SCHED_BIT_BASE` | 2 carry bits × 4 limbs of the schedule reduction |
| 436 – 451 | 16 | `PAYLOAD_BASE` | the private payload: 4 words × 4 limbs; the seed, then the scalar |
| 452 – 456 | 5 | `SCALAR_MUL_EXTRA_BASE` | unused by SHA-512; part of the `y` bus in the scalar multiplication |

A word is a bit column set only where a bitwise function reads it, and is 16-bit limbs
everywhere else.  A row holds the working state `a..h` before its round, and a two-row window
sees three consecutive values of `a` and of `e` as bits, which is enough to compute the next
row's `Maj(a, b, c)` and `Ch(e, f, g)` one row early and carry them as limbs.

Every term and every output of an addition is a 16-bit limb, and the carries are packed from
bit columns wide enough for the largest sum, so each addition holds over the integers and not
only in the field.  `src/lib.rs` has the argument.

### The message schedule

`W[i] = W[i−16] + σ0(W[i−15]) + W[i−7] + σ1(W[i−2])` reads up to 16 rows back.  Instead of
remembering 16 words, each row starts the sum for the word due 16 rows later and moves it one
stage forward per row:

| Stage | Receives |
|---|---|
| 0 | `W[i−16]` |
| 1 | `σ0(W[i−15])` |
| 9 | `W[i−7]` |
| 14 | `σ1(W[i−2])`, then reduced modulo 2⁶⁴ into the next row's `W` |

### The payload register

The register holds the seed in both segments, where the four payload rows read their `W` from
it.  On the final row of segment 1 it is reloaded with the scalar, the first four words of
that digest, computed as the final state plus the initial state modulo 2⁶⁴.  The carries of
that feed-forward addition use the first 16 carry bits of the row, which is free of rounds.
The scalar multiplication then reads the register as 16 limbs.

## Periodic columns

Everything public that varies by row is a periodic column with the period of the whole trace.
The prover and the verifier each compute them; they cost nothing in the proof.

| Columns | Name | Content |
|---|---|---|
| 0 – 3 | `PERIODIC_K_BASE` | limbs of the round constant `K[i]` on round rows |
| 4 – 7 | `PERIODIC_W_BASE` | limbs of the fixed message word on rows with `FIXED_INIT_W` |
| 8 | `BLOCK_START_SELECTOR` | first row of each segment |
| 9 | `ROUND_SELECTOR` | rows 0..79 of each segment |
| 10 | `FIXED_INIT_W_SELECTOR` | rows 0..15 of each segment, except the four payload rows |
| 11 | `SCHEDULE_SELECTOR` | rows 15..78, whose next row takes its `W` from the schedule |
| 12 – 15 | `PAYLOAD_WORD0_SELECTOR` + `i` | the row where `W` carries payload word `i` |
| 16 | `COMMIT_FINAL_SELECTOR` | row 80 of segment 0 |
| 17 | `EXPAND_FINAL_SELECTOR` | row 80 of segment 1 |
| 18 | `SHA_ROW_SELECTOR` | every row of both segments |
| 19 | `PERIODIC_START` | first row of the scalar multiplication |
| 20 – 30 | `PERIODIC_PHASE_BASE` + `p` | 1 on the rows of phase `p` |
| 31 | `PERIODIC_FINAL_X` | the final x row |
| 32 | `PERIODIC_FINAL_Y` | the final y row |
| 33 | `PERIODIC_LIMB_START` | the first phase-T row of a step that starts a scalar limb |
| 34 – 49 | `PERIODIC_LIMB_CHECK_BASE` + `i` | the phase-CHECK_T row of the step that completes scalar limb `i` |
| 50 | `PERIODIC_DIGIT_WEIGHT` | on a phase-T row, the weight of the step's raw nibble in its scalar limb |
| 51 | `PERIODIC_LAST_STEP` | the phase-T row of the last step |
| 52 – 563 | `PERIODIC_TABLE_P_BASE` | table slot P: 8 entries × 64 nibbles |
| 564 – 1075 | `PERIODIC_TABLE_Q_BASE` | table slot Q: 8 entries × 64 nibbles |

Table slot P holds `D = d·X·Y` on phase T, `Y` on phase X_IN and `X` on phase Y_IN of the
table point of the row's step.  Slot Q holds `X` on phase X_IN and `Y` on phase Y_IN.  An
entry is the multiple `1` to `8` of the step's window base; the neutral element, magnitude
`0`, has no columns, because its constants are `0` and `1` and the constraints write them
down themselves.  `X` and `D` hold the balanced digits of the constant, in `[−7, 8]`, so that
the sign of the window digit can negate them; the on-chain data stores them plus 7, as
nibbles.  The step selects its entry with the one-hot registers below.

## Scalar multiplication

The scalar is recoded into 64 signed windows `d` in `[−8, 8]`, one per four bits, least
significant first, so that the table holds the multiples `1` to `8` of each window's base and
the sign of the digit negates the point.  Each step adds
one point `(X, Y)` of a public table to an affine accumulator `(x, y)` with the complete
twisted Edwards law.  With `D = d·X·Y` and `t = x·y`, one step proves four identities modulo
`q = 2²⁵⁵ − 19`:

```text
w          = D·t
x'·(1 + w) = x·Y + y·X
y'·(1 − w) = y·Y + x·X
t'         = x'·y'
```

A step takes 11 rows, one per phase:

| Phase | Index | Row holds as bits | Work |
|---|---|---|---|
| `PHASE_T` | 0 | `t` | closes `t = x·y`, starts `w = D·t` |
| `PHASE_CHECK_T` | 1 | carries | checks `t = x·y` |
| `PHASE_W` | 2 | `w` | closes `w = D·t` |
| `PHASE_CHECK_W` | 3 | carries | checks `w = D·t` |
| `PHASE_X_IN` | 4 | `x` | starts both right-hand sides |
| `PHASE_Y_IN` | 5 | `y` | completes both right-hand sides |
| `PHASE_X_OUT` | 6 | `x'` | closes the identity for `x'` |
| `PHASE_CHECK_X` | 7 | carries | checks the identity for `x'` |
| `PHASE_Y_OUT` | 8 | `y'` | closes the identity for `y'` |
| `PHASE_CHECK_Y` | 9 | carries | checks the identity for `y'` |
| `PHASE_XY` | 10 | `x'` | starts `t' = x'·y'` |

The last step has no `PHASE_XY` row.  Two final rows take its place (rows 865 and 866): they
show that `x` and `y` are reduced modulo `q` and bind them to the public key.

### Signed windows

The clamped scalar's window `u_i` in `[0, 15]` is recoded as `u_i = d_i + 16·c_out_i − c_in_i`,
with the carry in of a window the carry out of the one below it.  Then `Σ u_i·16^i =
Σ d_i·16^i`, whatever the carries are, since the sum telescopes: the carry in of the lowest
window is 0 and the carry out of the highest is 0.  The carries are bits, and the carry out
is fixed by the digit and the carry in: it is set exactly when `d` is negative, or zero below
a carry.  That keeps every `u_i` in `[0, 15]`, as a nibble, which matters: the limb check
below weighs the windows of a limb otherwise than the scalar does, so a window that left its
range could move value from one byte of a limb to the other.  The unit test
`the_windows_leave_no_slack_in_the_scalar` checks that the windows leave one scalar for a
digest, and that they would leave many without the rule.

The negation of the point is the negation of `X` and `D`; `Y` stays.  A constant that the sign
negates is selected with the positive one-hot bits minus the negative ones, and `Y` with their
sum, so that the sign needs no column that multiplies the constants, which would raise the
degree of the constraints above 4.  The balanced digits of `X` and `D` keep the coefficient
of a negated product in `[−8, 8]` per digit.

Clamping changes the first and the last window only: the first keeps bit 3 of its raw nibble,
and the last keeps bits 0 and 1, sets bit 2 and clears bit 3.  Their raw nibble is therefore
not a function of the digit; four junk bits on the `PHASE_T` row hold it, and the constraints
tie the part clamping keeps to the digit.

### Row layout

A value row holds its 255-bit value in columns 0 – 254, least significant first.  A check row
holds, from column 0, the carry out of each accumulator group and the quotient, each as a
field of bits that stores the value plus an offset.

| Columns | Name | Content |
|---|---|---|
| 0 – 254 | `VALUE_BITS` | the value of a value row |
| 255 – 263 | `CANONICAL_CARRY_BASE` | the 9 carry bits of `value + 19` on a final row |
| 0 – `shape.bits()` − 1 | `CarryShape` | on a check row: 18 carries, then the quotient |
| 255 – 258 | `JUNK_BASE` | on the `PHASE_T` row of the first and the last step, the raw nibble before clamping |
| 285 – 293 | `HOT_BASE` | one-hot bits that select the magnitude of a positive digit, on phases T to X_IN |
| 294 – 302 | `HOT_NEG_BASE` | the same for a negative digit |
| 304 – 305 | `CARRY_IN_COL`, `CARRY_OUT_COL` | the carries of the recoding, kept for the whole step |
| 320 – 383 | `NIBBLE_BASE` | the nibble register: 64 four-bit digits of `w`, then of `y'` |
| 384 – 402 | `ACC_BASE[0]` | accumulator 0: 19 groups, for `t = x·y` and the identity for `x'` |
| 403 – 421 | `ACC_BASE[1]` | accumulator 1: 19 groups, for `w = D·t` and the identity for `y'` |
| 422 – 430 | `BUS_X_BASE` | the `x` bus: 9 limbs of 29 bits |
| 431 | `DIGITS_COL` | the digit register, which assembles the window digits |
| 432 – 435, 452 – 456 | `BUS_Y_COLS` | the `y` bus: 9 limbs of 29 bits |
| 436 – 451 | `PAYLOAD_BASE` | the scalar, as 16 limbs |

### An identity as a carry chain

An identity is checked as the integer equation `terms = quotient · q`.  Its terms are
collected in an accumulator of `ACC_GROUPS` (19) registers, one per `GROUP_BITS` (14) bits:
the bit at position `j` goes to group `j / 14` with weight `2^(j mod 14)`, and a position past
bit 254 folds back to the bottom with weight 19, since `2²⁵⁵ ≡ 19`.  A product of two values
takes one as bits and the other as 64 four-bit digits, which keeps every coefficient small
enough for a group to fit a field element.  The digits of a table constant that the sign
negates are balanced, in `[−7, 8]`, so the coefficients of its product range over `[−8·19·64,
8·19·64]`.

The check row holds the quotient and the carry out of every group but the last, and requires
each group, plus the carry in, to equal its carry out times 2¹⁴.  Subtracting `quotient · q`
adds `19 · quotient` to group 0 and takes `quotient · 2^(255 mod 14)` away at group
`255 / 14 = 18`.  The last group must carry out to nothing.

| Shape | Used for | Field width | Offset |
|---|---|---|---|
| `PRODUCT_SHAPE` | `t = x·y`, `w = ±D·t` | 15 bits | 10 241 |
| `X_SHAPE` | `x' + x'·w − x·Y ∓ y·X` | 16 bits | 28 480 |
| `Y_SHAPE` | `y' − y'·w − y·Y ∓ x·X` | 16 bits | 46 720 |

The offsets and widths make both sides of every carry equation differ by less than the field
modulus, so an equation that holds in the field holds over the integers.  A unit test checks
that against the coefficient bounds of each identity.

### Registers

Values that outlive their row travel in registers, which are ordinary columns copied from
row to row:

* the **nibble register** takes the digits of `w` (on `PHASE_W`) and of `y'` (on
  `PHASE_Y_OUT`) from their bit rows, and keeps them until the last row that multiplies by
  them;
* the **accumulators**, each shared by two identities that are never open together;
* the **buses**, which tie the rows that hold `x` and `y` as bits to one another: the `x` bus
  loads on `PHASE_X_OUT`, the `y` bus on `PHASE_Y_OUT`, both keep their value otherwise, and
  the later rows that hold the coordinate as bits (`PHASE_X_IN` and `PHASE_XY` for `x`,
  `PHASE_Y_IN` for `y`) must agree with them;
* the **one-hot registers** select the magnitude and the sign of a step's digit at `PHASE_T`:
  exactly one of the 18 bits is set, and it is kept through `PHASE_X_IN`;
* the **carries** of the recoding, kept for the whole step, with the carry out of a step the
  carry in of the next;
* the **digit register** assembles the raw nibbles of the steps of a limb, each by its weight,
  `digit' = digit + weight · nibble`, restarting on a step that starts a limb, and on the
  `PHASE_CHECK_T` row of the step that completes limb `i` it must equal payload limb `i`.

The scalar sits in the payload register as sixteen 16-bit limbs of the digest as big-endian
words, while the scalar reads the same bytes little-endian.  `step_limb` and
`digit_weight` in `src/scalar_mul.rs` give the limb a step contributes to and the weight of its
nibble in it; four consecutive steps consume one limb.

### First row, final rows and the public key

* On the first row the accumulator is the neutral element `(0, 1)`: accumulator 0 and the
  `x` bus are zero and the `y` bus is 1.
* A final row holds `coordinate + 19` as 255 bits, which only a coordinate below `q` allows.
  That pins the encoding the public key is compared with.
* The public key is `y` with the parity of `x` on top.  The final y row is equated to the 9
  limbs of `y` in the public values.  The final x row holds `x + 19`, whose lowest bit is the
  opposite of the parity of `x`, and is equated to the last public value.

## Public values

| Index | Count | Content |
|---|---|---|
| 0 – 31 | 32 | the 8 words of the pre-feed-forward state of segment 0, each as 4 limbs |
| 32 – 40 | 9 | the limbs of the `y` coordinate of the public key, 29 bits each |
| 41 | 1 | the parity of the `x` coordinate |

A 64-bit word does not fit in a field element, so binding the limbs pins every bit of the
digest.  The AIR does **not** constrain the feed-forward addition of the commit segment: the
verifier reconstructs the pre-feed-forward state from `commit_of_seed` by subtracting the
standard initial state word by word modulo 2⁶⁴ (`public_values_from_statement`).

## Constraint sections

`eval` adds the constraints in `EVAL_SECTIONS` (24) sections, in order.  A section reads only
the cells and selectors it needs, so a verifier can run the sections in separate steps, and
running them one after another adds exactly the constraints of `eval`, in the same order.

| Section | Function | Constraints |
|---|---|---|
| 0 | `eval_bits` | every bit column is a bit; the carry-bit columns are bits on SHA-512 rows only |
| 1 | `eval_block_start` | a segment starts from the SHA-512 initial state, with `Maj` and `Ch` of it |
| 2 | `eval_commit_final` | the final state of segment 0 equals the public values |
| 3 | `eval_block_words` | the first 16 message words are the fixed words, or the payload limbs on payload rows |
| 4 | `eval_round` | the next row's `a`, `e`, the shifted words, `Maj`, `Ch` and the schedule pipeline |
| 5 | `eval_round_shifts` | `b' = a` and `f' = e`, bit by bit |
| 6 | `eval_schedule` | past the block words, the next `W` is the last pipeline stage modulo 2⁶⁴ |
| 7 | `eval_schedule_carries` | the schedule carries are zero on other SHA-512 rows |
| 8 | `eval_payload` | the payload keeps its value, and is reloaded with the scalar after segment 1 |
| 9 – 19 | `eval_accumulators` | the next-accumulator constraints, in 11 pieces (below) |
| 20 | `eval_carry_chains` | each identity is a multiple of `q` on its check row |
| 21 | `eval_registers` | the nibble register and the two buses |
| 22 | `eval_table_selection` | the one-hot registers, the carries and the digit register |
| 23 | `eval_first_and_final_rows` | the first row, the canonical form of the final rows, the public key |

The 13 next-accumulator constraints give an accumulator its value on the row after a phase.
Those with a product are the costly ones.  The ones that share a product are joined into a
piece that computes it once: the 2 by the first table slot as the sign negates it, the 1 by
the same slot as it leaves it, the 1 by the second slot negated, the 1 by the second slot
unnegated, and the 3 by the nibbles.  Each of these 5 pieces is cut into two by groups, and
the 5 without a product make one piece: `1 + 5 · 2 = 11`.  `NEXT_ACCUMULATORS` and `PIECE_PLAN` in
`src/scalar_mul_constraints.rs` have the order and the cut.

| Phase | Accumulator | Next value |
|---|---|---|
| `PHASE_T` | 0 | `acc0 − t` |
| `PHASE_T` | 1 | `±t · D` (by slot P, signed) |
| `PHASE_CHECK_T` | 1 | `acc1` |
| `PHASE_W` | 1 | `acc1 − w` |
| `PHASE_X_IN` | 0, 1 | `−x·Y`, `∓x·X` (slots P and Q) |
| `PHASE_Y_IN` | 0, 1 | `acc0 ∓ y·X`, `acc1 − y·Y` |
| `PHASE_X_OUT` | 0 | `acc0 + x' + x'·w` (by the nibbles of `w`) |
| `PHASE_X_OUT` | 1 | `acc1` |
| `PHASE_CHECK_X` | 1 | `acc1` |
| `PHASE_Y_OUT` | 1 | `acc1 + y' − y'·w` |
| `PHASE_XY` | 0 | `x'·y'` (by the nibbles of `y'`) |

## Proof settings

`src/settings.rs` holds the settings every proof is made and verified under: blowup,
queries, folding arity, grinding bits, the Merkle and hiding parameters, and the `wincode`
configuration of the encoding (lengths as `u16`).  A proof does not carry them, and a proof made under other settings does not verify.  The prover and the
on-chain verifier both read them from there, so they cannot drift apart.

## Files

| File | Content |
|---|---|
| `src/lib.rs` | protocol constants, public values, `eval` and `eval_section` |
| `src/columns.rs` | SHA-512 columns and periodic columns |
| `src/constraints.rs` | the limb expressions the constraints are built from |
| `src/scalar_mul.rs` | scalar-multiplication rows, columns, carry shapes and arithmetic |
| `src/scalar_mul_constraints.rs` | scalar-multiplication constraints |
| `src/settings.rs` | proof settings |
| `src/sha512/` | SHA-512 constants and bitwise operations |
