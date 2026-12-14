//! The settings every proof is made and verified under.
//!
//! A proof does not carry them: they are fixed by the protocol, and a proof made under
//! other settings does not verify.  The prover's defaults and the on-chain verifier both read
//! them from here, so that they cannot drift apart.
//!
//! The defaults reach 100 bits of conjectured security under Plonky3's estimator with 9
//! queries, at the smallest blowup that allows so few: `2^10`, which needs about 6 GB at
//! peak.  A `2^12` blowup saves one more query for four times the memory.  No grinding site
//! asks for more than [`MAX_GRINDING_BITS`] bits of work.  They are not an audited policy.

/// Log2 of FRI blowup factor.
pub const LOG_BLOWUP: usize = 10;
/// Log2 of FRI final polynomial length.
pub const LOG_FINAL_POLY_LEN: usize = 6;
/// Log2 of the largest FRI folding arity.
pub const MAX_LOG_ARITY: usize = 4;
/// Number of FRI queries.
pub const NUM_QUERIES: usize = 9;

/// Most proof-of-work bits spent at any one grinding site.  Grinding is a search the prover
/// repeats for every proof, so the defaults keep it cheap and reach their security level
/// with queries instead.
pub const MAX_GRINDING_BITS: usize = 12;
/// Commit-phase proof-of-work bits.
pub const COMMIT_POW_BITS: usize = MAX_GRINDING_BITS;
/// Query-phase proof-of-work bits.
pub const QUERY_POW_BITS: usize = MAX_GRINDING_BITS;
/// Proof-of-work bits ground before the challenge that batches every opened column into one
/// FRI instance.  That challenge's error grows with the number of opened columns, which is
/// large for this AIR.
pub const BATCH_POW_BITS: usize = MAX_GRINDING_BITS;

/// Height of the Merkle cap sent in place of each root: `2^h` digests per commitment, `h`
/// fewer per authentication path.
pub const MERKLE_CAP_HEIGHT: usize = 0;
/// Seed for the Fiat-Shamir transcript challenger.
pub const RNG_SEED: u64 = 1;

/// Byte length of a Merkle digest.
pub const DIGEST_BYTES: usize = 32;
/// Field elements of random salt per Merkle leaf: 5 * 31 bits keeps leaves hiding at 128
/// bits.
pub const MERKLE_SALT_ELEMS: usize = 5;
/// Random codewords appended to every committed private matrix.  Hiding FRI needs at least
/// one per extension-field coordinate to mask the batched opening.
pub const NUM_RANDOM_CODEWORDS: usize = 4;

/// The integer that prefixes every vector of an encoded proof with its length.  No vector of
/// a proof reaches `2^16` items, and the prefix is a few percent of the proof, so it is two
/// bytes rather than the eight of `wincode`'s default.
pub type ProofLen = u16;
/// The `wincode` configuration a proof is encoded under: the defaults, with lengths as a
/// little-endian [`ProofLen`].  A proof with a longer vector does not encode.
pub type ProofEncoding = wincode::config::Configuration<
    true,
    { wincode::config::DEFAULT_PREALLOCATION_SIZE_LIMIT },
    wincode::len::FixIntLen<ProofLen>,
>;
/// The configuration to pass to `wincode`.
pub const PROOF_ENCODING: ProofEncoding = ProofEncoding::new();
