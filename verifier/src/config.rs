//! The Plonky3 configuration the prover proves under, as types, and its fixed settings.
//!
//! The verifier never commits to anything, so the random number generators the types ask
//! for are never drawn from.

use p3_challenger::SerializingChallenger32;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::SeedableRng;
use rand::rngs::StdRng;

pub type Val = KoalaBear;
pub type Challenge = BinomialExtensionField<Val, 4>;

/// Byte length of a Merkle digest.
pub const DIGEST_BYTES: usize = 32;
/// Field elements of random salt per Merkle leaf.
pub const MERKLE_SALT_ELEMS: usize = 5;
/// Random codewords appended to every committed private matrix.
pub const NUM_RANDOM_CODEWORDS: usize = 4;

type ByteHash = crate::hash::Keccak256;
type FieldHash = SerializingHasher<ByteHash>;
type MyCompress = CompressionFunctionFromHasher<ByteHash, 2, DIGEST_BYTES>;
type InnerValMmcs = MerkleTreeHidingMmcs<
    Val,
    u8,
    FieldHash,
    MyCompress,
    StdRng,
    2,
    DIGEST_BYTES,
    MERKLE_SALT_ELEMS,
>;
/// The Merkle scheme of the base field, whose batch verifications the verifier can run one
/// at a time.
pub type ValMmcs = crate::gate::Gated<InnerValMmcs>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Challenger = SerializingChallenger32<Val, crate::challenger::ByteChallenger>;
type Dft = Radix2DitParallel<Val>;
pub type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;

/// The STARK configuration of the seed chain.
pub type SeedChainStarkConfig = StarkConfig<Pcs, Challenge, Challenger>;

/// The FRI and transcript settings every proof is made under.
///
/// They match `ProofSettings::default()` of the prover.
pub mod settings {
    pub const LOG_BLOWUP: usize = 10;
    pub const LOG_FINAL_POLY_LEN: usize = 6;
    pub const MAX_LOG_ARITY: usize = 4;
    pub const NUM_QUERIES: usize = 9;
    pub const COMMIT_POW_BITS: usize = 12;
    pub const QUERY_POW_BITS: usize = 12;
    pub const BATCH_POW_BITS: usize = 12;
    pub const MERKLE_CAP_HEIGHT: usize = 0;
    pub const RNG_SEED: u64 = 1;
}

/// The configuration of the verifier, whose transcript starts from `context`.
pub fn setup_config(context: &[u8; 32]) -> SeedChainStarkConfig {
    setup_gated_config(context, crate::gate::Gate::all())
}

/// The challenger that starts the transcript of a proof for `context`, and a handle on its
/// state.
pub fn initial_challenger(context: &[u8; 32]) -> (Challenger, crate::challenger::ByteChallenger) {
    let mut seed = settings::RNG_SEED.to_le_bytes().to_vec();
    seed.extend_from_slice(context);
    let inner = crate::challenger::ByteChallenger::new(seed);
    let handle = inner.shared();
    (Challenger::new(inner), handle)
}

/// The Merkle scheme of the base field, whose verifications `gate` selects.
pub fn val_mmcs(gate: alloc::sync::Arc<crate::gate::Gate>) -> ValMmcs {
    let byte_hash = crate::hash::Keccak256;
    crate::gate::Gated::new(
        InnerValMmcs::new(
            FieldHash::new(byte_hash),
            MyCompress::new(byte_hash),
            settings::MERKLE_CAP_HEIGHT,
            StdRng::seed_from_u64(0),
        ),
        gate,
    )
}

/// The FRI parameters of the proof, over the Merkle scheme `val_mmcs`.
pub fn fri_parameters(val_mmcs: &ValMmcs) -> FriParameters<ChallengeMmcs> {
    FriParameters {
        log_blowup: settings::LOG_BLOWUP,
        log_final_poly_len: settings::LOG_FINAL_POLY_LEN,
        max_log_arity: settings::MAX_LOG_ARITY,
        num_queries: settings::NUM_QUERIES,
        batch_proof_of_work_bits: settings::BATCH_POW_BITS,
        commit_proof_of_work_bits: settings::COMMIT_POW_BITS,
        query_proof_of_work_bits: settings::QUERY_POW_BITS,
        mmcs: ChallengeMmcs::new(val_mmcs.clone()),
    }
}

/// The configuration of the verifier, whose Merkle verifications `gate` selects.
pub fn setup_gated_config(
    context: &[u8; 32],
    gate: alloc::sync::Arc<crate::gate::Gate>,
) -> SeedChainStarkConfig {
    let val_mmcs = val_mmcs(gate);
    let fri_params = fri_parameters(&val_mmcs);
    let pcs = Pcs::new(
        Dft::default(),
        val_mmcs,
        fri_params,
        NUM_RANDOM_CODEWORDS,
        StdRng::seed_from_u64(1),
    );
    SeedChainStarkConfig::new(pcs, initial_challenger(context).0)
}
