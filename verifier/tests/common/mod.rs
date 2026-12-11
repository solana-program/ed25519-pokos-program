//! A real proof, for tests.

pub struct Fixture {
    pub commit_of_seed: [u8; 64],
    pub public_key: [u8; 32],
    pub context: [u8; 32],
    pub proof: Vec<u8>,
}

/// The proof of the seed `[7; 32]` for the context `[3; 32]`, in the envelope the prover
/// writes: magic, statement, big-endian length, proof.  The proof is in the upload layout.
pub fn fixture() -> Fixture {
    let bytes = include_bytes!("../data/proof_seed7_ctx3.bin");
    assert_eq!(&bytes[..8], b"EPKOS001");
    let len = u64::from_be_bytes(bytes[136..144].try_into().unwrap()) as usize;
    Fixture {
        commit_of_seed: bytes[8..72].try_into().unwrap(),
        public_key: bytes[72..104].try_into().unwrap(),
        context: bytes[104..136].try_into().unwrap(),
        proof: solana_ed25519_pokos_verifier::proof::to_upload_layout(&bytes[144..144 + len])
            .expect("the prover's encoding"),
    }
}
