//! Writes the proof the verifier tests use to the file named by the first argument: the seed
//! `[7; 32]` and the context `[3; 32]`, under the default settings, which need about 6 GB.

use std::error::Error;

use solana_ed25519_pokos_prover::{
    Context, Seed, gen_pokos, public_key, serialize_proof, verify_pokos,
};

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args()
        .nth(1)
        .expect("usage: gen_test_proof <path>");
    let seed: Seed = [7_u8; 32];
    let context: Context = [3_u8; 32];

    let proof = gen_pokos(&seed, context)?;
    verify_pokos(&proof, &public_key(&seed), &context)?;
    let encoded = serialize_proof(&proof);
    std::fs::write(&path, &encoded)?;
    println!("wrote {} bytes to {path}", encoded.len());
    Ok(())
}
