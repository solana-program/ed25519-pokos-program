//! Where the seed comes from.
//!
//! The seed is a secret, so it is never a command-line argument, which would leak into the
//! shell history and the process list: it is read from a file.

use {
    clap::{ArgGroup, Args},
    ed25519_pokos::{Context, Seed, public_key},
    solana_keypair::read_keypair_file,
    solana_pubkey::Pubkey,
    std::{fs, path::PathBuf},
    zeroize::Zeroizing,
};

/// The Ed25519 key to prove knowledge of: its seed, and optionally its public key.
#[derive(Args)]
#[command(next_help_heading = "Key")]
#[command(group = ArgGroup::new("seed_source").args(["keypair", "seed_file"]))]
pub struct KeyArgs {
    /// A `solana-keygen` keypair file: its first 32 bytes are the seed.
    #[arg(long)]
    keypair: Option<PathBuf>,
    /// A file that holds the 32-byte seed as 64 hex characters.
    #[arg(long)]
    seed_file: Option<PathBuf>,
    /// The public key (base58) the seed must derive; the command fails on a mismatch.
    /// Default: the one the seed derives.
    #[arg(long)]
    public_key: Option<Pubkey>,
    /// What the proof is bound to: 32 bytes as 64 hex characters, for example a hash of the
    /// post-quantum key that takes over the account. Default: 32 zero bytes.
    #[arg(long, value_parser = parse_context, default_value = "0000000000000000000000000000000000000000000000000000000000000000")]
    pub context: Context,
}

pub fn parse_context(s: &str) -> Result<Context, String> {
    hex::decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| "the context is 32 bytes as 64 hex characters".to_string())
}

impl KeyArgs {
    /// The seed, and the public key it derives, which is checked against `--public-key`.
    pub fn load(&self) -> Result<(Zeroizing<Seed>, [u8; 32]), String> {
        let seed = match (&self.keypair, &self.seed_file) {
            (Some(path), _) => {
                let keypair =
                    read_keypair_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
                Zeroizing::new(*keypair.secret_bytes())
            }
            (None, Some(path)) => {
                let text = Zeroizing::new(
                    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?,
                );
                let bytes = Zeroizing::new(
                    hex::decode(text.trim())
                        .map_err(|e| format!("{}: not hex: {e}", path.display()))?,
                );
                Zeroizing::new(
                    Seed::try_from(bytes.as_slice())
                        .map_err(|_| format!("{}: the seed is 32 bytes", path.display()))?,
                )
            }
            (None, None) => return Err("give --keypair or --seed-file".into()),
        };
        let derived = public_key(&seed);
        if let Some(expected) = self.public_key
            && expected.to_bytes() != derived
        {
            return Err(format!(
                "the seed derives {}, not {expected}",
                Pubkey::new_from_array(derived)
            ));
        }
        Ok((seed, derived))
    }
}
