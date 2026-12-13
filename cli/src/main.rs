//! `solana-ed25519-pokos`: proves knowledge of the seed behind an Ed25519 public key and
//! submits the proof to the POKOS program, which verifies it over several transactions.
//!
//! * `prove` writes the proof of a seed to a file (needs a few GB of memory).
//! * `submit` uploads a proof, runs the verification steps, and leaves a context state
//!   account that records the verified statement.  It proves first when given a seed.
//! * `status` reads a context state account; `close-context` and `close-buffer` return the
//!   lamports of the accounts.

mod chain;
mod seed;

use {
    chain::{Client, NetArgs, step_of},
    clap::{Args, Parser, Subcommand},
    ed25519_pokos::{
        SeedChainProofEnvelope, deserialize_proof, gen_pokos, serialize_proof, verify_pokos,
    },
    seed::KeyArgs,
    solana_ed25519_pokos_interface::{
        ID as PROGRAM_ID,
        instruction::{
            UploadPlan, close_context_state, close_proof_buffer, initialize_proof_buffer,
            upload_and_verify,
        },
        proof_data::Ed25519PokosStatement,
        state::{ProofContextState, proof_buffer_len},
    },
    solana_ed25519_pokos_verifier::{
        proof::{claims_len, to_upload_layout},
        staged::CLAIMS_STEPS,
    },
    solana_keypair::{Keypair, read_keypair_file},
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    solana_system_interface::instruction::create_account,
    std::{fs, path::PathBuf, process::ExitCode, time::Instant},
};

#[derive(Parser)]
#[command(
    version,
    about = "Prove knowledge of an Ed25519 seed and submit the proof on chain"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Who pays, and who owns what the command creates.
#[derive(Args)]
#[command(next_help_heading = "Payer")]
struct PayerArgs {
    /// Keypair file that pays the fees and the deposits, and is the authority of the proof
    /// buffer and of the context state. Default: the default keypair of the Solana CLI.
    #[arg(long)]
    payer: Option<PathBuf>,
}

impl PayerArgs {
    fn load(&self) -> Result<Keypair, String> {
        let path = match &self.payer {
            Some(p) => p.clone(),
            None => PathBuf::from(std::env::var_os("HOME").ok_or("no --payer and no HOME")?)
                .join(".config/solana/id.json"),
        };
        read_keypair_file(&path).map_err(|e| format!("{}: {e}", path.display()))
    }
}

#[derive(Subcommand)]
enum Command {
    /// Prove knowledge of a seed and write the proof to a file.
    Prove {
        #[command(flatten)]
        key: KeyArgs,
        /// Where to write the proof.
        #[arg(long, short)]
        out: PathBuf,
    },
    /// Upload a proof, verify it on chain, and record its statement in a context state
    /// account.
    ///
    /// The proof is made from a seed (`--keypair` or `--seed-file`) or read from a file
    /// that `prove` wrote (`--proof`).
    Submit {
        #[command(flatten)]
        key: KeyArgs,
        /// A proof that `prove` wrote. Needs no seed.
        #[arg(long, conflicts_with_all = ["keypair", "seed_file", "public_key"])]
        proof: Option<PathBuf>,
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        payer: PayerArgs,
        /// Keep the proof buffer after the verification instead of closing it.
        #[arg(long)]
        keep_buffer: bool,
    },
    /// Show a context state account, and with `--public-key` or `--context` fail unless it
    /// certifies them.
    Status {
        /// The context state account that `submit` printed.
        context_state: Pubkey,
        #[command(flatten)]
        net: NetArgs,
        /// The public key (base58) the account must certify.
        #[arg(long)]
        public_key: Option<Pubkey>,
        /// The context (64 hex characters) the account must certify.
        #[arg(long, value_parser = seed::parse_context)]
        context: Option<[u8; 32]>,
    },
    /// Close a context state account and return its lamports to the payer.
    CloseContext {
        context_state: Pubkey,
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        payer: PayerArgs,
    },
    /// Close a proof buffer that a failed `submit` left behind and return its lamports.
    CloseBuffer {
        buffer: Pubkey,
        #[command(flatten)]
        net: NetArgs,
        #[command(flatten)]
        payer: PayerArgs,
    },
}

fn statement_of(proof: &SeedChainProofEnvelope) -> Ed25519PokosStatement {
    Ed25519PokosStatement {
        commit_of_seed: proof.statement.commit_of_seed,
        public_key: proof.statement.public_key,
        context: proof.statement.context,
    }
}

/// Proves the seed of `key`, and checks the proof off chain.
fn prove(key: &KeyArgs) -> Result<SeedChainProofEnvelope, String> {
    let (seed, public_key) = key.load()?;
    println!("public key: {}", Pubkey::new_from_array(public_key));
    println!("proving (this needs a few GB of memory)...");
    let start = Instant::now();
    let proof = gen_pokos(&seed, key.context).map_err(|e| format!("proving: {e:?}"))?;
    verify_pokos(&proof, &public_key, &key.context)
        .map_err(|e| format!("the proof does not verify off chain: {e:?}"))?;
    println!(
        "proved in {:.0?}: {} bytes",
        start.elapsed(),
        proof.proof.len()
    );
    Ok(proof)
}

fn submit(
    key: &KeyArgs,
    proof_file: Option<&PathBuf>,
    net: &NetArgs,
    payer: &PayerArgs,
    keep_buffer: bool,
) -> Result<(), String> {
    let payer = payer.load()?;
    let client = Client::new(net);
    let envelope = match proof_file {
        Some(path) => {
            let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            deserialize_proof(&bytes).map_err(|e| format!("{}: {e:?}", path.display()))?
        }
        None => prove(key)?,
    };
    let statement = statement_of(&envelope);
    let upload = to_upload_layout(&envelope.proof).ok_or("the proof is not a proof's encoding")?;
    let plan = UploadPlan {
        claims_steps: CLAIMS_STEPS,
        claims_len: claims_len(&upload).ok_or("the proof has no head and tail")?,
    };

    let (buffer, state) = (Keypair::new(), Keypair::new());
    let authority = payer.pubkey();
    let deposits = client.buffer_rent(upload.len())? + client.rent(ProofContextState::LEN)?;
    let balance = client.balance(&authority)?;
    println!("payer:         {authority}");
    println!(
        "public key:    {}",
        Pubkey::new_from_array(statement.public_key)
    );
    println!("proof buffer:  {}", buffer.pubkey());
    println!("context state: {}", state.pubkey());
    println!("deposits:      {deposits} lamports (the buffer's is refunded when it is closed)");
    if balance < deposits {
        return Err(format!(
            "the payer holds {balance} lamports, the deposits alone are {deposits}"
        ));
    }

    // One transaction creates both accounts and records the statement.
    let create = [
        create_account(
            &authority,
            &buffer.pubkey(),
            client.buffer_rent(upload.len())?,
            proof_buffer_len(upload.len()) as u64,
            &PROGRAM_ID,
        ),
        create_account(
            &authority,
            &state.pubkey(),
            client.rent(ProofContextState::LEN)?,
            ProofContextState::LEN as u64,
            &PROGRAM_ID,
        ),
        initialize_proof_buffer(&buffer.pubkey(), &authority, statement, upload.len() as u32),
    ];
    let sig = client.send(&create, &[&payer, &buffer, &state])?;
    println!("created and initialized: {sig}");

    let transactions = upload_and_verify(
        &buffer.pubkey(),
        &authority,
        &state.pubkey(),
        &authority,
        &upload,
        plan,
    );
    let total = transactions.len();
    let start = Instant::now();
    for (i, ixs) in transactions.iter().enumerate() {
        let what = match step_of(ixs) {
            Some(step) => format!("verify step {step}"),
            None => "upload".to_string(),
        };
        let sig = client.send(ixs, &[&payer]).map_err(|e| {
            format!(
                "transaction {}/{total} ({what}): {e}\nthe proof buffer {} is left open: \
                 `close-buffer {}` returns its deposit",
                i + 1,
                buffer.pubkey(),
                buffer.pubkey()
            )
        })?;
        println!("[{:>2}/{total}] {what}: {sig}", i + 1);
    }
    println!("verified in {:.0?}", start.elapsed());

    if !keep_buffer {
        let ix = close_proof_buffer(&buffer.pubkey(), &authority, &authority);
        let sig = client.send(&[ix], &[&payer])?;
        println!("proof buffer closed: {sig}");
    }
    println!("context state {} certifies the statement:", state.pubkey());
    show(&statement);
    Ok(())
}

fn show(s: &Ed25519PokosStatement) {
    println!("  public key:     {}", Pubkey::new_from_array(s.public_key));
    println!("  commit of seed: {}", hex::encode(s.commit_of_seed));
    println!("  context:        {}", hex::encode(s.context));
}

fn status(
    address: &Pubkey,
    net: &NetArgs,
    public_key: Option<Pubkey>,
    context: Option<[u8; 32]>,
) -> Result<(), String> {
    let client = Client::new(net);
    let data = client.account_data(address)?.ok_or("no such account")?;
    let state = ProofContextState::try_from_bytes(&data)
        .ok_or("the account is not a verified context state")?;
    println!(
        "context state {address} (authority {})",
        state.context_state_authority
    );
    show(&state.statement);
    if let Some(pk) = public_key {
        if pk.to_bytes() != state.statement.public_key {
            return Err(format!(
                "the account certifies another public key, not {pk}"
            ));
        }
        println!("matches the public key");
    }
    if let Some(c) = context {
        if c != state.statement.context {
            return Err("the account certifies another context".into());
        }
        println!("matches the context");
    }
    Ok(())
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Prove { key, out } => {
            let proof = prove(&key)?;
            fs::write(&out, serialize_proof(&proof))
                .map_err(|e| format!("{}: {e}", out.display()))?;
            println!("wrote {}", out.display());
            Ok(())
        }
        Command::Submit {
            key,
            proof,
            net,
            payer,
            keep_buffer,
        } => submit(&key, proof.as_ref(), &net, &payer, keep_buffer),
        Command::Status {
            context_state,
            net,
            public_key,
            context,
        } => status(&context_state, &net, public_key, context),
        Command::CloseContext {
            context_state,
            net,
            payer,
        } => {
            let payer = payer.load()?;
            let ix = close_context_state(&context_state, &payer.pubkey(), &payer.pubkey());
            let sig = Client::new(&net).send(&[ix], &[&payer])?;
            println!("closed: {sig}");
            Ok(())
        }
        Command::CloseBuffer { buffer, net, payer } => {
            let payer = payer.load()?;
            let ix = close_proof_buffer(&buffer, &payer.pubkey(), &payer.pubkey());
            let sig = Client::new(&net).send(&[ix], &[&payer])?;
            println!("closed: {sig}");
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
