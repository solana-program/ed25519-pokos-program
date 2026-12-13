//! Talking to the cluster: the connection, and sending instructions as v1 transactions.
//!
//! The verification transactions carry up to 4096 bytes (SIMD-0296), which only v1
//! transactions allow.  A v1 transaction states its compute unit limit and heap size in the
//! message, so the Compute Budget instructions that the interface builds are folded into
//! that configuration.

use {
    clap::Args,
    solana_commitment_config::CommitmentConfig,
    solana_ed25519_pokos_interface::{
        ID as PROGRAM_ID, error::ProofError, instruction::ProofInstruction, state::proof_buffer_len,
    },
    solana_instruction::Instruction,
    solana_instruction_error::InstructionError,
    solana_keypair::Keypair,
    solana_message::{
        VersionedMessage,
        v1::{Message as V1Message, TransactionConfig},
    },
    solana_pubkey::Pubkey,
    solana_rpc_client::rpc_client::RpcClient,
    solana_rpc_client_api::client_error::Error as ClientError,
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    solana_transaction_error::TransactionError,
};

/// The Compute Budget program, whose instructions a v1 message replaces.
const COMPUTE_BUDGET_ID: Pubkey =
    Pubkey::from_str_const("ComputeBudget111111111111111111111111111111");

/// Compute units of a transaction that asks for none: the one that initializes the buffer,
/// which zeroes its scratch area, and those that only write a chunk of the proof.
const DEFAULT_COMPUTE_UNITS: u32 = 400_000;

/// The bytes of account data a transaction may load: the buffer, the context state and the
/// program, with room to spare.
const LOADED_ACCOUNTS_DATA_LIMIT: u32 = 4 * 1024 * 1024;

/// Which cluster and program to talk to.
#[derive(Args)]
#[command(next_help_heading = "Network")]
pub struct NetArgs {
    /// RPC URL, or a moniker: mainnet-beta (m), devnet (d), testnet (t), localhost (l).
    #[arg(long, short = 'u', default_value = "localhost")]
    url: String,
}

fn rpc_url(moniker: &str) -> &str {
    match moniker {
        "m" | "mainnet-beta" => "https://api.mainnet-beta.solana.com",
        "d" | "devnet" => "https://api.devnet.solana.com",
        "t" | "testnet" => "https://api.testnet.solana.com",
        "l" | "localhost" => "http://127.0.0.1:8899",
        url => url,
    }
}

/// An RPC connection, to the program at the address of the interface crate.
pub struct Client {
    rpc: RpcClient,
}

/// The v1 configuration that `ixs` ask of the Compute Budget program, and the instructions
/// without those.
fn fold_compute_budget(ixs: &[Instruction]) -> (TransactionConfig, Vec<Instruction>) {
    let mut config = TransactionConfig::empty()
        .with_compute_unit_limit(DEFAULT_COMPUTE_UNITS)
        .with_loaded_accounts_data_size_limit(LOADED_ACCOUNTS_DATA_LIMIT);
    let mut rest = Vec::new();
    for ix in ixs {
        if ix.program_id != COMPUTE_BUDGET_ID {
            rest.push(ix.clone());
            continue;
        }
        let value = ix
            .data
            .get(1..5)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_le_bytes);
        match (ix.data.first(), value) {
            (Some(1), Some(heap)) => config = config.with_heap_size(heap),
            (Some(2), Some(units)) => config = config.with_compute_unit_limit(units),
            _ => unreachable!("the interface builds only these two Compute Budget instructions"),
        }
    }
    (config, rest)
}

impl Client {
    pub fn new(net: &NetArgs) -> Self {
        Self {
            rpc: RpcClient::new_with_commitment(rpc_url(&net.url), CommitmentConfig::confirmed()),
        }
    }

    pub fn balance(&self, address: &Pubkey) -> Result<u64, String> {
        self.rpc.get_balance(address).map_err(|e| e.to_string())
    }

    pub fn account_data(&self, address: &Pubkey) -> Result<Option<Vec<u8>>, String> {
        let account = self
            .rpc
            .get_account_with_commitment(address, self.rpc.commitment())
            .map_err(|e| e.to_string())?
            .value;
        match account {
            Some(a) if a.owner == PROGRAM_ID => Ok(Some(a.data)),
            Some(_) => Err(format!("{address} is not owned by the proof program")),
            None => Ok(None),
        }
    }

    /// The rent-exempt minimum of an account of `len` bytes.
    pub fn rent(&self, len: usize) -> Result<u64, String> {
        self.rpc
            .get_minimum_balance_for_rent_exemption(len)
            .map_err(|e| e.to_string())
    }

    /// The deposit of a proof buffer for a proof of `proof_len` bytes.
    pub fn buffer_rent(&self, proof_len: usize) -> Result<u64, String> {
        self.rent(proof_buffer_len(proof_len))
    }

    /// Sends `ixs` as one v1 transaction paid and signed by `signers`, whose first is the fee
    /// payer, and waits for its confirmation.  Returns the signature.
    pub fn send(&self, ixs: &[Instruction], signers: &[&Keypair]) -> Result<String, String> {
        let payer = signers.first().ok_or("no signer")?.pubkey();
        let (config, ixs) = fold_compute_budget(ixs);
        let blockhash = self.rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
        let message = V1Message::try_compile_with_config(&payer, &ixs, blockhash, config)
            .map_err(|e| format!("compiling the transaction: {e}"))?;
        let tx = VersionedTransaction::try_new(VersionedMessage::V1(message), signers)
            .map_err(|e| format!("signing: {e}"))?;
        self.rpc
            .send_and_confirm_transaction(&tx)
            .map(|sig| sig.to_string())
            .map_err(|e| self.describe(e, &tx))
    }

    /// A readable message for a failed transaction, naming the errors of the program.
    fn describe(&self, e: ClientError, tx: &VersionedTransaction) -> String {
        if let Some(TransactionError::InstructionError(index, InstructionError::Custom(code))) =
            e.get_transaction_error()
        {
            let keys = tx.message.static_account_keys();
            let ours = tx
                .message
                .instructions()
                .get(usize::from(index))
                .is_some_and(|ix| keys.get(usize::from(ix.program_id_index)) == Some(&PROGRAM_ID));
            if ours && let Some(error) = ProofError::from_code(code) {
                return format!("the proof program refused: {error:?} (code {code})");
            }
        }
        e.to_string()
    }
}

/// The step of a transaction that runs one, for progress lines.
pub fn step_of(ixs: &[Instruction]) -> Option<u16> {
    ixs.iter().find_map(|ix| {
        if ix.program_id != PROGRAM_ID {
            return None;
        }
        match ProofInstruction::unpack(&ix.data)? {
            ProofInstruction::Verify { step } => Some(step),
            _ => None,
        }
    })
}
