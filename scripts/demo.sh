#!/usr/bin/env bash
# End-to-end demo on a local validator: prove knowledge of an Ed25519 seed, submit the proof
# to the program, and read back the verified statement.
#
#   scripts/demo.sh
#
#   seed ──prove──▶ proof file ──submit──▶ proof buffer ──17 verify steps──▶ context state
#                                                                              (the receipt)
#
#   prove   makes the STARK proof of the seed behind the public key, bound to a context.
#           It needs a few GB of memory.
#   submit  creates the proof buffer and the context state account, uploads the proof in
#           chunks, runs the verification steps (one transaction each, fused with the
#           uploads where possible), closes the buffer, and prints the context state.
#   status  reads the context state: anyone can check it, no secret needed.
#   close-context  deletes the context state and refunds its deposit.
#
# Needs the Solana CLI 4.4 or later (`solana`, `solana-keygen`, `solana-test-validator`,
# `cargo build-sbf`) on PATH. Env:
#   RPC_PORT   validator RPC port (default 8899)
#   KEEP=1     leave the validator running after the demo
#
# DEMO ONLY: the seed below is a throwaway key made here. Never put a real seed on disk
# like this.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RPC_PORT="${RPC_PORT:-8899}"
URL="http://127.0.0.1:${RPC_PORT}"
# The program ID in interface/src/lib.rs, which the CLI talks to.
PROGRAM_ID="6HSAon87h7LnQkpEVi4pYJdpkzvWZntE9c1gw8EG1NB2"
PROGRAM_SO="$REPO/target/deploy/solana_ed25519_pokos_program.so"
CLI="$REPO/target/release/solana-ed25519-pokos"
TMP_ROOT="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "${TMP_ROOT%/}/ed25519-pokos-demo.XXXXXX")"
VALIDATOR_PID=""

step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
run() { printf '$ %s\n' "$*" | sed "s|$CLI|solana-ed25519-pokos|"; "$@"; }

cleanup() {
    if [[ -n "$VALIDATOR_PID" && -z "${KEEP:-}" ]]; then
        kill "$VALIDATOR_PID" 2>/dev/null || true
        wait "$VALIDATOR_PID" 2>/dev/null || true
    fi
    echo
    echo "work dir (key files, proof, validator log): $WORK"
}
trap cleanup EXIT

for tool in solana solana-keygen solana-test-validator cargo-build-sbf; do
    command -v "$tool" >/dev/null || { echo "error: $tool not found on PATH" >&2; exit 1; }
done
if solana -u "$URL" cluster-version >/dev/null 2>&1; then
    echo "error: something is already serving RPC on port $RPC_PORT; stop it or set RPC_PORT" >&2
    exit 1
fi

step "Build the program and the CLI"
run cargo build-sbf --manifest-path "$REPO/program/Cargo.toml"
run cargo build --release --manifest-path "$REPO/Cargo.toml" -p solana-ed25519-pokos-cli

step "Start a local validator with the program"
solana-test-validator --reset --quiet \
    --ledger "$WORK/ledger" --rpc-port "$RPC_PORT" \
    --bpf-program "$PROGRAM_ID" "$PROGRAM_SO" \
    >"$WORK/validator.log" 2>&1 &
VALIDATOR_PID=$!
for _ in $(seq 1 60); do
    solana -u "$URL" cluster-version >/dev/null 2>&1 && break
    kill -0 "$VALIDATOR_PID" 2>/dev/null || { echo "error: validator exited, see $WORK/validator.log" >&2; exit 1; }
    sleep 1
done
solana -u "$URL" cluster-version >/dev/null || { echo "error: validator did not start" >&2; exit 1; }
echo "validator up at $URL"

cd "$WORK"

# The payer pays the fees and the deposits. The key to prove knowledge of is another one: a
# keypair file made by solana-keygen, whose first 32 bytes are its seed.
step "Make a payer and the Ed25519 key to prove, and fund the payer"
solana-keygen new --no-bip39-passphrase --silent --force -o payer.json >/dev/null
solana-keygen new --no-bip39-passphrase --silent --force -o key.json >/dev/null
PUBKEY="$(solana-keygen pubkey key.json)"
echo "public key: $PUBKEY"
run solana -u "$URL" airdrop 5 "$(solana-keygen pubkey payer.json)"

NET=(-u "$URL")
# The proof is bound to a context, here 32 bytes that stand for what the proof authorizes
# (for example the hash of a post-quantum key). The program stores it with the statement.
CONTEXT="$(printf 'demo-context' | shasum -a 256 | cut -d' ' -f1)"

step "[prove] Prove knowledge of the seed behind $PUBKEY"
run "$CLI" prove --keypair key.json --public-key "$PUBKEY" --context "$CONTEXT" --out proof.bin

step "[submit] Upload the proof and verify it on chain"
run "$CLI" submit --proof proof.bin --payer payer.json "${NET[@]}" | tee submit.out
STATE="$(awk '/^context state:/ {print $3; exit}' submit.out)"

step "[status] Read the context state: it certifies the public key and the context"
run "$CLI" status "$STATE" --public-key "$PUBKEY" --context "$CONTEXT" "${NET[@]}"

step "[close-context] Delete the context state and refund its deposit"
run "$CLI" close-context "$STATE" --payer payer.json "${NET[@]}"

step "Done"
if [[ -n "${KEEP:-}" ]]; then
    echo "validator still running (pid $VALIDATOR_PID) at $URL"
fi
