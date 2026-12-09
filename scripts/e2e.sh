#!/usr/bin/env bash
# Starts a fresh anvil, deploys EntryPoint + factory, runs all Solidity and Python tests,
# then a short CLI session with the software signer (or a Trezor with SIGNER=trezor).
set -euo pipefail
cd "$(dirname "$0")/.."
PORT=${PORT:-8545}
RPC=http://127.0.0.1:$PORT
DEPLOYER=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80   # anvil #0 (well-known test key)

anvil --silent --port "$PORT" & ANVIL=$!
trap 'kill $ANVIL' EXIT
sleep 1

forge test
out=$(forge script script/Deploy.s.sol --rpc-url "$RPC" --broadcast --private-key $DEPLOYER)
export BUNKER_RPC=$RPC
export BUNKER_ENTRYPOINT=$(echo "$out" | awk '/ENTRYPOINT/{print $2}')
export BUNKER_FACTORY=$(echo "$out" | awk '/FACTORY/{print $2}')
export BUNKER_RELAYER_KEY=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d  # anvil #1
export BUNKER_REGISTRY=$(mktemp -d)/vaults.json

(cd client && .venv/bin/python -m pytest -q tests)

if [ "${SIGNER:-mnemonic}" = mnemonic ]; then
  export BUNKER_MNEMONIC="all all all all all all all all all all all all"
fi
B() { (cd client && .venv/bin/python -m bunker.cli --signer "${SIGNER:-mnemonic}" --vault 5 "$@"); }
ACCT=$(B keys | awk '/account:/{print $2}')
cast send -q --rpc-url "$RPC" --private-key $DEPLOYER "$ACCT" --value 1ether
B send --to 0x000000000000000000000000000000000000dEaD --value 1000
B send --to 0x000000000000000000000000000000000000dEaD --value 1000
B status
B exit --to 0x000000000000000000000000000000000000bEEF
B status
