#!/usr/bin/env bash
# Runs a CLI session inside the trezor-user-env container, signed by the emulator over DebugLink.
# Needs: container "trezor-user-env.mac" with /bunker/venv (see scripts/tenv.py), anvil on the host.
set -euo pipefail
B() {
  local auto=1; [ "${EMU_USER:-}" = manual ] && auto=   # manual: you confirm in the viewer, http://localhost:6080/vnc.html
  docker exec -e TREZOR_PATH=udp:127.0.0.1:21324 -e BUNKER_TREZOR_DEBUGLINK="$auto" -e BUNKER_EMU_USER="${EMU_USER:-}" \
    -e BUNKER_RPC=http://host.lima.internal:8545 -e BUNKER_ENTRYPOINT="$BUNKER_ENTRYPOINT" \
    -e BUNKER_FACTORY="$BUNKER_FACTORY" -e BUNKER_RELAYER_KEY="$BUNKER_RELAYER_KEY" \
    -e BUNKER_REGISTRY=/bunker/vaults.json -w /bunker trezor-user-env.mac \
    /bunker/venv/bin/python -m bunker.cli --signer trezor --vault "${VAULT:-0}" "$@"
}
B "$@"
