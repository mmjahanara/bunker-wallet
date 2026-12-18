# bunker-wallet

A minimal, readable implementation of **bunker mode** (ECDSA key rotation for post-quantum readiness) from
*DRAFT: Emergency PQ account plan* (Yoav Weiss), adapted so it works **today** on a Trezor with default settings.

- `src/BunkerAccount.sol`: ERC-4337 account (EntryPoint v0.8). Every UserOp is signed by an ACTIVE key, retires
  it, and activates the `nextSigner` it names. About 90 lines of code on top of eth-infinitism `BaseAccount` and
  OpenZeppelin.
- `src/BunkerAccountFactory.sol`: permissionless CREATE2 factory; address = f(initial keys).
- `client/bunker/`: Python wallet + CLI. Trezor (via `trezorlib`) or software signer; self-bundling or bundler.
- `docs/SECURITY_REVIEW.md`: review of the design (security, app compatibility, CROPS) and gas numbers.
- `docs/DERIVATION.md`: the key derivation of the ERC draft (dedicated and fallback layouts), with test vectors.

## Quick start (local chain)

```sh
git clone --recurse-submodules git@github.com:mmjahanara/bunker-wallet.git && cd bunker-wallet
# (already cloned? run: git submodule update --init)
python3 -m venv client/.venv && client/.venv/bin/pip install -r client/requirements.txt
./scripts/e2e.sh                 # anvil + deploy + all tests + a CLI session (software signer)
SIGNER=trezor ./scripts/e2e.sh   # same session signed on a connected Trezor
```

Gas benchmark vs. `SimpleAccount` (real transactions on anvil):

```sh
anvil &
forge script script/Bench.s.sol --tc Bench --rpc-url http://127.0.0.1:8545 --broadcast --slow \
  --gas-estimate-multiplier 500 --private-key <anvil key>
```

## CLI

```sh
cd client
export BUNKER_RPC=... BUNKER_FACTORY=... BUNKER_RELAYER_KEY=...   # relayer = any EOA with gas money
.venv/bin/python -m bunker.cli --vault 0 keys [--show]     # initial keys + account address
.venv/bin/python -m bunker.cli --vault 0 status            # current rotating/exit keys, from chain
.venv/bin/python -m bunker.cli --vault 0 send --to 0x.. --value <wei> [--data 0x..]
.venv/bin/python -m bunker.cli --vault 0 rotate            # empty op: replace a stuck op / force rotation
.venv/bin/python -m bunker.cli --vault 0 show-next         # show next key on the Trezor screen
.venv/bin/python -m bunker.cli --vault 0 approve-hash --hash 0x.. [--revoke]   # EIP-1271
.venv/bin/python -m bunker.cli --vault 0 exit --to 0x..    # emergency sweep with the exit lane
```

Without `BUNKER_MNEMONIC` the CLI uses the first connected Trezor (`TREZOR_PATH` to choose;
`TREZOR_PATH=udp:127.0.0.1:21324` for the emulator).
The Trezor session is kept between commands in `~/.bunker-trezor-session` (owner-only; session id only), so
with a passphrase wallet you're asked for the passphrase once, not on every command. The device forgets the
session when unplugged or locked; delete the file to force a new session.

## UX test plan (Trezor)

For each device (Safe 3 / Safe 5 / Model T; Model One signs blind), record time and the number of on-device
confirmations, plus where users hesitate or make mistakes:

1. **Onboarding**: `keys --show`, then fund and the first `send` (deploys). Does the user understand
   "vault", and that nothing new needs backing up?
2. **Send** ×5: confirmations per send; is the `nextSigner` field noticed and understood?
3. **Verifying the next key**: `show-next` before signing, then compare with the `nextSigner` displayed during
   signing. Can users do it reliably, and how long does it take?
4. **Stuck op**: submit to a bundler that drops it; time to notice and `rotate`.
5. **Recovery**: delete the local registry/cache, run `status` from the seed only; time and device prompts.
6. **Emergency exit** with only the seed + vault number: `exit`.
7. **Hardened profile** (`--profile hardened`, safety checks = prompt): extra warnings per signature; acceptable?
8. **EIP-1271**: sign a Permit2 / SIWE message via `approve-hash`; time vs. an EOA signature.

`TrezorSigner.timings` records the time of every device round trip for the benchmarks.

### Emulator

```sh
colima start                                    # or Docker Desktop
docker run -d --name trezor-user-env.mac -p 9001:9001 -p 21325:21325 -p 21328:21328 -p 6080:6080 \
  -e MACOS=1 ghcr.io/trezor/trezor-user-env:latest
client/.venv/bin/python scripts/tenv.py start T3T1 2-latest     # Safe 5, latest firmware, "all all ..." seed
docker exec trezor-user-env.mac sh -c "mkdir -p /bunker && uv venv -q /bunker/venv && \
  VIRTUAL_ENV=/bunker/venv uv pip install -q trezor eth-account requests"
docker cp client/bunker trezor-user-env.mac:/bunker/
export BUNKER_ENTRYPOINT=... BUNKER_FACTORY=... BUNKER_RELAYER_KEY=...      # anvil running on the host
scripts/emu_session.sh send --to 0x... --value 1000      # EMU_USER=careful opens "show full message"
```

The client runs *inside* the container (UDP to the emulator, DebugLink to press buttons and log each screen);
on macOS the container's bridge can't be used from the host. The emulator screen is viewable at
http://localhost:6080.

## Status

- Contracts: tested (`forge test`: 29 functional, adversarial and fuzz tests, plus a benchmark).
- Client: tested against anvil with the software signer (11 tests), and with the **Trezor Safe 5 emulator**
  (firmware 2.13.1) through deploy, send, recovery, `show-next` and exit. Results and screens per signature are
  in `docs/SECURITY_REVIEW.md`. Also used on a physical Trezor (USB, passphrase wallet, session reuse).
- Not yet: static HTML exit tool, token sweep in `exit`, automatic replacement of stuck ops, SPHINCS route.
