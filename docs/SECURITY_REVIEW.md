# Bunker mode (ECDSA): design review

Scope: the "bunker route" (`SimpleBunkerModeAccount`) from Yoav Weiss, *DRAFT: Emergency PQ account plan*
(notes.ethereum.org/@yoav/H1i660xgXx), as written, and the implementation in this repository
(`src/BunkerAccount.sol`, `src/BunkerAccountFactory.sol`, `client/`).
The SPHINCS route is out of scope until the ECDSA route is done.

**Threat model.** The design assumes a quantum attacker can recover a secp256k1 private key from a public key
*eventually* ("retrospective"), but not within the time between a signature being broadcast and it being
included on chain ("real-time"). A key's public key is revealed by its first signature, so the design signs with
each key exactly once and retires it in the same operation. We also consider classical attackers: a malicious
bundler / mempool node / paymaster, a compromised host computer running the wallet software (the hardware wallet
itself is trusted), front-runners, and dapps.

## Verdict

The core idea is sound and it can work today with Trezor, without firmware changes, with the changes below.
None of the findings breaks the design; four of them need to be handled for it to deliver what it promises:

| # | Finding | Severity | Status in this implementation |
|---|---------|----------|------------------------|
| 1 | `nextSigner` must be inside the signed message, domain-separated | Critical if missed | Fixed by design: EIP-712 `BunkerOp(userOpHash, nextSigner)`; tested |
| 2 | Proposed derivation path is rejected by Trezor | High (doesn't work) | New path scheme, `docs/DERIVATION.md` |
| 3 | BIP-32 non-hardened siblings: one cracked key + an xpub = every key | High (PQ-specific) | Mitigated (never export xpubs); fully fixed only with a hardened profile |
| 4 | The same keys must never be used on two chains | High | Vault ↔ chain registry in the wallet |
| 5 | A malicious bundler can stretch the "real-time" window indefinitely | Medium (CROPS) | Self-bundling always works; wallet must replace quickly |
| 6 | The device signs blind: a compromised host can substitute `nextSigner` (or the call) | High (hardware-wallet threat model) | **Demonstrated on the Trezor emulator.** Open: needs a clear-signing message format (v2) |
| 7 | Off-chain signatures (EIP-1271) become on-chain transactions | Compatibility | As designed; documented |
| 8 | Bundler gas estimation under-estimates validation | Compatibility | Client sets limits itself |
| 9–15 | Lower severity / informational | Low / Info | See below |

---

## 1. `nextSigner` must be bound by the signature (critical if missed)

If the signature covered only `userOpHash` (which excludes the `signature` field, and therefore `nextSigner`),
anyone who sees the UserOp in the mempool, the bundler first of all, could replace `nextSigner` with their own
address and take over the account with no quantum computer at all. The proposal says the signature covers
`nextSigner`; the implementation must get the encoding right.

Implementation: the key signs the EIP-712 digest of `BunkerOp(bytes32 userOpHash, address nextSigner)` in the
domain `{name: "BunkerAccount", version: "1", chainId, verifyingContract: account}`. `userOpHash` already binds
the sender, nonce, calldata, gas fields, paymaster, chain and EntryPoint. EIP-712 was chosen because Trezor
(Model T, Safe 3, Safe 5) displays EIP-712 fields, so `nextSigner` is shown on the device, and Trezor One can
sign the same digest from its two hashes. Tests: `test_nextSignerIsBoundBySignature`, `test_userOpFieldsAreBound`,
`test_signatureIsBoundToChain`.

## 2. The proposed derivation path doesn't work on Trezor (high)

The proposal uses `m/44'/60'/9999'/<chainId>/0` and `m/44'/60'/(10000+n)'/<chainId>/0`. Trezor firmware
(`core/src/apps/common/paths.py`, `apps/ethereum/keychain.py`) accepts, with default ("strict") safety checks,
only `m/44'/60'/a'/c/i` with **a ≤ 100**, **c ∈ {0, 1}**, **i ≤ 1,000,000** (plus a few legacy shapes). The
proposed path breaks the first rule, and the second whenever `chainId > 1`. The only way to use it is to switch
the device to "safety checks: prompt", which shows a warning on every signature and relaxes other protections
too. We don't think users should be asked to do that. `docs/DERIVATION.md` gives a scheme that works in strict
mode.

## 3. BIP-32 non-hardened siblings (high, specific to the quantum threat)

Under BIP-32, `parent xprv = child xprv − IL(parent chain code, parent pubkey, index)` for a **non-hardened**
child. So whoever knows a parent **xpub** and **any one** non-hardened child private key knows the parent private
key, and from it every sibling.

Under the quantum threat model every retired key's private key is eventually public (its public key is on
chain). With Trezor-strict paths the last two levels (`c/i`) are necessarily non-hardened. So:

> xpub of `m/44'/60'/a'` (or `.../a'/0`) + a quantum computer ⇒ every rotating key of the vault, **including
> future ones**, and (with the `a'` xpub) the exit key.

That would turn the bunker back into an ordinary exposed account. Trezor exports these xpubs to any host software
that asks, without on-device confirmation (`apps/ethereum/get_public_key.py`), and many wallets do request xpubs
to derive addresses on the host. An attacker who harvests the xpub today (malware, a leaky wallet backend) and
waits for Q-day breaks the account; this is exactly the "harvest now, decrypt later" attack bunker mode is meant
to stop.

The proposal's own path (`(10000+n)'`) is hardened per key and does not have this problem. It is the price of
Trezor compatibility. Mitigations, in order:

1. The wallet never requests an xpub at or above the vault's account node; it asks the device for one address at
   a time (`client/bunker/signers.py` does this). Vault accounts are `100'…11'`, which ordinary wallets don't use,
   so their xpubs are not routinely exported.
2. The `hardened` profile (`m/44'/60'/a'/c'/i'`) has a hardened branch per key, which removes the issue. It works
   today on Trezor with safety checks set to "prompt", and on devices without Trezor's path rules.
3. **Proposed minimal firmware change:** allow one more pattern, e.g. `m/44'/60'/[0-100]'/[0,1]'/[0-1000000]'`, in
   `PATTERNS_ADDRESS` (`apps/ethereum/keychain.py`). That is a one-line change that makes profile 2 work in strict
   mode.

## 4. Never use the same keys on two chains (high)

If vault keys are authorized on chain A and chain B (e.g. the "same address on every chain" CREATE2 trick), the
first signature on A reveals a public key that is still ACTIVE on B. The proposal handles this by putting the
chain id in the path; Trezor-strict paths have no room for it. Instead, a **vault** (one account index) is bound
to exactly one chain, and the wallet keeps a vault → chain registry and refuses to reuse a vault on another chain
(`Registry` in `client/bunker/wallet.py`, test `test_registry_refuses_second_chain`). Consequence: a user's bunker
account has a different address on each chain. Offering the same address across chains would require a different
factory design (e.g. a commitment to per-chain key sets in the salt); not done here.

## 5. A malicious bundler can stretch the "real-time" window (medium, CROPS)

Whoever receives the UserOp learns the current key's public key, and that key stays ACTIVE until the UserOp is
included. A bundler (or any node on the public ERC-4337 p2p mempool) can withhold the op as long as it likes, which
turns a "real-time" attack into an offline one. Signatures can't fix this; only inclusion does. Defenses:

- **Self-bundling always works.** `EntryPoint.handleOps` is permissionless; the account pays its own gas from its
  balance or EntryPoint deposit; no paymaster, bundler, factory owner or admin is required for anything, including
  deployment. The client's default submission path is self-bundling from any EOA (`submit_self`); the gas EOA's
  key doesn't matter for the account's security.
- **Replace quickly.** If an op isn't included within a few blocks, sign an empty op with the same key (same
  nonce) and self-bundle it: `bunker rotate`. Test: `test_stuckOpReplacementInvalidatesOriginal`. A wallet should
  do this automatically.
- **Prefer private orderflow** for the self-bundled transaction (a builder RPC rather than the public mempool), so
  the public key is first public at inclusion. The public ERC-4337 mempool broadcasts it to everyone.
- **Finality.** A reorg after inclusion reactivates the key; treat rotation as done only after finality and
  rebroadcast at once if reorged out.
- The exit tool must support all of the above with user-chosen RPCs (the CLI does: `--rpc`, `--relayer-key`,
  `--bundler`). If the account holds tokens but no ETH, anyone can fund it through `EntryPoint.depositTo(account)`.

## 6. The device signs blind; a compromised host can substitute `nextSigner` (high)

The hardware wallet signs whatever `nextSigner` the host software gives it; it has no way to check that the
address is the user's own next key. **Demonstrated on the Trezor Safe 5 emulator (firmware 2.13.1)**: malware that
names the attacker's key as `nextSigner` gets exactly the same screens as a legitimate operation, because by
default Trezor shows only "BunkerOp: Contains 2 keys: userOpHash, nextSigner". The values appear only if the user
opens "show full message". The signed op is valid, the attacker's key becomes ACTIVE, and the attacker drains the
account with its next op.

This isn't specific to bunker mode. `userOpHash` is an opaque hash, so the same malware could swap the *call*
(e.g. "send everything to me") just as easily. **4337 UserOps signed on a hardware wallet today are blind
signatures**, which removes most of the reason to use a hardware wallet. Bunker mode adds one more field that is
hidden by default. Mitigations:

- Today: the user opens "show full message" and checks `nextSigner` against `bunker show-next`, which derives and
  displays the next key on the device itself. Both steps are opt-in, and the UX tests should measure whether users
  really do them.
- **v2 (recommended, no firmware change):** a clear-signing message format. Put the calls themselves in the
  EIP-712 struct, e.g. `BunkerOp(Call[] calls, uint256 nonce, <gas fields>, address nextSigner)`, so Trezor
  displays target, value and data. The contract rebuilds the struct from the UserOp. That costs more gas and code;
  it should be measured before deciding.
- **Proposed minimal firmware change:** when an EIP-712 `address` field equals the address of the signing path
  with the last index + 1, show it as "your next key" (and expand it by default). That would make the
  `nextSigner` check automatic.
- Minor: `show-next` displays the key under the title "Receive address". Users must not send funds there.

## 7. EIP-1271 (compatibility)

A key can't rotate inside an off-chain signature, so ECDSA must never be accepted in `isValidSignature`. Accepting
it would reveal the ACTIVE key's public key with no rotation (`test_eip1271IgnoresEcdsa`). Instead the account
approves hashes on chain (`setSignedHash`, revocable) and `isValidSignature` ignores the signature. Effects:

- Works with apps that verify EIP-1271 through `isValidSignature` (on chain or via `eth_call`): Permit2,
  Seaport, CoW, SIWE verifiers with 1271 support, Snapshot. This is the same model as Safe's on-chain
  `signMessage`, so apps that support Safe there work here.
- Every "signature" becomes an on-chain transaction: gas, latency, and the message hash is public.
- Doesn't work: apps that accept only `ecrecover` (true of any smart account), and ERC-6492 signatures from
  undeployed accounts (the account must exist to approve a hash).
- Approvals are per account, so there is no cross-account replay. An approval lasts until revoked.

## 8. Bundler gas estimation (compatibility)

Bundlers estimate `verificationGasLimit` by simulating with a dummy signature. Our validation fails cleanly on a
dummy signature and skips the two SSTOREs (~25k gas), so estimates come out too low and the op fails with an
out-of-gas error. Wallets integrating this account must add ~30k or estimate with their own numbers. The client
uses fixed limits (120k; 450k with deployment), since validation cost doesn't depend on the call.

## 9–15. Lower severity and informational

9. **Signature malleability / malformed input.** OpenZeppelin `ECDSA.tryRecover` rejects high-s signatures and
   malformed v; the signature must be exactly 85 bytes; `address(0)` can never be ACTIVE. Tests cover all three.
10. **Initialization front-running.** The proxy is initialized in its own constructor, and the CREATE2 address is
    a function of the initial keys, so a front-runner can only deploy exactly the account the user intended. The
    implementation contract is locked (`_disableInitializers`). The factory is permissionless on purpose (CROPS).
11. **Rotation happens in validation**, so a reverting execution still rotates (as the proposal intends;
    `test_revertedExecutionStillRotates`). Two consequences: only one UserOp can be in flight at a time, and the
    key states are the replay guard (a second 4337 nonce key can't reuse a retired key).
12. **ERC-7562 (bundler validation rules).** Validation touches only the account's own storage, uses `CHAINID`,
    `ADDRESS`, the ecrecover precompile and `LOG`: all allowed. The factory only uses CREATE2.
13. **Upgrades.** UUPS `upgradeToAndCall` is callable only by the account itself (the proposal's
    `setImplementation`). State is in an ERC-7201 namespaced slot, so a future implementation (e.g. SPHINCS) can
    keep it. A stolen ACTIVE key can upgrade to anything, as with any account.
14. **The exit lane is a software escape hatch, not a second factor.** Both lanes come from the same seed and have
    equal power. The proposal's "save the exit key, tell the user" should not mean exporting a private key from a
    hardware wallet: in our scheme the exit key is a path on the same seed, so the existing seed backup already
    covers it, and the exit tool signs on the device.
15. **EIP-7702 is not a bunker.** The EOA's own key stays a master key forever and is usually already exposed. Don't
    offer bunker mode through 7702 until key disabling ships.

Also checked and fine: address exposure before first use (an address is a 160-bit hash; Grover needs ~2^80 work);
paymaster or gas-field tampering (bound by `userOpHash`); a replacement op with a different nonce key (the key
states reject it); receiving ETH / ERC-721 / ERC-1155 (`test_receivesEthAndNfts`).

## CROPS summary

- **Censorship resistance:** no privileged party. Anyone can deploy, self-bundle, fund the deposit, or exit;
  multiple bundlers or none.
- **Open source & verifiable:** ~120 lines of new Solidity (excluding comments) on top of audited eth-infinitism `BaseAccount` and
  OpenZeppelin; the client is small Python with no web3 framework.
- **Privacy:** unchanged vs. a normal smart account (rotating keys are all linked to one account). Not exporting
  xpubs is also a privacy win.
- **Security:** see findings 3, 5 and 6. Those are the residual risks; 3 and 5 have fixes, and 6 (blind signing) needs the v2 message format.

## Cost

Measured on anvil (real transactions, `script/Bench.s.sol`), vs. eth-infinitism `SimpleAccount`:

| Operation | SimpleAccount | BunkerAccount | Overhead |
|-----------|--------------:|--------------:|---------:|
| deploy + ETH transfer | 279,495 | 332,815 | +53,320 (+19%) |
| ETH transfer | 95,683 | 123,915 | +28,232 (+30%) |
| ERC-20 transfer | 102,545 | 130,765 | +28,220 (+28%) |

Almost all of the overhead is the two SSTOREs (activate: ~22k cold zero → non-zero; retire: ~5k), plus 20 bytes of
calldata and EIP-712 hashing. It is still far cheaper than an unaggregated SPHINCS signature.

## Hardware-wallet test results (Trezor emulator)

Trezor Safe 5 emulator, firmware 2.13.1, default safety checks, `trezor-user-env` in Docker, driven through
DebugLink (`BUNKER_TREZOR_DEBUGLINK=1`; `scripts/emu_session.sh`).

| Check | Result |
|-------|--------|
| Strict-profile addresses (incl. vault 89, index 1,000,000) match the software derivation | ✅ identical |
| Hardened profile (`.../0'/5'`) with default safety checks | ❌ refused: "Forbidden key path" (as expected) |
| Deploy + first send, signed on device | ✅ included, key rotated |
| Send, exit sweep (exit lane), `status` recovery, `show-next` | ✅ |
| Host substitutes `nextSigner` (finding 6) | ⚠️ device signs; attacker drains the account |

Screens per signature (default user who confirms everything): signing address → domain (name, version, chainId)
→ domain (verifyingContract) → "BunkerOp: contains 2 keys" → "Really sign EIP-712 typed data?" → confirm.
**6 screens; `nextSigner` is not shown.** A user who opens "show full message" sees 4 more screens:
`userOpHash` (hex), `nextSigner` (address), and two section headers.
