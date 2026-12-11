---
eip: TBD
title: One-Time Key Derivation for Smart Accounts
description: BIP-32 paths, an ERC-4337 binding and a signer policy for accounts with one-time ECDSA keys. 
author: TBD
discussions-to: TBD
status: Draft
type: Standards Track
category: ERC
requires: 4337
created: 2026-12-09
---

## Abstract

This ERC specifies how a wallet derives the keys of a one-time-key ERC-4337 account in which
every ECDSA key signs exactly one operation. All keys come from the user's existing BIP-39 seed. Two layouts are defined:

1. The **dedicated** layout lives under a purpose of its own, with
every level hardened and the chain ID in the path. It relies on a signer policy that no device implements yet.
2. The **fallback** layout uses the BIP-44 shape that hardware wallets accept today, but with weaker implied security guarantees. 

A wallet uses the dedicated layout when the signer supports it and the fallback layout otherwise. Either
way, a compliant wallet can find an account and its current keys from the seed and public on-chain state.

Around the derivation, the ERC defines four more things: 

1. How the account binds the replacement key into the signed operation
2. What it exposes for key discovery
3. The rules a wallet must follow
4. The policy a signer must apply to the dedicated subtree

## Motivation

Should quantum computers one day recover private keys from public keys, every key that has ever signed will be at risk. 
However, before its first signature, a key is protected by a 160-bit hash: its address. An account that signs with each key only once, retiring it in the same
operation, exposes a public key for no longer than that operation waits for inclusion. This works with today's hardware signers, on today's EVM, without post-quantum
signatures.

Such an account will need a fresh key for every operation. However, if each wallet chose those keys in its own way, a few problems might arise:

- A user could not find their account with another wallet, nor with an emergency tool independent of the wallet that created it.
- Keys could land on paths a hardware wallet refuses.
- Keys could collide with the paths ordinary wallets use on the same seed. A key the account still relies on
  might already have signed as a normal address.
- Keys could share a non-hardened parent. Signers export the extended public key of such a parent to the host
  without confirmation. That reveals every public key under it, thereby defeating the scheme (see
  [Security Considerations](#security-considerations)).

The dedicated layout avoids all four, given a signer that implements the policy in
[Signer requirements](#signer-requirements). The fallback layout avoids the first three on hardware available
today. 

Neither layouts use new backup material, they only require the user's existing seed, plus their passphrase if they use one.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT
RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Definitions

- **Seed**: a BIP-39 seed (mnemonic plus optional passphrase) held by the user's signer.
- **Chain** `c`: the EIP-155 chain ID of the chain an account is deployed on.
- **Vault** `v`: one one-time-key account on one chain, identified by a small integer.
- **Lane** `L`: a sequence of keys within a vault. `L = 0` is the **emergency lane**: keys used only by an
  emergency tool. `L = 1` is the **rotating lane**: the keys the user's normal wallet signs with. Lanes are a
  wallet convention; the account gives every active key the same authority.
- **Index** `i`: a key's position in its lane.
- **Key states**: `UNUSED = 0` (never authorized), `ACTIVE = 1` (may sign one operation), `RETIRED = 2` (has
  signed or was retired; can never be authorized again).

### Derivation paths

Let `P` be the purpose number assigned to this ERC (TBD, see
[Backwards Compatibility](#backwards-compatibility)) and `E` this ERC's number. The key `(c, v, L, i)` is
derived with BIP-32 from the seed at one of the following paths:

| Layout | Path | Ranges |
|--------|------|--------|
| `dedicated` | `m/P'/60'/E'/c'/v'/L'/i'` | `0 ≤ c < 2^31`, `0 ≤ v ≤ 100`, `L ∈ {0, 1}`, `0 ≤ i ≤ 1,000,000` |
| `fallback` | `m/44'/60'/a'/L/i` with `a = 100 − v` | `0 ≤ v ≤ 89`, `L ∈ {0, 1}`, `0 ≤ i ≤ 1,000,000` |

In the dedicated layout every level is hardened. The first level is this ERC's purpose, as in BIP-43. The
second is the SLIP-44 coin type for Ethereum. The third is this ERC's number, so the scheme owns exactly the
subtree `m/P'/60'/E'`. The chain ID is a path component, so a key exists for exactly one chain. Vaults are
numbered per chain, from `0`. A chain ID that does not fit in a hardened index (`c ≥ 2^31`) is not supported by
this layout.

In the fallback layout the path is a standard BIP-44 Ethereum path. The chain is not in the path, so a vault is
numbered per seed and bound to one chain by the wallet. Lane and index are non-hardened because current hardware
wallets require it. Vault numbers count down from account `100'` so that accounts `0'` to `10'` stay free for
ordinary wallets.

The address of a key is the standard Ethereum address of its public key. Wallets MUST support both layouts.
They MUST use the dedicated layout whenever the signer accepts it, the fallback layout otherwise.

### Account

A compliant account is an ERC-4337 account with the following properties.

**Key table.** The account keeps a state for every address, `UNUSED` by default, which it exposes as:

```solidity
/// @notice The state of `key` in this account: 0 = UNUSED, 1 = ACTIVE, 2 = RETIRED.
function keyState(address key) external view returns (uint8);
```

A key MUST NOT move from `RETIRED` to any other state, nor from `ACTIVE` back to `UNUSED`.

**Replacement in calldata.** The execution entry point of the account takes the replacement key as its first
argument:

```solidity
function rotateAndExecute(address next, Call[] calldata calls) external;
```

Validation reads `next` from the first word after the selector of `userOp.callData`. The standard
ERC-4337 `userOpHash` commits to `callData`, hence to `next`. No other digest is signed.

**Rotation during validation.** When validating a UserOperation, the account recovers the signer from
`userOpHash` and the 65-byte signature, then requires `keyState(signer) == ACTIVE`, `next != 0` and
`keyState(next) == UNUSED`. Only then does it set `keyState(signer) = RETIRED` and `keyState(next) = ACTIVE`.
This happens during validation, before execution, so an execution failure cannot undo it.

**Signature types.** The signature is `r ‖ s ‖ v`, with Safe's convention for `v`:

| `v` | Signed value |
|-----|--------------|
| 27 or 28 | the EIP-712 digest `userOpHash` itself (`PackedUserOperation` under the ERC-4337 domain) |
| 31 or 32 | the EIP-191 `personal_sign` wrapping of the 32 bytes of `userOpHash`, recovered with `v − 4` |

Both types authenticate the same operation. Hardware wallets available today produce the second.

**Additional keys.** An authenticated execution MAY, by a call of the account to itself, authorize further keys
(`UNUSED` to `ACTIVE`) or retire keys (any state to `RETIRED`). This is how a lane comes to hold several active
keys at once. It is also how an emergency tool retires keys it believes exposed. Every active key has the same
authority, whatever lane it came from.

**Counterfactual address.** The account is created by a CREATE2 factory from its two initial keys, rotating key
`(c, v, 1, 0)` first and emergency key `(c, v, 0, 0)` second, with the salt
`keccak256("one-time-key/account/v1/vault=" ‖ decimal(v))`. The address is then a function of the seed, the
factory and the implementation alone, so a tool that holds the seed can recompute it.

### Succession

1. A vault's account MUST be created with exactly its two initial keys `ACTIVE`, in the order above.
2. When the key `(v, L, i)` signs an operation, the operation SHOULD name `(v, L, i + 1)` of the same layout as
   its replacement. It MAY instead name `(c, v, L, i + 1)` of the dedicated layout when the signing key is in the
   fallback layout: this is how a lane migrates once the signer gains support. A lane MUST NOT migrate back.
3. A wallet MUST NOT name a lower index than the signing key's as replacement. It MUST NOT name a key that has
   signed anywhere, including for an operation that was never included.

### Wallet requirements

TBD?

- Successor check (i.e. checking that this is the correct successor address being rotated)
- Tell the user which layout a vault uses 
- Migrate as soon as the signer allows.
- Replace any pending operation quickly (the replacement is signed by the same key)
- Prefer submission paths that do not broadcast the operation publicly (?)

### Signer requirements

A signer, whether a hardware wallet or any other device holding the seed, that supports the dedicated layout
MUST apply the following policy to every path under `m/P'/60'/E'`:

1. MUST NOT return a public key or extended public key for any node at or below `m/P'/60'/E'`, to any host,
   with or without confirmation. It MAY return addresses. It SHOULD NOT export the extended public key of the
   root `m` or of `m/P'` either, since a quantum attacker derives the whole subtree from one.
2. MUST accept the path shape of the dedicated layout with its ranges. It MUST reject any other path under
   `m/P'/60'/E'`.
3. MUST sign with these keys only the EIP-712 form of the operation (signature type `v = 27/28`), only when the
   `chainId` of the ERC-4337 domain equals the `c` component of the path. It MUST NOT sign raw hashes,
   typed data it receives only as a hash, EIP-191 personal messages, transactions or EIP-7702 authorizations
   with them.
4. SHOULD read the replacement key from the first word of `callData` after the selector, derive
   `(c, v, L, i + 1)` itself, then tell the user whether the two match. It MAY refuse to sign when they do not.

No requirement is placed on signers for the fallback layout.

### Key discovery

Given a seed, a chain `c` and the factory, a wallet finds the accounts on `c` and their keys as follows.

**Accounts.** In the dedicated layout, compute the address of vault `v` from its initial keys for
`v = 0, 1, 2, …` and stop at the first address without code: vault numbers on a chain are contiguous. 
In the fallback layout, compute the address of every vault `v ≤ 89` and keep those with code on
`c`. An account created in the fallback layout keeps its address after migration, so it is found by the fallback
scan even if all its keys now live in the dedicated layout.

**Keys.** For each account and each lane, walk `i = 0, 1, 2, …` and read the state of the key at `i` in the
layout the account was created in and, if the account was created in the fallback layout, also in the dedicated
layout at the same `v`. An index is *touched* if either key is not `UNUSED`. Stop after `gap` consecutive
untouched indices beyond the last touched one, or at a hard cap. A gap of 2 and a cap of 64 are reasonable
defaults. Every `ACTIVE` key found is a current key of that lane.

```
for each account A on chain c, for L in (0, 1):
    touched = -1
    for i in 0 .. cap:
        states = { A.keyState(address(k)) for k in keysAt(A, v, L, i) }
        if any s != UNUSED in states:
            touched = i
            report the ACTIVE ones as current keys of lane L
        else if i - touched > gap:
            break
```

A scan can only find keys it can derive. An `ACTIVE` key the scan cannot derive is foreign to this seed and
MUST be reported, never assumed usable. An `UNUSED` key is not thereby known to be fresh: it may have signed an
operation that was never included. A replacement chosen from a scan alone MUST take an index above every
touched index in its lane, leaving a gap of at least one unused index.

## Rationale

**Two layouts.** One-time keys are safe only if no public key leaves the signer before its one signature. A
signer cannot enforce that under `m/44'/60'`: wallets such as MetaMask depend on extended public keys exported
from that namespace without confirmation. The dedicated layout gives the signer a subtree it can refuse to
export from. Hardening every level there stops a classical attacker from deriving siblings out of an extended
public key or one leaked child key. It however does not stop a quantum attacker, who recovers the node's private key
from any exported extended public key and then every descendant. Instead, the export ban in signer requirement 1 is the
real protection. The fallback layout exists because no signer implements it yet. It is a compatibility layout,
as safe as the hosts it was used from.

**Why a new purpose** TBD

**Chain ID in the path.** A key that is `ACTIVE` in accounts on two chains is burned on both by a single
operation. With the chain in the path, the keys of one chain do not exist on another, so cross-chain reuse is
ruled out by construction. Vault numbering becomes deterministic as well: seed plus chain gives the vaults, with
no record to keep. The fallback layout has no slot for the chain, so a wallet has to bind each of its vaults to
one chain by rule instead. 

**Why the fallback has this shape.** Trezor firmware, with default safety checks, signs Ethereum messages only
for a few path shapes. The BIP-44 shape is `m/44'/coin'/account'/change/index` with `account' ≤ 100'`,
`change ∈ {0, 1}` and `index ≤ 1,000,000`, the last two non-hardened. A hardened `change` or `index`, a chain ID
in any slot, or a per-key hardened counter is refused. The fallback layout therefore uses the address index for
the per-key counter, the change slot for the lane, the account slot for the vault.

**Successor check on the signer.** The signed operation names the replacement and the signer can display it,
but a user cannot tell their own hex address from an attacker's. Signer requirement 4 moves the comparison into the device,
which can derive `(c, v, L, i + 1)` itself.

## Backwards Compatibility

The fallback layout introduces no new derivation function, purpose number or signer message. Its paths are
valid BIP-44 Ethereum paths and work with current signers. The only interaction with existing wallets is the
shared namespace. Vault numbers count down from `100'` to stay clear of ordinary accounts. A wallet MUST treat
an address that has sent a transaction as an EOA as a key that has signed.

The dedicated layout introduces a new purpose number `P`. The purpose, the path shape and the ranges SHALL be
registered as a SLIP, so that signer vendors have one reference for the pattern.
The number SHOULD be chosen outside the ranges BIP-43 and existing SLIPs already use. Signers must recognise the
subtree and apply the [Signer requirements](#signer-requirements). 

## Test Cases

TBD

## Reference Implementation

```python
EMERGENCY, ROTATING = 0, 1
PURPOSE = None  # TBD: the purpose number assigned to this ERC
ERC = None  # TBD: this ERC's number


def path(layout: str, chain_id: int, vault: int, lane: int, index: int) -> str:
    if layout == "dedicated":
        return f"m/{PURPOSE}'/60'/{ERC}'/{chain_id}'/{vault}'/{lane}'/{index}'"
    return f"m/44'/60'/{100 - vault}'/{lane}/{index}"
```

The factory arguments of a new vault are `[path(layout, c, v, ROTATING, 0), path(layout, c, v, EMERGENCY, 0)]`
turned into addresses. Any BIP-32 library derives the key; with a hardware signer, the path is passed to the
device as is.

## Security Considerations

**Public key export.** Current hardware wallets from both major vendors export extended public keys under
`m/44'/60'` to the host with no further on-device confirmation once the PIN and passphrase, if set, have been
entered, because wallets such as MetaMask rely on that to list addresses. On Trezor the export also bypasses
the on-screen authorization that strict mode requires for unknown paths. Under the threat this ERC addresses, a
public key is all an attacker needs, so an exported extended public key exposes every key under its node before
any of them has signed. If the children are non-hardened, it reveals their public keys directly. If they are
hardened, a quantum attacker breaks the node's own public key and derives them with the chain code. 
That is why signer requirement 1 forbids export anywhere under the subtree, and why a fully
hardened variant under `m/44'/60'` would not do. A signer that implements the subtree without requirement 1
gives no protection.

**The fallback layout.** A vault in the fallback layout is protected only as
long as no malicious software has run on a host its seed was used with. Its keys share a non-hardened parent, so
one export reveals every key of the vault, including the never-used emergency key. The layout is offered so the
scheme is usable today, not because it meets the goal of this ERC.

**Replacement substitution.** A signer cannot tell whether a replacement address belongs to the user's seed
unless it derives the replacement itself. Host software that substitutes its own replacement gets a valid
signature, which hands over the account. Signer requirement 4 closes the gap. Until signers implement it, the
only mitigation is for the wallet to let the user display the replacement's address on the signer, derived
there from its path.

**Equal authority.** Every active key can do everything, including retiring other keys and upgrading the
account. The emergency lane is a convention about where keys are kept, not a privilege. An attacker who obtains
any active key before it is retired has the authority of that key.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
