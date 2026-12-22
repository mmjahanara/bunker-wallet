---
eip: TBD
title: One-Time Key Derivation for Smart Accounts
description: BIP-32 paths, an ERC-4337 binding and a signer policy for accounts with one-time ECDSA keys
author: TBD
discussions-to: TBD
status: Draft
type: Standards Track
category: ERC
requires: 4337
created: 2026-12-09
---

## Abstract

This ERC specifies how a wallet derives the keys of a one-time-key ERC-4337 account in which every ECDSA key signs
exactly one operation. All keys come from the user's existing BIP-39 seed. It defines a purpose of its own, with every
level hardened and the chain ID in the path. It relies on a signer policy that no device implements yet.

A wallet then finds an account and its current keys from the seed and public on-chain state.

Around the derivation, the ERC defines four more things: 

1. How the account binds the replacement key into the signed operation
2. What it exposes for key discovery
3. The rules a wallet must follow
4. The policy a signer must apply to the subtree

## Motivation

An ECDSA key reveals its public key the first time it signs. Should it become feasible to recover a private key
from its public key, whether with a quantum computer or through a classical advance against ECDSA, every key that
has ever signed will be at risk. Below, a *key-recovery attacker* is one who can do this. However, before its first
signature, a key is protected by a 160-bit hash: its address. An account that signs with each key only once,
retiring it in the same operation, exposes a public key only from the moment the operation leaves the wallet until
the operation is final. The security assumption is therefore not that ECDSA is unbroken. It is that recovering a
key takes longer than that window: about 15 minutes (two epochs) on Ethereum mainnet.

The scheme needs no change to the EVM and no new signature scheme. It does need a firmware update on the signer.
No hardware wallet today accepts the path below or applies the policy in
[Signer requirements](#signer-requirements), and a signer without that policy gives no protection.

Such an account will need a fresh key for every operation. However, if each wallet chose those keys in its own way, a
few problems might arise:

- A user might not find their account with another wallet, nor with an emergency tool independent of the wallet that
  created it.
- Keys could collide with paths that use the same seed. A key the account still relies on
  might already have signed as a normal address.
- Keys could share a non-hardened parent. Signers export the extended public key of such a parent to the host
  without confirmation. That reveals every public key under it, thereby defeating the scheme (see
  [Security Considerations](#security-considerations)).

By specifying its own purpose, this derivation avoids all three given a signer that implements the policy in [Signer
requirements](#signer-requirements). It does not use new backup material and only requires the user's existing seed,
along with their passphrase when they use one.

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
derived with BIP-32 from the seed using the following path:

 `m/P'/60'/E'/c'/v'/L'/i'` with `0 ≤ c < 2^31`, `0 ≤ v ≤ 100`, `L ∈ {0, 1}` and `0 ≤ i ≤ 1,000,000`

We harden every level in the derivation path. The first level is this ERC's purpose, as in BIP-43. The
second is the SLIP-44 coin type for Ethereum. The third is this ERC's number, so the scheme owns exactly the
subtree `m/P'/60'/E'`. The chain ID is a path component, so a key exists for exactly one chain. Vaults are
numbered per chain, from `0`. A chain ID that does not fit in a hardened index (`c ≥ 2^31`) is not supported. 
The address of a key is the standard Ethereum address of its public key.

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

**Signature.** The signature is the 65 bytes `r ‖ s ‖ v`, with `v` in `{27, 28}`, over `userOpHash` itself.
That hash is the EIP-712 digest of the `PackedUserOperation` under the ERC-4337 domain.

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
2. When the key `(c, v, L, i)` signs an operation, the operation MUST name as its replacement a key
   `(c, v, L, j)` of the same lane, with `j > i`, that has never signed anything. Normally `j = i + 1`.
3. If the key at `i + 1` has already signed, `j` is the lowest higher index whose key has not. This happens
   when an operation was signed and then dropped, or included and then reorganized out: the chain shows the
   key as `UNUSED`, but its public key is known.
4. `j` SHOULD NOT exceed `i + gap`, where `gap` is the discovery gap in [Key discovery](#key-discovery).
   A scan with that gap may not find a key beyond it.

The chain cannot tell a key that has never signed from one whose operation was not included, or is no longer
included. Only the wallet that signed can. Rules 2 and 3 therefore rest on the wallet's own record, as required
below. A wallet without that record, such as one restored from the seed, follows the last rule of
[Key discovery](#key-discovery) instead.

### Wallet requirements

TBD: this list is not complete.

1. A wallet MUST keep a durable record of every key it has asked the signer to sign with, written before the
   signature is requested. An entry is never removed, whether or not the operation is included.
2. A wallet MUST NOT name a key in that record as a replacement.
3. A wallet MUST check that the replacement in the operation it submits is the address of the key it chose under
   [Succession](#succession).
4. A wallet MUST NOT treat a rotation as settled before the block that includes it is final. If the operation
   is reorganized out, the wallet SHOULD first resubmit the same signed operation, which needs no new
   signature. If that operation can no longer be included, the signing key is `ACTIVE` again with its public
   key known, and the wallet SHOULD sign a new operation with it at once, naming a replacement under rule 3 of
   [Succession](#succession).

### Signer requirements

A signer, whether a hardware wallet or any other device holding the seed MUST apply the following policy to every path
under `m/P'/60'/E'`:

1. MUST NOT return a public key or extended public key for any node at or below `m/P'/60'/E'`, to any host,
   with or without confirmation. It MAY return addresses. It SHOULD NOT export the extended public key of the
   root `m` or of `m/P'` either, since a key-recovery attacker derives the whole subtree from one.
2. MUST accept the path shape above with its ranges. It MUST reject any other path under `m/P'/60'/E'`.
3. MUST sign with these keys only the EIP-712 form of the operation, only when the
   `chainId` of the ERC-4337 domain equals the `c` component of the path. It MUST NOT sign raw hashes,
   typed data it receives only as a hash, EIP-191 personal messages, transactions or EIP-7702 authorizations
   with them.
   <!-- todo: reconsider using `keccak256(userOpHash, next)` inside signature data -->
4. SHOULD read the replacement key from the first word of `callData` after the selector, take from the host the
   index `j` of the replacement, check that `j > i`, derive `(c, v, L, j)` itself, then tell the
   user whether the two match. It MAY refuse to sign when they do not.

### Key discovery

Given a seed, a chain `c` and the factory, a wallet finds the accounts on `c` and their keys as follows.

**Accounts.** Compute the address of vault `v` from its initial keys for
`v = 0, 1, 2, …` and stop at the first address without code: vault numbers on a chain are contiguous. 

**Keys.** For each account and each lane, walk `i = 0, 1, 2, …` and read the state of the key at `i`. 
An index is *touched* if its key is not `UNUSED`. Stop after `gap` consecutive
untouched indices beyond the last touched one, or at a hard cap. A gap of 2 and a cap of 64 are reasonable
defaults. Every `ACTIVE` key found is a current key of that lane.

```
for each account A on chain c, for L in (0, 1):
    touched = -1
    for i in 0 .. cap:
        state = A.keyState(address(key(c, v, L, i)))
        if state != UNUSED:
            touched = i
            if state == ACTIVE: report (c, v, L, i) as a current key of lane L
        else if i - touched > gap:
            break
```

A scan can only find a key it can derive. An `ACTIVE` key the scan cannot derive is foreign to this seed and
MUST be reported, never assumed usable. An `UNUSED` key is not thereby known to be fresh: it may have signed an
operation that was never included. A replacement chosen from a scan alone MUST take an index above every
touched index in its lane, leaving a gap of at least one unused index.

## Rationale

**Why such signer requirements.** One-time keys are safe only if no public key leaves the signer before its one
signature. A signer cannot enforce that under `m/44'/60'`: wallets such as MetaMask depend on extended public keys
exported from that namespace without confirmation. A purpose of its own gives the signer a subtree it can refuse to
export from. Hardening every level there stops an attacker who cannot recover keys from deriving siblings out of an
extended public key or one leaked child key. It however does not stop a key-recovery attacker, who recovers the
node's private key from any
exported extended public key and then every descendant, hence the export ban in signer requirement 1.

**A purpose of its own.** BIP-43 identifies a scheme by its purpose number. Signers scope their path policies
there too. A fully hardened path under `m/44'/60'` would not do. A signer cannot refuse exports from that
namespace without breaking the wallets that depend on them. The public key of a hardened leaf is exported as
silently as any other. The ERC number follows the coin type, as ERC-601 does under `43'`. It costs one
hardened derivation and lets a signer scope its policy to this scheme alone.

**Chain ID in the path.** A key that is `ACTIVE` in accounts on two chains is burned on both by a single
operation. With the chain in the path, the keys of one chain do not exist on another, so cross-chain reuse is
ruled out by construction. Vault numbering becomes deterministic as well: seed plus chain gives the vaults, with
no record to keep.

**Replacement check on the signer.** The signed operation names the replacement and the signer can display it, but a
user cannot tell their own hex address from an attacker's. Signer requirement 4 moves the comparison into the device,
which can derive `(c, v, L, j)` itself once the host has told it `j`.

**Why the replacement is not always `i + 1`.** A fixed successor is simplest, but it fails after a
reorganization. Suppose key `i` signs an operation naming `i + 1`, key `i + 1` signs the next one, and both are
then reorganized out. The account is back at key `i`, and key `i + 1` has a public signature. Naming `i + 1`
again would activate a key whose public key is already known. The alternative is to wait for finality before
every next signature, which costs about 15 minutes per operation. The ERC instead lets the wallet skip to an
index that has never signed, and makes the wallet's record the authority on which those are. The skip should
stay within the discovery gap so that a wallet restored from the seed still finds the key.

## Backwards Compatibility

This ERC introduces a new purpose number `P`. Along with the path shape and the ranges, it SHALL be
registered as a SLIP, so that signer vendors have one reference for the pattern.
The number SHOULD be chosen outside the ranges BIP-43 and existing SLIPs already use. Signers must recognise the
subtree and apply the [Signer requirements](#signer-requirements). That is a firmware update on every hardware
signer. Until a signer ships one, it cannot be used with this ERC: it either rejects the path or, worse, accepts
it without the policy.

## Test Cases

TBD

## Reference Implementation

```python
EMERGENCY, ROTATING = 0, 1
PURPOSE = None  # TBD: the purpose number assigned to this ERC
ERC = None  # TBD: this ERC's number

def path(chain_id: int, vault: int, lane: int, index: int) -> str:
    return f"m/{PURPOSE}'/60'/{ERC}'/{chain_id}'/{vault}'/{lane}'/{index}'"
```

The factory arguments of a new vault are `[path(c, v, ROTATING, 0), path(c, v, EMERGENCY, 0)]`
turned into addresses. Any BIP-32 library derives the key; with a hardware signer, the path is passed to the
device as is.

## Security Considerations

**Public key export.** Current hardware wallets from both major vendors export extended public keys under `m/44'/60'`
to the host with no further on-device confirmation once the PIN and passphrase, if set, have been entered, because
wallets such as MetaMask rely on that to list addresses. Under the threat this ERC addresses, a public key is all an
attacker needs, so an exported extended public key exposes every key under its node before any of them has signed. If
the children are non-hardened, it reveals their public keys directly. If they are hardened, a key-recovery attacker breaks
the node's own public key and derives them with the chain code. That is why signer requirement 1 forbids export
anywhere under the subtree. A signer that implements the subtree without requirement 1 gives no protection.

**Replacement substitution.** A signer cannot tell whether a replacement address belongs to the user's seed
unless it derives the replacement itself. Host software that substitutes its own replacement gets a valid
signature, which hands over the account. Signer requirement 4 closes the gap. Until signers implement it, the
only mitigation is for the wallet to let the user display the replacement's address on the signer, derived
there from its path.

**Exposure window.** A one-time key exposes its public key from the moment its operation leaves the wallet.
Inclusion does not end the exposure. Until the block is final, a reorganization, accidental or deliberate, can
remove the operation and return the signing key to `ACTIVE` with its public key known. The window therefore runs
until finality: about 15 minutes (two epochs) after inclusion on Ethereum mainnet, and longer on chains whose
finality depends on settlement elsewhere. It is longer still if the operation is withheld. Wallets SHOULD
replace a pending operation quickly, signing the replacement with the same key. They SHOULD prefer submission
paths that do not broadcast the operation publicly before inclusion.

**Strength of an address.** A key that has not signed is protected only by its address. Finding a key for a
given address takes about `2^160` work classically, and about `2^80` iterations of Grover's algorithm on a
quantum computer, each of which computes a public key and its hash. Rotating keys rely on this bound only
until they sign. The emergency key relies on it for the whole life of the account. This ERC does not raise
that bound, which is one more reason not to present the scheme as protection against quantum computers in
particular.

**Equal authority.** Every active key can do everything, including retiring other keys and upgrading the
account. The emergency lane is a convention about where keys are kept, not a privilege. An attacker who obtains
any active key before it is retired has the authority of that key.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
