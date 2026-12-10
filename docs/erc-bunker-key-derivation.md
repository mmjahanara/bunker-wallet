---
eip: TBD
title: One-Time Key Derivation for Smart Accounts
description: Hardened BIP-32 paths and a signer policy for accounts that never reuse an ECDSA key
author: TBD
discussions-to: TBD
status: Draft
type: Standards Track
category: ERC
created: 2026-12-09
---

## Abstract

This ERC specifies how a wallet derives the keys of a **one-time-key account**: a smart account in which every
ECDSA key signs exactly one operation, naming the key that replaces it. All keys come from the user's existing
BIP-39 seed. They live under a purpose of their own, with every level hardened and the chain ID in the path, so
that a compliant wallet can find an account and its current keys from the seed and public on-chain state alone.

Around the derivation, the ERC defines the one read-only function an account must expose for key discovery, the
rules a wallet must follow and the policy a signer must apply to the subtree. The signer policy is what makes
the derivation safe: without it, a host could export the public keys before they ever sign.

## Motivation

A secp256k1 public key is revealed by its first signature. Should quantum computers one day recover private
keys from public keys, every key that has ever signed will be at risk. Before its first signature, a key is
protected by a 160-bit hash: its address. An account that signs with each key only once, retiring it in the same
operation, exposes a public key for no longer than that operation waits for inclusion. The exposure window
shrinks to inclusion time. This works with today's hardware signers, on today's EVM, without post-quantum
signatures.

Such an account needs a fresh key for every operation. If each wallet chose those keys in its own way, four
problems would follow:

- A user could not find their account with another wallet, nor with an emergency tool independent of the wallet
  that created it.
- Keys could land on paths a hardware wallet refuses.
- Keys could collide with the paths ordinary wallets use on the same seed. A key the account still relies on
  might already have signed as a normal address.
- Keys could share a non-hardened parent. Signers export the extended public key of such a parent to the host
  without confirmation. That reveals every public key under it, which defeats the scheme (see
  [Security Considerations](#security-considerations)).

This ERC fixes one derivation that avoids all four. It uses no new backup material: the user's existing seed,
plus their passphrase if they use one, is all they need.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT
RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Definitions

- **Seed**: a BIP-39 seed (mnemonic plus optional passphrase) held by the user's signer.
- **Chain** `c`: the EIP-155 chain ID of the chain an account is deployed on.
- **Vault** `v`: one one-time-key account on one chain. Vaults are numbered per chain, from `0`.
- **Lane** `L`: a sequence of keys within a vault. `L = 0` is the **rotating lane**: the keys the user's normal
  wallet signs with. `L = 1` is the **exit lane**: keys used only by an emergency exit tool.
- **Index** `i`: a key's position in its lane.
- **One-time key**: a key that signs exactly one operation. That operation retires the key and activates the key
  at index `i + 1` of the same lane.
- **Key states**: `UNUSED = 0` (never authorized), `ACTIVE = 1` (may sign one operation), `RETIRED = 2` (has
  signed; can never be authorized again).

### Derivation path

Let `P` be the purpose number assigned to this ERC (TBD, see
[Backwards Compatibility](#backwards-compatibility)). The key `(c, v, L, i)` is derived with BIP-32 from the seed
at:

```
m / P' / 60' / c' / v' / L' / i'
```

Every level is hardened. The ranges are:

| Component | Range |
|-----------|-------|
| `c` | `0 ≤ c < 2^31` |
| `v` | `0 ≤ v ≤ 100` |
| `L` | `0` or `1` |
| `i` | `0 ≤ i ≤ 1,000,000` |

The first level is this ERC's purpose, as in BIP-43. The second is the SLIP-44 coin type for Ethereum. The address
of a key is the standard Ethereum address of its public key.

A chain ID that does not fit in a hardened index (`c ≥ 2^31`) is not supported. A future revision MAY define an
encoding for such chains.

### Initial keys and succession

1. A vault's account MUST be created with exactly two initial ACTIVE keys, `(c, v, 0, 0)` and `(c, v, 1, 0)`,
   in that order wherever an order is needed (for example as factory arguments).
2. When the key `(c, v, L, i)` signs an operation, the operation MUST name `(c, v, L, i + 1)` as its successor.
3. A wallet MUST NOT name any other successor. It MUST NOT go back to a lower index.

### Account interface

For key discovery, a compliant account MUST expose:

```solidity
/// @notice The state of `key` in this account: 0 = UNUSED, 1 = ACTIVE, 2 = RETIRED.
function keyState(address key) external view returns (uint8);
```

The account MUST NOT move a key from `RETIRED` to any other state. It MUST NOT move a key from `ACTIVE` back to
`UNUSED`.

The account MUST authenticate operations with EIP-712 typed data. The domain `chainId` MUST be the chain the
account is deployed on. The typed data MUST include the successor's address as a field. Signature validation
beyond that is outside the scope of this ERC.

### Wallet requirements

A wallet that derives keys by this ERC:

1. MUST create a new vault on chain `c` at the lowest `v` whose account is not yet deployed on `c`, that is,
   whose address has no code. It SHOULD NOT create a vault while the previous one on the same chain has no
   operation yet.
2. SHOULD check, before signing with a key or naming it as successor, that its address has never sent a
   transaction as an EOA on the chain (`eth_getTransactionCount` is `0`). It MUST refuse if it has.
3. SHOULD let the user display the successor's address on the signer, derived there from its path.

### Signer requirements

A signer, whether a hardware wallet or any other device holding the seed, that supports this ERC MUST apply the
following policy to every path under `m/P'`:

1. MUST NOT return a public key or extended public key for any node at or below `m/P'`, to any host, with or
   without confirmation. It MAY return addresses.
2. MUST accept the path shape of this ERC with its ranges. It MUST reject any other path under `m/P'`.
3. MUST sign only EIP-712 typed data with these keys, and only when the domain `chainId` equals the `c`
   component of the path. It MUST NOT sign raw hashes, EIP-191 personal messages or transactions with them.
4. SHOULD derive the successor `(c, v, L, i + 1)` itself, compare it with the successor in the typed data, and
   tell the user whether the successor belongs to their seed. It MAY refuse to sign when it does not.

### Key discovery

Given a seed, a chain and a way to compute an account address from its initial keys (for example a CREATE2
factory's `getAddress`), a wallet finds the accounts on chain `c` as follows:

```
for v in 0..100:
    A = accountAddress(key(c, v, 0, 0), key(c, v, 1, 0))
    if A has no code on chain c:
        stop                       # vault numbers are contiguous (wallet requirement 1)
    for L in (0, 1):
        # states along a lane are monotone: RETIRED ... RETIRED, ACTIVE, UNUSED ... UNUSED
        i = first index such that A.keyState(address(key(c, v, L, i))) != RETIRED
        if A.keyState(address(key(c, v, L, i))) == ACTIVE:
            the current key of lane L is (c, v, L, i)
        else if i > 0:
            lane L is broken: key i-1 named a successor not derived from this seed
```

Because the states along a lane are monotone, the first non-RETIRED index can be found with an exponential
search followed by a binary search: about `2 · log2(n)` lookups after `n` operations. Address requests need no
on-device confirmation on current hardware wallets.

A vault whose account is not yet deployed has, by definition, `(c, v, 0, 0)` and `(c, v, 1, 0)` ACTIVE and every
other key UNUSED.

## Rationale

**A dedicated subtree.** The security of one-time keys rests on a single condition: no public key leaves the
signer before its one signature. Under the BIP-44 Ethereum namespace, a signer cannot enforce that. Wallets such
as MetaMask derive addresses from an extended public key the device exports without confirmation, so a signer
cannot refuse that export without breaking them. A subtree no other wallet uses lets a signer apply a stricter
policy with no collateral damage. That is the reason for signer requirement 1, and for a purpose of this ERC's
own.

**A purpose of its own.** The purpose level is where BIP-43 puts the scheme identifier, and where signer path
policies are scoped. Using it identifies this scheme at the first component, without building on any existing
Ethereum derivation namespace. The coin type is kept at the second level so the pattern has the familiar
`purpose'/coin_type'` prefix.

**Everything hardened.** In BIP-32, the extended public key of a node yields the public key of every non-hardened
descendant. With every level hardened, no node reveals another key. Hardening alone is not enough, though: the
extended public key of a hardened leaf is still that key's public key. Signer requirement 1 covers that case.

**Chain ID in the path.** A key that is ACTIVE in accounts on two chains is burned on both by a single operation.
With the chain in the path, the keys of one chain simply do not exist on another, so cross-chain reuse is ruled
out by construction rather than by wallet discipline. Vault numbering becomes deterministic as well: seed plus
chain gives the vaults, with no record to keep. Hardware wallets today derive one key set for every EVM chain
and put the chain ID only in the signed message. That is fine for ordinary accounts, and one more reason this
scheme belongs in a subtree of its own.

A hardened index holds `2^31` values, while EIP-155 chain IDs are unbounded. Chains with larger IDs are rare, so
this revision leaves them out rather than add a second shape.

**Bounded ranges.** The caps on `v` and `i` serve discovery and signer policy: a tool can enumerate the subtree,
and a signer can reject anything outside it. They are not storage limits. A vault with a million operations on
one lane can open another vault.

**Both lanes in one vault.** The exit lane exists so an emergency tool can work without the normal wallet's
state. It is not a second security factor. Both lanes come from the same seed and hold the same power over the
account, so putting them under different vaults would add nothing.

**Index-based successors.** The successor is always the next index. That is what makes key discovery a search
over public state, with no record to keep and no wallet-specific metadata.

**Successor check on the signer.** The signed message names the successor and the signer shows it, but a user
cannot tell their own hex address from an attacker's. Wallet requirement 3 lets them compare it with an address
the device derives, which few will do. Signer requirement 4 moves the comparison into the device, which can
derive `(c, v, L, i + 1)` itself. This is a separate feature from the path policy, which is why it is a SHOULD.

## Backwards Compatibility

This ERC introduces a new purpose number `P`, but no new derivation function or signer message. The purpose,
the path shape and the ranges SHALL be registered as a SLIP before this ERC leaves Draft, so that signer vendors
have one reference for the pattern. The number SHOULD be chosen outside the ranges BIP-43 and existing SLIPs
already use.

Signers must recognise the subtree and apply the [Signer requirements](#signer-requirements). None does so at the
time of writing.

The subtree is disjoint from BIP-44, so keys of this ERC never collide with a user's existing addresses. A vault
number has no relation to a BIP-44 account number. A wallet MAY present vault `v` alongside BIP-44 account `v` as
a convention, but nothing in the derivation ties the two together.

## Test Cases

Test vectors will be added once the purpose number is assigned, since `P` is a path component. No signer
implements the subtree yet, so the vectors will be software-derived until one does.

## Reference Implementation

```python
from dataclasses import dataclass

HARDENED = 0x8000_0000
ROTATING, EXIT = 0, 1
MAX_VAULT, MAX_INDEX = 100, 1_000_000
PURPOSE = None  # TBD: the purpose number assigned to this ERC


@dataclass(frozen=True)
class KeyId:
    chain_id: int
    vault: int
    lane: int
    index: int

    def __post_init__(self):
        assert 0 <= self.chain_id < HARDENED
        assert 0 <= self.vault <= MAX_VAULT
        assert self.lane in (ROTATING, EXIT)
        assert 0 <= self.index <= MAX_INDEX

    def next(self) -> "KeyId":
        return KeyId(self.chain_id, self.vault, self.lane, self.index + 1)

    def path(self) -> str:
        return f"m/{PURPOSE}'/60'/{self.chain_id}'/{self.vault}'/{self.lane}'/{self.index}'"


def initial_keys(chain_id: int, vault: int) -> tuple[KeyId, KeyId]:
    return KeyId(chain_id, vault, ROTATING, 0), KeyId(chain_id, vault, EXIT, 0)


def current_key(chain_id: int, vault: int, lane: int, key_state) -> KeyId:
    """key_state(KeyId) -> 0 | 1 | 2, read from the account. Exponential + binary search."""
    state = lambda i: key_state(KeyId(chain_id, vault, lane, i))
    lo, hi = 0, 1  # every index below lo is RETIRED
    while state(hi - 1) == 2:
        lo, hi = hi, min(hi * 2, MAX_INDEX + 1)
    while lo < hi - 1:
        mid = (lo + hi - 1) // 2
        if state(mid) == 2:
            lo = mid + 1
        else:
            hi = mid + 1
    if state(lo) != 1:
        raise ValueError("lane broken" if lo > 0 else "no such vault")
    return KeyId(chain_id, vault, lane, lo)


def new_vault(chain_id: int, deployed) -> int:
    """Wallet requirement 1. deployed(rotating0: KeyId, exit0: KeyId) -> bool."""
    for v in range(MAX_VAULT + 1):
        if not deployed(*initial_keys(chain_id, v)):
            return v
    raise ValueError("no free vault")
```

Any BIP-32 library turns `path()` into a key. With a hardware signer, the path is passed to the device as is.

## Security Considerations

**Public key export.** Current hardware wallets export extended public keys under `m/44'/60'` to the host
without PIN, passphrase or on-device confirmation, because wallets such as MetaMask rely on that to list
addresses. A hardware-wallet developer has demonstrated a silent export by host software (proof of concept: TBD).
Under the threat this ERC addresses, a public key is all an attacker needs. One such export of a node with
non-hardened children would be a complete break, with no key having signed. This ERC avoids it in two ways. Every
level is hardened, so no node reveals another key. Signer requirement 1 forbids the export under the subtree at
any depth, leaves included. A signer that implements the subtree without requirement 1 gives no protection.

**Chain binding.** The chain ID in the path is a guarantee only because signer requirement 3 makes the device
refuse to sign for another chain with that key. A signer that signs raw hashes, or one that ignores the typed-data
domain, lets a host burn a key on one chain while it is ACTIVE on another.

**Successor substitution.** A signer cannot tell whether a successor address belongs to the user's seed unless it
derives the successor itself. Host software that substitutes its own successor gets a valid signature, which hands
over the account. Signer requirement 4 closes the gap. Until signers implement it, wallet requirement 3 is the
only mitigation.

**Exposure window.** One-time keys still expose each public key between broadcast and inclusion, and for longer
if the operation is withheld or reorganized out. That window is outside the scope of the derivation. Wallets
SHOULD replace a pending operation quickly (the replacement is signed by the same key) and SHOULD prefer
submission paths that do not broadcast the operation publicly before inclusion.

**Shared seed.** Any wallet holding the seed can derive the subtree. It is disjoint from the paths ordinary
wallets use, so a collision with an existing EOA is not expected. Wallet requirement 2 catches one anyway, on the
account's chain.

**Passphrases.** A BIP-39 passphrase gives a different seed, hence different keys and accounts. Users must keep
the passphrase to find them again.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
