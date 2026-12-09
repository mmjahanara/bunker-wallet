---
eip: TBD
title: One-Time Key Derivation for Smart Accounts
description: Hardware-wallet compatible BIP-32 paths for accounts that never reuse an ECDSA key
author: TBD
discussions-to: TBD
status: Draft
type: Standards Track
category: ERC
created: 2026-12-09
---

## Abstract

This ERC specifies how a wallet derives the keys of a **one-time-key account**: a smart account in which every
ECDSA key signs exactly one operation, and that operation names the key that replaces it. All keys come from the
user's existing BIP-39 seed through ordinary BIP-32/BIP-44 paths that hardware wallets accept with their default
safety settings. Any compliant wallet or emergency tool can therefore find an account and its current keys from
the seed alone, using only public on-chain state. The ERC also defines the one read-only function an account must
expose for that recovery, and the rules wallets must follow so the derivation does not undo the security of
one-time keys.

## Motivation

A secp256k1 public key is revealed by its first signature. If quantum computers can eventually recover private
keys from public keys, every key that has ever signed is at risk. Before the first signature, a key is protected
by a 160-bit hash: its address. An account that signs with each key only once, and retires the key in the same
operation, only exposes a public key while that operation is waiting to be included. That reduces the exposure
window to inclusion time, with today's hardware signers and today's EVM, and without post-quantum signatures.

Such an account needs a new key for every operation. If wallets choose those keys in their own ways:

- a user can't recover their account with another wallet, or with an emergency tool that is independent of the
  wallet that created it;
- keys may land on paths a hardware wallet refuses, or that it only signs after weakening its safety checks;
- keys may collide with the paths ordinary wallets use on the same seed, so a key the account still relies on
  may already have signed as a normal address;
- BIP-32 non-hardened derivation can let one broken key reveal all the others (see
  [Security Considerations](#security-considerations)).

This ERC fixes one derivation that avoids these problems and works on every Trezor model with default safety
checks. It uses no new backup material: the user's existing seed, plus an optional passphrase, is all they need.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT
RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Definitions

- **Seed**: a BIP-39 seed (mnemonic plus optional passphrase) held by the user's signer.
- **Vault** `v`: one one-time-key account on one chain, identified by an integer `0 ≤ v ≤ 89`.
- **Lane** `L`: a sequence of keys within a vault. `L = 0` is the **rotating lane**: the keys the user's normal
  wallet signs operations with. `L = 1` is the **exit lane**: keys used only by an emergency exit tool.
- **Index** `i`: a key's position in its lane, `0 ≤ i ≤ 1,000,000`.
- **One-time key**: a key that signs exactly one operation. That operation retires the key and activates the key
  at index `i + 1` of the same lane.
- **Key states**: `UNUSED = 0` (never authorized), `ACTIVE = 1` (may sign one operation), `RETIRED = 2` (has
  signed; can never be authorized again).

### Derivation paths

The key `(v, L, i)` is derived with BIP-32 from the seed at the following path, with `a = 100 − v`:

| Profile | Path | Notes |
|---------|------|-------|
| `strict` (default) | `m/44'/60'/a'/L/i` | Accepted by hardware wallets that enforce BIP-44 shape, including Trezor with default safety checks |
| `hardened` | `m/44'/60'/a'/L'/i'` | Every key on its own hardened branch; OPTIONAL |

The address of a key is the standard Ethereum address of its public key.

A vault MUST use a single profile for its whole life. Wallets MUST support `strict` and MAY support `hardened`.

### Initial keys and succession

1. A vault's account MUST be created with exactly the two keys `(v, 0, 0)` and `(v, 1, 0)` as its initial ACTIVE
   keys, in that order where an order is needed (e.g. as factory arguments).
2. When the key `(v, L, i)` signs an operation, the operation MUST name `(v, L, i + 1)` as its successor.
3. A wallet MUST NOT name any other successor, and MUST NOT go back to a lower index.

### Account interface

For recovery, a compliant account MUST expose:

```solidity
/// @notice The state of `key` in this account: 0 = UNUSED, 1 = ACTIVE, 2 = RETIRED.
function keyState(address key) external view returns (uint8);
```

The account MUST NOT move a key from `RETIRED` to any other state, and MUST NOT move a key from `ACTIVE` back to
`UNUSED`. How the account validates signatures and binds the successor into the signed message is outside the
scope of this ERC.

### Wallet requirements

A wallet that derives keys by this ERC:

1. MUST NOT request, store or transmit an extended public key at or above the vault node `m/44'/60'/a'`, or at
   `m/44'/60'/a'/L` in the `strict` profile. It SHOULD request one address at a time from the signer.
2. MUST bind each vault to one chain, and MUST NOT authorize a vault's keys in an account on a second chain. It
   SHOULD record which vault is bound to which chain and refuse to reuse one.
3. Before signing with a key, and before naming a key as successor, SHOULD check that the key's address has never
   sent a transaction as an EOA on the chain (`eth_getTransactionCount` is `0`), and MUST refuse if it has.
4. MUST NOT use vault numbers above 89, so accounts `0'` to `10'` stay free for ordinary wallets.
5. SHOULD let the user display the successor's address on the signer itself, derived there from its path, so the
   user can check it against the successor named in the message they sign.

### Recovery

Given a seed, a profile, a chain and a way to compute the account address from its initial keys (for example a
CREATE2 factory's `getAddress`), a wallet finds an account's current keys as follows:

```
for v in 0..89:
    A = accountAddress(key(v, 0, 0), key(v, 1, 0))
    if A has code on the chain:
        for L in (0, 1):
            # states along a lane are monotone: RETIRED ... RETIRED, ACTIVE, UNUSED ... UNUSED
            i = first index such that A.keyState(address(key(v, L, i))) != RETIRED
            if A.keyState(address(key(v, L, i))) == ACTIVE:
                the current key of lane L is (v, L, i)
            else if i > 0:
                lane L is broken: key i-1 named a successor not derived from this seed
```

Because the states are monotone, the first non-RETIRED index can be found with an exponential search followed by
a binary search, in about `2 · log2(n)` lookups after `n` operations.

A vault whose account is not yet deployed has, by definition, `(v, 0, 0)` and `(v, 1, 0)` ACTIVE and every other
key UNUSED.

## Rationale

**Hardware-wallet path rules.** Trezor firmware, with default ("strict") safety checks, signs Ethereum messages
only for a few path shapes. The BIP-44 shape is `m/44'/coin'/account'/change/index` with `account' ≤ 100'`
(hardened), `change ∈ {0, 1}` and `index ≤ 1,000,000`, both non-hardened. A per-key hardened counter such as
`m/44'/60'/(10000 + n)'/…`, or a chain ID in the `change` slot, is refused. The only workaround is a safety-check
setting that warns on every signature and relaxes other protections. This ERC therefore uses:

- the **address index** for the per-key counter (a million operations per lane);
- the **change** slot for the lane, which has exactly the two values needed;
- the **account** slot for the vault, so vaults are separated by hardened derivation.

**No chain ID in the path.** There is no room for it in the shape above. Keeping one vault per chain gives the
same separation, provided wallets follow requirement 2. A consequence is that a user's accounts have different
addresses on different chains. Using the same keys across chains to get the same address would expose a key on
one chain while it is still ACTIVE on another.

**Accounts counted down from `100'`.** Ordinary wallets use low account numbers on the same seed: `m/44'/60'/0'/0/i`
(MetaMask, Trezor Suite), `m/44'/60'/a'/0/0` for small `a` (Ledger Live), `m/44'/60'/0'/i` (legacy). Starting at
`100'` and reserving `0'…10'` makes a collision unlikely. Wallet requirement 3 catches the rest.

**Both lanes in one account node.** The exit lane exists so an emergency tool can work without the normal
wallet's state. It is not a second security factor: both lanes come from the same seed and have the same power
over the account, so putting them under different hardened accounts would add nothing.

**Index-based successors.** A successor that is always "the next index" is what makes recovery a search over
public state, with no record to keep and no wallet-specific metadata.

**Optional `hardened` profile.** It removes the non-hardened sibling risk entirely (see Security Considerations)
at the cost of today's Trezor compatibility. It is included so wallets and signers that allow it can use it now,
and so a small firmware change (allowing `m/44'/60'/[0-100]'/[0,1]'/[0-1000000]'`) would make it the better
default.

## Backwards Compatibility

The ERC introduces no new derivation function, purpose number or signer message. All paths are valid BIP-32 paths
in the existing BIP-44 Ethereum namespace and work with current signers. The only interaction with existing
wallets is the shared namespace, discussed in the Rationale and covered by wallet requirements 3 and 4.

## Test Cases

Seed: the mnemonic `all all all all all all all all all all all all`, no passphrase. With the same code, the
standard path `m/44'/60'/0'/0/0` gives `0x73d0385F4d8E00C5e6504C6030F47BF6212736A8`, the address hardware-wallet
test suites list for this seed.

| Vault | Lane | Index | Profile | Path | Address |
|------:|------|------:|---------|------|---------|
| 0 | rotating | 0 | strict | `m/44'/60'/100'/0/0` | `0x7Efb3A04f9CDDb1089Cb37885A302b81B92AaCe7` |
| 0 | rotating | 1 | strict | `m/44'/60'/100'/0/1` | `0x36Ee9D18590c04e2DAF800c0e1CdC2738746B553` |
| 0 | rotating | 2 | strict | `m/44'/60'/100'/0/2` | `0x6eC5F24397d3c8e351719401bF46A3e5E55Bc4D3` |
| 0 | exit | 0 | strict | `m/44'/60'/100'/1/0` | `0xdD26F641CA64eFb37C8ed759A481f3ca454A6aF5` |
| 0 | exit | 1 | strict | `m/44'/60'/100'/1/1` | `0x553BcaF8D50d36668FD5a5BEf337dD56f6a97158` |
| 5 | rotating | 0 | strict | `m/44'/60'/95'/0/0` | `0xD36cb86f51539f89Dac571e7DFbd2f0709397812` |
| 5 | exit | 0 | strict | `m/44'/60'/95'/1/0` | `0xf736D9189392B74F9d257A7DF63e705aBe179573` |
| 89 | rotating | 1000000 | strict | `m/44'/60'/11'/0/1000000` | `0xe7B8F25279e4635D03092E17b53fBC58910Dc215` |
| 0 | rotating | 0 | hardened | `m/44'/60'/100'/0'/0'` | `0x4ebC44A60d1554895d7b159e2DCC1699641Ec61A` |
| 0 | rotating | 1 | hardened | `m/44'/60'/100'/0'/1'` | `0xa9b7860DceDd238bd4dBaaaaD0E08BEC398835e9` |
| 0 | exit | 0 | hardened | `m/44'/60'/100'/1'/0'` | `0x4e5a8a0b83751257f501184Ec433b270ef159897` |

The `strict` rows were also derived on a Trezor Safe 5 emulator (firmware 2.13.1, default safety checks), which
gave the same addresses. The same device refused the `hardened` path with "Forbidden key path".

## Reference Implementation

```python
from dataclasses import dataclass

HARDENED = 0x8000_0000
ROTATING, EXIT = 0, 1
MAX_VAULT, MAX_INDEX = 89, 1_000_000


@dataclass(frozen=True)
class KeyId:
    vault: int
    lane: int
    index: int
    profile: str = "strict"  # or "hardened"

    def __post_init__(self):
        assert 0 <= self.vault <= MAX_VAULT
        assert self.lane in (ROTATING, EXIT)
        assert 0 <= self.index <= MAX_INDEX
        assert self.profile in ("strict", "hardened")

    def next(self) -> "KeyId":
        return KeyId(self.vault, self.lane, self.index + 1, self.profile)

    def path(self) -> str:
        a = 100 - self.vault
        if self.profile == "strict":
            return f"m/44'/60'/{a}'/{self.lane}/{self.index}"
        return f"m/44'/60'/{a}'/{self.lane}'/{self.index}'"


def initial_keys(vault: int, profile: str = "strict") -> tuple[KeyId, KeyId]:
    return KeyId(vault, ROTATING, 0, profile), KeyId(vault, EXIT, 0, profile)


def current_key(vault: int, lane: int, profile: str, key_state) -> KeyId:
    """key_state(KeyId) -> 0 | 1 | 2, read from the account. Exponential + binary search."""
    state = lambda i: key_state(KeyId(vault, lane, i, profile))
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
    return KeyId(vault, lane, lo, profile)
```

Any BIP-32 library turns `path()` into a key; with a hardware signer, the path is passed to the device as is.

## Security Considerations

**Non-hardened siblings.** In BIP-32, a parent extended public key together with any one non-hardened child
private key reveals the parent private key, and with it every sibling. Under the threat this ERC addresses,
every retired key's private key eventually becomes known, because its public key is on chain. In the `strict`
profile, anyone holding the extended public key of `m/44'/60'/a'` (or `m/44'/60'/a'/L`) could therefore compute
every key of the vault, past and future, from one broken key. Some hardware wallets export these extended public
keys to the host without on-device confirmation, so an attacker could collect them now and use them later. Wallet
requirement 1 exists because of this, and it is why the `hardened` profile is defined. The `hardened` profile is
not affected.

**Cross-chain reuse.** If a vault's keys are ACTIVE in accounts on two chains, the first signature on one chain
exposes a key that is still ACTIVE on the other. Wallet requirement 2 forbids this. Nothing on chain can enforce
it.

**Successor substitution.** A signer cannot tell whether a successor address belongs to the user's seed. Host
software that substitutes its own successor gets a valid signature that hands over the account. Wallets SHOULD
show the successor on the signer (wallet requirement 5), and accounts SHOULD use a signed message format in
which signers display the successor clearly. A signer could also derive `(v, L, i + 1)` itself and mark the
successor as the user's own key; that would need a firmware change.

**Exposure window.** One-time keys still expose each public key between broadcast and inclusion, and longer if
the operation is withheld or reorganized out. That window is outside the scope of the derivation, but wallets
SHOULD replace a pending operation quickly (the replacement is signed by the same key) and SHOULD prefer
submission paths that do not broadcast the operation publicly before inclusion.

**Shared namespace.** Paths of this ERC can be derived by any wallet holding the seed. A key that another wallet
used to sign an ordinary transaction is already exposed. Wallet requirement 3 detects this on the account's
chain, but not on other chains.

**Passphrases.** A BIP-39 passphrase gives a different seed and therefore different keys and accounts. Users must
keep the passphrase to recover.

## Appendix A: Chain separation and one address across chains (non-normative)

This appendix records two ideas explored during drafting. Neither is part of the specification. Both work on
current hardware wallets without firmware changes. A.1 is an alternative way to give each chain its own keys.
A.2 lets an account keep the same address on every chain while each chain still has its own keys; it works with
either the vault numbers of the main text or A.1.

### A.1 Chain separation by passphrase

Its usability costs keep it out of the main text.

**Idea.** Instead of giving each chain its own vault number, give each chain its own BIP-39 passphrase, built from
a public convention, for example:

```
passphrase = "bunker:chain=" || decimal(chainId)
```

The paths of this ERC are then used unchanged inside that passphrase wallet. The passphrase is not a secret: the
mnemonic remains the only secret, and anyone who knows the convention can recover the keys from it.

**Properties.**

- *Independent seeds per chain.* BIP-39 derives the seed with PBKDF2 over the mnemonic and the passphrase, so the
  seeds of two chains are unrelated. Breaking every key on one chain, together with every extended public key
  there, reveals nothing about another chain. This is stronger than separation by a hardened path component.
- *No field-size limit.* Trezor accepts passphrases up to 50 bytes, so more than the chain can be encoded, e.g.
  `bunker:chain=8453:vault=0`. Distinct strings give distinct seeds, so there are no collisions.
- *No overlap with the user's ordinary wallet.* Bunker keys live in a different seed from the user's everyday EOAs,
  so they cannot collide with EOA paths or with other conventions for the same seed.
- *Visible on the device.* Trezor shows the passphrase for confirmation, so the user sees which chain the key
  belongs to.
- *No firmware change.* The host can supply the passphrase; the device asks for confirmation.

**Costs.**

1. *Confirmations.* Each chain is a separate passphrase session confirmed on the device (three screens on a Trezor
   Safe 5). Anything that needs keys from many chains at once, such as committing to a list of chains so the
   account has the same address everywhere, needs one confirmation per chain.
2. *Users with their own passphrase.* The bunker passphrase would have to extend the user's secret passphrase.
   Either the host learns that secret, which defeats its purpose, or the user types the full string on the device
   for every session.
3. *Signer support varies.* Not every signer lets the host supply a passphrase. On such signers the user would
   type the convention string on the device, which is slow and error-prone.
4. *Exact encoding.* The string must be specified byte for byte (ASCII only, so BIP-39's NFKD normalization does
   not change it) so that another wallet recovers the same keys.
5. *Same address across chains is not solved.* As with vault numbers, keys differ per chain, so the account
   address still differs unless the account commits to all chains' keys (A.2).

**Test vectors.** Mnemonic `all all all all all all all all all all all all`, path `m/44'/60'/100'/0/0` (vault 0,
rotating key #0), checked against a Trezor Safe 5 emulator (firmware 2.13.1) with the passphrase supplied by the
host:

| Passphrase | Signer address (rotating key #0, an EOA key, not the account) |
|---|---|
| (none) | `0x7Efb3A04f9CDDb1089Cb37885A302b81B92AaCe7` |
| `bunker:chain=1` | `0x15Bc1BDf54B1e3a3da74C083D0cFF1343CEc95b3` |
| `bunker:chain=8453` | `0x7C3Ec26ecd3F9E8218fc8b85e2e09a0Ac815b7d3` |

### A.2 Committing to a chain list

**Problem.** Per-chain keys and one address pull in opposite directions. A counterfactual account address is
computed from its initial keys, `CREATE2(factory, salt, initcode(initial keys))`, so if the keys differ per chain,
so does the address. Users and applications expect one address on every chain.

**Idea.** Make the address commit to the keys of *every* chain at once. At creation, the user picks a list of
chains and assigns each its own key set: chain number `k` in the list uses vault `k` (or, with A.1, its own
passphrase). The wallet builds a Merkle tree with one leaf per chain:

```
leaf_k = keccak256(abi.encode(chainId_k, rotatingKey0_k, exitKey0_k))
root   = MerkleRoot(leaf_0, ..., leaf_{n-1})
account address = CREATE2(factory, salt, initcode(root))
```

The address depends only on `root`, so it is the same on every chain in the list. To deploy on chain `C`, anyone
submits `C`'s leaf and its Merkle proof. The account checks the proof against `root` and requires
`chainId == block.chainid`, then activates that chain's two keys. Everything afterwards follows the main
specification.

**Properties.**

- *One root secret.* All keys of all chains come from the same seed.
- *Same address on every listed chain.*
- *Chain separation enforced on chain.* A leaf for one chain cannot initialize the account on another, so the rule
  that a vault is never used on two chains is enforced by the contract rather than by wallet discipline.
- *Safe against front-running.* Anyone can deploy, but only with the user's own keys and only for the chain the
  leaf names.
- *Nothing is exposed.* Leaves contain addresses only; no public key is revealed before its first signature.
- *No device interaction with vaults.* Hardware wallets return Ethereum addresses to the host without on-device
  confirmation, so building the tree for 60 chains (120 addresses) takes seconds and no taps. With A.1, every
  chain needs its own passphrase confirmation, which is why vault numbers are the better fit.
- *Small cost.* A Merkle proof of a few hundred bytes at deployment, and one more stored word.

**Costs.**

1. *The list is fixed at creation.* A chain added later cannot get the same address. Reserving chain IDs in
   advance helps but cannot cover unknown future chains. This limit is fundamental without cross-chain state: if
   unassigned "spare" leaves could be claimed on any chain later, a quantum attacker could break a slot key already
   used on one chain and claim the user's address on a chain where it is not yet deployed. Only leaves bound to a
   chain ID in advance avoid this. An open-ended list needs cross-chain state (for example an L1 keystore) or
   hash-based signatures for claiming new chains.
2. *Recovery needs the list.* The seed alone no longer gives the root. Two complementary fixes: a default chain
   list defined by the standard, so that the seed plus "default list v1" recomputes everything; and the factory
   emitting the full list in an event on every deployment, indexed by a key derivable from the seed (for example
   rotating key #0 of the first leaf), so the seed plus any chain where the account exists recovers the list.
3. *Capacity.* The third path component allows about 90 vaults per seed, so at most about 90 chains across all of
   a user's accounts. Splitting each vault's index range among several chains (for example 100 chains of 10,000
   operations each) raises this, at the cost of separating those chains only by non-hardened derivation, which
   brings back the extended-public-key caveat between them.
4. *Funds sent to an unlisted chain are lost.* The address exists on every chain, but it can only be deployed on
   chains in the list.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
