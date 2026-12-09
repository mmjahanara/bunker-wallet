# Bunker key derivation (BKD-1)

Goal: every key a bunker account will ever use, rotating and exit, comes from the user's **existing** BIP-39 seed
(the one on their hardware wallet), with standard BIP-32 / BIP-44 derivation that Trezor accepts **with default
safety checks**. Nothing new to back up; recoverable from the seed alone.

## Terms

- **Vault** `v` ∈ [0, 89]: one BunkerAccount on one chain. A vault is never used on a second chain.
- **Lane** `L`: `0` = rotating keys (the proposal's "rotating key": the normal wallet signs every operation with
  one), `1` = exit keys (the proposal's "emergency exit key": used only by the exit tool).
- Every key in both lanes is a **one-time key**: it signs exactly one operation, which retires it and activates
  the next key of its lane.
- **Index** `i` ∈ [0, 1,000,000]: the position of a key in its lane. Each use of key `i` names key `i+1`.

## Paths

```
strict   (default; any Trezor, default safety checks, Ledger, ...)
    m / 44' / 60' / (100 − v)' / L / i

hardened (each key on its own hardened branch; Trezor today needs safety checks = "prompt")
    m / 44' / 60' / (100 − v)' / L' / i'
```

| Key | strict path, vault 0 |
|-----|----------------------|
| rotating #0 (initial) | `m/44'/60'/100'/0/0` |
| rotating #n | `m/44'/60'/100'/0/n` |
| exit #0 (initial) | `m/44'/60'/100'/1/0` |
| exit #n (after n exits) | `m/44'/60'/100'/1/n` |

The account is created with `[rotating #0, exit #0]`. Its address is
`factory.getAddress([rotating #0, exit #0])`. The factory is deployed via the deterministic CREATE2 deployer, so this
is the same computation on every chain.

## Why these choices

- **Trezor strict-mode limits** (`trezor-firmware/core/src/apps/common/paths.py`): account ≤ 100 (hardened),
  change ∈ {0, 1}, address index ≤ 1,000,000, non-hardened. The proposal's `(10000+n)'` and `<chainId>` slots
  don't fit, so:
  - the per-key counter moves to the address index (1M operations per lane);
  - the lane uses the change slot (exactly two values, exactly two lanes);
  - the chain moves out of the path: one vault per chain, tracked by the wallet (see review finding 4).
- **Accounts counted down from 100'** keep away from what ordinary wallets derive on the same seed:
  MetaMask / Trezor Suite `m/44'/60'/0'/0/i`, Ledger Live `m/44'/60'/a'/0/0` for small `a`, MEW/legacy
  `m/44'/60'/0'/i`. Accounts `0'…10'` are never used for vaults. Tested in
  `test_no_collision_with_common_wallets`.
- **Separate hardened account per vault**, so vaults are isolated from each other even if an xpub leaks.
- **Exit keys in the same account, other change branch.** The exit lane exists for *software* independence: the
  exit tool needs only the seed and the vault number, not the rotating lane's state. It doesn't need cryptographic
  isolation from the rotating lane, since both have equal power over the account.

## Rules for wallets

1. **Never export an xpub** at or above `m/44'/60'/(100−v)'`. Ask the device for one address at a time. (Review
   finding 3: an xpub plus one quantum-broken retired key reveals every key of the lane.)
2. **Never reuse a vault on another chain.** Keep a vault → chain registry. On recovery, search all chains.
3. **Before using any key** (current or next), check it has never sent a transaction as an EOA
   (`eth_getTransactionCount == 0`). This catches accidental use of the same path by another wallet.
4. Use index `i+1` as the next key. Never skip back. The contract refuses to reactivate a RETIRED key.

## Recovery from the seed alone

```
for each vault v in 0..89, each profile, each chain of interest:
    A = factory.getAddress([key(v,0,0), key(v,1,0)])
    if code at A (or a balance waiting for deployment):
        for lane in (0, 1):
            find the first i with keyState(key(v, lane, i)) != RETIRED   # states are monotone:
            -> that key is ACTIVE: it is the lane's current key            # RETIRED.., ACTIVE, UNUSED..
```

`BunkerWallet.current_key` does the search with a galloping + binary search: about 2·log2(n) on-chain lookups
and device address queries after `n` operations. With a BIP-39 passphrase (Trezor hidden wallet), the passphrase
is part of the seed and is needed too.

## Test vector ("all all all all all all all all all all all all", no passphrase)

| Key | Address |
|-----|---------|
| `m/44'/60'/100'/0/0` (vault 0 rotating #0) | `0x7Efb3A04f9CDDb1089Cb37885A302b81B92AaCe7` |
| `m/44'/60'/100'/0/1` (vault 0 rotating #1) | `0x36Ee9D18590c04e2DAF800c0e1CdC2738746B553` |
| `m/44'/60'/100'/1/0` (vault 0 exit #0) | `0xdD26F641CA64eFb37C8ed759A481f3ca454A6aF5` |

Sanity check: the same code gives `0x73d0385F4d8E00C5e6504C6030F47BF6212736A8` for `m/44'/60'/0'/0/0`, Trezor's
published address for this seed.
