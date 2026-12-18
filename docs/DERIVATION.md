# One-time key derivation

A short companion to the ERC draft, [`erc-bunker-key-derivation.md`](erc-bunker-key-derivation.md). Where the
two differ, the ERC wins.

Goal: every key a one-time-key account will ever use comes from the user's **existing** BIP-39 seed. Nothing new
needs backing up, and the account and its current keys can be recovered from the seed plus public on-chain state.

## Terms

- **Chain** `c`: the EIP-155 chain ID of the chain an account is deployed on.
- **Vault** `v`: one one-time-key account on one chain.
- **Lane** `L`: a sequence of keys within a vault.
  - `L = 0` is the **emergency lane**: keys used only by an emergency tool.
  - `L = 1` is the **rotating lane**: the keys the user's normal wallet signs with.
  - Lanes are a wallet convention. The account gives every active key the same authority.
- **Index** `i`: a key's position in its lane. Every key signs exactly one operation, which retires it and
  names its replacement, normally `i + 1` in the same lane.
- **Key states**:
  - `UNUSED` (0): never authorized.
  - `ACTIVE` (1): may sign one operation.
  - `RETIRED` (2): has signed or was retired, and can never be authorized again.

## Paths

```
dedicated   m / P' / 60' / E' / c' / v' / L' / i'      every level hardened
fallback    m / 44' / 60' / (100 − v)' / L / i          standard BIP-44 Ethereum path
```

| Layout | Ranges | Signer support |
|--------|--------|----------------|
| `dedicated` | `0 ≤ c < 2^31`, `0 ≤ v ≤ 100`, `L ∈ {0, 1}`, `0 ≤ i ≤ 1,000,000` | none yet: needs the [signer policy](#signer-policy-dedicated-layout) |
| `fallback` | `0 ≤ v ≤ 89`, `L ∈ {0, 1}`, `0 ≤ i ≤ 1,000,000` | any Trezor with default safety checks, Ledger, software wallets |

`P` is the purpose number assigned to the ERC and `E` is the ERC's number; both are TBD. Wallets support both
layouts. They use `dedicated` whenever the signer accepts it and `fallback` otherwise.

**Dedicated layout.**
- The scheme owns exactly the subtree `m/P'/60'/E'`.
- The chain ID is a path component, so a key exists for exactly one chain. A key that is `ACTIVE` on two chains
  would be burned on both by a single operation.
- Vaults are numbered per chain, starting at `0`.
- Chains with `c ≥ 2^31` are not supported by this layout.

**Fallback layout.** The path has the shape Trezor accepts under default safety checks:
- `account' ≤ 100'`, `change ∈ {0, 1}`, `index ≤ 1,000,000`, with the last two non-hardened.
- The chain cannot be in the path, so a vault is numbered per seed and the wallet binds it to one chain.
- The lane uses the change slot and the per-key counter uses the address index.
- Vault numbers count down from account `100'`. Accounts `0'…10'` are never used for vaults, which keeps them away
  from what ordinary wallets derive on the same seed:
  - MetaMask and Trezor Suite use `m/44'/60'/0'/0/i`.
  - Ledger Live uses `m/44'/60'/a'/0/0` for small `a`.
  - MEW and legacy wallets use `m/44'/60'/0'/i`.

### Examples, fallback layout, vault 0

| Key | Path |
|-----|------|
| rotating #0 (initial) | `m/44'/60'/100'/1/0` |
| rotating #n | `m/44'/60'/100'/1/n` |
| emergency #0 (initial) | `m/44'/60'/100'/0/0` |
| emergency #n | `m/44'/60'/100'/0/n` |

In the dedicated layout the same keys on chain `c` are `m/P'/60'/E'/c'/0'/1'/n'` (rotating) and
`m/P'/60'/E'/c'/0'/0'/n'` (emergency).

## Account address

A vault's account is created by a CREATE2 factory with exactly two initial keys:
1. rotating key `(c, v, 1, 0)`;
2. emergency key `(c, v, 0, 0)`.

The salt is `keccak256("one-time-key/account/v1/vault=" ‖ decimal(v))`. The address is therefore a function of
the seed, the factory and the implementation alone, so a tool that holds the seed can recompute it.

## Succession

1. When key `(v, L, i)` signs, the operation names `(v, L, i + 1)` of the same layout as its replacement.
2. **Migration.** A lane signing with fallback keys may instead name `(c, v, L, i + 1)` of the dedicated layout.
   This is how a lane migrates once the signer gains support. A lane never migrates back.
3. Never name a lower index than the signing key's.
4. Never name a key that has signed anywhere, including for an operation that was never included.

## Rules for wallets

1. **Fallback layout: never export an xpub** at or above `m/44'/60'/(100−v)'`; ask the signer for one address at
   a time. The keys of a fallback vault share a non-hardened parent, so a single export reveals every key of the
   vault, the unused emergency keys included.
2. **Fallback layout: never reuse a vault on another chain.** Keep a vault → chain registry, and on recovery
   search all chains of interest.
3. **Before using any key**, check that it has never sent a transaction as an EOA
   (`eth_getTransactionCount == 0`). An address that has sent one counts as a key that has signed.
4. **Show the user which layout a vault uses**, and migrate as soon as the signer allows it.

## Signer policy (dedicated layout)

A signer that supports the dedicated layout applies this to every path under `m/P'/60'/E'`:

1. **No public keys.** It never returns a public key or extended public key for any node there, with or without
   confirmation. Addresses are fine. It should not export the xpub of `m` or `m/P'` either, since a quantum
   attacker derives the whole subtree from one.
2. **Exact shape only.** It accepts the dedicated path shape with its ranges, and nothing else under
   `m/P'/60'/E'`.
3. **EIP-712 only.** It signs only the EIP-712 form of the operation, and only when the ERC-4337 domain `chainId`
   equals `c`. It refuses:
   - raw hashes and typed data received only as a hash;
   - EIP-191 personal messages;
   - transactions and EIP-7702 authorizations.
4. **Successor check (recommended).** It reads the replacement key from `callData`, derives `(c, v, L, i + 1)`
   itself and tells the user whether the two match.

The fallback layout places no requirements on signers. Its keys are only as safe as the hosts the seed has been
used with.

## Recovery from the seed alone

```
accounts on chain c:
    dedicated: for v = 0, 1, 2, ...: A = address of vault v; stop at the first A without code
    fallback:  for v = 0 .. 89:      A = address of vault v; keep A if it has code on c

keys of account A, for each lane L in (0, 1):
    walk i = 0, 1, 2, ...; an index is touched if its key is not UNUSED
    (for a fallback account, check the dedicated key at the same v too: the lane may have migrated)
    stop after `gap` untouched indices past the last touched one (the ERC suggests a gap of 2)
    every ACTIVE key found is a current key of lane L
```

A scan finds only keys it can derive. An `ACTIVE` key it cannot derive is foreign to this seed: report it, never
assume it is usable. An `UNUSED` key may still have signed an operation that was never included. A replacement
chosen from a scan alone therefore takes an index above every touched index, leaving at least one unused index in
between.

**Undeployed vaults.** A vault with no code can still hold funds sent to its counterfactual address. Recovery
should report the first undeployed vault's address and balance as the next vault, not stop silently (see
[this review thread](https://github.com/mmjahanara/bunker-wallet/pull/1#discussion_r4888094534)).

With a BIP-39 passphrase (Trezor hidden wallet), the passphrase is part of the seed and is needed too.

## Test vectors

Seed: `all all all all all all all all all all all all`, no passphrase. Fallback layout only; the dedicated layout
gets vectors once `P` and `E` are assigned.

| Key | Path | Address |
|-----|------|---------|
| vault 0 rotating #0 | `m/44'/60'/100'/1/0` | `0xdD26F641CA64eFb37C8ed759A481f3ca454A6aF5` |
| vault 0 rotating #1 | `m/44'/60'/100'/1/1` | `0x553BcaF8D50d36668FD5a5BEf337dD56f6a97158` |
| vault 0 emergency #0 | `m/44'/60'/100'/0/0` | `0x7Efb3A04f9CDDb1089Cb37885A302b81B92AaCe7` |
| vault 0 emergency #1 | `m/44'/60'/100'/0/1` | `0x36Ee9D18590c04e2DAF800c0e1CdC2738746B553` |
| vault 1 rotating #0 | `m/44'/60'/99'/1/0` | `0x18BFF2459d317a1Ebf4DfaF6Ac645Ea02261b8ab` |

Sanity check: the same code gives `0x73d0385F4d8E00C5e6504C6030F47BF6212736A8` for `m/44'/60'/0'/0/0`, Trezor's
published address for this seed.

## Reference client and contracts: status

The client (`client/bunker`) and contracts (`src/`) in this repo predate the current ERC and still differ from it:

| Topic | ERC | This repo today |
|-------|-----|-----------------|
| Lane numbers | `0` = emergency, `1` = rotating | `derivation.py`: `ROTATING = 0`, `EXIT = 1` |
| Layouts | `dedicated` and `fallback` | `strict` (the fallback path) and `hardened` (`m/44'/60'/(100−v)'/L'/i'`, dropped by the ERC) |
| Factory salt | `keccak256("one-time-key/account/v1/vault=" ‖ decimal(v))` | `bytes32(0)` in `BunkerAccountFactory` |
| Replacement binding | `next` is the first argument of `rotateAndExecute` in `callData` | EIP-712 `BunkerOp(bytes32 userOpHash,address nextSigner)` |
| Key discovery | linear scan with a gap | `BunkerWallet.current_key`: galloping and binary search over the monotone states |

Until the code is aligned, the keys and addresses it produces follow the right-hand column.
