"""Client tests. Derivation tests run offline; the rest need a local anvil with the contracts
deployed (scripts/e2e.sh does that) and are skipped otherwise."""

import os

import pytest
import requests
from eth_account import Account

from bunker import eip712
from bunker.chain import Rpc
from bunker.derivation import ROTATING, EXIT, KeyId, initial_keys
from bunker.signers import SoftwareSigner
from bunker.wallet import BunkerWallet, Call, Registry, SafetyError

ALL = "all all all all all all all all all all all all"  # Trezor's standard test seed
signer = SoftwareSigner(ALL)


# ---------------------------------------------------------------- derivation (offline)

def test_matches_known_trezor_vector():
    # m/44'/60'/0'/0/0 of the "all" seed, as listed in trezor-firmware's Ethereum test fixtures
    acct = Account.from_mnemonic(ALL, account_path="m/44'/60'/0'/0/0")
    assert acct.address == "0x73d0385F4d8E00C5e6504C6030F47BF6212736A8"


def test_paths():
    assert KeyId(0, ROTATING, 0).path() == "m/44'/60'/100'/0/0"
    assert KeyId(0, EXIT, 0).path() == "m/44'/60'/100'/1/0"
    assert KeyId(7, ROTATING, 42).path() == "m/44'/60'/93'/0/42"
    assert KeyId(7, ROTATING, 42, "hardened").path() == "m/44'/60'/93'/0'/42'"
    assert KeyId(0, ROTATING, 5).address_n() == [44 | 2**31, 60 | 2**31, 100 | 2**31, 0, 5]


def test_trezor_strict_limits():
    with pytest.raises(ValueError):
        KeyId(90, ROTATING, 0)  # would be account 10': reserved for ordinary wallets
    with pytest.raises(ValueError):
        KeyId(0, 2, 0)  # Trezor allows change in {0, 1} only
    with pytest.raises(ValueError):
        KeyId(0, ROTATING, 1_000_001)  # Trezor's address-index limit


def test_no_collision_with_common_wallets():
    ours = {signer.address(KeyId(v, l, i)) for v in range(3) for l in (0, 1) for i in range(5)}
    # MetaMask / Trezor Suite (m/44'/60'/0'/0/i), Ledger Live (m/44'/60'/a'/0/0), MEW legacy (m/44'/60'/0'/i)
    common = [f"m/44'/60'/0'/0/{i}" for i in range(20)] + [f"m/44'/60'/{a}'/0/0" for a in range(20)]
    common += [f"m/44'/60'/0'/{i}" for i in range(20)]
    theirs = {Account.from_mnemonic(ALL, account_path=p).address for p in common}
    assert not ours & theirs


def test_all_keys_distinct():
    keys = [KeyId(v, l, i, p) for v in range(3) for l in (0, 1) for i in range(4) for p in ("strict", "hardened")]
    assert len({signer.address(k) for k in keys}) == len(keys)


def test_digest_matches_eth_account_eip712():
    from eth_account.messages import encode_typed_data

    data = eip712.typed_data(1, "0x" + "11" * 20, b"\x22" * 32, "0x" + "33" * 20)
    msg = encode_typed_data(full_message=data)
    from eth_utils import keccak

    assert keccak(b"\x19" + msg.version + msg.header + msg.body) == eip712.digest(1, "0x" + "11" * 20, b"\x22" * 32, "0x" + "33" * 20)


# ---------------------------------------------------------------- on-chain (anvil)

RPC = os.environ.get("BUNKER_RPC", "http://127.0.0.1:8545")
EP = os.environ.get("BUNKER_ENTRYPOINT")
FACTORY = os.environ.get("BUNKER_FACTORY")
RELAYER = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"  # anvil #1
FUNDER = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"  # anvil #2


def _anvil_up():
    try:
        return EP and FACTORY and requests.post(RPC, json={"jsonrpc": "2.0", "id": 1, "method": "eth_chainId"}, timeout=2).ok
    except Exception:
        return False


onchain = pytest.mark.skipif(not _anvil_up(), reason="needs anvil + BUNKER_ENTRYPOINT/BUNKER_FACTORY")


def _fund(rpc: Rpc, to: str, value: int = 10**18):
    a = Account.from_key(FUNDER)
    tx = {"type": 2, "chainId": rpc.chain_id(), "nonce": rpc.tx_count(a.address), "to": to, "value": value,
          "gas": 21000, "maxFeePerGas": 10**10, "maxPriorityFeePerGas": 10**9}
    rpc.call("eth_sendRawTransaction", "0x" + a.sign_transaction(tx).raw_transaction.hex())


def _wallet(vault, profile="strict"):
    rpc = Rpc(RPC)
    w = BunkerWallet(rpc, EP, FACTORY, signer, vault, profile, log=lambda *_: None)
    _fund(rpc, w.account())
    return w


@onchain
@pytest.mark.parametrize("profile", ["strict", "hardened"])
def test_many_rotations_and_recovery(profile):
    vault = 10 if profile == "strict" else 11
    w = _wallet(vault, profile)
    for _ in range(13):
        r = w.send([Call("0x000000000000000000000000000000000000dEaD", 1)], relayer_key=RELAYER)
        assert r["userOpSuccess"]
    # a fresh wallet object (no cache) recovers the current keys from seed + chain only
    fresh = BunkerWallet(Rpc(RPC), EP, FACTORY, signer, vault, profile, log=lambda *_: None)
    assert fresh.current_key(ROTATING) == KeyId(vault, ROTATING, 13, profile)
    assert fresh.current_key(EXIT) == KeyId(vault, EXIT, 0, profile)


@onchain
def test_eip1271_flow():
    w = _wallet(12)
    h = b"\x42" * 32
    w.send([w.approve_hash(h)], relayer_key=RELAYER)
    out = w.rpc.eth_call(w.account(), bytes.fromhex("1626ba7e") + h + (64).to_bytes(32, "big") + (0).to_bytes(32, "big"))
    assert out[:4] == bytes.fromhex("1626ba7e")


@onchain
def test_refuses_key_that_signed_as_eoa():
    w = _wallet(13)
    nxt = initial_keys(13)[0].next()
    # simulate the user having used the *next* key in another wallet: it sent an EOA transaction
    priv = Account.from_mnemonic(ALL, account_path=nxt.path()).key
    _fund(w.rpc, w.key_address(nxt), 10**17)
    import time; time.sleep(0.2)
    a = Account.from_key(priv)
    tx = {"type": 2, "chainId": w.chain_id, "nonce": 0, "to": a.address, "value": 0, "gas": 21000,
          "maxFeePerGas": 10**10, "maxPriorityFeePerGas": 10**9}
    w.rpc.call("eth_sendRawTransaction", "0x" + a.sign_transaction(tx).raw_transaction.hex())
    time.sleep(0.2)
    with pytest.raises(SafetyError, match="public key is exposed"):
        w.send([Call("0x000000000000000000000000000000000000dEaD", 1)], relayer_key=RELAYER)


def test_registry_refuses_second_chain(tmp_path):
    reg = Registry(str(tmp_path / "v.json"))
    reg.bind(3, 1, "strict", "0xabc")
    reg.bind(3, 1, "strict", "0xabc")  # same chain: fine
    with pytest.raises(SafetyError, match="across chains"):
        Registry(str(tmp_path / "v.json")).bind(3, 8453, "strict", "0xabc")
