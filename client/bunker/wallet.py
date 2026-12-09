"""The bunker wallet: find the current key, build a UserOp, sign it, rotate, submit.

Everything the wallet knows can be recomputed from (seed, vault, profile, chain): the
account address comes from the factory, and the current key of each lane is found by
searching the on-chain key states (they are monotone: RETIRED..., ACTIVE, UNUSED...).
"""

import json
import os
import time
from dataclasses import dataclass

from eth_abi import decode
from eth_account import Account
from eth_utils import to_checksum_address

from . import eip712
from .chain import CALL_TUPLE, KEY_ROTATED_EVENT, USER_OPERATION_EVENT, EntryPoint, Rpc, UserOp, calldata
from .derivation import ROTATING, EXIT, MAX_INDEX, KeyId, initial_keys

UNUSED, ACTIVE, RETIRED = 0, 1, 2

# Validation gas: ecrecover + EIP-712 hashing + 2 cold SSTOREs (~60k used). Deployment adds the proxy.
VERIFICATION_GAS = 120_000
VERIFICATION_GAS_WITH_DEPLOY = 450_000
PRE_VERIFICATION_GAS = 60_000


class SafetyError(Exception):
    pass


@dataclass
class Call:
    target: str
    value: int = 0
    data: bytes = b""


class Registry:
    """Remembers which vault is bound to which chain, so a vault's keys are never used on two chains."""

    def __init__(self, path: str):
        self.path = path
        self.data = json.load(open(path)) if os.path.exists(path) else {"vaults": {}}

    def bind(self, vault: int, chain_id: int, profile: str, account: str) -> None:
        entry = self.data["vaults"].get(str(vault))
        if entry and (entry["chainId"] != chain_id or entry["profile"] != profile):
            raise SafetyError(
                f"vault {vault} is already bound to chain {entry['chainId']} ({entry['profile']}); "
                f"using its keys on chain {chain_id} too would expose them across chains. Pick another vault."
            )
        if not entry:
            self.data["vaults"][str(vault)] = {"chainId": chain_id, "profile": profile, "account": account}
            with open(self.path, "w") as f:
                json.dump(self.data, f, indent=2)


class BunkerWallet:
    def __init__(self, rpc: Rpc, entry_point: str, factory: str, signer, vault: int, profile: str = "strict", log=print):
        self.rpc = rpc
        self.ep = EntryPoint(rpc, entry_point)
        self.factory = to_checksum_address(factory)
        self.signer = signer
        self.vault = vault
        self.profile = profile
        self.log = log
        self.chain_id = rpc.chain_id()
        self._addr_cache: dict[KeyId, str] = {}

    # ------------------------------------------------------------ keys & account

    def key_address(self, key: KeyId) -> str:
        if key not in self._addr_cache:
            self._addr_cache[key] = self.signer.address(key)
        return self._addr_cache[key]

    def initial_addresses(self) -> list[str]:
        return [self.key_address(k) for k in initial_keys(self.vault, self.profile)]

    def account(self) -> str:
        out = self.rpc.eth_call(
            self.factory, calldata("getAddress(address[])", ["address[]"], [self.initial_addresses()])
        )
        return to_checksum_address(decode(["address"], out)[0])

    def deployed(self) -> bool:
        return len(self.rpc.code(self.account())) > 0

    def key_state(self, addr: str) -> int:
        if not self.deployed():
            return ACTIVE if addr in self.initial_addresses() else UNUSED
        out = self.rpc.eth_call(self.account(), calldata("keyState(address)", ["address"], [addr]))
        return decode(["uint8"], out)[0]

    def current_key(self, lane: int) -> KeyId:
        """The ACTIVE key of a lane: the first index whose state is not RETIRED (galloping search)."""

        def state(i: int) -> int:
            return self.key_state(self.key_address(KeyId(self.vault, lane, i, self.profile)))

        lo, hi = 0, 1  # invariant: everything below lo is RETIRED
        while state(hi - 1) == RETIRED:
            lo, hi = hi, min(hi * 2, MAX_INDEX + 1)
        while lo < hi - 1:  # first non-RETIRED index is in [lo, hi-1]
            mid = (lo + hi - 1) // 2
            if state(mid) == RETIRED:
                lo = mid + 1
            else:
                hi = mid + 1
        key = KeyId(self.vault, lane, lo, self.profile)
        if state(lo) != ACTIVE and lo > 0:
            raise SafetyError(
                f"lane {lane} is broken: key #{lo - 1} was retired but {key} was never activated, so key "
                f"#{lo - 1} named a successor NOT derived from this seed. The lane may be compromised; "
                f"move funds with the other lane if it is still yours."
            )
        if state(lo) != ACTIVE:
            raise SafetyError(f"no ACTIVE key on lane {lane}: {key} is UNUSED (wrong vault, profile or seed?)")
        return key

    # ------------------------------------------------------------ safety checks

    def _check_fresh(self, key: KeyId, addr: str) -> None:
        """A bunker key must never have signed as an EOA (that would have exposed its public key)."""
        if self.rpc.tx_count(addr) != 0:
            raise SafetyError(f"{key} ({addr}) has sent transactions as an EOA on this chain: its public key is exposed")

    def _check_can_pay(self, op: UserOp) -> None:
        """Fail before asking the device to sign if the account can't prefund its gas (EntryPoint AA21).
        Checked before signing so the user never confirms an op that can't land."""
        if op.paymaster_and_data:
            return
        max_cost = (op.verification_gas_limit + op.call_gas_limit + op.pre_verification_gas) * op.max_fee_per_gas
        value = 0
        if op.call_data:
            calls = decode([f"{CALL_TUPLE}[]"], op.call_data[4:])[0]
            value = sum(c[1] for c in calls if c[0].lower() != op.sender.lower())
        have = self.rpc.balance(op.sender) + self.ep.deposit(op.sender)
        if have < max_cost + value:
            raise SafetyError(
                f"account {op.sender} has {have} wei but needs up to {max_cost + value} wei "
                f"({max_cost} for gas + {value} sent). Fund it (any EOA can send ETH to it, or call "
                f"EntryPoint.depositTo) and retry. Nothing was signed."
            )

    # ------------------------------------------------------------ building and signing

    def build(self, calls: list[Call]) -> UserOp:
        sender = self.account()
        deployed = self.deployed()
        call_data = b""
        if calls:
            call_data = calldata(
                f"executeBatch({CALL_TUPLE}[])", [f"{CALL_TUPLE}[]"], [[(c.target, c.value, c.data) for c in calls]]
            )
        op = UserOp(sender=sender, nonce=self.ep.nonce(sender), call_data=call_data)
        if not deployed:
            op.init_code = bytes.fromhex(self.factory[2:]) + calldata(
                "createAccount(address[])", ["address[]"], [self.initial_addresses()]
            )
        op.verification_gas_limit = VERIFICATION_GAS if deployed else VERIFICATION_GAS_WITH_DEPLOY
        op.call_gas_limit = self._estimate_call_gas(sender, call_data, deployed)
        op.pre_verification_gas = PRE_VERIFICATION_GAS
        base_fee = int(self.rpc.call("eth_getBlockByNumber", "latest", False)["baseFeePerGas"], 16)
        tip = int(self.rpc.call("eth_maxPriorityFeePerGas"), 16)
        op.max_priority_fee_per_gas = tip
        op.max_fee_per_gas = 2 * base_fee + tip
        return op

    def _estimate_call_gas(self, sender: str, call_data: bytes, deployed: bool) -> int:
        if not call_data:
            return 10_000
        if not deployed:
            return 200_000
        est = int(
            self.rpc.call("eth_estimateGas", {"from": self.ep.address, "to": sender, "data": "0x" + call_data.hex()}), 16
        )
        return est + est // 5 + 10_000

    def sign(self, op: UserOp, lane: int = ROTATING) -> KeyId:
        """Signs `op` with the lane's ACTIVE key and names its successor. Returns the successor."""
        cur = self.current_key(lane)
        nxt = cur.next()
        cur_addr, nxt_addr = self.key_address(cur), self.key_address(nxt)
        self._check_fresh(cur, cur_addr)
        self._check_fresh(nxt, nxt_addr)
        if self.key_state(nxt_addr) != UNUSED:
            raise SafetyError(f"next key {nxt} is not UNUSED on chain")
        self._check_can_pay(op)
        user_op_hash = self.ep.user_op_hash(op)
        self.log(f"signing with {cur}\n  signer      {cur_addr}\n  nextSigner  {nxt_addr}  ({nxt.path()})")
        sig = self.signer.sign_bunker_op(cur, self.chain_id, op.sender, user_op_hash, nxt_addr)
        recovered = Account._recover_hash(eip712.digest(self.chain_id, op.sender, user_op_hash, nxt_addr), signature=sig)
        if recovered != cur_addr:
            raise SafetyError(f"signature recovers to {recovered}, expected {cur_addr}")
        op.signature = bytes.fromhex(nxt_addr[2:]) + sig
        return nxt

    # ------------------------------------------------------------ submission

    def submit_self(self, op: UserOp, relayer_key: str) -> dict:
        """Self-bundling: any EOA can call EntryPoint.handleOps. No bundler needed or trusted."""
        relayer = Account.from_key(relayer_key)
        data = self.ep.handle_ops_calldata([op], relayer.address)
        tx = {
            "type": 2,
            "chainId": self.chain_id,
            "nonce": self.rpc.tx_count(relayer.address),
            "to": self.ep.address,
            "data": data,
            "value": 0,
            "maxFeePerGas": op.max_fee_per_gas,
            "maxPriorityFeePerGas": op.max_priority_fee_per_gas,
        }
        tx["gas"] = int(
            self.rpc.call("eth_estimateGas", {"from": relayer.address, "to": self.ep.address, "data": "0x" + data.hex()}),
            16,
        ) + 50_000
        signed = relayer.sign_transaction(tx)
        tx_hash = self.rpc.call("eth_sendRawTransaction", "0x" + signed.raw_transaction.hex())
        return self._wait(tx_hash)

    def submit_bundler(self, op: UserOp, bundler: Rpc) -> str:
        factory = self.factory if op.init_code else None
        return bundler.call("eth_sendUserOperation", op.to_rpc(factory), self.ep.address)

    def _wait(self, tx_hash: str, timeout: float = 120) -> dict:
        end = time.time() + timeout
        while time.time() < end:
            receipt = self.rpc.call("eth_getTransactionReceipt", tx_hash)
            if receipt:
                for log in receipt["logs"]:
                    topic0 = bytes.fromhex(log["topics"][0][2:])
                    if topic0 == USER_OPERATION_EVENT:
                        success = decode(["uint256", "bool", "uint256", "uint256"], bytes.fromhex(log["data"][2:]))[1]
                        receipt["userOpSuccess"] = success
                    if topic0 == KEY_ROTATED_EVENT:
                        receipt["rotated"] = (
                            to_checksum_address("0x" + log["topics"][1][-40:]),
                            to_checksum_address("0x" + log["topics"][2][-40:]),
                        )
                return receipt
            time.sleep(0.5)
        raise TimeoutError(tx_hash)

    # ------------------------------------------------------------ high level

    def send(self, calls: list[Call], lane: int = ROTATING, relayer_key: str | None = None, bundler: Rpc | None = None):
        op = self.build(calls)
        self.sign(op, lane)
        if bundler is not None:
            return self.submit_bundler(op, bundler)
        return self.submit_self(op, relayer_key)

    def approve_hash(self, h: bytes, approved: bool = True) -> Call:
        """EIP-1271: a Call that approves (or revokes) `h` for isValidSignature."""
        return Call(self.account(), 0, calldata("setSignedHash(bytes32,bool)", ["bytes32", "bool"], [h, approved]))

