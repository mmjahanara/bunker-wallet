"""Minimal JSON-RPC and ABI helpers (no web3.py: fewer dependencies to audit)."""

from dataclasses import dataclass, field

import requests
from eth_abi import decode, encode
from eth_utils import function_signature_to_4byte_selector as selector
from eth_utils import keccak, to_checksum_address

USER_OP_TUPLE = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
CALL_TUPLE = "(address,uint256,bytes)"


class Rpc:
    def __init__(self, url: str):
        self.url = url
        self._id = 0

    def call(self, method: str, *params):
        self._id += 1
        r = requests.post(self.url, json={"jsonrpc": "2.0", "id": self._id, "method": method, "params": list(params)}, timeout=60)
        r.raise_for_status()
        body = r.json()
        if "error" in body:
            raise RuntimeError(f"{method}: {body['error']}")
        return body["result"]

    def eth_call(self, to: str, data: bytes, sender: str | None = None) -> bytes:
        tx = {"to": to, "data": "0x" + data.hex()}
        if sender:
            tx["from"] = sender
        return bytes.fromhex(self.call("eth_call", tx, "latest")[2:])

    def chain_id(self) -> int:
        return int(self.call("eth_chainId"), 16)

    def code(self, addr: str) -> bytes:
        return bytes.fromhex(self.call("eth_getCode", addr, "latest")[2:])

    def tx_count(self, addr: str) -> int:
        return int(self.call("eth_getTransactionCount", addr, "latest"), 16)

    def balance(self, addr: str) -> int:
        return int(self.call("eth_getBalance", addr, "latest"), 16)


def calldata(signature: str, types: list[str], values: list) -> bytes:
    return selector(signature) + encode(types, values)


@dataclass
class UserOp:
    """ERC-4337 v0.7+ PackedUserOperation."""

    sender: str
    nonce: int
    init_code: bytes = b""
    call_data: bytes = b""
    verification_gas_limit: int = 0
    call_gas_limit: int = 0
    pre_verification_gas: int = 0
    max_priority_fee_per_gas: int = 0
    max_fee_per_gas: int = 0
    paymaster_and_data: bytes = b""
    signature: bytes = field(default=b"", repr=False)

    def packed(self) -> tuple:
        return (
            self.sender,
            self.nonce,
            self.init_code,
            self.call_data,
            (self.verification_gas_limit << 128 | self.call_gas_limit).to_bytes(32, "big"),
            self.pre_verification_gas,
            (self.max_priority_fee_per_gas << 128 | self.max_fee_per_gas).to_bytes(32, "big"),
            self.paymaster_and_data,
            self.signature,
        )

    def to_rpc(self, factory: str | None) -> dict:
        """The unpacked JSON form bundlers take in eth_sendUserOperation (v0.7/v0.8)."""
        d = {
            "sender": self.sender,
            "nonce": hex(self.nonce),
            "callData": "0x" + self.call_data.hex(),
            "callGasLimit": hex(self.call_gas_limit),
            "verificationGasLimit": hex(self.verification_gas_limit),
            "preVerificationGas": hex(self.pre_verification_gas),
            "maxFeePerGas": hex(self.max_fee_per_gas),
            "maxPriorityFeePerGas": hex(self.max_priority_fee_per_gas),
            "signature": "0x" + self.signature.hex(),
        }
        if self.init_code:
            d["factory"] = to_checksum_address(self.init_code[:20])
            d["factoryData"] = "0x" + self.init_code[20:].hex()
        return d


class EntryPoint:
    def __init__(self, rpc: Rpc, address: str):
        self.rpc = rpc
        self.address = to_checksum_address(address)

    def user_op_hash(self, op: UserOp) -> bytes:
        return self.rpc.eth_call(
            self.address, calldata(f"getUserOpHash({USER_OP_TUPLE})", [USER_OP_TUPLE], [op.packed()])
        )

    def nonce(self, sender: str) -> int:
        out = self.rpc.eth_call(self.address, calldata("getNonce(address,uint192)", ["address", "uint192"], [sender, 0]))
        return decode(["uint256"], out)[0]

    def deposit(self, account: str) -> int:
        out = self.rpc.eth_call(self.address, calldata("balanceOf(address)", ["address"], [account]))
        return decode(["uint256"], out)[0]

    def handle_ops_calldata(self, ops: list[UserOp], beneficiary: str) -> bytes:
        return calldata(
            f"handleOps({USER_OP_TUPLE}[],address)", [f"{USER_OP_TUPLE}[]", "address"], [[o.packed() for o in ops], beneficiary]
        )


# keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")
USER_OPERATION_EVENT = keccak(text="UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")
KEY_ROTATED_EVENT = keccak(text="KeyRotated(address,address)")
