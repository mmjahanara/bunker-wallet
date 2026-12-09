"""The single message a bunker key ever signs: BunkerOp(userOpHash, nextSigner).

Must match BunkerAccount.bunkerOpDigest().
"""

from eth_abi import encode
from eth_utils import keccak, to_checksum_address

DOMAIN_TYPE = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
BUNKER_OP_TYPE = "BunkerOp(bytes32 userOpHash,address nextSigner)"


def typed_data(chain_id: int, account: str, user_op_hash: bytes, next_signer: str) -> dict:
    """EIP-712 JSON, as shown on the hardware wallet."""
    return {
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "BunkerOp": [
                {"name": "userOpHash", "type": "bytes32"},
                {"name": "nextSigner", "type": "address"},
            ],
        },
        "primaryType": "BunkerOp",
        "domain": {
            "name": "BunkerAccount",
            "version": "1",
            "chainId": chain_id,
            "verifyingContract": to_checksum_address(account),
        },
        "message": {
            "userOpHash": "0x" + user_op_hash.hex(),
            "nextSigner": to_checksum_address(next_signer),
        },
    }


def domain_hash(chain_id: int, account: str) -> bytes:
    return keccak(
        encode(
            ["bytes32", "bytes32", "bytes32", "uint256", "address"],
            [keccak(text=DOMAIN_TYPE), keccak(text="BunkerAccount"), keccak(text="1"), chain_id, account],
        )
    )


def message_hash(user_op_hash: bytes, next_signer: str) -> bytes:
    return keccak(encode(["bytes32", "bytes32", "address"], [keccak(text=BUNKER_OP_TYPE), user_op_hash, next_signer]))


def digest(chain_id: int, account: str, user_op_hash: bytes, next_signer: str) -> bytes:
    return keccak(b"\x19\x01" + domain_hash(chain_id, account) + message_hash(user_op_hash, next_signer))
