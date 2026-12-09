// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

/// @title BunkerAccount: an ERC-4337 account that never reuses an ECDSA key.
/// @notice Every UserOp is signed by an ACTIVE key and names the key that replaces it.
///         The signing key is RETIRED during validation, so its public key (which the
///         signature reveals) is never again able to authorize anything.
///         A key's public key is therefore only exposed in the window between broadcasting
///         a UserOp and its inclusion on chain.
///
///         UserOp.signature = nextSigner (20 bytes) || r (32) || s (32) || v (1)   = 85 bytes
///         The signature is an EIP-712 signature over BunkerOp(userOpHash, nextSigner),
///         so neither the bundler nor anybody else can change nextSigner.
///
///         Off-chain signatures (EIP-1271) cannot rotate a key, so they are not ECDSA at all:
///         the account approves a hash on chain with setSignedHash(), and isValidSignature()
///         only checks that approval.
contract BunkerAccount is BaseAccount, TokenCallbackHandler, IERC1271, Initializable, UUPSUpgradeable {
    uint8 internal constant KEY_UNUSED = 0; // never authorized
    uint8 internal constant KEY_ACTIVE = 1; // may sign exactly one UserOp
    uint8 internal constant KEY_RETIRED = 2; // used once; can never be authorized again

    uint256 internal constant SIGNATURE_LENGTH = 85;

    bytes32 internal constant BUNKER_OP_TYPEHASH = keccak256("BunkerOp(bytes32 userOpHash,address nextSigner)");
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant NAME_HASH = keccak256("BunkerAccount");
    bytes32 internal constant VERSION_HASH = keccak256("1");

    /// @custom:storage-location erc7201:bunker.account.v1
    struct BunkerStorage {
        mapping(address key => uint8 state) keyState;
        mapping(bytes32 hash => bool approved) signedHash;
    }

    // keccak256(abi.encode(uint256(keccak256("bunker.account.v1")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant STORAGE_SLOT = 0xb5e515b8ffae113b9edfa20451764ac8500b2eb59077c1d0c874cd2c7d1bb800;

    IEntryPoint private immutable ENTRY_POINT;

    event KeyRotated(address indexed retiredKey, address indexed activatedKey);
    event SignedHashSet(bytes32 indexed hash, bool approved);

    error OnlySelf();
    error InvalidInitialKey(address key);

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    constructor(IEntryPoint entryPoint_) {
        ENTRY_POINT = entryPoint_;
        _disableInitializers(); // the implementation itself can never be initialized
    }

    /// @notice Called once, by the proxy constructor, in the deploying transaction.
    /// @param keys The initial ACTIVE keys, e.g. [first rotating key, first exit key].
    function initialize(address[] calldata keys) external initializer {
        BunkerStorage storage $ = _bunkerStorage();
        if (keys.length == 0) revert InvalidInitialKey(address(0));
        for (uint256 i = 0; i < keys.length; i++) {
            if (keys[i] == address(0) || $.keyState[keys[i]] != KEY_UNUSED) revert InvalidInitialKey(keys[i]);
            $.keyState[keys[i]] = KEY_ACTIVE;
            emit KeyRotated(address(0), keys[i]);
        }
    }

    // ------------------------------------------------------------------ ERC-4337

    function entryPoint() public view override returns (IEntryPoint) {
        return ENTRY_POINT;
    }

    /// @dev On success this retires the signer and activates nextSigner. On any failure it
    ///      changes nothing and returns SIG_VALIDATION_FAILED, as ERC-4337 requires.
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        override
        returns (uint256)
    {
        bytes calldata sig = userOp.signature;
        if (sig.length != SIGNATURE_LENGTH) return SIG_VALIDATION_FAILED;

        address nextSigner = address(bytes20(sig[0:20]));
        (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(bunkerOpDigest(userOpHash, nextSigner), sig[20:]);
        if (err != ECDSA.RecoverError.NoError) return SIG_VALIDATION_FAILED;

        BunkerStorage storage $ = _bunkerStorage();
        if ($.keyState[signer] != KEY_ACTIVE) return SIG_VALIDATION_FAILED;
        if (nextSigner == address(0) || $.keyState[nextSigner] != KEY_UNUSED) return SIG_VALIDATION_FAILED;

        $.keyState[signer] = KEY_RETIRED;
        $.keyState[nextSigner] = KEY_ACTIVE;
        emit KeyRotated(signer, nextSigner);
        return SIG_VALIDATION_SUCCESS;
    }

    /// @notice The EIP-712 digest a key signs: BunkerOp(userOpHash, nextSigner) in this account's domain.
    function bunkerOpDigest(bytes32 userOpHash, address nextSigner) public view returns (bytes32) {
        bytes32 domainSeparator =
            keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
        bytes32 structHash = keccak256(abi.encode(BUNKER_OP_TYPEHASH, userOpHash, nextSigner));
        return keccak256(abi.encodePacked(hex"1901", domainSeparator, structHash));
    }

    /// @notice 0 = never used, 1 = active, 2 = retired.
    function keyState(address key) external view returns (uint8) {
        return _bunkerStorage().keyState[key];
    }

    // ------------------------------------------------------------------ EIP-1271

    /// @notice Approve (or revoke) a hash for EIP-1271. Only callable by the account itself,
    ///         i.e. inside a UserOp's executeBatch.
    function setSignedHash(bytes32 hash, bool approved) external onlySelf {
        _bunkerStorage().signedHash[hash] = approved;
        emit SignedHashSet(hash, approved);
    }

    /// @notice The signature is ignored: a hash is valid iff the account approved it on chain.
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        return _bunkerStorage().signedHash[hash] ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }

    // ------------------------------------------------------------------ upgrades

    /// @dev upgradeToAndCall() (the proposal's setImplementation) is only callable by the account itself.
    function _authorizeUpgrade(address) internal view override onlySelf {}

    // ------------------------------------------------------------------ misc

    receive() external payable {}

    function _bunkerStorage() private pure returns (BunkerStorage storage $) {
        assembly {
            $.slot := STORAGE_SLOT
        }
    }
}
