// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {BunkerAccount} from "../src/BunkerAccount.sol";
import {BunkerAccountFactory} from "../src/BunkerAccountFactory.sol";

contract TestNFT is ERC721("T", "T") {
    function mint(address to, uint256 id) external {
        _safeMint(to, id);
    }
}

/// A trivial "next implementation" to test upgrades.
contract BunkerAccountV2 is BunkerAccount {
    constructor(IEntryPoint ep) BunkerAccount(ep) {}

    function version() external pure returns (uint256) {
        return 2;
    }
}

contract BunkerAccountTest is Test {
    EntryPoint ep;
    BunkerAccountFactory factory;
    BunkerAccount account;

    // "rotating" lane keys d[0], d[1], ... and "exit" lane keys x[0], x[1], ...
    uint256[] dk;
    uint256[] xk;

    address payable bundler = payable(makeAddr("bundler")); // any EOA: self-bundling works the same
    address recipient = makeAddr("recipient");

    function setUp() public {
        ep = new EntryPoint();
        factory = new BunkerAccountFactory(ep);
        for (uint256 i = 0; i < 8; i++) {
            dk.push(uint256(keccak256(abi.encode("rotating", i))));
            xk.push(uint256(keccak256(abi.encode("exit", i))));
        }
        address[] memory keys = new address[](2);
        keys[0] = vm.addr(dk[0]);
        keys[1] = vm.addr(xk[0]);
        account = factory.createAccount(keys);
        vm.deal(address(account), 10 ether);
    }

    // ------------------------------------------------------------ helpers

    function _transferCall(address to, uint256 value) internal pure returns (bytes memory) {
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](1);
        calls[0] = BaseAccount.Call(to, value, "");
        return abi.encodeCall(BaseAccount.executeBatch, (calls));
    }

    function _selfCall(bytes memory data) internal view returns (bytes memory) {
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](1);
        calls[0] = BaseAccount.Call(address(account), 0, data);
        return abi.encodeCall(BaseAccount.executeBatch, (calls));
    }

    function _op(address sender, bytes memory callData) internal view returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.nonce = ep.getNonce(sender, 0);
        op.callData = callData;
        op.accountGasLimits = bytes32(uint256(200_000) << 128 | uint256(200_000));
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32(uint256(1 gwei) << 128 | uint256(1 gwei));
    }

    function _sign(PackedUserOperation memory op, uint256 key, address next) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, _digest(op.sender, ep.getUserOpHash(op), next));
        return abi.encodePacked(next, r, s, v);
    }

    /// Off-chain computation of the EIP-712 digest (works before the account is deployed).
    function _digest(address acct, bytes32 userOpHash, address next) internal view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("BunkerAccount"),
                keccak256("1"),
                block.chainid,
                acct
            )
        );
        bytes32 structHash =
            keccak256(abi.encode(keccak256("BunkerOp(bytes32 userOpHash,address nextSigner)"), userOpHash, next));
        return keccak256(abi.encodePacked(hex"1901", domain, structHash));
    }

    function test_offchainDigestMatchesContract() public view {
        bytes32 h = keccak256("userOp");
        assertEq(_digest(address(account), h, vm.addr(dk[1])), account.bunkerOpDigest(h, vm.addr(dk[1])));
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        ep.handleOps(ops, bundler);
    }

    function _expectFail(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        ep.handleOps(ops, bundler);
    }

    /// Sends a 1 wei transfer signed by `key`, rotating to `next`.
    function _rotate(uint256 key, uint256 next) internal {
        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 1));
        op.signature = _sign(op, key, vm.addr(next));
        _handle(op);
    }

    // ------------------------------------------------------------ deployment

    function test_initialKeysActive() public view {
        assertEq(account.keyState(vm.addr(dk[0])), 1);
        assertEq(account.keyState(vm.addr(xk[0])), 1);
        assertEq(account.keyState(vm.addr(dk[1])), 0);
    }

    function test_factoryAddressIsDeterministicAndIdempotent() public {
        address[] memory keys = new address[](2);
        keys[0] = vm.addr(dk[0]);
        keys[1] = vm.addr(xk[0]);
        assertEq(factory.getAddress(keys), address(account));
        assertEq(address(factory.createAccount(keys)), address(account)); // no revert, same account
    }

    function test_initRejectsZeroDuplicateAndEmptyKeys() public {
        address[] memory keys = new address[](2);
        keys[0] = vm.addr(dk[5]);
        keys[1] = keys[0];
        vm.expectRevert();
        factory.createAccount(keys);
        keys[1] = address(0);
        vm.expectRevert();
        factory.createAccount(keys);
        vm.expectRevert();
        factory.createAccount(new address[](0));
    }

    function test_cannotReinitialize() public {
        address[] memory keys = new address[](1);
        keys[0] = makeAddr("attacker");
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        account.initialize(keys);
    }

    function test_implementationCannotBeInitialized() public {
        address[] memory keys = new address[](1);
        keys[0] = makeAddr("attacker");
        BunkerAccount impl = factory.accountImplementation();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(keys);
    }

    function test_counterfactualDeploymentViaInitCode() public {
        address[] memory keys = new address[](2);
        keys[0] = vm.addr(dk[6]);
        keys[1] = vm.addr(xk[6]);
        address predicted = factory.getAddress(keys);
        vm.deal(predicted, 1 ether);
        PackedUserOperation memory op = _op(predicted, _transferCall(recipient, 1));
        op.initCode = abi.encodePacked(address(factory), abi.encodeCall(BunkerAccountFactory.createAccount, (keys)));
        op.accountGasLimits = bytes32(uint256(600_000) << 128 | uint256(200_000));
        op.signature = _sign(op, dk[6], vm.addr(dk[7]));
        _handle(op);
        assertEq(BunkerAccount(payable(predicted)).keyState(vm.addr(dk[6])), 2);
        assertEq(BunkerAccount(payable(predicted)).keyState(vm.addr(dk[7])), 1);
    }

    // ------------------------------------------------------------ rotation

    function test_rotationRetiresSignerAndActivatesNext() public {
        _rotate(dk[0], dk[1]);
        assertEq(account.keyState(vm.addr(dk[0])), 2);
        assertEq(account.keyState(vm.addr(dk[1])), 1);
        assertEq(account.keyState(vm.addr(xk[0])), 1); // the exit key is untouched
        assertEq(recipient.balance, 1);
        _rotate(dk[1], dk[2]);
        _rotate(dk[2], dk[3]);
        assertEq(account.keyState(vm.addr(dk[3])), 1);
        assertEq(recipient.balance, 3);
    }

    function test_retiredKeyCannotSignAgain() public {
        _rotate(dk[0], dk[1]);
        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 1));
        op.signature = _sign(op, dk[0], vm.addr(dk[2]));
        _expectFail(op);
    }

    function test_unknownKeyCannotSign() public {
        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 1));
        op.signature = _sign(op, dk[3], vm.addr(dk[4]));
        _expectFail(op);
    }

    function test_cannotRotateToRetiredKey() public {
        _rotate(dk[0], dk[1]);
        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 1));
        op.signature = _sign(op, dk[1], vm.addr(dk[0]));
        _expectFail(op);
    }

    function test_cannotRotateToActiveKey() public {
        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 1));
        op.signature = _sign(op, dk[0], vm.addr(xk[0])); // would merge the two lanes
        _expectFail(op);
        op.signature = _sign(op, dk[0], vm.addr(dk[0])); // would reuse the key
        _expectFail(op);
    }

    function test_cannotRotateToZero() public {
        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 1));
        op.signature = _sign(op, dk[0], address(0));
        _expectFail(op);
    }

    /// A bundler (or anyone who sees the UserOp) must not be able to swap nextSigner.
    function test_nextSignerIsBoundBySignature() public {
        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 1));
        bytes memory sig = _sign(op, dk[0], vm.addr(dk[1]));
        address attacker = makeAddr("attacker");
        assembly {
            // overwrite the first 20 bytes of the signature with the attacker's address
            let p := add(sig, 32)
            mstore(p, or(shl(96, attacker), and(mload(p), 0xffffffffffffffffffffffff)))
        }
        op.signature = sig;
        _expectFail(op);
        assertEq(account.keyState(attacker), 0);
    }

    /// Changing any UserOp field (here: the paymaster or gas fields) invalidates the signature.
    function test_userOpFieldsAreBound() public {
        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 1));
        op.signature = _sign(op, dk[0], vm.addr(dk[1]));
        op.gasFees = bytes32(uint256(2 gwei) << 128 | uint256(2 gwei));
        _expectFail(op);
    }

    /// The same signature can't be used by another bunker account with the same keys or on another chain.
    function test_signatureIsBoundToChain() public {
        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 1));
        op.signature = _sign(op, dk[0], vm.addr(dk[1]));
        vm.chainId(999);
        _expectFail(op);
    }

    function test_highSMalleatedSignatureRejected() public {
        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 1));
        address next = vm.addr(dk[1]);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(dk[0], account.bunkerOpDigest(ep.getUserOpHash(op), next));
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        op.signature = abi.encodePacked(next, r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        _expectFail(op);
    }

    function test_wrongSignatureLengthRejected() public {
        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 1));
        bytes memory sig = _sign(op, dk[0], vm.addr(dk[1]));
        op.signature = abi.encodePacked(sig, uint8(0));
        _expectFail(op);
        op.signature = "";
        _expectFail(op);
    }

    /// Rotation happens in validation, so it survives a reverting execution.
    function test_revertedExecutionStillRotates() public {
        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 100 ether)); // too much
        op.signature = _sign(op, dk[0], vm.addr(dk[1]));
        _handle(op);
        assertEq(recipient.balance, 0);
        assertEq(account.keyState(vm.addr(dk[0])), 2);
        assertEq(account.keyState(vm.addr(dk[1])), 1);
    }

    /// The "replace a stuck UserOp" flow: the stuck op and its replacement share the nonce; only one lands.
    function test_stuckOpReplacementInvalidatesOriginal() public {
        PackedUserOperation memory stuck = _op(address(account), _transferCall(recipient, 1 ether));
        stuck.signature = _sign(stuck, dk[0], vm.addr(dk[1]));
        PackedUserOperation memory empty = _op(address(account), "");
        empty.gasFees = bytes32(uint256(2 gwei) << 128 | uint256(2 gwei));
        empty.signature = _sign(empty, dk[0], vm.addr(dk[2]));
        _handle(empty);
        assertEq(account.keyState(vm.addr(dk[2])), 1);
        // the stuck one can no longer be included
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = stuck;
        vm.prank(bundler, bundler);
        vm.expectRevert();
        ep.handleOps(ops, bundler);
        assertEq(recipient.balance, 0);
    }

    // ------------------------------------------------------------ exit lane

    function test_exitKeyWorksIndependentlyAndRotatesOnItsOwnLane() public {
        _rotate(dk[0], dk[1]);
        // the exit tool doesn't know about the rotating lane at all
        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 5 ether));
        op.signature = _sign(op, xk[0], vm.addr(xk[1]));
        _handle(op);
        assertEq(recipient.balance, 5 ether + 1);
        assertEq(account.keyState(vm.addr(xk[0])), 2);
        assertEq(account.keyState(vm.addr(xk[1])), 1);
        assertEq(account.keyState(vm.addr(dk[1])), 1); // rotating lane unaffected
    }

    // ------------------------------------------------------------ access control

    function test_executeOnlyFromEntryPoint() public {
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](1);
        calls[0] = BaseAccount.Call(recipient, 1 ether, "");
        vm.expectRevert("account: not from EntryPoint");
        account.executeBatch(calls);
        vm.expectRevert("account: not from EntryPoint");
        account.execute(recipient, 1 ether, "");
    }

    function test_validateOnlyFromEntryPoint() public {
        PackedUserOperation memory op = _op(address(account), "");
        op.signature = _sign(op, dk[0], vm.addr(dk[1]));
        bytes32 h = ep.getUserOpHash(op);
        vm.expectRevert("account: not from EntryPoint");
        account.validateUserOp(op, h, 0);
    }

    function test_upgradeOnlyBySelf() public {
        BunkerAccountV2 v2 = new BunkerAccountV2(ep);
        vm.expectRevert(BunkerAccount.OnlySelf.selector);
        account.upgradeToAndCall(address(v2), "");

        PackedUserOperation memory op =
            _op(address(account), _selfCall(abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (address(v2), ""))));
        op.signature = _sign(op, dk[0], vm.addr(dk[1]));
        _handle(op);
        assertEq(BunkerAccountV2(payable(address(account))).version(), 2);
        // storage (key states) survives the upgrade
        assertEq(account.keyState(vm.addr(dk[1])), 1);
        assertEq(account.keyState(vm.addr(dk[0])), 2);
    }

    function test_setSignedHashOnlyBySelf() public {
        vm.expectRevert(BunkerAccount.OnlySelf.selector);
        account.setSignedHash(keccak256("x"), true);
    }

    // ------------------------------------------------------------ EIP-1271

    function test_eip1271ApproveAndRevoke() public {
        bytes32 h = keccak256("order");
        assertEq(account.isValidSignature(h, ""), bytes4(0xffffffff));

        PackedUserOperation memory op =
            _op(address(account), _selfCall(abi.encodeCall(BunkerAccount.setSignedHash, (h, true))));
        op.signature = _sign(op, dk[0], vm.addr(dk[1]));
        _handle(op);
        assertEq(account.isValidSignature(h, ""), bytes4(0x1626ba7e));
        assertEq(account.isValidSignature(h, hex"deadbeef"), bytes4(0x1626ba7e)); // signature is ignored
        assertEq(account.isValidSignature(keccak256("other"), ""), bytes4(0xffffffff));

        op = _op(address(account), _selfCall(abi.encodeCall(BunkerAccount.setSignedHash, (h, false))));
        op.signature = _sign(op, dk[1], vm.addr(dk[2]));
        _handle(op);
        assertEq(account.isValidSignature(h, ""), bytes4(0xffffffff));
    }

    /// An ECDSA signature by the active key must NOT be accepted by EIP-1271 (it would expose the key).
    function test_eip1271IgnoresEcdsa() public view {
        bytes32 h = keccak256("msg");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(dk[0], h);
        assertEq(account.isValidSignature(h, abi.encodePacked(r, s, v)), bytes4(0xffffffff));
    }

    // ------------------------------------------------------------ app compatibility

    function test_receivesEthAndNfts() public {
        TestNFT nft = new TestNFT();
        nft.mint(address(account), 1); // safeMint calls onERC721Received
        assertEq(nft.ownerOf(1), address(account));
        (bool ok,) = address(account).call{value: 1}("");
        assertTrue(ok);
    }

    // ------------------------------------------------------------ fuzz

    /// Whatever key signs and whatever next key is named, a UserOp is accepted iff the
    /// signer is ACTIVE and next is UNUSED and non-zero; and nothing changes otherwise.
    function testFuzz_rotationRule(uint8 signerIdx, uint8 nextIdx, bool rotateFirst) public {
        if (rotateFirst) _rotate(dk[0], dk[1]); // states: d0=2, d1=1, x0=1
        uint256 signer = dk[signerIdx % 4];
        address next = nextIdx % 5 == 4 ? address(0) : vm.addr(dk[nextIdx % 5]);

        bool signerActive = account.keyState(vm.addr(signer)) == 1;
        bool nextUnused = next != address(0) && account.keyState(next) == 0;

        PackedUserOperation memory op = _op(address(account), _transferCall(recipient, 1));
        op.signature = _sign(op, signer, next);
        if (signerActive && nextUnused) {
            _handle(op);
            assertEq(account.keyState(vm.addr(signer)), 2);
            assertEq(account.keyState(next), 1);
        } else {
            uint8 before = account.keyState(vm.addr(signer));
            _expectFail(op);
            assertEq(account.keyState(vm.addr(signer)), before);
        }
    }
}
