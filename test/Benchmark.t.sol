// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// Gas benchmark: BunkerAccount vs. the reference SimpleAccount (single ECDSA owner, no rotation).
// Run with:  forge test --match-contract Benchmark --isolate -vv
// --isolate makes every top-level call its own transaction, so cold/warm storage access is
// accounted for like on a real chain. In that mode the measured call is itself a transaction,
// so the reported number already includes the 21000 base cost and calldata.

import {Test, console} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {SimpleAccountFactory} from "account-abstraction/accounts/SimpleAccountFactory.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {BunkerAccount} from "../src/BunkerAccount.sol";
import {BunkerAccountFactory} from "../src/BunkerAccountFactory.sol";

contract Token is ERC20("T", "T") {
    function mint(address to, uint256 v) external {
        _mint(to, v);
    }
}

contract Benchmark is Test {
    EntryPoint ep;
    BunkerAccountFactory bunkerFactory;
    SimpleAccountFactory simpleFactory;
    Token token;
    address payable bundler = payable(makeAddr("bundler"));
    address recipient = makeAddr("recipient");

    uint256 constant OWNER = 0xA11CE;

    function setUp() public {
        ep = new EntryPoint();
        bunkerFactory = new BunkerAccountFactory(ep);
        simpleFactory = new SimpleAccountFactory(ep);
        token = new Token();
        vm.deal(recipient, 1); // recipient already exists, so ETH transfers don't pay new-account gas
        token.mint(recipient, 1);
    }

    uint256 run; // fresh keys / accounts for every scenario

    function _rotatingKey(uint256 i) internal view returns (uint256) {
        return uint256(keccak256(abi.encode("rotating", run, i)));
    }

    function _exitKey() internal view returns (uint256) {
        return uint256(keccak256(abi.encode("exit", run)));
    }

    function _op(address sender, bytes memory callData) internal view returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.nonce = ep.getNonce(sender, 0);
        op.callData = callData;
        op.accountGasLimits = bytes32(uint256(500_000) << 128 | uint256(200_000));
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32(uint256(1 gwei) << 128 | uint256(1 gwei));
    }

    function _call(address to, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](1);
        calls[0] = BaseAccount.Call(to, value, data);
        return abi.encodeCall(BaseAccount.executeBatch, (calls));
    }

    function _bunkerDigest(address acct, bytes32 h, address next) internal view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("BunkerAccount"),
                keccak256("1"),
                block.chainid,
                acct
            )
        );
        return keccak256(
            abi.encodePacked(
                hex"1901",
                domain,
                keccak256(abi.encode(keccak256("BunkerOp(bytes32 userOpHash,address nextSigner)"), h, next))
            )
        );
    }

    /// Submits one op as its own transaction and returns the total transaction gas.
    function _submit(PackedUserOperation memory op) internal returns (uint256) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        bytes memory data = abi.encodeCall(EntryPoint.handleOps, (ops, bundler));
        vm.prank(bundler, bundler);
        uint256 g = gasleft();
        (bool ok,) = address(ep).call(data);
        uint256 used = g - gasleft();
        require(ok, "handleOps failed");
        return used;
    }

    function _runBunker(bytes memory callData, bool deploy) internal returns (uint256 first, uint256 steady) {
        run++;
        address[] memory keys = new address[](2);
        keys[0] = vm.addr(_rotatingKey(0));
        keys[1] = vm.addr(_exitKey());
        address acct = bunkerFactory.getAddress(keys);
        vm.deal(acct, 10 ether);
        token.mint(acct, 100);
        if (!deploy) bunkerFactory.createAccount(keys);

        for (uint256 i = 0; i < 3; i++) {
            PackedUserOperation memory op = _op(acct, callData);
            if (i == 0 && deploy) {
                op.initCode = abi.encodePacked(
                    address(bunkerFactory), abi.encodeCall(BunkerAccountFactory.createAccount, (keys))
                );
            }
            address next = vm.addr(_rotatingKey(i + 1));
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(_rotatingKey(i), _bunkerDigest(acct, ep.getUserOpHash(op), next));
            op.signature = abi.encodePacked(next, r, s, v);
            uint256 g = _submit(op);
            if (i == 0) first = g;
            else steady = g;
        }
    }

    function _runSimple(bytes memory callData, bool deploy) internal returns (uint256 first, uint256 steady) {
        run++;
        address owner = vm.addr(OWNER);
        address acct = simpleFactory.getAddress(owner, run);
        vm.deal(acct, 10 ether);
        token.mint(acct, 100);
        if (!deploy) {
            vm.prank(address(ep.senderCreator()));
            simpleFactory.createAccount(owner, run);
        }
        for (uint256 i = 0; i < 3; i++) {
            PackedUserOperation memory op = _op(acct, callData);
            if (i == 0 && deploy) {
                op.initCode =
                    abi.encodePacked(address(simpleFactory), abi.encodeCall(SimpleAccountFactory.createAccount, (owner, run)));
            }
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER, ep.getUserOpHash(op));
            op.signature = abi.encodePacked(r, s, v);
            uint256 g = _submit(op);
            if (i == 0) first = g;
            else steady = g;
        }
    }

    function _report(string memory name, uint256 simple, uint256 bunker) internal pure {
        console.log(string.concat(name, "  simple=", vm.toString(simple), "  bunker=", vm.toString(bunker),
            "  overhead=", vm.toString(bunker - simple)));
    }

    function test_benchmark() public {
        bytes memory ethTransfer = _call(recipient, 1, "");
        bytes memory erc20Transfer = _call(address(token), 0, abi.encodeCall(ERC20.transfer, (recipient, 1)));

        (uint256 sDeploy,) = _runSimple(ethTransfer, true);
        (uint256 bDeploy,) = _runBunker(ethTransfer, true);
        (, uint256 sEth) = _runSimple(ethTransfer, false);
        (, uint256 bEth) = _runBunker(ethTransfer, false);
        (, uint256 sErc) = _runSimple(erc20Transfer, false);
        (, uint256 bErc) = _runBunker(erc20Transfer, false);

        console.log("Full transaction gas, one UserOp per handleOps:");
        _report("deploy + ETH transfer ", sDeploy, bDeploy);
        _report("ETH transfer          ", sEth, bEth);
        _report("ERC-20 transfer       ", sErc, bErc);
    }
}
