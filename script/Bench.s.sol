// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// Real-chain gas benchmark: broadcasts one handleOps transaction per UserOp to a node (anvil),
// for BunkerAccount and for the reference SimpleAccount. Read gasUsed from the receipts:
//   forge script script/Bench.s.sol --rpc-url http://127.0.0.1:8545 --broadcast --private-key <key>
//   then: scripts/bench.sh summarises broadcast/Bench.s.sol/<chainid>/run-latest.json

import {Script} from "forge-std/Script.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {SimpleAccountFactory} from "account-abstraction/accounts/SimpleAccountFactory.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {BunkerAccountFactory} from "../src/BunkerAccountFactory.sol";

contract BenchToken is ERC20("T", "T") {
    constructor(address a, address b, address c) {
        _mint(a, 100);
        _mint(b, 100);
        _mint(c, 1);
    }
}

contract Bench is Script {
    EntryPoint ep;
    address recipient = address(0xdEaD);

    function _op(address sender, uint256 nonce, bytes memory callData) internal pure returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.nonce = nonce;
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

    function _digest(address acct, bytes32 h, address next) internal view returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256("BunkerAccount"), keccak256("1"), block.chainid, acct));
        return keccak256(abi.encodePacked(hex"1901", domain,
            keccak256(abi.encode(keccak256("BunkerOp(bytes32 userOpHash,address nextSigner)"), h, next))));
    }

    function _submit(PackedUserOperation memory op, address beneficiary) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        ep.handleOps(ops, payable(beneficiary));
    }

    bytes[3] scenarios; // op0 deploys + ETH transfer, op1 = steady ETH transfer, op2 = ERC-20 transfer

    function run() external {
        address[] memory keys = new address[](2);
        keys[0] = vm.addr(0xD0);
        keys[1] = vm.addr(0xE0);
        address simpleOwner = vm.addr(0xA11CE);

        vm.startBroadcast();
        ep = new EntryPoint();
        BunkerAccountFactory bf = new BunkerAccountFactory(ep);
        SimpleAccountFactory sf = new SimpleAccountFactory(ep);
        address bunker = bf.getAddress(keys);
        address simple = sf.getAddress(simpleOwner, 0);
        BenchToken token = new BenchToken(bunker, simple, recipient);
        payable(bunker).transfer(1 ether);
        payable(simple).transfer(1 ether);
        payable(recipient).transfer(1);
        scenarios[0] = _call(recipient, 1, "");
        scenarios[1] = _call(recipient, 1, "");
        scenarios[2] = _call(address(token), 0, abi.encodeCall(ERC20.transfer, (recipient, 1)));

        // tx order in the broadcast file: simple op0, op1, op2, then bunker op0, op1, op2
        for (uint256 i = 0; i < 3; i++) {
            PackedUserOperation memory op = _op(simple, i, scenarios[i]);
            if (i == 0) {
                op.initCode = abi.encodePacked(address(sf), abi.encodeCall(SimpleAccountFactory.createAccount, (simpleOwner, 0)));
            }
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(0xA11CE, ep.getUserOpHash(op));
            op.signature = abi.encodePacked(r, s, v);
            _submit(op, msg.sender);
        }
        for (uint256 i = 0; i < 3; i++) {
            PackedUserOperation memory op = _op(bunker, i, scenarios[i]);
            if (i == 0) op.initCode = abi.encodePacked(address(bf), abi.encodeCall(BunkerAccountFactory.createAccount, (keys)));
            _signBunker(op, 0xD0 + i, vm.addr(0xD0 + i + 1));
            _submit(op, msg.sender);
        }
        vm.stopBroadcast();
    }

    function _signBunker(PackedUserOperation memory op, uint256 key, address next) internal view {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, _digest(op.sender, ep.getUserOpHash(op), next));
        op.signature = abi.encodePacked(next, r, s, v);
    }
}
