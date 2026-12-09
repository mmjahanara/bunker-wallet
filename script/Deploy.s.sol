// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {BunkerAccountFactory} from "../src/BunkerAccountFactory.sol";

/// Deploys the factory through the deterministic CREATE2 deployer, so it has the same address on
/// every chain (which lets a user find their accounts from the seed alone).
/// Uses the canonical EntryPoint v0.8 if present; otherwise (local devnet) deploys one.
contract Deploy is Script {
    address constant ENTRYPOINT_V08 = 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108;

    function run() external {
        vm.startBroadcast();
        IEntryPoint ep = IEntryPoint(ENTRYPOINT_V08);
        if (ENTRYPOINT_V08.code.length == 0) ep = new EntryPoint();
        BunkerAccountFactory factory = new BunkerAccountFactory{salt: bytes32(0)}(ep);
        vm.stopBroadcast();
        console.log("ENTRYPOINT", address(ep));
        console.log("FACTORY", address(factory));
    }
}
