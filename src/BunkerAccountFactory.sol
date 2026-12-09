// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {BunkerAccount} from "./BunkerAccount.sol";

/// @title BunkerAccountFactory
/// @notice Permissionless: anyone may deploy anyone's account, through the EntryPoint (initCode)
///         or directly. The address is a pure function of the initial keys and the proxy is
///         initialized in its own constructor, so a front-runner can only deploy the exact
///         account the user intended.
contract BunkerAccountFactory {
    BunkerAccount public immutable accountImplementation;

    constructor(IEntryPoint entryPoint) {
        accountImplementation = new BunkerAccount(entryPoint);
    }

    /// @notice Deploys the account for `keys`, or returns it if it already exists.
    function createAccount(address[] calldata keys) external returns (BunkerAccount) {
        address addr = getAddress(keys);
        if (addr.code.length == 0) {
            new ERC1967Proxy{salt: bytes32(0)}(address(accountImplementation), _initData(keys));
        }
        return BunkerAccount(payable(addr));
    }

    /// @notice The counterfactual address of the account for `keys`.
    function getAddress(address[] calldata keys) public view returns (address) {
        bytes memory initCode = abi.encodePacked(
            type(ERC1967Proxy).creationCode, abi.encode(address(accountImplementation), _initData(keys))
        );
        return Create2.computeAddress(bytes32(0), keccak256(initCode));
    }

    function _initData(address[] calldata keys) private pure returns (bytes memory) {
        return abi.encodeCall(BunkerAccount.initialize, (keys));
    }
}
