// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { FHE } from "./FHE.sol";

/// @title ZamaBscConfig
/// @notice BNB Chain FHEVM host configuration base contract (BSC Testnet 97 / Mainnet 56 / Local 31337).
/// @dev Mirrors Zama's `ZamaBscConfig` (`ZamaConfig.sol`) so VeilEscrow contracts
///      explicitly bind chain-aware confidential coprocessor metadata without hardcoded secrets.
abstract contract ZamaBscConfig {
    uint256 public constant BSC_MAINNET_CHAIN_ID = 56;
    uint256 public constant BSC_TESTNET_CHAIN_ID = 97;
    uint256 public constant LOCAL_FOUNDRY_CHAIN_ID = 31337;
    string public constant CONFIDENTIAL_ASSET_SYMBOL = "cUSDT";
    uint8 public constant CONFIDENTIAL_ASSET_DECIMALS = 6;

    function protocolId() public pure virtual returns (uint256) {
        return 10001; // Zama FHEVM confidential protocol identifier
    }

    function coprocessorAddress() public pure virtual returns (address) {
        return FHE.COPROCESSOR_ADDRESS;
    }

    function isSupportedBnbOrLocalChain() public view returns (bool) {
        return
            block.chainid == BSC_TESTNET_CHAIN_ID ||
            block.chainid == BSC_MAINNET_CHAIN_ID ||
            block.chainid == LOCAL_FOUNDRY_CHAIN_ID;
    }
}
