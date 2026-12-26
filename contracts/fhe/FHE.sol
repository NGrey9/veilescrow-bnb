// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { MockFHECoprocessor } from "./MockFHECoprocessor.sol";

type euint64 is bytes32;
type ebool is bytes32;
type externalEuint64 is bytes32;

/// @title FHE
/// @notice Zama FHEVM-compatible Solidity library surface (`euint64`, `ebool`, `externalEuint64`,
///         `fromExternal`, `add`, `sub`, `ge`, `le`, `eq`, `select`, `allow`, `allowThis`, `allowTransient`).
/// @dev Delegates to the deterministic FHEVM coprocessor singleton (`0x...0F4E`) so contracts compile
///      and execute identically in local Foundry tests while remaining drop-in aligned with
///      Zama's official `FHE.sol` library on BNB Smart Chain Testnet (chainId 97).
library FHE {
    address internal constant COPROCESSOR_ADDRESS = address(0x0000000000000000000000000000000000000F4E);

    function _coprocessor() private pure returns (MockFHECoprocessor) {
        return MockFHECoprocessor(COPROCESSOR_ADDRESS);
    }

    function isInitialized(euint64 handle) internal pure returns (bool) {
        return euint64.unwrap(handle) != bytes32(0);
    }

    function isInitialized(ebool handle) internal pure returns (bool) {
        return ebool.unwrap(handle) != bytes32(0);
    }

    function asEuint64(uint64 value) internal returns (euint64) {
        return euint64.wrap(_coprocessor().asEuint64(value));
    }

    function asEbool(bool value) internal returns (ebool) {
        return ebool.wrap(_coprocessor().asEbool(value));
    }

    function fromExternal(
        externalEuint64 inputHandle,
        bytes calldata inputProof
    ) internal returns (euint64) {
        bytes32 h = _coprocessor().verifyExternalUint64(
            externalEuint64.unwrap(inputHandle),
            inputProof,
            msg.sender,
            address(this)
        );
        return euint64.wrap(h);
    }

    function fromExternalBatch(
        externalEuint64[] calldata inputHandles,
        bytes calldata batchProof
    ) internal returns (euint64[] memory outHandles) {
        uint256 len = inputHandles.length;
        bytes32[] memory rawInputs = new bytes32[](len);
        for (uint256 i = 0; i < len; i++) {
            rawInputs[i] = externalEuint64.unwrap(inputHandles[i]);
        }
        bytes32[] memory verified = _coprocessor().verifyExternalUint64Batch(
            rawInputs,
            batchProof,
            msg.sender,
            address(this)
        );
        outHandles = new euint64[](len);
        for (uint256 i = 0; i < len; i++) {
            outHandles[i] = euint64.wrap(verified[i]);
        }
    }

    function add(euint64 lhs, euint64 rhs) internal returns (euint64) {
        return euint64.wrap(_coprocessor().add(euint64.unwrap(lhs), euint64.unwrap(rhs)));
    }

    function sub(euint64 lhs, euint64 rhs) internal returns (euint64) {
        return euint64.wrap(_coprocessor().sub(euint64.unwrap(lhs), euint64.unwrap(rhs)));
    }

    function ge(euint64 lhs, euint64 rhs) internal returns (ebool) {
        return ebool.wrap(_coprocessor().ge(euint64.unwrap(lhs), euint64.unwrap(rhs)));
    }

    function le(euint64 lhs, euint64 rhs) internal returns (ebool) {
        return ebool.wrap(_coprocessor().le(euint64.unwrap(lhs), euint64.unwrap(rhs)));
    }

    function eq(euint64 lhs, euint64 rhs) internal returns (ebool) {
        return ebool.wrap(_coprocessor().eq(euint64.unwrap(lhs), euint64.unwrap(rhs)));
    }

    function select(ebool cond, euint64 ifTrue, euint64 ifFalse) internal returns (euint64) {
        return euint64.wrap(
            _coprocessor().selectU64(ebool.unwrap(cond), euint64.unwrap(ifTrue), euint64.unwrap(ifFalse))
        );
    }

    function select(ebool cond, ebool ifTrue, ebool ifFalse) internal returns (ebool) {
        return ebool.wrap(
            _coprocessor().selectBool(ebool.unwrap(cond), ebool.unwrap(ifTrue), ebool.unwrap(ifFalse))
        );
    }

    function allow(euint64 handle, address account) internal {
        _coprocessor().allow(euint64.unwrap(handle), account);
    }

    function allow(ebool handle, address account) internal {
        _coprocessor().allow(ebool.unwrap(handle), account);
    }

    function allowThis(euint64 handle) internal {
        _coprocessor().allow(euint64.unwrap(handle), address(this));
    }

    function allowThis(ebool handle) internal {
        _coprocessor().allow(ebool.unwrap(handle), address(this));
    }

    function allowTransient(euint64 handle, address account) internal {
        _coprocessor().allowTransient(euint64.unwrap(handle), account);
    }

    function isAllowed(euint64 handle, address account) internal view returns (bool) {
        return _coprocessor().isAllowed(euint64.unwrap(handle), account);
    }

    function isAllowed(ebool handle, address account) internal view returns (bool) {
        return _coprocessor().isAllowed(ebool.unwrap(handle), account);
    }

    function grantAuditorPermit(
        euint64 handle,
        address auditor,
        uint64 expiresAt,
        bytes32 scopeHash
    ) internal {
        _coprocessor().grantAuditorPermit(euint64.unwrap(handle), auditor, expiresAt, scopeHash);
    }

    function grantAuditorPermit(
        ebool handle,
        address auditor,
        uint64 expiresAt,
        bytes32 scopeHash
    ) internal {
        _coprocessor().grantAuditorPermit(ebool.unwrap(handle), auditor, expiresAt, scopeHash);
    }

    function revokeAuditorPermit(euint64 handle, address auditor) internal {
        _coprocessor().revokeAuditorPermit(euint64.unwrap(handle), auditor);
    }

    function revokeAuditorPermit(ebool handle, address auditor) internal {
        _coprocessor().revokeAuditorPermit(ebool.unwrap(handle), auditor);
    }
}
