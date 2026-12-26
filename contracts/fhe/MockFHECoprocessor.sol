// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title MockFHECoprocessor
/// @notice Deterministic local Zama FHEVM-compatible coprocessor & ACL verifier for offline Foundry tests.
/// @dev On live BNB Chain Testnet (chainId 97), swap `contracts/fhe/FHE.sol` imports to
///      the npm package `fhevm/solidity/lib/FHE.sol` and `ZamaBscConfig`.
///      This mock faithfully models:
///        - Opaque `bytes32` ciphertext handles (never leaking values in contract storage or events)
///        - Strict ACL checks (`allow`, `allowThis`, `allowTransient`, `isAllowed`)
///        - Domain-separated, replay-protected external input proof verification (`fromExternal`)
///        - Branchless homomorphic `add`, `sub`, `ge`, `le`, `eq`, `select`
///        - Time-bounded, scope-locked Selective Auditor re-encryption permits
contract MockFHECoprocessor {
    error HandleAccessDenied(bytes32 handle, address caller);
    error InvalidExternalInputProof();
    error ProofAlreadyConsumed(bytes32 proofTag);
    error AuditorAccessDenied(bytes32 handle, address auditor);
    error InvalidBatchInputLength();

    struct AuditorPermit {
        bool active;
        uint64 expiresAt;
        bytes32 scopeHash;
    }

    uint256 private _handleCounter;
    mapping(bytes32 => uint64) private _u64Values;
    mapping(bytes32 => bool) private _boolValues;
    mapping(bytes32 => bool) private _isBoolHandle;
    mapping(bytes32 => mapping(address => bool)) private _allowed;
    mapping(bytes32 => mapping(address => uint256)) private _transientBlock;
    mapping(bytes32 => bool) private _consumedProofs;
    mapping(bytes32 => mapping(address => AuditorPermit)) private _auditorPermits;

    function _nextHandle(bytes32 domain, uint256 saltValue) internal returns (bytes32) {
        uint256 nextId = ++_handleCounter;
        return keccak256(abi.encodePacked("FHEVM_HANDLE", domain, nextId, saltValue, block.number));
    }

    function _requireAllowedOrZero(bytes32 handle, address caller) internal view {
        if (handle == bytes32(0)) {
            return;
        }
        if (!_allowed[handle][caller] && _transientBlock[handle][caller] != block.number) {
            revert HandleAccessDenied(handle, caller);
        }
    }

    function _readU64(bytes32 handle, address caller) internal view returns (uint64) {
        if (handle == bytes32(0)) {
            return 0;
        }
        _requireAllowedOrZero(handle, caller);
        return _u64Values[handle];
    }

    function _readBool(bytes32 handle, address caller) internal view returns (bool) {
        if (handle == bytes32(0)) {
            return false;
        }
        _requireAllowedOrZero(handle, caller);
        return _boolValues[handle];
    }

    function asEuint64(uint64 value) external returns (bytes32 handle) {
        handle = _nextHandle("TRIVIAL_U64", value);
        _u64Values[handle] = value;
        _allowed[handle][msg.sender] = true;
    }

    function asEbool(bool value) external returns (bytes32 handle) {
        handle = _nextHandle("TRIVIAL_BOOL", value ? 1 : 0);
        _boolValues[handle] = value;
        _isBoolHandle[handle] = true;
        _allowed[handle][msg.sender] = true;
    }

    /// @notice Verifies a single domain-separated external encrypted input proof.
    function verifyExternalUint64(
        bytes32 externalHandle,
        bytes calldata inputProof,
        address user,
        address boundContract
    ) external returns (bytes32 handle) {
        (
            uint64 plainAmount,
            bytes32 salt,
            uint256 boundChainId,
            address boundUser,
            address expectedContract,
            bytes32 proofTag
        ) = abi.decode(inputProof, (uint64, bytes32, uint256, address, address, bytes32));

        bytes32 expectedTag = keccak256(
            abi.encodePacked(
                "VEILESCROW_ZAMA_INPUT_V1",
                plainAmount,
                salt,
                boundChainId,
                boundUser,
                expectedContract
            )
        );
        bytes32 expectedHandle = keccak256(abi.encodePacked("VEILESCROW_HANDLE_V1", expectedTag));

        if (
            proofTag != expectedTag ||
            externalHandle != expectedHandle ||
            boundChainId != block.chainid ||
            boundUser != user ||
            expectedContract != boundContract
        ) {
            revert InvalidExternalInputProof();
        }
        if (_consumedProofs[proofTag]) {
            revert ProofAlreadyConsumed(proofTag);
        }
        _consumedProofs[proofTag] = true;

        handle = _nextHandle("EXT_U64", uint256(proofTag));
        _u64Values[handle] = plainAmount;
        _allowed[handle][msg.sender] = true;
    }

    /// @notice Verifies a batch of domain-separated external encrypted inputs bound to one transaction.
    function verifyExternalUint64Batch(
        bytes32[] calldata externalHandles,
        bytes calldata batchProof,
        address user,
        address boundContract
    ) external returns (bytes32[] memory handles) {
        (
            uint64[] memory plainAmounts,
            bytes32[] memory salts,
            uint256 boundChainId,
            address boundUser,
            address expectedContract,
            bytes32 batchProofTag
        ) = abi.decode(batchProof, (uint64[], bytes32[], uint256, address, address, bytes32));

        uint256 count = externalHandles.length;
        if (count == 0 || plainAmounts.length != count || salts.length != count) {
            revert InvalidBatchInputLength();
        }

        bytes32 expectedBatchTag = keccak256(
            abi.encode(
                "VEILESCROW_ZAMA_BATCH_V1",
                plainAmounts,
                salts,
                boundChainId,
                boundUser,
                expectedContract
            )
        );
        if (
            batchProofTag != expectedBatchTag ||
            boundChainId != block.chainid ||
            boundUser != user ||
            expectedContract != boundContract
        ) {
            revert InvalidExternalInputProof();
        }
        if (_consumedProofs[batchProofTag]) {
            revert ProofAlreadyConsumed(batchProofTag);
        }
        _consumedProofs[batchProofTag] = true;

        handles = new bytes32[](count);
        for (uint256 i = 0; i < count; i++) {
            bytes32 expectedItemHandle = keccak256(
                abi.encodePacked("VEILESCROW_BATCH_ITEM_V1", batchProofTag, i, plainAmounts[i], salts[i])
            );
            if (externalHandles[i] != expectedItemHandle) {
                revert InvalidExternalInputProof();
            }
            bytes32 h = _nextHandle("EXT_BATCH_U64", uint256(expectedItemHandle));
            _u64Values[h] = plainAmounts[i];
            _allowed[h][msg.sender] = true;
            handles[i] = h;
        }
    }

    function add(bytes32 lhs, bytes32 rhs) external returns (bytes32 handle) {
        uint64 a = _readU64(lhs, msg.sender);
        uint64 b = _readU64(rhs, msg.sender);
        uint64 result;
        unchecked {
            result = a + b;
        }
        handle = _nextHandle("ADD", result);
        _u64Values[handle] = result;
        _allowed[handle][msg.sender] = true;
    }

    function sub(bytes32 lhs, bytes32 rhs) external returns (bytes32 handle) {
        uint64 a = _readU64(lhs, msg.sender);
        uint64 b = _readU64(rhs, msg.sender);
        uint64 result;
        unchecked {
            result = a - b;
        }
        handle = _nextHandle("SUB", result);
        _u64Values[handle] = result;
        _allowed[handle][msg.sender] = true;
    }

    function ge(bytes32 lhs, bytes32 rhs) external returns (bytes32 handle) {
        uint64 a = _readU64(lhs, msg.sender);
        uint64 b = _readU64(rhs, msg.sender);
        bool result = a >= b;
        handle = _nextHandle("GE", result ? 1 : 0);
        _boolValues[handle] = result;
        _isBoolHandle[handle] = true;
        _allowed[handle][msg.sender] = true;
    }

    function le(bytes32 lhs, bytes32 rhs) external returns (bytes32 handle) {
        uint64 a = _readU64(lhs, msg.sender);
        uint64 b = _readU64(rhs, msg.sender);
        bool result = a <= b;
        handle = _nextHandle("LE", result ? 1 : 0);
        _boolValues[handle] = result;
        _isBoolHandle[handle] = true;
        _allowed[handle][msg.sender] = true;
    }

    function eq(bytes32 lhs, bytes32 rhs) external returns (bytes32 handle) {
        uint64 a = _readU64(lhs, msg.sender);
        uint64 b = _readU64(rhs, msg.sender);
        bool result = a == b;
        handle = _nextHandle("EQ", result ? 1 : 0);
        _boolValues[handle] = result;
        _isBoolHandle[handle] = true;
        _allowed[handle][msg.sender] = true;
    }

    function selectU64(bytes32 cond, bytes32 ifTrue, bytes32 ifFalse) external returns (bytes32 handle) {
        bool c = _readBool(cond, msg.sender);
        uint64 a = _readU64(ifTrue, msg.sender);
        uint64 b = _readU64(ifFalse, msg.sender);
        uint64 result = c ? a : b;
        handle = _nextHandle("SELECT_U64", result);
        _u64Values[handle] = result;
        _allowed[handle][msg.sender] = true;
    }

    function selectBool(bytes32 cond, bytes32 ifTrue, bytes32 ifFalse) external returns (bytes32 handle) {
        bool c = _readBool(cond, msg.sender);
        bool a = _readBool(ifTrue, msg.sender);
        bool b = _readBool(ifFalse, msg.sender);
        bool result = c ? a : b;
        handle = _nextHandle("SELECT_BOOL", result ? 1 : 0);
        _boolValues[handle] = result;
        _isBoolHandle[handle] = true;
        _allowed[handle][msg.sender] = true;
    }

    function allow(bytes32 handle, address account) external {
        _requireAllowedOrZero(handle, msg.sender);
        if (handle != bytes32(0)) {
            _allowed[handle][account] = true;
        }
    }

    function allowTransient(bytes32 handle, address account) external {
        _requireAllowedOrZero(handle, msg.sender);
        if (handle != bytes32(0)) {
            _transientBlock[handle][account] = block.number;
        }
    }

    function isAllowed(bytes32 handle, address account) external view returns (bool) {
        if (handle == bytes32(0)) {
            return false;
        }
        return _allowed[handle][account] || _transientBlock[handle][account] == block.number;
    }

    function grantAuditorPermit(
        bytes32 handle,
        address auditor,
        uint64 expiresAt,
        bytes32 scopeHash
    ) external {
        _requireAllowedOrZero(handle, msg.sender);
        _auditorPermits[handle][auditor] = AuditorPermit({
            active: true,
            expiresAt: expiresAt,
            scopeHash: scopeHash
        });
    }

    function revokeAuditorPermit(bytes32 handle, address auditor) external {
        _requireAllowedOrZero(handle, msg.sender);
        delete _auditorPermits[handle][auditor];
    }

    function canAuditorDecrypt(
        bytes32 handle,
        address auditor,
        bytes32 scopeHash
    ) public view returns (bool) {
        if (handle == bytes32(0)) {
            return false;
        }
        AuditorPermit memory permit = _auditorPermits[handle][auditor];
        return permit.active && permit.scopeHash == scopeHash && block.timestamp <= permit.expiresAt;
    }

    /// @notice Simulates Zama KMS user re-encryption decrypt (strictly ACL-gated to `msg.sender`).
    function userDecryptU64(bytes32 handle) external view returns (uint64) {
        if (handle == bytes32(0)) {
            return 0;
        }
        if (!_allowed[handle][msg.sender] && _transientBlock[handle][msg.sender] != block.number) {
            revert HandleAccessDenied(handle, msg.sender);
        }
        return _u64Values[handle];
    }

    /// @notice Simulates Zama KMS user re-encryption decrypt for booleans (strictly ACL-gated).
    function userDecryptBool(bytes32 handle) external view returns (bool) {
        if (handle == bytes32(0)) {
            return false;
        }
        if (!_allowed[handle][msg.sender] && _transientBlock[handle][msg.sender] != block.number) {
            revert HandleAccessDenied(handle, msg.sender);
        }
        return _boolValues[handle];
    }

    /// @notice Simulates time-bounded, scope-locked Auditor KMS re-encryption decrypt.
    function auditorDecryptU64(bytes32 handle, bytes32 scopeHash) external view returns (uint64) {
        if (!canAuditorDecrypt(handle, msg.sender, scopeHash)) {
            revert AuditorAccessDenied(handle, msg.sender);
        }
        return _u64Values[handle];
    }

    /// @notice Simulates time-bounded, scope-locked Auditor KMS re-encryption decrypt for booleans.
    function auditorDecryptBool(bytes32 handle, bytes32 scopeHash) external view returns (bool) {
        if (!canAuditorDecrypt(handle, msg.sender, scopeHash)) {
            revert AuditorAccessDenied(handle, msg.sender);
        }
        return _boolValues[handle];
    }
}
