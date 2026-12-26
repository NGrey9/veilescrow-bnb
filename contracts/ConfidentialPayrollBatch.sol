// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { FHE, euint64, ebool, externalEuint64 } from "./fhe/FHE.sol";
import { ZamaBscConfig } from "./fhe/ZamaBscConfig.sol";

/// @title ConfidentialPayrollBatch
/// @notice Privacy-preserving Multi-Contractor Batch Payroll on BNB Chain using Zama FHEVM.
/// @dev Key privacy guarantees:
///      1. Employer funds an encrypted `cUSDT` treasury vault (`euint64`).
///      2. A payroll batch submits up to 64 encrypted contractor salaries + an encrypted board policy cap.
///      3. Homomorphic sum `totalRequired = sum(encSalaries[i])` is verified against BOTH `policyCap`
///         and employer treasury balance via branchless `FHE.select` (zero revert side-channel leakage!).
///      4. Selective Auditor Disclosure grants ACL STRICTLY to `(totalRequired, batchApproved)` handles —
///         NEVER granting the auditor access to any individual contractor salary handle!
///      5. Contractors claim once with nullifier + per-batch replay protection.
contract ConfidentialPayrollBatch is ZamaBscConfig {
    uint256 public constant MAX_BATCH_RECIPIENTS = 64;

    struct PayrollBatch {
        address employer;
        bytes32 batchCommitmentRoot;
        uint64 createdAt;
        uint64 claimDeadline;
        uint32 recipientCount;
        bool exists;
        euint64 totalRequired;
        euint64 policyCap;
        ebool batchApproved;
    }

    error InvalidBatchSize();
    error DuplicateBatchId(bytes32 batchId);
    error BatchNotFound(bytes32 batchId);
    error ReplayEpochNonce(address employer, bytes32 epochNonce);
    error InvalidRecipient(address recipient);
    error DuplicateRecipientInBatch(address recipient);
    error InvalidCommitment();
    error InvalidDeadline();
    error UnauthorizedCaller();
    error NotBatchRecipient();
    error AlreadyClaimed(bytes32 batchId, address recipient);
    error ClaimNullifierUsed(bytes32 claimNullifier);
    error ClaimDeadlinePassed();
    error InvalidAuditorExpiry();
    error ReentrancyBlocked();

    event TreasuryDeposited(address indexed employer, bytes32 indexed encryptedHandle);
    event PayrollBatchSubmitted(
        bytes32 indexed batchId,
        address indexed employer,
        bytes32 batchCommitmentRoot,
        uint32 recipientCount,
        uint64 claimDeadline
    );
    event SalaryClaimed(
        bytes32 indexed batchId,
        address indexed recipient,
        bytes32 indexed claimNullifier
    );
    event BatchAuditorAggregateAccessGranted(
        bytes32 indexed batchId,
        address indexed auditor,
        uint64 expiresAt,
        bytes32 policyDigest
    );
    event BatchAuditorAggregateAccessRevoked(bytes32 indexed batchId, address indexed auditor);

    uint256 private _lockState = 1;
    mapping(address => euint64) private _vaultBalances;
    mapping(bytes32 => PayrollBatch) private _batches;
    mapping(address => mapping(bytes32 => bool)) public usedEpochNonces;
    mapping(bytes32 => mapping(address => bool)) public isBatchRecipient;
    mapping(bytes32 => mapping(address => bool)) public hasClaimed;
    mapping(bytes32 => mapping(address => euint64)) private _allocations;
    mapping(bytes32 => mapping(address => bytes32)) public itemCommitments;
    mapping(bytes32 => bool) public usedClaimNullifiers;

    modifier nonReentrant() {
        if (_lockState != 1) revert ReentrancyBlocked();
        _lockState = 2;
        _;
        _lockState = 1;
    }

    /// @notice Employer deposits encrypted `cUSDT` into confidential payroll treasury.
    function depositTreasury(
        externalEuint64 encAmount,
        bytes calldata inputProof
    ) external nonReentrant returns (euint64 updatedTreasury) {
        euint64 amount = FHE.fromExternal(encAmount, inputProof);
        updatedTreasury = FHE.add(_vaultBalances[msg.sender], amount);
        _vaultBalances[msg.sender] = updatedTreasury;

        FHE.allowThis(updatedTreasury);
        FHE.allow(updatedTreasury, msg.sender);

        emit TreasuryDeposited(msg.sender, euint64.unwrap(amount));
    }

    /// @notice Submits a confidential batch payroll with branchless homomorphic cap & solvency gating.
    function submitPayrollBatch(
        bytes32 batchId,
        bytes32 batchCommitmentRoot,
        bytes32 epochNonce,
        uint64 claimDeadline,
        externalEuint64 encPolicyCap,
        bytes calldata capProof,
        address[] calldata recipients,
        bytes32[] calldata commitments,
        externalEuint64[] calldata encSalaries,
        bytes calldata salariesProof
    ) external nonReentrant {
        uint256 count = recipients.length;
        if (
            count == 0 ||
            count > MAX_BATCH_RECIPIENTS ||
            commitments.length != count ||
            encSalaries.length != count
        ) {
            revert InvalidBatchSize();
        }
        if (batchId == bytes32(0) || batchCommitmentRoot == bytes32(0)) revert InvalidCommitment();
        if (claimDeadline <= block.timestamp) revert InvalidDeadline();
        if (_batches[batchId].exists) revert DuplicateBatchId(batchId);
        if (epochNonce == bytes32(0) || usedEpochNonces[msg.sender][epochNonce]) {
            revert ReplayEpochNonce(msg.sender, epochNonce);
        }
        usedEpochNonces[msg.sender][epochNonce] = true;

        euint64 policyCap = FHE.fromExternal(encPolicyCap, capProof);
        euint64[] memory salaries = FHE.fromExternalBatch(encSalaries, salariesProof);

        euint64 totalRequired = FHE.asEuint64(0);
        for (uint256 i = 0; i < count; i++) {
            address r = recipients[i];
            if (r == address(0) || r == msg.sender) revert InvalidRecipient(r);
            if (commitments[i] == bytes32(0)) revert InvalidCommitment();
            if (isBatchRecipient[batchId][r]) revert DuplicateRecipientInBatch(r);

            isBatchRecipient[batchId][r] = true;
            itemCommitments[batchId][r] = commitments[i];
            totalRequired = FHE.add(totalRequired, salaries[i]);
        }

        euint64 employerTreasury = _vaultBalances[msg.sender];
        ebool withinCap = FHE.le(totalRequired, policyCap);
        ebool solvent = FHE.ge(employerTreasury, totalRequired);
        ebool batchApproved = FHE.select(withinCap, solvent, FHE.asEbool(false));

        euint64 zero = FHE.asEuint64(0);
        euint64 debitedTotal = FHE.select(batchApproved, totalRequired, zero);
        euint64 nextTreasury = FHE.sub(employerTreasury, debitedTotal);
        _vaultBalances[msg.sender] = nextTreasury;

        FHE.allowThis(nextTreasury);
        FHE.allow(nextTreasury, msg.sender);

        for (uint256 i = 0; i < count; i++) {
            address r = recipients[i];
            euint64 alloc = FHE.select(batchApproved, salaries[i], zero);
            _allocations[batchId][r] = alloc;

            // Strict ACL isolation: ONLY the contract, employer, and that specific contractor can see alloc.
            FHE.allowThis(alloc);
            FHE.allow(alloc, msg.sender);
            FHE.allow(alloc, r);
        }

        _batches[batchId] = PayrollBatch({
            employer: msg.sender,
            batchCommitmentRoot: batchCommitmentRoot,
            createdAt: uint64(block.timestamp),
            claimDeadline: claimDeadline,
            recipientCount: uint32(count),
            exists: true,
            totalRequired: totalRequired,
            policyCap: policyCap,
            batchApproved: batchApproved
        });

        FHE.allowThis(totalRequired);
        FHE.allow(totalRequired, msg.sender);
        FHE.allowThis(policyCap);
        FHE.allow(policyCap, msg.sender);
        FHE.allowThis(batchApproved);
        FHE.allow(batchApproved, msg.sender);

        emit PayrollBatchSubmitted(
            batchId,
            msg.sender,
            batchCommitmentRoot,
            uint32(count),
            claimDeadline
        );
    }

    /// @notice Contractor claims their encrypted salary once with replay-proof nullifier.
    function claimSalary(bytes32 batchId, bytes32 claimNullifier) external nonReentrant {
        PayrollBatch storage batch = _batches[batchId];
        if (!batch.exists) revert BatchNotFound(batchId);
        if (block.timestamp > batch.claimDeadline) revert ClaimDeadlinePassed();
        if (!isBatchRecipient[batchId][msg.sender]) revert NotBatchRecipient();
        if (hasClaimed[batchId][msg.sender]) revert AlreadyClaimed(batchId, msg.sender);
        if (claimNullifier == bytes32(0) || usedClaimNullifiers[claimNullifier]) {
            revert ClaimNullifierUsed(claimNullifier);
        }

        hasClaimed[batchId][msg.sender] = true;
        usedClaimNullifiers[claimNullifier] = true;

        euint64 alloc = _allocations[batchId][msg.sender];
        euint64 nextRecipientBal = FHE.add(_vaultBalances[msg.sender], alloc);
        _vaultBalances[msg.sender] = nextRecipientBal;

        FHE.allowThis(nextRecipientBal);
        FHE.allow(nextRecipientBal, msg.sender);

        emit SalaryClaimed(batchId, msg.sender, claimNullifier);
    }

    /// @notice Grants Selective Auditor Disclosure ONLY to aggregate batch total & cap approval status.
    /// @dev Individual contractor salary handles `_allocations[batchId][r]` are NEVER disclosed to auditors!
    function grantBatchAuditorAccess(
        bytes32 batchId,
        address auditor,
        uint64 expiresAt,
        bytes32 policyDigest
    ) external nonReentrant {
        PayrollBatch storage batch = _batches[batchId];
        if (!batch.exists) revert BatchNotFound(batchId);
        if (msg.sender != batch.employer) revert UnauthorizedCaller();
        if (auditor == address(0) || policyDigest == bytes32(0)) revert InvalidRecipient(auditor);
        if (expiresAt <= block.timestamp) revert InvalidAuditorExpiry();

        FHE.grantAuditorPermit(batch.totalRequired, auditor, expiresAt, policyDigest);
        FHE.grantAuditorPermit(batch.batchApproved, auditor, expiresAt, policyDigest);

        emit BatchAuditorAggregateAccessGranted(batchId, auditor, expiresAt, policyDigest);
    }

    function revokeBatchAuditorAccess(bytes32 batchId, address auditor) external nonReentrant {
        PayrollBatch storage batch = _batches[batchId];
        if (!batch.exists) revert BatchNotFound(batchId);
        if (msg.sender != batch.employer) revert UnauthorizedCaller();

        FHE.revokeAuditorPermit(batch.totalRequired, auditor);
        FHE.revokeAuditorPermit(batch.batchApproved, auditor);

        emit BatchAuditorAggregateAccessRevoked(batchId, auditor);
    }

    function getVaultBalanceHandle(address account) external view returns (euint64) {
        return _vaultBalances[account];
    }

    function getRecipientAllocationHandle(bytes32 batchId, address recipient)
        external
        view
        returns (euint64)
    {
        return _allocations[batchId][recipient];
    }

    function getBatchAggregateHandles(bytes32 batchId)
        external
        view
        returns (euint64 totalRequired, euint64 policyCap, ebool batchApproved)
    {
        PayrollBatch storage batch = _batches[batchId];
        return (batch.totalRequired, batch.policyCap, batch.batchApproved);
    }
}
