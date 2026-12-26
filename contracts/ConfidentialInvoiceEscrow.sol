// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { FHE, euint64, ebool, externalEuint64 } from "./fhe/FHE.sol";
import { ZamaBscConfig } from "./fhe/ZamaBscConfig.sol";

/// @title ConfidentialInvoiceEscrow
/// @notice Privacy-preserving B2B Invoice Escrow on BNB Chain using Zama FHEVM encrypted balances.
/// @dev Eliminates public leakage of supplier pricing, profit margins, and corporate cash flow:
///      1. All balances & invoice amounts are stored as opaque FHE `euint64` handles (6-decimal `cUSDT`).
///      2. Escrow reservation uses branchless `FHE.ge` + `FHE.select` so insufficient balances NEVER leak via revert.
///      3. Each invoice binds an off-chain Pedersen/SHA-256 `commitmentHash` and single-use replay `nonce`.
///      4. Authorized external auditors receive time-bounded, scope-locked selective disclosure ACL handles.
contract ConfidentialInvoiceEscrow is ZamaBscConfig {
    enum InvoiceStatus {
        NONE,
        OPEN,
        DISPUTED,
        RELEASED,
        CANCELLED
    }

    struct Invoice {
        address buyer;
        address supplier;
        bytes32 commitmentHash;
        bytes32 disputeReasonHash;
        uint64 createdAt;
        uint64 dueAt;
        InvoiceStatus status;
        euint64 lockedAmount;
        ebool fundedFlag;
    }

    error InvalidParty();
    error InvalidCommitment();
    error InvalidDueTimestamp();
    error InvoiceAlreadyExists(bytes32 invoiceId);
    error InvoiceNotFound(bytes32 invoiceId);
    error UnauthorizedCaller();
    error InvalidInvoiceState(InvoiceStatus current, InvoiceStatus required);
    error ReplayNonceUsed(address account, bytes32 nonce);
    error NullifierAlreadyUsed(bytes32 nullifier);
    error InvalidAuditorExpiry();
    error ReentrancyBlocked();

    event ConfidentialDeposited(address indexed account, bytes32 indexed encryptedHandle);
    event ConfidentialWithdrawn(
        address indexed account,
        bytes32 indexed nullifier,
        bytes32 indexed settledHandle
    );
    event InvoiceEscrowCreated(
        bytes32 indexed invoiceId,
        address indexed buyer,
        address indexed supplier,
        bytes32 commitmentHash,
        uint64 dueAt
    );
    event InvoiceReleased(bytes32 indexed invoiceId, address indexed buyer, address indexed supplier);
    event InvoiceDisputed(bytes32 indexed invoiceId, address indexed raisedBy, bytes32 reasonHash);
    event InvoiceCancelled(bytes32 indexed invoiceId, address indexed buyer);
    event AuditorDisclosureGranted(
        bytes32 indexed invoiceId,
        address indexed auditor,
        address indexed grantedBy,
        uint64 expiresAt,
        bytes32 scopeHash
    );
    event AuditorDisclosureRevoked(
        bytes32 indexed invoiceId,
        address indexed auditor,
        address indexed revokedBy
    );

    uint256 private _lockState = 1;
    mapping(address => euint64) private _balances;
    mapping(bytes32 => Invoice) private _invoices;
    mapping(address => mapping(bytes32 => bool)) public usedNonces;
    mapping(bytes32 => bool) public usedWithdrawNullifiers;

    modifier nonReentrant() {
        if (_lockState != 1) revert ReentrancyBlocked();
        _lockState = 2;
        _;
        _lockState = 1;
    }

    /// @notice Deposit encrypted `cUSDT` into the caller's confidential escrow vault balance.
    function depositConfidential(
        externalEuint64 encAmount,
        bytes calldata inputProof
    ) external nonReentrant returns (euint64 newBalance) {
        euint64 amount = FHE.fromExternal(encAmount, inputProof);
        newBalance = FHE.add(_balances[msg.sender], amount);
        _balances[msg.sender] = newBalance;

        FHE.allowThis(newBalance);
        FHE.allow(newBalance, msg.sender);

        emit ConfidentialDeposited(msg.sender, euint64.unwrap(amount));
    }

    /// @notice Withdraw encrypted `cUSDT` branchlessly with nullifier replay protection.
    /// @dev If caller requests more than available balance, settled withdrawal evaluates to encrypted 0
    ///      rather than reverting, preventing balance-probing side channels.
    function withdrawConfidential(
        externalEuint64 encAmount,
        bytes calldata inputProof,
        bytes32 nullifier
    ) external nonReentrant returns (euint64 settledAmount, ebool executedFlag) {
        if (nullifier == bytes32(0) || usedWithdrawNullifiers[nullifier]) {
            revert NullifierAlreadyUsed(nullifier);
        }
        usedWithdrawNullifiers[nullifier] = true;

        euint64 reqAmount = FHE.fromExternal(encAmount, inputProof);
        euint64 currentBal = _balances[msg.sender];
        ebool hasFunds = FHE.ge(currentBal, reqAmount);
        euint64 zero = FHE.asEuint64(0);

        settledAmount = FHE.select(hasFunds, reqAmount, zero);
        euint64 updatedBal = FHE.sub(currentBal, settledAmount);
        _balances[msg.sender] = updatedBal;
        executedFlag = hasFunds;

        FHE.allowThis(updatedBal);
        FHE.allow(updatedBal, msg.sender);
        FHE.allowThis(settledAmount);
        FHE.allow(settledAmount, msg.sender);
        FHE.allowThis(executedFlag);
        FHE.allow(executedFlag, msg.sender);

        emit ConfidentialWithdrawn(msg.sender, nullifier, euint64.unwrap(settledAmount));
    }

    /// @notice Create a confidential B2B invoice escrow locking encrypted `cUSDT` branchlessly.
    function createInvoice(
        bytes32 invoiceId,
        address supplier,
        bytes32 commitmentHash,
        bytes32 nonce,
        uint64 dueAt,
        externalEuint64 encAmount,
        bytes calldata inputProof
    ) external nonReentrant {
        if (supplier == address(0) || supplier == msg.sender) revert InvalidParty();
        if (invoiceId == bytes32(0) || commitmentHash == bytes32(0)) revert InvalidCommitment();
        if (dueAt <= block.timestamp) revert InvalidDueTimestamp();
        if (_invoices[invoiceId].status != InvoiceStatus.NONE) revert InvoiceAlreadyExists(invoiceId);
        if (nonce == bytes32(0) || usedNonces[msg.sender][nonce]) {
            revert ReplayNonceUsed(msg.sender, nonce);
        }
        usedNonces[msg.sender][nonce] = true;

        euint64 requested = FHE.fromExternal(encAmount, inputProof);
        euint64 buyerBal = _balances[msg.sender];
        ebool canFund = FHE.ge(buyerBal, requested);
        euint64 zero = FHE.asEuint64(0);

        euint64 locked = FHE.select(canFund, requested, zero);
        euint64 nextBuyerBal = FHE.sub(buyerBal, locked);
        _balances[msg.sender] = nextBuyerBal;

        _invoices[invoiceId] = Invoice({
            buyer: msg.sender,
            supplier: supplier,
            commitmentHash: commitmentHash,
            disputeReasonHash: bytes32(0),
            createdAt: uint64(block.timestamp),
            dueAt: dueAt,
            status: InvoiceStatus.OPEN,
            lockedAmount: locked,
            fundedFlag: canFund
        });

        FHE.allowThis(nextBuyerBal);
        FHE.allow(nextBuyerBal, msg.sender);

        FHE.allowThis(locked);
        FHE.allow(locked, msg.sender);
        FHE.allow(locked, supplier);

        FHE.allowThis(canFund);
        FHE.allow(canFund, msg.sender);
        FHE.allow(canFund, supplier);

        emit InvoiceEscrowCreated(invoiceId, msg.sender, supplier, commitmentHash, dueAt);
    }

    /// @notice Buyer releases escrowed confidential `cUSDT` to the supplier.
    function releaseInvoice(bytes32 invoiceId) external nonReentrant {
        Invoice storage inv = _invoices[invoiceId];
        if (inv.status == InvoiceStatus.NONE) revert InvoiceNotFound(invoiceId);
        if (msg.sender != inv.buyer) revert UnauthorizedCaller();
        if (inv.status != InvoiceStatus.OPEN) {
            revert InvalidInvoiceState(inv.status, InvoiceStatus.OPEN);
        }

        inv.status = InvoiceStatus.RELEASED;

        euint64 newSupplierBal = FHE.add(_balances[inv.supplier], inv.lockedAmount);
        _balances[inv.supplier] = newSupplierBal;

        FHE.allowThis(newSupplierBal);
        FHE.allow(newSupplierBal, inv.supplier);

        emit InvoiceReleased(invoiceId, inv.buyer, inv.supplier);
    }

    /// @notice Either party freezes an OPEN invoice into DISPUTED state for audit / arbitration.
    function disputeInvoice(bytes32 invoiceId, bytes32 reasonHash) external nonReentrant {
        Invoice storage inv = _invoices[invoiceId];
        if (inv.status == InvoiceStatus.NONE) revert InvoiceNotFound(invoiceId);
        if (msg.sender != inv.buyer && msg.sender != inv.supplier) revert UnauthorizedCaller();
        if (inv.status != InvoiceStatus.OPEN) {
            revert InvalidInvoiceState(inv.status, InvoiceStatus.OPEN);
        }

        inv.status = InvoiceStatus.DISPUTED;
        inv.disputeReasonHash = reasonHash;

        emit InvoiceDisputed(invoiceId, msg.sender, reasonHash);
    }

    /// @notice Buyer cancels an OPEN or DISPUTED invoice, refunding encrypted locked amount to buyer vault.
    function cancelInvoice(bytes32 invoiceId) external nonReentrant {
        Invoice storage inv = _invoices[invoiceId];
        if (inv.status == InvoiceStatus.NONE) revert InvoiceNotFound(invoiceId);
        if (msg.sender != inv.buyer) revert UnauthorizedCaller();
        if (inv.status != InvoiceStatus.OPEN && inv.status != InvoiceStatus.DISPUTED) {
            revert InvalidInvoiceState(inv.status, InvoiceStatus.OPEN);
        }

        inv.status = InvoiceStatus.CANCELLED;

        euint64 restoredBuyerBal = FHE.add(_balances[inv.buyer], inv.lockedAmount);
        _balances[inv.buyer] = restoredBuyerBal;

        FHE.allowThis(restoredBuyerBal);
        FHE.allow(restoredBuyerBal, inv.buyer);

        emit InvoiceCancelled(invoiceId, inv.buyer);
    }

    /// @notice Grants time-bounded, scope-locked Selective Auditor Disclosure for a single invoice.
    function grantSelectiveAuditorView(
        bytes32 invoiceId,
        address auditor,
        uint64 expiresAt,
        bytes32 scopeHash
    ) external nonReentrant {
        Invoice storage inv = _invoices[invoiceId];
        if (inv.status == InvoiceStatus.NONE) revert InvoiceNotFound(invoiceId);
        if (msg.sender != inv.buyer && msg.sender != inv.supplier) revert UnauthorizedCaller();
        if (auditor == address(0) || scopeHash == bytes32(0)) revert InvalidParty();
        if (expiresAt <= block.timestamp) revert InvalidAuditorExpiry();

        FHE.grantAuditorPermit(inv.lockedAmount, auditor, expiresAt, scopeHash);
        FHE.grantAuditorPermit(inv.fundedFlag, auditor, expiresAt, scopeHash);

        emit AuditorDisclosureGranted(invoiceId, auditor, msg.sender, expiresAt, scopeHash);
    }

    /// @notice Revokes an auditor's selective disclosure permit on an invoice immediately.
    function revokeSelectiveAuditorView(bytes32 invoiceId, address auditor) external nonReentrant {
        Invoice storage inv = _invoices[invoiceId];
        if (inv.status == InvoiceStatus.NONE) revert InvoiceNotFound(invoiceId);
        if (msg.sender != inv.buyer && msg.sender != inv.supplier) revert UnauthorizedCaller();

        FHE.revokeAuditorPermit(inv.lockedAmount, auditor);
        FHE.revokeAuditorPermit(inv.fundedFlag, auditor);

        emit AuditorDisclosureRevoked(invoiceId, auditor, msg.sender);
    }

    function getBalanceHandle(address account) external view returns (euint64) {
        return _balances[account];
    }

    function getInvoiceMetadata(bytes32 invoiceId)
        external
        view
        returns (
            address buyer,
            address supplier,
            bytes32 commitmentHash,
            bytes32 disputeReasonHash,
            uint64 createdAt,
            uint64 dueAt,
            InvoiceStatus status
        )
    {
        Invoice storage inv = _invoices[invoiceId];
        return (
            inv.buyer,
            inv.supplier,
            inv.commitmentHash,
            inv.disputeReasonHash,
            inv.createdAt,
            inv.dueAt,
            inv.status
        );
    }

    function getInvoiceEncryptedHandles(bytes32 invoiceId)
        external
        view
        returns (euint64 lockedAmount, ebool fundedFlag)
    {
        Invoice storage inv = _invoices[invoiceId];
        return (inv.lockedAmount, inv.fundedFlag);
    }
}
