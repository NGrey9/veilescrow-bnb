// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { MockFHECoprocessor } from "../contracts/fhe/MockFHECoprocessor.sol";
import { FHE, euint64, ebool, externalEuint64 } from "../contracts/fhe/FHE.sol";
import { ConfidentialInvoiceEscrow } from "../contracts/ConfidentialInvoiceEscrow.sol";
import { ConfidentialPayrollBatch } from "../contracts/ConfidentialPayrollBatch.sol";

interface Vm {
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function warp(uint256 newTimestamp) external;
    function expectRevert(bytes4 revertData) external;
    function expectRevert() external;
    function assume(bool condition) external;
}

/// @title VeilEscrowTest
/// @notice Zero-dependency Foundry verification & fuzzing suite for VeilEscrow FHEVM contracts.
contract VeilEscrowTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    MockFHECoprocessor private constant COPROC = MockFHECoprocessor(FHE.COPROCESSOR_ADDRESS);

    ConfidentialInvoiceEscrow private escrow;
    ConfidentialPayrollBatch private payroll;

    address private constant BUYER = address(0xB0B1);
    address private constant SUPPLIER = address(0x5011);
    address private constant AUDITOR = address(0xA0D1);
    address private constant ATTACKER = address(0xBAD1);

    address private constant DEV_A = address(0xC001);
    address private constant DEV_B = address(0xC002);
    address private constant DEV_C = address(0xC003);
    address private constant DEV_D = address(0xC004);

    function setUp() public {
        MockFHECoprocessor impl = new MockFHECoprocessor();
        vm.etch(FHE.COPROCESSOR_ADDRESS, address(impl).code);
        vm.warp(1_767_000_000);

        escrow = new ConfidentialInvoiceEscrow();
        payroll = new ConfidentialPayrollBatch();
    }

    function _makeInput(
        uint64 amount,
        bytes32 salt,
        address user,
        address targetContract
    ) internal view returns (externalEuint64 extHandle, bytes memory proof) {
        bytes32 proofTag = keccak256(
            abi.encodePacked(
                "VEILESCROW_ZAMA_INPUT_V1",
                amount,
                salt,
                block.chainid,
                user,
                targetContract
            )
        );
        bytes32 handleRaw = keccak256(abi.encodePacked("VEILESCROW_HANDLE_V1", proofTag));
        extHandle = externalEuint64.wrap(handleRaw);
        proof = abi.encode(amount, salt, block.chainid, user, targetContract, proofTag);
    }

    function _makeBatchInput(
        uint64[] memory amounts,
        bytes32[] memory salts,
        address user,
        address targetContract
    ) internal view returns (externalEuint64[] memory extHandles, bytes memory batchProof) {
        bytes32 batchProofTag = keccak256(
            abi.encode(
                "VEILESCROW_ZAMA_BATCH_V1",
                amounts,
                salts,
                block.chainid,
                user,
                targetContract
            )
        );
        extHandles = new externalEuint64[](amounts.length);
        for (uint256 i = 0; i < amounts.length; i++) {
            bytes32 itemH = keccak256(
                abi.encodePacked("VEILESCROW_BATCH_ITEM_V1", batchProofTag, i, amounts[i], salts[i])
            );
            extHandles[i] = externalEuint64.wrap(itemH);
        }
        batchProof = abi.encode(amounts, salts, block.chainid, user, targetContract, batchProofTag);
    }

    function _assertEq(uint256 a, uint256 b, string memory msgText) internal pure {
        require(a == b, msgText);
    }

    function _assertTrue(bool cond, string memory msgText) internal pure {
        require(cond, msgText);
    }

    function _decryptU64(address caller, euint64 handle) internal returns (uint64 val) {
        vm.prank(caller);
        val = COPROC.userDecryptU64(euint64.unwrap(handle));
    }

    function _decryptBool(address caller, ebool handle) internal returns (bool val) {
        vm.prank(caller);
        val = COPROC.userDecryptBool(ebool.unwrap(handle));
    }

    function testInvoiceEscrowFullLifecycleAndConservation() public {
        uint64 depositAmt = 50_000_000_000; // 50,000.000000 cUSDT
        uint64 invoiceAmt = 18_750_500_000; // 18,750.500000 cUSDT

        (externalEuint64 depExt, bytes memory depProof) = _makeInput(
            depositAmt,
            keccak256("dep-1"),
            BUYER,
            address(escrow)
        );
        vm.prank(BUYER);
        escrow.depositConfidential(depExt, depProof);

        bytes32 invId = keccak256("INV-2026-BNB-001");
        bytes32 commitHash = keccak256("PEDERSEN_COMMIT_INV_001");
        (externalEuint64 invExt, bytes memory invProof) = _makeInput(
            invoiceAmt,
            keccak256("inv-1"),
            BUYER,
            address(escrow)
        );
        vm.prank(BUYER);
        escrow.createInvoice(
            invId,
            SUPPLIER,
            commitHash,
            keccak256("nonce-1"),
            uint64(block.timestamp + 7 days),
            invExt,
            invProof
        );

        (euint64 lockedH, ebool fundedH) = escrow.getInvoiceEncryptedHandles(invId);
        _assertTrue(_decryptBool(BUYER, fundedH), "invoice must be funded");
        _assertEq(_decryptU64(BUYER, lockedH), invoiceAmt, "locked amount mismatch");
        _assertEq(_decryptU64(SUPPLIER, lockedH), invoiceAmt, "supplier should read locked amount");
        _assertEq(
            _decryptU64(BUYER, escrow.getBalanceHandle(BUYER)),
            depositAmt - invoiceAmt,
            "buyer remaining balance mismatch"
        );

        // Attacker MUST NOT be able to decrypt invoice handle
        vm.prank(ATTACKER);
        vm.expectRevert();
        COPROC.userDecryptU64(euint64.unwrap(lockedH));

        // Release to supplier
        vm.prank(BUYER);
        escrow.releaseInvoice(invId);

        uint64 buyerFinal = _decryptU64(BUYER, escrow.getBalanceHandle(BUYER));
        uint64 supplierFinal = _decryptU64(SUPPLIER, escrow.getBalanceHandle(SUPPLIER));
        _assertEq(supplierFinal, invoiceAmt, "supplier final balance mismatch");
        _assertEq(uint256(buyerFinal) + uint256(supplierFinal), depositAmt, "conservation of value failed");
    }

    function testInvoiceEscrowBranchlessInsufficientFundsNoLeak() public {
        uint64 depositAmt = 5_000_000_000; // 5,000 cUSDT
        uint64 oversizedInvoice = 9_999_000_000; // 9,999 cUSDT

        (externalEuint64 depExt, bytes memory depProof) = _makeInput(
            depositAmt,
            keccak256("dep-short"),
            BUYER,
            address(escrow)
        );
        vm.prank(BUYER);
        escrow.depositConfidential(depExt, depProof);

        bytes32 invId = keccak256("INV-OVERDRAWN");
        (externalEuint64 invExt, bytes memory invProof) = _makeInput(
            oversizedInvoice,
            keccak256("inv-short"),
            BUYER,
            address(escrow)
        );

        // Must NOT revert (prevents balance probing side-channel!)
        vm.prank(BUYER);
        escrow.createInvoice(
            invId,
            SUPPLIER,
            keccak256("commit-short"),
            keccak256("nonce-short"),
            uint64(block.timestamp + 1 days),
            invExt,
            invProof
        );

        (euint64 lockedH, ebool fundedH) = escrow.getInvoiceEncryptedHandles(invId);
        _assertTrue(!_decryptBool(BUYER, fundedH), "fundedFlag must be false when insufficient");
        _assertEq(_decryptU64(BUYER, lockedH), 0, "lockedAmount must be 0 branchlessly");
        _assertEq(
            _decryptU64(BUYER, escrow.getBalanceHandle(BUYER)),
            depositAmt,
            "buyer vault must remain intact"
        );
    }

    function testInvoiceEscrowReplayNonceAndDoubleReleaseBlocked() public {
        (externalEuint64 depExt, bytes memory depProof) = _makeInput(
            100_000_000_000,
            keccak256("dep-replay"),
            BUYER,
            address(escrow)
        );
        vm.prank(BUYER);
        escrow.depositConfidential(depExt, depProof);

        bytes32 sharedNonce = keccak256("single-use-nonce");
        bytes32 inv1 = keccak256("INV-R1");
        (externalEuint64 ext1, bytes memory proof1) = _makeInput(
            10_000_000_000,
            keccak256("salt-r1"),
            BUYER,
            address(escrow)
        );
        vm.prank(BUYER);
        escrow.createInvoice(
            inv1,
            SUPPLIER,
            keccak256("c-r1"),
            sharedNonce,
            uint64(block.timestamp + 2 days),
            ext1,
            proof1
        );

        // Reusing nonce MUST revert
        (externalEuint64 ext2, bytes memory proof2) = _makeInput(
            10_000_000_000,
            keccak256("salt-r2"),
            BUYER,
            address(escrow)
        );
        vm.prank(BUYER);
        vm.expectRevert();
        escrow.createInvoice(
            keccak256("INV-R2"),
            SUPPLIER,
            keccak256("c-r2"),
            sharedNonce,
            uint64(block.timestamp + 2 days),
            ext2,
            proof2
        );

        // Release once succeeds; second release MUST revert
        vm.prank(BUYER);
        escrow.releaseInvoice(inv1);

        vm.prank(BUYER);
        vm.expectRevert();
        escrow.releaseInvoice(inv1);

        // Cancelling after release MUST revert
        vm.prank(BUYER);
        vm.expectRevert();
        escrow.cancelInvoice(inv1);
    }

    function testInvoiceEscrowSelectiveAuditorGrantAndRevoke() public {
        uint64 invAmt = 24_500_000_000;
        (externalEuint64 depExt, bytes memory depProof) = _makeInput(
            40_000_000_000,
            keccak256("dep-aud"),
            BUYER,
            address(escrow)
        );
        vm.prank(BUYER);
        escrow.depositConfidential(depExt, depProof);

        bytes32 invId = keccak256("INV-AUDIT-01");
        (externalEuint64 invExt, bytes memory invProof) = _makeInput(
            invAmt,
            keccak256("inv-aud"),
            BUYER,
            address(escrow)
        );
        vm.prank(BUYER);
        escrow.createInvoice(
            invId,
            SUPPLIER,
            keccak256("commit-aud"),
            keccak256("nonce-aud"),
            uint64(block.timestamp + 5 days),
            invExt,
            invProof
        );

        (euint64 lockedH, ebool fundedH) = escrow.getInvoiceEncryptedHandles(invId);
        bytes32 scopeHash = keccak256("SCOPE:FY2026_TAX_AUDIT");

        // Before grant: auditor decrypt MUST fail
        vm.prank(AUDITOR);
        vm.expectRevert();
        COPROC.auditorDecryptU64(euint64.unwrap(lockedH), scopeHash);

        // Grant time-bounded scoped disclosure
        uint64 expiry = uint64(block.timestamp + 1 hours);
        vm.prank(BUYER);
        escrow.grantSelectiveAuditorView(invId, AUDITOR, expiry, scopeHash);

        vm.prank(AUDITOR);
        uint64 auditedVal = COPROC.auditorDecryptU64(euint64.unwrap(lockedH), scopeHash);
        _assertEq(auditedVal, invAmt, "auditor should read scoped amount");

        vm.prank(AUDITOR);
        _assertTrue(COPROC.auditorDecryptBool(ebool.unwrap(fundedH), scopeHash), "auditor should read funded flag");

        // Wrong scope MUST fail
        vm.prank(AUDITOR);
        vm.expectRevert();
        COPROC.auditorDecryptU64(euint64.unwrap(lockedH), keccak256("WRONG_SCOPE"));

        // After expiry: MUST fail
        vm.warp(expiry + 1);
        vm.prank(AUDITOR);
        vm.expectRevert();
        COPROC.auditorDecryptU64(euint64.unwrap(lockedH), scopeHash);

        // Re-grant then revoke immediately
        vm.prank(SUPPLIER);
        escrow.grantSelectiveAuditorView(invId, AUDITOR, uint64(block.timestamp + 1 hours), scopeHash);
        vm.prank(BUYER);
        escrow.revokeSelectiveAuditorView(invId, AUDITOR);

        vm.prank(AUDITOR);
        vm.expectRevert();
        COPROC.auditorDecryptU64(euint64.unwrap(lockedH), scopeHash);
    }

    function testInvoiceEscrowDisputeAndCancelRefund() public {
        uint64 depositAmt = 30_000_000_000;
        uint64 invAmt = 12_000_000_000;

        (externalEuint64 depExt, bytes memory depProof) = _makeInput(
            depositAmt,
            keccak256("dep-disp"),
            BUYER,
            address(escrow)
        );
        vm.prank(BUYER);
        escrow.depositConfidential(depExt, depProof);

        bytes32 invId = keccak256("INV-DISP-01");
        (externalEuint64 invExt, bytes memory invProof) = _makeInput(
            invAmt,
            keccak256("inv-disp"),
            BUYER,
            address(escrow)
        );
        vm.prank(BUYER);
        escrow.createInvoice(
            invId,
            SUPPLIER,
            keccak256("commit-disp"),
            keccak256("nonce-disp"),
            uint64(block.timestamp + 3 days),
            invExt,
            invProof
        );

        vm.prank(SUPPLIER);
        escrow.disputeInvoice(invId, keccak256("DELIVERY_VARIANCE"));

        // Releasing a disputed invoice MUST revert
        vm.prank(BUYER);
        vm.expectRevert();
        escrow.releaseInvoice(invId);

        // Cancelling returns full locked balance to buyer
        vm.prank(BUYER);
        escrow.cancelInvoice(invId);

        _assertEq(
            _decryptU64(BUYER, escrow.getBalanceHandle(BUYER)),
            depositAmt,
            "buyer refund conservation failed"
        );
    }

    function testPayrollBatchHomomorphicSumClaimAndAggregateOnlyAudit() public {
        uint64 treasuryAmt = 100_000_000_000; // 100,000 cUSDT
        uint64 capAmt = 60_000_000_000; // 60,000 cUSDT policy cap

        (externalEuint64 depExt, bytes memory depProof) = _makeInput(
            treasuryAmt,
            keccak256("pay-dep-1"),
            BUYER,
            address(payroll)
        );
        vm.prank(BUYER);
        payroll.depositTreasury(depExt, depProof);

        address[] memory recipients = new address[](4);
        recipients[0] = DEV_A;
        recipients[1] = DEV_B;
        recipients[2] = DEV_C;
        recipients[3] = DEV_D;

        bytes32[] memory commitments = new bytes32[](4);
        commitments[0] = keccak256("C_DEV_A");
        commitments[1] = keccak256("C_DEV_B");
        commitments[2] = keccak256("C_DEV_C");
        commitments[3] = keccak256("C_DEV_D");

        uint64[] memory salaries = new uint64[](4);
        salaries[0] = 14_500_000_000;
        salaries[1] = 11_250_000_000;
        salaries[2] = 9_750_000_000;
        salaries[3] = 8_500_000_000;
        uint64 expectedTotal = 44_000_000_000;

        bytes32[] memory salts = new bytes32[](4);
        salts[0] = keccak256("s-a");
        salts[1] = keccak256("s-b");
        salts[2] = keccak256("s-c");
        salts[3] = keccak256("s-d");

        (externalEuint64 capExt, bytes memory capProof) = _makeInput(
            capAmt,
            keccak256("cap-1"),
            BUYER,
            address(payroll)
        );
        (externalEuint64[] memory salExts, bytes memory salProof) = _makeBatchInput(
            salaries,
            salts,
            BUYER,
            address(payroll)
        );

        bytes32 batchId = keccak256("PAYROLL-2026-12-BNB");
        vm.prank(BUYER);
        payroll.submitPayrollBatch(
            batchId,
            keccak256("MERKLE_PEDERSEN_ROOT_DEC2026"),
            keccak256("epoch-2026-12"),
            uint64(block.timestamp + 14 days),
            capExt,
            capProof,
            recipients,
            commitments,
            salExts,
            salProof
        );

        // Grant Selective Auditor Access -> aggregate total & approval ONLY!
        bytes32 policyDigest = keccak256("BOARD_POLICY_Q4_2026");
        vm.prank(BUYER);
        payroll.grantBatchAuditorAccess(
            batchId,
            AUDITOR,
            uint64(block.timestamp + 2 hours),
            policyDigest
        );

        (euint64 totalH, , ebool approvedH) = payroll.getBatchAggregateHandles(batchId);
        vm.prank(AUDITOR);
        _assertEq(
            COPROC.auditorDecryptU64(euint64.unwrap(totalH), policyDigest),
            expectedTotal,
            "auditor aggregate sum mismatch"
        );
        vm.prank(AUDITOR);
        _assertTrue(
            COPROC.auditorDecryptBool(ebool.unwrap(approvedH), policyDigest),
            "auditor batchApproved flag must be true"
        );

        // CRITICAL PRIVACY INVARIANT: Auditor CANNOT decrypt ANY individual contractor salary!
        euint64 devAAlloc = payroll.getRecipientAllocationHandle(batchId, DEV_A);
        vm.prank(AUDITOR);
        vm.expectRevert();
        COPROC.auditorDecryptU64(euint64.unwrap(devAAlloc), policyDigest);

        vm.prank(AUDITOR);
        vm.expectRevert();
        COPROC.userDecryptU64(euint64.unwrap(devAAlloc));

        // Peer contractor DEV_B CANNOT read DEV_A's salary either!
        vm.prank(DEV_B);
        vm.expectRevert();
        COPROC.userDecryptU64(euint64.unwrap(devAAlloc));

        // Each contractor claims exactly once
        vm.prank(DEV_A);
        payroll.claimSalary(batchId, keccak256("null-a"));
        vm.prank(DEV_B);
        payroll.claimSalary(batchId, keccak256("null-b"));
        vm.prank(DEV_C);
        payroll.claimSalary(batchId, keccak256("null-c"));
        vm.prank(DEV_D);
        payroll.claimSalary(batchId, keccak256("null-d"));

        // Double-claim MUST revert
        vm.prank(DEV_A);
        vm.expectRevert();
        payroll.claimSalary(batchId, keccak256("null-a-2"));

        // Exact conservation of value across employer + 4 contractors
        uint256 sumAll = uint256(_decryptU64(BUYER, payroll.getVaultBalanceHandle(BUYER))) +
            uint256(_decryptU64(DEV_A, payroll.getVaultBalanceHandle(DEV_A))) +
            uint256(_decryptU64(DEV_B, payroll.getVaultBalanceHandle(DEV_B))) +
            uint256(_decryptU64(DEV_C, payroll.getVaultBalanceHandle(DEV_C))) +
            uint256(_decryptU64(DEV_D, payroll.getVaultBalanceHandle(DEV_D)));
        _assertEq(sumAll, treasuryAmt, "payroll conservation of value violated");
    }

    function testPayrollBatchOverCapBlockedBranchlessly() public {
        uint64 treasuryAmt = 100_000_000_000;
        uint64 strictCap = 20_000_000_000; // Lower than sum 30,000

        (externalEuint64 depExt, bytes memory depProof) = _makeInput(
            treasuryAmt,
            keccak256("cap-dep"),
            BUYER,
            address(payroll)
        );
        vm.prank(BUYER);
        payroll.depositTreasury(depExt, depProof);

        address[] memory recipients = new address[](2);
        recipients[0] = DEV_A;
        recipients[1] = DEV_B;
        bytes32[] memory commitments = new bytes32[](2);
        commitments[0] = keccak256("over-a");
        commitments[1] = keccak256("over-b");

        uint64[] memory salaries = new uint64[](2);
        salaries[0] = 16_000_000_000;
        salaries[1] = 14_000_000_000;
        bytes32[] memory salts = new bytes32[](2);
        salts[0] = keccak256("os-a");
        salts[1] = keccak256("os-b");

        (externalEuint64 capExt, bytes memory capProof) = _makeInput(
            strictCap,
            keccak256("strict-cap"),
            BUYER,
            address(payroll)
        );
        (externalEuint64[] memory salExts, bytes memory salProof) = _makeBatchInput(
            salaries,
            salts,
            BUYER,
            address(payroll)
        );

        bytes32 batchId = keccak256("PAYROLL-OVER-CAP");
        vm.prank(BUYER);
        payroll.submitPayrollBatch(
            batchId,
            keccak256("root-over"),
            keccak256("epoch-over"),
            uint64(block.timestamp + 7 days),
            capExt,
            capProof,
            recipients,
            commitments,
            salExts,
            salProof
        );

        (, , ebool approvedH) = payroll.getBatchAggregateHandles(batchId);
        _assertTrue(!_decryptBool(BUYER, approvedH), "batch over cap must set approved=false");
        _assertEq(
            _decryptU64(BUYER, payroll.getVaultBalanceHandle(BUYER)),
            treasuryAmt,
            "treasury must not be debited when over cap"
        );
        _assertEq(
            _decryptU64(DEV_A, payroll.getRecipientAllocationHandle(batchId, DEV_A)),
            0,
            "recipient allocation must be 0 when over cap"
        );
    }

    function testFuzzInvoiceConservationOfValue(uint64 depositAmt, uint64 invoiceAmt) public {
        vm.assume(depositAmt <= 10_000_000_000_000_000);
        vm.assume(invoiceAmt <= 10_000_000_000_000_000);

        (externalEuint64 depExt, bytes memory depProof) = _makeInput(
            depositAmt,
            keccak256(abi.encode("f-dep", depositAmt, invoiceAmt)),
            BUYER,
            address(escrow)
        );
        vm.prank(BUYER);
        escrow.depositConfidential(depExt, depProof);

        bytes32 invId = keccak256(abi.encode("f-inv", depositAmt, invoiceAmt));
        (externalEuint64 invExt, bytes memory invProof) = _makeInput(
            invoiceAmt,
            keccak256(abi.encode("f-salt", depositAmt, invoiceAmt)),
            BUYER,
            address(escrow)
        );
        vm.prank(BUYER);
        escrow.createInvoice(
            invId,
            SUPPLIER,
            keccak256(abi.encode("f-commit", invId)),
            keccak256(abi.encode("f-nonce", invId)),
            uint64(block.timestamp + 1 days),
            invExt,
            invProof
        );

        vm.prank(BUYER);
        escrow.releaseInvoice(invId);

        uint64 buyerBal = _decryptU64(BUYER, escrow.getBalanceHandle(BUYER));
        uint64 supplierBal = _decryptU64(SUPPLIER, escrow.getBalanceHandle(SUPPLIER));

        _assertEq(uint256(buyerBal) + uint256(supplierBal), uint256(depositAmt), "fuzz conservation failed");
        if (depositAmt >= invoiceAmt) {
            _assertEq(supplierBal, invoiceAmt, "funded fuzz invoice must pay exact amount");
        } else {
            _assertEq(supplierBal, 0, "underfunded fuzz invoice must pay 0 branchlessly");
        }
    }

    function testFuzzPayrollBatchConservation(
        uint32 s1Raw,
        uint32 s2Raw,
        uint32 s3Raw,
        uint64 treasuryAmt,
        uint64 capAmt
    ) public {
        vm.assume(treasuryAmt <= 10_000_000_000_000_000);
        vm.assume(capAmt <= 10_000_000_000_000_000);

        uint64 s1 = uint64(s1Raw) * 1_000;
        uint64 s2 = uint64(s2Raw) * 1_000;
        uint64 s3 = uint64(s3Raw) * 1_000;
        uint256 total = uint256(s1) + uint256(s2) + uint256(s3);

        (externalEuint64 depExt, bytes memory depProof) = _makeInput(
            treasuryAmt,
            keccak256(abi.encode("fp-dep", s1, s2, s3, treasuryAmt)),
            BUYER,
            address(payroll)
        );
        vm.prank(BUYER);
        payroll.depositTreasury(depExt, depProof);

        address[] memory recipients = new address[](3);
        recipients[0] = DEV_A;
        recipients[1] = DEV_B;
        recipients[2] = DEV_C;

        bytes32[] memory commitments = new bytes32[](3);
        commitments[0] = keccak256("fc-1");
        commitments[1] = keccak256("fc-2");
        commitments[2] = keccak256("fc-3");

        uint64[] memory salaries = new uint64[](3);
        salaries[0] = s1;
        salaries[1] = s2;
        salaries[2] = s3;

        bytes32[] memory salts = new bytes32[](3);
        salts[0] = keccak256(abi.encode("fs-1", s1));
        salts[1] = keccak256(abi.encode("fs-2", s2));
        salts[2] = keccak256(abi.encode("fs-3", s3));

        (externalEuint64 capExt, bytes memory capProof) = _makeInput(
            capAmt,
            keccak256(abi.encode("fp-cap", capAmt)),
            BUYER,
            address(payroll)
        );
        (externalEuint64[] memory salExts, bytes memory salProof) = _makeBatchInput(
            salaries,
            salts,
            BUYER,
            address(payroll)
        );

        bytes32 batchId = keccak256(abi.encode("fp-batch", s1, s2, s3, capAmt));
        vm.prank(BUYER);
        payroll.submitPayrollBatch(
            batchId,
            keccak256(abi.encode("fp-root", batchId)),
            keccak256(abi.encode("fp-epoch", batchId)),
            uint64(block.timestamp + 1 days),
            capExt,
            capProof,
            recipients,
            commitments,
            salExts,
            salProof
        );

        vm.prank(DEV_A);
        payroll.claimSalary(batchId, keccak256(abi.encode("fn-a", batchId)));
        vm.prank(DEV_B);
        payroll.claimSalary(batchId, keccak256(abi.encode("fn-b", batchId)));
        vm.prank(DEV_C);
        payroll.claimSalary(batchId, keccak256(abi.encode("fn-c", batchId)));

        uint256 sumAfter = uint256(_decryptU64(BUYER, payroll.getVaultBalanceHandle(BUYER))) +
            uint256(_decryptU64(DEV_A, payroll.getVaultBalanceHandle(DEV_A))) +
            uint256(_decryptU64(DEV_B, payroll.getVaultBalanceHandle(DEV_B))) +
            uint256(_decryptU64(DEV_C, payroll.getVaultBalanceHandle(DEV_C)));
        _assertEq(sumAfter, uint256(treasuryAmt), "fuzz payroll conservation failed");

        (, , ebool approvedH) = payroll.getBatchAggregateHandles(batchId);
        bool expectedApproved = total <= capAmt && total <= treasuryAmt;
        _assertTrue(_decryptBool(BUYER, approvedH) == expectedApproved, "fuzz approval flag mismatch");
    }
}
