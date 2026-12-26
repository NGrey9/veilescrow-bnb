import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ConfidentialLedger,
  SECP256K1_G,
  SECP256K1_N,
  buildPrintableAuditorHtml,
  createConfidentialCommitment,
  createInvoiceFullAuditProof,
  createInvoiceRangeCapProof,
  decompressEcPoint,
  formatBaseUnits,
  generateBlindingFactor,
  getPedersenGeneratorH,
  isOnSecp256k1,
  parseAmountToBaseUnits,
  pedersenCommit,
  simulateConfidentialPayrollBatch,
  sumCompressedCommitments,
  toHexScalar,
  verifySelectiveDisclosureProof,
  type SelectiveDisclosureProof,
} from '../src/core/confidential-engine.ts';
import { runCli } from '../src/cli.ts';

describe('VeilEscrow Cryptographic Engine — secp256k1 Pedersen & BigInt Wei-Exact Accounting', () => {
  it('derives valid NUMS secp256k1 Pedersen generator H distinct from G', () => {
    const H = getPedersenGeneratorH();
    assert.equal(isOnSecp256k1(SECP256K1_G), true);
    assert.equal(isOnSecp256k1(H), true);
    assert.equal(H.infinity, false);
    assert.notEqual(H.x, SECP256K1_G.x);
  });

  it('proves exact BigInt wei-scale (18 decimals, > Number.MAX_SAFE_INTEGER) additive Pedersen homomorphism', () => {
    // 18-decimal wei amounts far beyond IEEE-754 Number.MAX_SAFE_INTEGER (9.007e15)
    const v1 = parseAmountToBaseUnits('123456.789012345678901234', 18);
    const v2 = parseAmountToBaseUnits('987654.321098765432109876', 18);
    const v3 = parseAmountToBaseUnits('0.000000000000000001', 18);
    const totalExpected = 1111111110111111111011111n;
    assert.equal(v1 + v2 + v3, totalExpected);
    assert.equal(formatBaseUnits(totalExpected, 18, 'BNB'), '1,111,111.110111111111011111 BNB');

    const r1 = generateBlindingFactor('wei-hom-1');
    const r2 = generateBlindingFactor('wei-hom-2');
    const r3 = generateBlindingFactor('wei-hom-3');
    const rSum = (r1 + r2 + r3) % SECP256K1_N;

    const c1 = pedersenCommit(v1, r1);
    const c2 = pedersenCommit(v2, r2);
    const c3 = pedersenCommit(v3, r3);

    const homSum = sumCompressedCommitments([c1, c2, c3]);
    const directTotal = pedersenCommit(totalExpected, rSum);

    assert.ok(homSum);
    assert.equal(homSum, directTotal, 'C(v1,r1) + C(v2,r2) + C(v3,r3) must equal C(v1+v2+v3, r1+r2+r3)');
    assert.ok(decompressEcPoint(homSum));
  });

  it('rejects negative amounts, excessive precision, and invalid curve points', () => {
    assert.throws(() => parseAmountToBaseUnits('-5.00', 6));
    assert.throws(() => parseAmountToBaseUnits('10.1234567', 6));
    assert.throws(() => parseAmountToBaseUnits('1e6', 6));
    assert.equal(decompressEcPoint('04' + '11'.repeat(32)), null);
    assert.equal(decompressEcPoint('not-hex'), null);
  });

  it('enforces BigInt conservation of value, branchless underfunded non-leak, and replay/double-claim rejection on ConfidentialLedger', () => {
    const ledger = new ConfidentialLedger(97, 'cUSDT', 6);
    const buyer = '0x111111111111111111111111111111111111B001';
    const supplier = '0x2222222222222222222222222222222222225001';

    ledger.deposit(buyer, '50000.000000');

    // Invoice 1: funded
    const inv1 = ledger.createEscrow({
      invoiceId: 'INV-001',
      buyer,
      supplier,
      amount: '18750.500000',
      nonce: 'nonce-1',
      deterministicSeed: 'ledger-test',
    });
    assert.equal(inv1.funded, true);
    assert.equal(ledger.getBalanceUnits(buyer), 31249_500000n);
    assert.equal(ledger.getConservationSnapshot().conserved, true);

    // Reusing nonce MUST fail
    assert.throws(
      () =>
        ledger.createEscrow({
          invoiceId: 'INV-002',
          buyer,
          supplier,
          amount: '100.000000',
          nonce: 'nonce-1',
        }),
      /ERR_REPLAY_NONCE/
    );

    // Underfunded invoice evaluates branchlessly (funded=false, locked=0, balance intact)
    const invOver = ledger.createEscrow({
      invoiceId: 'INV-OVER',
      buyer,
      supplier,
      amount: '99999.000000',
      nonce: 'nonce-over',
    });
    assert.equal(invOver.funded, false);
    assert.equal(ledger.getBalanceUnits(buyer), 31249_500000n);

    // Release inv1 once succeeds
    const rel = ledger.releaseEscrow('INV-001', buyer);
    assert.equal(rel.settledUnits, 18750_500000n);
    assert.equal(ledger.getBalanceUnits(supplier), 18750_500000n);
    assert.equal(ledger.isNullifierConsumed(rel.nullifierHash), true);

    // Double-release MUST throw ERR_DOUBLE_CLAIM
    assert.throws(() => ledger.releaseEscrow('INV-001', buyer), /ERR_DOUBLE_CLAIM/);

    // Cancel after release MUST fail
    assert.throws(() => ledger.cancelEscrow('INV-001', buyer), /ERR_INVALID_STATE/);

    // Final conservation check: buyer + supplier === totalMinted
    const snap = ledger.getConservationSnapshot();
    assert.equal(snap.conserved, true);
    assert.equal(snap.totalVaultBalancesUnits, 50000_000000n);
    assert.equal(snap.totalLockedEscrowUnits, 0n);
  });

  it('verifies Confidential Batch Payroll homomorphic conservation & detects 1-bit tamper, replay, wrong auditor, and expiry', () => {
    const sim = simulateConfidentialPayrollBatch({
      batchId: 'PAYROLL-2026-12-TEST',
      employerAddress: '0x111111111111111111111111111111111111E001',
      treasuryBalance: '100000.000000',
      policyCap: '55000.000000',
      epoch: '2026-12',
      auditorId: 'did:auditor:kpmg-sg',
      issuedAtIso: '2026-12-26T12:00:00.000Z',
      expiresAtIso: '2027-01-15T23:59:59.000Z',
      deterministicSeed: 'payroll-unit-test',
      items: [
        { contractorId: 'C1', recipientAddress: '0x0000000000000000000000000000000000001001', role: 'ZK Engineer', amount: '17500.123456' },
        { contractorId: 'C2', recipientAddress: '0x0000000000000000000000000000000000001002', role: 'FHEVM Dev', amount: '14200.654321' },
        { contractorId: 'C3', recipientAddress: '0x0000000000000000000000000000000000001003', role: 'Security Lead', amount: '12299.222223' },
      ],
    });

    assert.equal(sim.status, 'APPROVED_SETTLED');
    assert.equal(sim.conservationVerified, true);
    assert.equal(sim.conservationInvariant.debitedBaseUnits, '44000000000');
    assert.equal(sim.conservationInvariant.remainingTreasuryBaseUnits, '56000000000');
    assert.equal(sim.auditorVerification.valid, true);
    assert.equal(sim.auditorVerification.individualSalariesDisclosed, false);
    assert.equal(sim.auditorVerification.verifiedAggregateFormatted, '44,000.000000 cUSDT');

    // Individual salaries must NOT appear in auditorProof JSON
    const serializedProof = JSON.stringify(sim.auditorProof);
    assert.equal(serializedProof.includes('17500123456'), false);
    assert.equal(serializedProof.includes('14200654321'), false);
    assert.equal(serializedProof.includes('12299222223'), false);

    // 1. Tamper total by 1 base unit -> must fail BOTH seal AND homomorphic conservation!
    const tamperedTotal: SelectiveDisclosureProof = {
      ...sim.auditorProof,
      disclosedTotalBaseUnits: '44000000001',
    };
    const tamperRes = verifySelectiveDisclosureProof(tamperedTotal, {
      expectedAuditorId: 'did:auditor:kpmg-sg',
      evaluationIso: '2026-12-26T12:00:00.000Z',
    });
    assert.equal(tamperRes.valid, false);
    assert.ok(tamperRes.violations.some((v) => v.code === 'ERR_PROOF_SEAL_MISMATCH'));
    assert.ok(tamperRes.violations.some((v) => v.code === 'ERR_CONSERVATION_VIOLATION'));

    // 2. Wrong auditor -> ERR_UNAUTHORIZED_AUDITOR
    const wrongAud = verifySelectiveDisclosureProof(sim.auditorProof, {
      expectedAuditorId: 'did:auditor:rogue-firm',
      evaluationIso: '2026-12-26T12:00:00.000Z',
    });
    assert.equal(wrongAud.valid, false);
    assert.ok(wrongAud.violations.some((v) => v.code === 'ERR_UNAUTHORIZED_AUDITOR'));

    // 3. Expired permit -> ERR_EXPIRED_DISCLOSURE
    const expiredRes = verifySelectiveDisclosureProof(sim.auditorProof, {
      expectedAuditorId: 'did:auditor:kpmg-sg',
      evaluationIso: '2027-02-01T00:00:00.000Z',
    });
    assert.equal(expiredRes.valid, false);
    assert.ok(expiredRes.violations.some((v) => v.code === 'ERR_EXPIRED_DISCLOSURE'));

    // 4. Consumed nullifier replay -> ERR_REPLAY_NULLIFIER
    const consumed = new Set<string>([sim.auditorProof.nullifierHash.toLowerCase()]);
    const replayRes = verifySelectiveDisclosureProof(sim.auditorProof, {
      expectedAuditorId: 'did:auditor:kpmg-sg',
      evaluationIso: '2026-12-26T12:00:00.000Z',
      consumedNullifiers: consumed,
    });
    assert.equal(replayRes.valid, false);
    assert.ok(replayRes.violations.some((v) => v.code === 'ERR_REPLAY_NULLIFIER'));
  });

  it('verifies invoice_range_cap without disclosing invoice amount and invoice_full_audit with exact binding', () => {
    const { publicRecord, privateWitness } = createConfidentialCommitment({
      entityId: 'INV-SUPPLIER-77',
      payer: '0x111111111111111111111111111111111111A001',
      payee: '0x222222222222222222222222222222222222B002',
      amount: '28400.750000',
      nonce: 'n-77',
      deterministicSeed: 'range-audit-seed',
    });

    const rangeProof = createInvoiceRangeCapProof({
      publicRecord,
      privateWitness,
      policyCap: '35000.000000',
      auditorId: 'did:auditor:pwc-bnb',
      deterministicSeed: 'range-audit-seed',
    });
    const rangeCheck = verifySelectiveDisclosureProof(rangeProof, {
      expectedAuditorId: 'did:auditor:pwc-bnb',
      evaluationIso: '2026-12-26T12:00:00.000Z',
    });
    assert.equal(rangeCheck.valid, true);
    assert.equal(JSON.stringify(rangeProof).includes('28400750000'), false);
    assert.match(rangeCheck.verifiedAggregateFormatted ?? '', /^CONFIDENTIAL \(<= 35,000\.000000 cUSDT\)$/);

    const fullProof = createInvoiceFullAuditProof({
      publicRecord,
      privateWitness,
      policyCap: '35000.000000',
      auditorId: 'did:auditor:pwc-bnb',
    });
    const fullCheck = verifySelectiveDisclosureProof(fullProof, {
      expectedAuditorId: 'did:auditor:pwc-bnb',
      evaluationIso: '2026-12-26T12:00:00.000Z',
    });
    assert.equal(fullCheck.valid, true);
    assert.equal(fullCheck.verifiedAggregateFormatted, '28,400.750000 cUSDT');

    // Tampering blinding factor in full proof must fail
    const badFull: SelectiveDisclosureProof = {
      ...fullProof,
      aggregateBlindingHex: toHexScalar(privateWitness.blindingFactor + 1n),
    };
    const badFullCheck = verifySelectiveDisclosureProof(badFull, {
      expectedAuditorId: 'did:auditor:pwc-bnb',
      evaluationIso: '2026-12-26T12:00:00.000Z',
    });
    assert.equal(badFullCheck.valid, false);
    assert.ok(badFullCheck.violations.some((v) => v.code === 'ERR_TAMPERED_COMMITMENT'));
  });

  it('escapes XSS payloads completely inside printable Auditor HTML report', () => {
    const sim = simulateConfidentialPayrollBatch({
      batchId: 'BATCH-<img src=x onerror="window.__xss=1">',
      employerAddress: '0x111111111111111111111111111111111111E001',
      treasuryBalance: '50000.000000',
      policyCap: '40000.000000',
      epoch: '2026-12',
      auditorId: '<script>window.__xss=2</script>',
      deterministicSeed: 'xss-html-test',
      items: [
        { contractorId: 'X1', recipientAddress: '0x2222222222222222222222222222222222221111', role: '<svg/onload=window.__xss=3>', amount: '10000.000000' },
      ],
    });
    const html = buildPrintableAuditorHtml(sim.auditorProof, sim.auditorVerification);
    assert.equal(html.includes('<script>window.__xss=2</script>'), false);
    assert.equal(html.includes('<img src=x onerror="window.__xss=1">'), false);
    assert.equal(html.includes('&lt;script&gt;window.__xss=2&lt;&#47;script&gt;'), true);
    assert.equal(html.includes("default-src 'none'"), true);
  });

  it('runs CLI demo & verify exit codes cleanly (0 valid, 2 tampered)', () => {
    assert.equal(runCli(['demo']), 0);

    const sim = simulateConfidentialPayrollBatch({
      batchId: 'CLI-VERIFY-BATCH',
      employerAddress: '0x111111111111111111111111111111111111E001',
      treasuryBalance: '50000.000000',
      policyCap: '40000.000000',
      epoch: '2026-12',
      auditorId: 'did:auditor:cli',
      deterministicSeed: 'cli-test',
      items: [
        { contractorId: 'A', recipientAddress: '0x00000000000000000000000000000000000000A1', role: 'Dev', amount: '15000.000000' },
      ],
    });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veilescrow-cli-'));
    try {
      const validFile = path.join(tmpDir, 'valid-proof.json');
      const tamperedFile = path.join(tmpDir, 'tampered-proof.json');
      const htmlOut = path.join(tmpDir, 'audit.html');
      fs.writeFileSync(validFile, JSON.stringify(sim.auditorProof), 'utf8');
      fs.writeFileSync(
        tamperedFile,
        JSON.stringify({ ...sim.auditorProof, disclosedTotalBaseUnits: '999' }),
        'utf8'
      );

      assert.equal(runCli(['verify', validFile, '--auditor', 'did:auditor:cli', '--html', htmlOut]), 0);
      assert.equal(fs.existsSync(htmlOut), true);
      assert.equal(runCli(['verify', tamperedFile, '--auditor', 'did:auditor:cli']), 2);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
