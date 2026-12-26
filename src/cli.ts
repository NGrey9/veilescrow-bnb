#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  BNB_TESTNET_CHAIN_ID,
  DEFAULT_ASSET_DECIMALS,
  DEFAULT_ASSET_SYMBOL,
  VEILESCROW_VERSION,
  buildPrintableAuditorHtml,
  createConfidentialCommitment,
  createInvoiceRangeCapProof,
  simulateConfidentialPayrollBatch,
  verifySelectiveDisclosureProof,
  type SelectiveDisclosureProof,
} from './core/confidential-engine.ts';

function printHelp(): void {
  process.stdout.write(
    [
      `VeilEscrow CLI v${VEILESCROW_VERSION} — Confidential B2B Invoice Escrow & Batch Payroll (BNB Chain / Zama FHEVM)`,
      '',
      'Usage:',
      '  node ./src/cli.ts demo                       Run 3 end-to-end B2B privacy scenarios (JSON summary)',
      '  node ./src/cli.ts commit --id <id> --payer <addr> --payee <addr> --amount <dec> --nonce <n>',
      '                                               Create secp256k1 Pedersen + SHA-256 commitment (redacts plaintext)',
      '  node ./src/cli.ts verify <proof.json> [--auditor <id>] [--at <iso>] [--html <out.html>]',
      '                                               Verify Selective Disclosure Proof (exit 0=valid, 2=tampered/rejected)',
      '  node ./src/cli.ts --version                  Print version',
      '  node ./src/cli.ts --help                     Show help',
      '',
    ].join('\n')
  );
}

function getArgValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

export function runCli(argv: string[]): number {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === '--help' || cmd === '-h') {
    printHelp();
    return 0;
  }
  if (cmd === '--version' || cmd === '-v') {
    process.stdout.write(`${VEILESCROW_VERSION}\n`);
    return 0;
  }

  if (cmd === 'demo') {
    const payrollSim = simulateConfidentialPayrollBatch({
      batchId: 'PAYROLL-BNB-2026-12',
      employerAddress: '0x111111111111111111111111111111111111E001',
      treasuryBalance: '125000.000000',
      policyCap: '60000.000000',
      epoch: '2026-12',
      auditorId: 'did:auditor:deloitte-bnb-sg',
      deterministicSeed: 'veilescrow-cli-demo-v1',
      items: [
        { contractorId: 'ENG-01', recipientAddress: '0x222222222222222222222222222222222222C001', role: 'Lead Cryptography Engineer', amount: '16500.000000' },
        { contractorId: 'ENG-02', recipientAddress: '0x222222222222222222222222222222222222C002', role: 'FHEVM Protocol Architect', amount: '14250.500000' },
        { contractorId: 'ENG-03', recipientAddress: '0x222222222222222222222222222222222222C003', role: 'Security Auditor', amount: '11800.250000' },
        { contractorId: 'OPS-04', recipientAddress: '0x222222222222222222222222222222222222C004', role: 'DevSecOps Lead', amount: '9449.250000' },
      ],
    });

    const invoice = createConfidentialCommitment({
      entityId: 'INV-BNB-SUPPLIER-904',
      payer: '0x111111111111111111111111111111111111E001',
      payee: '0x3333333333333333333333333333333333335001',
      amount: '28400.000000',
      nonce: 'inv-nonce-904',
      deterministicSeed: 'veilescrow-cli-demo-inv',
      memo: 'Q4 Hardware HSM & MPC Infrastructure Supply',
    });
    const rangeProof = createInvoiceRangeCapProof({
      publicRecord: invoice.publicRecord,
      privateWitness: invoice.privateWitness,
      policyCap: '35000.000000',
      auditorId: 'did:auditor:deloitte-bnb-sg',
      deterministicSeed: 'veilescrow-cli-demo-inv',
    });
    const rangeVerification = verifySelectiveDisclosureProof(rangeProof, {
      expectedAuditorId: 'did:auditor:deloitte-bnb-sg',
      evaluationIso: '2026-12-26T12:00:00.000Z',
    });

    const tamperedProof: SelectiveDisclosureProof = {
      ...payrollSim.auditorProof,
      disclosedTotalBaseUnits: '1000000',
    };
    const tamperedResult = verifySelectiveDisclosureProof(tamperedProof, {
      expectedAuditorId: 'did:auditor:deloitte-bnb-sg',
      evaluationIso: '2026-12-26T12:00:00.000Z',
    });

    process.stdout.write(
      JSON.stringify(
        {
          version: VEILESCROW_VERSION,
          chainId: BNB_TESTNET_CHAIN_ID,
          asset: `${DEFAULT_ASSET_SYMBOL} (${DEFAULT_ASSET_DECIMALS} decimals)`,
          scenario1_payrollBatch: {
            batchId: payrollSim.batchId,
            status: payrollSim.status,
            conservationVerified: payrollSim.conservationVerified,
            auditorProofValid: payrollSim.auditorVerification.valid,
            individualSalariesDisclosed: false,
            verifiedAggregate: payrollSim.auditorVerification.verifiedAggregateFormatted,
          },
          scenario2_supplierInvoiceRangeCap: {
            invoiceId: invoice.publicRecord.entityId,
            commitmentHash: invoice.publicRecord.commitmentHash,
            rangeProofValid: rangeVerification.valid,
            verifiedRange: rangeVerification.verifiedAggregateFormatted,
          },
          scenario3_tamperedProofBlocked: {
            valid: tamperedResult.valid,
            violationCodes: tamperedResult.violations.map((v) => v.code),
          },
        },
        null,
        2
      ) + '\n'
    );
    return 0;
  }

  if (cmd === 'commit') {
    const id = getArgValue(rest, '--id');
    const payer = getArgValue(rest, '--payer');
    const payee = getArgValue(rest, '--payee');
    const amount = getArgValue(rest, '--amount');
    const nonce = getArgValue(rest, '--nonce');
    const decimalsRaw = getArgValue(rest, '--decimals');
    const decimals = decimalsRaw ? Number.parseInt(decimalsRaw, 10) : DEFAULT_ASSET_DECIMALS;

    if (!id || !payer || !payee || !amount || !nonce) {
      process.stderr.write(
        'Error: commit requires --id, --payer, --payee, --amount, and --nonce\n'
      );
      return 1;
    }

    const { publicRecord } = createConfidentialCommitment({
      entityId: id,
      payer,
      payee,
      amount,
      nonce,
      decimals,
    });
    // Zero plaintext leak in CLI stdout: only public cryptographic commitment & FHE handle
    process.stdout.write(JSON.stringify(publicRecord, null, 2) + '\n');
    return 0;
  }

  if (cmd === 'verify') {
    const filePath = rest[0];
    if (!filePath || filePath.startsWith('--')) {
      process.stderr.write('Error: verify requires a path to a SelectiveDisclosureProof JSON file\n');
      return 1;
    }
    if (!fs.existsSync(filePath)) {
      process.stderr.write(`Error: proof file not found: ${filePath}\n`);
      return 1;
    }
    let parsed: SelectiveDisclosureProof;
    try {
      parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as SelectiveDisclosureProof;
    } catch (err) {
      process.stderr.write(`Error: invalid JSON in proof file: ${String(err)}\n`);
      return 1;
    }

    const auditor = getArgValue(rest, '--auditor');
    const evalIso = getArgValue(rest, '--at');
    const htmlOut = getArgValue(rest, '--html');

    const verification = verifySelectiveDisclosureProof(parsed, {
      expectedAuditorId: auditor,
      evaluationIso: evalIso ?? parsed.issuedAtIso,
    });

    if (htmlOut) {
      fs.writeFileSync(htmlOut, buildPrintableAuditorHtml(parsed, verification), 'utf8');
    }

    process.stdout.write(JSON.stringify(verification, null, 2) + '\n');
    return verification.valid ? 0 : 2;
  }

  process.stderr.write(`Unknown command: ${cmd}\n`);
  return 1;
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  process.exitCode = runCli(process.argv.slice(2));
}
