import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MCP_SERVER_PATH = path.resolve(__dirname, '..', 'src', 'mcp-server.ts');

interface RpcReply {
  jsonrpc: '2.0';
  id: number | string | null;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

function runMcpSession(requests: Record<string, unknown>[]): Promise<{
  responses: RpcReply[];
  stderr: string;
  exitCode: number | null;
}> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [MCP_SERVER_PATH], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';

    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', reject);

    child.on('close', (exitCode) => {
      const lines = stdout
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      const responses = lines.map((line) => JSON.parse(line) as RpcReply);
      resolve({ responses, stderr, exitCode });
    });

    for (const msg of requests) {
      child.stdin.write(JSON.stringify(msg) + '\n');
    }
    child.stdin.end();
  });
}

describe('VeilEscrow Privacy MCP Server — Live stdio JSON-RPC 2.0 Subprocess E2E', () => {
  it('completes initialize, tools/list, and all 3 privacy tools with ZERO plaintext salary/amount leak into agent context', async () => {
    // 1. First session: initialize + list tools + create commitment + simulate batch payroll
    const secretInvoiceAmount = '27891.425000';
    const secretSalary1 = '19345.678901';
    const secretSalary2 = '13654.321099';

    const session1 = await runMcpSession([
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'e2e-test-client', version: '1.0.0' },
        },
      },
      {
        jsonrpc: '2.0',
        method: 'notifications/initialized',
      },
      {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/list',
      },
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'veilescrow_create_commitment',
          arguments: {
            entityId: 'INV-MCP-2026-01',
            payer: '0x111111111111111111111111111111111111A001',
            payee: '0x222222222222222222222222222222222222B002',
            amount: secretInvoiceAmount,
            nonce: 'mcp-nonce-01',
            policyCap: '35000.000000',
            auditorId: 'did:auditor:ey-bnb',
            deterministicSeed: 'mcp-e2e-inv',
          },
        },
      },
      {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'veilescrow_simulate_batch_payroll',
          arguments: {
            batchId: 'PAYROLL-MCP-2026-12',
            employerAddress: '0x111111111111111111111111111111111111A001',
            treasuryBalance: '80000.000000',
            policyCap: '40000.000000',
            epoch: '2026-12',
            auditorId: 'did:auditor:ey-bnb',
            deterministicSeed: 'mcp-e2e-payroll',
            items: [
              {
                contractorId: 'DEV-01',
                recipientAddress: '0x3333333333333333333333333333333333330001',
                role: 'Cryptography Lead',
                amount: secretSalary1,
              },
              {
                contractorId: 'DEV-02',
                recipientAddress: '0x3333333333333333333333333333333333330002',
                role: 'Smart Contract Lead',
                amount: secretSalary2,
              },
            ],
          },
        },
      },
      {
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'veilescrow_nonexistent_tool',
          arguments: {},
        },
      },
    ]);

    assert.equal(session1.exitCode, 0, `MCP stderr: ${session1.stderr}`);
    assert.equal(session1.stderr, '');
    assert.equal(session1.responses.length, 5); // notification produces no response

    // Check initialize
    const initResp = session1.responses[0]!;
    assert.equal(initResp.id, 1);
    assert.equal(initResp.result?.protocolVersion, '2025-11-25');

    // Check tools/list exposes exact 3 tools
    const listResp = session1.responses[1]!;
    const tools = (listResp.result?.tools as { name: string }[]) ?? [];
    assert.deepEqual(
      tools.map((t) => t.name),
      [
        'veilescrow_create_commitment',
        'veilescrow_verify_disclosure_proof',
        'veilescrow_simulate_batch_payroll',
      ]
    );

    // Check veilescrow_create_commitment NEVER leaks plaintext invoice amount!
    const commitResp = session1.responses[2]!;
    const commitText = ((commitResp.result?.content as { text: string }[])[0]!).text;
    assert.equal(commitText.includes(secretInvoiceAmount), false, 'Plaintext invoice amount leaked!');
    assert.equal(commitText.includes('27891425000'), false, 'Base-unit invoice amount leaked!');
    const commitParsed = JSON.parse(commitText) as {
      plaintextAmountDisclosed: boolean;
      commitment: { commitmentHash: string; pedersenPointHex: string };
      rangeCapProof: Record<string, unknown>;
    };
    assert.equal(commitParsed.plaintextAmountDisclosed, false);
    assert.match(commitParsed.commitment.commitmentHash, /^0x[0-9a-f]{64}$/);
    assert.ok(commitParsed.rangeCapProof);

    // Check veilescrow_simulate_batch_payroll NEVER leaks individual contractor salaries!
    const payrollResp = session1.responses[3]!;
    const payrollText = ((payrollResp.result?.content as { text: string }[])[0]!).text;
    assert.equal(payrollText.includes(secretSalary1), false, 'Salary 1 leaked into LLM context!');
    assert.equal(payrollText.includes(secretSalary2), false, 'Salary 2 leaked into LLM context!');
    assert.equal(payrollText.includes('19345678901'), false, 'Salary 1 base units leaked!');
    assert.equal(payrollText.includes('13654321099'), false, 'Salary 2 base units leaked!');
    const payrollParsed = JSON.parse(payrollText) as {
      status: string;
      conservationVerified: boolean;
      auditorProof: Record<string, unknown>;
      auditorVerification: { valid: boolean; verifiedAggregateFormatted: string };
    };
    assert.equal(payrollParsed.status, 'APPROVED_SETTLED');
    assert.equal(payrollParsed.conservationVerified, true);
    assert.equal(payrollParsed.auditorVerification.valid, true);
    assert.equal(payrollParsed.auditorVerification.verifiedAggregateFormatted, '33,000.000000 cUSDT');

    // Check unknown tool cleanly returns isError: true
    const unknownResp = session1.responses[4]!;
    assert.equal(unknownResp.result?.isError, true);

    // 2. Second session: verify proof, test replay nullifier rejection, and test tampered proof rejection
    const tamperedProof = {
      ...payrollParsed.auditorProof,
      disclosedTotalBaseUnits: '1000000',
    };

    const session2 = await runMcpSession([
      {
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: {
          name: 'veilescrow_verify_disclosure_proof',
          arguments: {
            proof: commitParsed.rangeCapProof,
            expectedAuditorId: 'did:auditor:ey-bnb',
            consumeNullifier: true,
          },
        },
      },
      {
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: {
          name: 'veilescrow_verify_disclosure_proof',
          arguments: {
            proof: commitParsed.rangeCapProof,
            expectedAuditorId: 'did:auditor:ey-bnb',
            consumeNullifier: true,
          },
        },
      },
      {
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/call',
        params: {
          name: 'veilescrow_verify_disclosure_proof',
          arguments: {
            proof: tamperedProof,
            expectedAuditorId: 'did:auditor:ey-bnb',
          },
        },
      },
    ]);

    assert.equal(session2.exitCode, 0);
    const v1 = JSON.parse(((session2.responses[0]!.result?.content as { text: string }[])[0]!).text) as {
      verification: { valid: boolean };
    };
    const v2Replay = JSON.parse(((session2.responses[1]!.result?.content as { text: string }[])[0]!).text) as {
      verification: { valid: boolean; violations: { code: string }[] };
    };
    const v3Tamper = JSON.parse(((session2.responses[2]!.result?.content as { text: string }[])[0]!).text) as {
      verification: { valid: boolean; violations: { code: string }[] };
    };

    assert.equal(v1.verification.valid, true);
    assert.equal(v2Replay.verification.valid, false);
    assert.ok(v2Replay.verification.violations.some((v) => v.code === 'ERR_REPLAY_NULLIFIER'));
    assert.equal(v3Tamper.verification.valid, false);
    assert.ok(v3Tamper.verification.violations.some((v) => v.code === 'ERR_PROOF_SEAL_MISMATCH'));
    assert.ok(v3Tamper.verification.violations.some((v) => v.code === 'ERR_CONSERVATION_VIOLATION'));
  });
});
