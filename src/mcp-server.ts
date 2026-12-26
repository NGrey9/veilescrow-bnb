#!/usr/bin/env node
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  BNB_TESTNET_CHAIN_ID,
  DEFAULT_ASSET_DECIMALS,
  DEFAULT_ASSET_SYMBOL,
  VEILESCROW_VERSION,
  createConfidentialCommitment,
  createInvoiceRangeCapProof,
  simulateConfidentialPayrollBatch,
  verifySelectiveDisclosureProof,
  type PayrollItemInput,
  type SelectiveDisclosureProof,
} from './core/confidential-engine.ts';

const PROTOCOL_VERSION = '2025-11-25';

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

// Session-scoped replay-protection registry for verified disclosure nullifiers
const consumedProofNullifiers = new Set<string>();

export function resetMcpNullifierRegistry(): void {
  consumedProofNullifiers.clear();
}

export const MCP_TOOLS = [
  {
    name: 'veilescrow_create_commitment',
    description:
      'Create a zero-plaintext-leak confidential B2B invoice commitment (secp256k1 Pedersen commitment + domain-separated SHA-256 hash + Zama FHEVM handle + AES-256-GCM ciphertext envelope) and optional policy-cap range proof WITHOUT echoing the raw plaintext invoice amount back into the AI agent context.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['entityId', 'payer', 'payee', 'amount', 'nonce'],
      properties: {
        entityId: {
          type: 'string',
          description: 'Unique B2B invoice identifier (e.g. INV-BNB-2026-001).',
        },
        payer: {
          type: 'string',
          description: 'Buyer EVM address or DID.',
        },
        payee: {
          type: 'string',
          description: 'Supplier EVM address or DID.',
        },
        amount: {
          type: 'string',
          description:
            'Exact decimal string amount in asset units (parsed strictly as BigInt, never echoed back in response).',
        },
        nonce: {
          type: 'string',
          description: 'Single-use replay protection nonce.',
        },
        assetSymbol: {
          type: 'string',
          default: DEFAULT_ASSET_SYMBOL,
          description: 'Confidential asset symbol (default: cUSDT).',
        },
        decimals: {
          type: 'integer',
          minimum: 0,
          maximum: 18,
          default: DEFAULT_ASSET_DECIMALS,
          description: 'Token decimals (6 for cUSDT, 18 for wei).',
        },
        chainId: {
          type: 'integer',
          default: BNB_TESTNET_CHAIN_ID,
          description: 'BNB Chain ID (97 = BSC Testnet, 56 = BSC Mainnet).',
        },
        epoch: {
          type: 'string',
          default: '2026-12',
          description: 'Accounting period / settlement epoch.',
        },
        memo: {
          type: 'string',
          description: 'Non-sensitive invoice reference memo.',
        },
        policyCap: {
          type: 'string',
          description:
            'Optional board/treasury cap decimal string. When provided alongside auditorId, emits a zero-knowledge range-cap Selective Disclosure Proof proving amount <= policyCap without disclosing the invoice amount.',
        },
        auditorId: {
          type: 'string',
          description: 'Optional authorized auditor identifier for range-cap selective disclosure.',
        },
        deterministicSeed: {
          type: 'string',
          description: 'Optional deterministic seed for reproducible offline testing.',
        },
      },
    },
  },
  {
    name: 'veilescrow_verify_disclosure_proof',
    description:
      'Cryptographically verify a VeilEscrow Selective Disclosure Auditor Proof bundle (secp256k1 Pedersen homomorphic conservation, SHA-256 seal integrity, Merkle commitment root, auditor identity binding, expiry window, and replay nullifier check) while ensuring zero individual salary leakage.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['proof'],
      properties: {
        proof: {
          description: 'SelectiveDisclosureProof JSON object or serialized JSON string.',
          oneOf: [{ type: 'object' }, { type: 'string' }],
        },
        expectedAuditorId: {
          type: 'string',
          description: 'Optional auditor identity to enforce strict recipient binding.',
        },
        evaluationIso: {
          type: 'string',
          description: 'Optional ISO-8601 UTC timestamp for deterministic expiry verification.',
        },
        consumeNullifier: {
          type: 'boolean',
          default: false,
          description:
            'When true, records the proof nullifier on first valid verification so subsequent replays are rejected with ERR_REPLAY_NULLIFIER.',
        },
      },
    },
  },
  {
    name: 'veilescrow_simulate_batch_payroll',
    description:
      'Simulate an encrypted BNB Chain / Zama FHEVM confidential contractor payroll batch with BigInt wei-exact conservation of value, branchless FHE.select cap/solvency gating, and an Auditor Selective Disclosure Proof that verifies total spend <= cap WITHOUT exposing any individual contractor salary to the AI agent context.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['batchId', 'employerAddress', 'treasuryBalance', 'policyCap', 'epoch', 'auditorId', 'items'],
      properties: {
        batchId: { type: 'string', description: 'Unique payroll batch identifier.' },
        employerAddress: { type: 'string', description: 'Employer EVM treasury address.' },
        treasuryBalance: { type: 'string', description: 'Exact BigInt decimal string for confidential treasury.' },
        policyCap: { type: 'string', description: 'Board-approved confidential payroll budget cap.' },
        epoch: { type: 'string', description: 'Payroll period identifier (e.g. 2026-12).' },
        auditorId: { type: 'string', description: 'Authorized external auditor identity.' },
        assetSymbol: { type: 'string', default: DEFAULT_ASSET_SYMBOL },
        decimals: { type: 'integer', minimum: 0, maximum: 18, default: DEFAULT_ASSET_DECIMALS },
        chainId: { type: 'integer', default: BNB_TESTNET_CHAIN_ID },
        issuedAtIso: { type: 'string' },
        expiresAtIso: { type: 'string' },
        deterministicSeed: { type: 'string' },
        items: {
          type: 'array',
          minItems: 1,
          maxItems: 64,
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['contractorId', 'recipientAddress', 'role', 'amount'],
            properties: {
              contractorId: { type: 'string' },
              recipientAddress: { type: 'string' },
              role: { type: 'string' },
              amount: { type: 'string' },
            },
          },
        },
      },
    },
  },
] as const;

function asString(val: unknown, name: string): string {
  if (typeof val !== 'string' || !val.trim()) {
    throw new Error(`Parameter "${name}" must be a non-empty string`);
  }
  return val.trim();
}

function asOptionalString(val: unknown): string | undefined {
  if (val === undefined || val === null) return undefined;
  if (typeof val !== 'string') throw new Error('Expected string parameter');
  return val.trim() || undefined;
}

function asOptionalInt(val: unknown, fallback: number): number {
  if (val === undefined || val === null) return fallback;
  if (typeof val !== 'number' || !Number.isInteger(val)) {
    throw new Error('Expected integer parameter');
  }
  return val;
}

function executeTool(name: string, args: Record<string, unknown>): {
  content: { type: 'text'; text: string }[];
  isError?: boolean;
} {
  try {
    if (name === 'veilescrow_create_commitment') {
      const entityId = asString(args.entityId, 'entityId');
      const payer = asString(args.payer, 'payer');
      const payee = asString(args.payee, 'payee');
      const amount = asString(args.amount, 'amount');
      const nonce = asString(args.nonce, 'nonce');
      const assetSymbol = asOptionalString(args.assetSymbol) ?? DEFAULT_ASSET_SYMBOL;
      const decimals = asOptionalInt(args.decimals, DEFAULT_ASSET_DECIMALS);
      const chainId = asOptionalInt(args.chainId, BNB_TESTNET_CHAIN_ID);
      const epoch = asOptionalString(args.epoch) ?? '2026-12';
      const memo = asOptionalString(args.memo) ?? '';
      const policyCap = asOptionalString(args.policyCap);
      const auditorId = asOptionalString(args.auditorId);
      const deterministicSeed = asOptionalString(args.deterministicSeed);

      const { publicRecord, privateWitness } = createConfidentialCommitment({
        entityId,
        payer,
        payee,
        amount,
        assetSymbol,
        decimals,
        chainId,
        nonce,
        epoch,
        memo,
        deterministicSeed,
      });

      let rangeCapProof: SelectiveDisclosureProof | undefined;
      if (policyCap && auditorId) {
        rangeCapProof = createInvoiceRangeCapProof({
          publicRecord,
          privateWitness,
          policyCap,
          auditorId,
          deterministicSeed,
        });
      }

      // STRICT PRIVACY GUARANTEE:
      // Never return privateWitness.amountBaseUnits or blindingFactor to the AI agent context!
      const agentSafePayload = {
        privacyNotice:
          'Plaintext invoice amount and blinding factor have been cryptographically redacted from AI agent context.',
        plaintextAmountDisclosed: false,
        commitment: publicRecord,
        rangeCapProof: rangeCapProof ?? null,
      };

      return {
        content: [{ type: 'text', text: JSON.stringify(agentSafePayload, null, 2) }],
      };
    }

    if (name === 'veilescrow_verify_disclosure_proof') {
      const rawProof = args.proof;
      const proofObj: SelectiveDisclosureProof =
        typeof rawProof === 'string'
          ? (JSON.parse(rawProof) as SelectiveDisclosureProof)
          : (rawProof as SelectiveDisclosureProof);

      if (!proofObj || typeof proofObj !== 'object' || proofObj.schemaVersion !== 'veilescrow.disclosure-proof.v1') {
        throw new Error('Invalid proof object: expected schemaVersion "veilescrow.disclosure-proof.v1"');
      }

      const expectedAuditorId = asOptionalString(args.expectedAuditorId);
      const evaluationIso = asOptionalString(args.evaluationIso) ?? proofObj.issuedAtIso;
      const consumeNullifier = args.consumeNullifier === true;

      const verification = verifySelectiveDisclosureProof(proofObj, {
        expectedAuditorId,
        evaluationIso,
        consumedNullifiers: consumedProofNullifiers,
      });

      if (consumeNullifier && verification.valid) {
        consumedProofNullifiers.add(proofObj.nullifierHash.toLowerCase());
      }

      const agentSafePayload = {
        privacyNotice:
          'Selective disclosure proof verified strictly via secp256k1 Pedersen homomorphism and SHA-256 seal without exposing individual line-item salaries.',
        verification,
      };

      return {
        content: [{ type: 'text', text: JSON.stringify(agentSafePayload, null, 2) }],
      };
    }

    if (name === 'veilescrow_simulate_batch_payroll') {
      const batchId = asString(args.batchId, 'batchId');
      const employerAddress = asString(args.employerAddress, 'employerAddress');
      const treasuryBalance = asString(args.treasuryBalance, 'treasuryBalance');
      const policyCap = asString(args.policyCap, 'policyCap');
      const epoch = asString(args.epoch, 'epoch');
      const auditorId = asString(args.auditorId, 'auditorId');
      const assetSymbol = asOptionalString(args.assetSymbol) ?? DEFAULT_ASSET_SYMBOL;
      const decimals = asOptionalInt(args.decimals, DEFAULT_ASSET_DECIMALS);
      const chainId = asOptionalInt(args.chainId, BNB_TESTNET_CHAIN_ID);
      const issuedAtIso = asOptionalString(args.issuedAtIso);
      const expiresAtIso = asOptionalString(args.expiresAtIso);
      const deterministicSeed = asOptionalString(args.deterministicSeed);

      if (!Array.isArray(args.items) || args.items.length === 0) {
        throw new Error('Parameter "items" must be a non-empty array of contractor payroll entries');
      }
      const items: PayrollItemInput[] = args.items.map((entry, idx) => {
        if (!entry || typeof entry !== 'object') {
          throw new Error(`Invalid payroll item at index ${idx}`);
        }
        const rec = entry as Record<string, unknown>;
        return {
          contractorId: asString(rec.contractorId, `items[${idx}].contractorId`),
          recipientAddress: asString(rec.recipientAddress, `items[${idx}].recipientAddress`),
          role: asString(rec.role, `items[${idx}].role`),
          amount: asString(rec.amount, `items[${idx}].amount`),
        };
      });

      const sim = simulateConfidentialPayrollBatch({
        batchId,
        employerAddress,
        treasuryBalance,
        policyCap,
        epoch,
        auditorId,
        assetSymbol,
        decimals,
        chainId,
        issuedAtIso,
        expiresAtIso,
        deterministicSeed,
        items,
      });

      // STRICT PRIVACY GUARANTEE:
      // Individual contractor salaries NEVER appear anywhere in agentSafePayload!
      // Only aggregate conservation proof, opaque FHE handles, and Pedersen commitments are returned.
      const agentSafePayload = {
        privacyNotice:
          'All individual contractor salaries are strictly redacted from AI agent context. Only opaque Zama FHEVM handles, secp256k1 Pedersen commitments, and the aggregate Selective Auditor Proof are returned.',
        individualSalariesDisclosed: false,
        batchId: sim.batchId,
        chainId: sim.chainId,
        assetSymbol: sim.assetSymbol,
        decimals: sim.decimals,
        epoch: sim.epoch,
        recipientCount: sim.recipientCount,
        status: sim.status,
        branchlessExecutionNote: sim.branchlessExecutionNote,
        conservationVerified: sim.conservationVerified,
        conservationDeltaBaseUnits: sim.conservationInvariant.conservationDeltaBaseUnits,
        publicBatchSummary: sim.publicBatchSummary,
        auditorProof: sim.auditorProof,
        auditorVerification: sim.auditorVerification,
      };

      return {
        content: [{ type: 'text', text: JSON.stringify(agentSafePayload, null, 2) }],
      };
    }

    return {
      isError: true,
      content: [{ type: 'text', text: JSON.stringify({ error: `Unknown tool: ${name}` }) }],
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      isError: true,
      content: [{ type: 'text', text: JSON.stringify({ error: message }) }],
    };
  }
}

export function handleJsonRpcMessage(raw: unknown): JsonRpcResponse | null {
  if (!raw || typeof raw !== 'object') {
    return {
      jsonrpc: '2.0',
      id: null,
      error: { code: -32600, message: 'Invalid Request' },
    };
  }
  const req = raw as JsonRpcRequest;
  if (req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
    return {
      jsonrpc: '2.0',
      id: req.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
    };
  }

  // Notifications have no id and require no response
  if (req.id === undefined) {
    return null;
  }

  const id = req.id;

  if (req.method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: 'veilescrow-privacy-mcp',
          version: VEILESCROW_VERSION,
        },
      },
    };
  }

  if (req.method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (req.method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (req.method === 'tools/call') {
    const params = req.params ?? {};
    const toolName = typeof params.name === 'string' ? params.name : '';
    const toolArgs =
      params.arguments && typeof params.arguments === 'object'
        ? (params.arguments as Record<string, unknown>)
        : {};

    if (!toolName) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Missing required parameter: name' },
      };
    }

    const result = executeTool(toolName, toolArgs);
    return { jsonrpc: '2.0', id, result };
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}

export function startStdioServer(): void {
  let buffer = Buffer.alloc(0);
  let framingMode: 'ndjson' | 'content-length' = 'ndjson';

  const send = (payload: JsonRpcResponse): void => {
    const json = JSON.stringify(payload);
    if (framingMode === 'content-length') {
      const byteLen = Buffer.byteLength(json, 'utf8');
      process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
    } else {
      process.stdout.write(`${json}\n`);
    }
  };

  const dispatchRawJson = (raw: string): void => {
    const trimmed = raw.trim();
    if (!trimmed) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      send({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error: invalid JSON payload' },
      });
      return;
    }
    const response = handleJsonRpcMessage(parsed);
    if (response) send(response);
  };

  const drainBuffer = (): void => {
    while (buffer.length > 0) {
      let leading = 0;
      while (leading < buffer.length && (buffer[leading] === 0x0d || buffer[leading] === 0x0a)) {
        leading++;
      }
      if (leading > 0) {
        buffer = buffer.subarray(leading);
      }
      if (buffer.length === 0) break;

      const headPreview = buffer.subarray(0, Math.min(32, buffer.length)).toString('ascii');
      if (/^Content-Length:/i.test(headPreview)) {
        framingMode = 'content-length';
        const headerEnd = buffer.indexOf('\r\n\r\n');
        if (headerEnd === -1) break;
        const headerText = buffer.subarray(0, headerEnd).toString('ascii');
        const lenMatch = /Content-Length:\s*(\d+)/i.exec(headerText);
        if (!lenMatch?.[1]) {
          buffer = buffer.subarray(headerEnd + 4);
          continue;
        }
        const bodyLen = Number.parseInt(lenMatch[1], 10);
        const bodyStart = headerEnd + 4;
        if (buffer.length < bodyStart + bodyLen) break;
        const body = buffer.subarray(bodyStart, bodyStart + bodyLen).toString('utf8');
        buffer = buffer.subarray(bodyStart + bodyLen);
        dispatchRawJson(body);
      } else {
        const newlineIdx = buffer.indexOf(0x0a);
        if (newlineIdx === -1) break;
        const line = buffer.subarray(0, newlineIdx).toString('utf8');
        buffer = buffer.subarray(newlineIdx + 1);
        dispatchRawJson(line);
      }
    }
  };

  process.stdin.on('data', (chunk: Buffer | string) => {
    const next = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
    buffer = Buffer.concat([buffer, next]);
    drainBuffer();
  });

  process.stdin.on('end', () => {
    if (buffer.length > 0) {
      const remaining = buffer.toString('utf8').trim();
      buffer = Buffer.alloc(0);
      if (remaining && !/^Content-Length:/i.test(remaining)) {
        dispatchRawJson(remaining);
      }
    }
  });
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  startStdioServer();
}
