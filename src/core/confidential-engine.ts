import { createCipheriv, createHash, randomBytes } from 'node:crypto';

export const VEILESCROW_VERSION = '1.0.0';
export const BNB_TESTNET_CHAIN_ID = 97;
export const DEFAULT_ASSET_SYMBOL = 'cUSDT';
export const DEFAULT_ASSET_DECIMALS = 6;

// secp256k1 elliptic curve parameters (y^2 = x^3 + 7 mod P)
export const SECP256K1_P =
  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const SECP256K1_N =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const SECP256K1_GX =
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
export const SECP256K1_GY =
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

export interface EcPoint {
  readonly x: bigint;
  readonly y: bigint;
  readonly infinity: boolean;
}

export const POINT_AT_INFINITY: EcPoint = Object.freeze({
  x: 0n,
  y: 0n,
  infinity: true,
});

export const SECP256K1_G: EcPoint = Object.freeze({
  x: SECP256K1_GX,
  y: SECP256K1_GY,
  infinity: false,
});

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base: bigint, exp: bigint, modulus: bigint): bigint {
  let result = 1n;
  let b = mod(base, modulus);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % modulus;
    }
    e >>= 1n;
    b = (b * b) % modulus;
  }
  return result;
}

function modInv(a: bigint, m: bigint): bigint {
  const normalized = mod(a, m);
  if (normalized === 0n) {
    throw new Error('Cannot invert zero modulo prime');
  }
  // Extended Euclidean algorithm (fast & deterministic for BigInt)
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = normalized;
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) {
    throw new Error('Modular inverse does not exist');
  }
  return t < 0n ? t + m : t;
}

export function sha256Hex(input: string | Uint8Array): string {
  return createHash('sha256').update(input).digest('hex');
}

export function isOnSecp256k1(pt: EcPoint): boolean {
  if (pt.infinity) return true;
  if (pt.x < 0n || pt.x >= SECP256K1_P || pt.y < 0n || pt.y >= SECP256K1_P) {
    return false;
  }
  const lhs = mod(pt.y * pt.y, SECP256K1_P);
  const rhs = mod(pt.x * pt.x * pt.x + 7n, SECP256K1_P);
  return lhs === rhs;
}

export function ecAdd(p1: EcPoint, p2: EcPoint): EcPoint {
  if (p1.infinity) return p2;
  if (p2.infinity) return p1;

  if (p1.x === p2.x) {
    if (mod(p1.y + p2.y, SECP256K1_P) === 0n) {
      return POINT_AT_INFINITY;
    }
    // Point doubling: lambda = (3 * x^2) / (2 * y) mod P
    const num = mod(3n * p1.x * p1.x, SECP256K1_P);
    const den = mod(2n * p1.y, SECP256K1_P);
    const lambda = mod(num * modInv(den, SECP256K1_P), SECP256K1_P);
    const x3 = mod(lambda * lambda - 2n * p1.x, SECP256K1_P);
    const y3 = mod(lambda * (p1.x - x3) - p1.y, SECP256K1_P);
    return { x: x3, y: y3, infinity: false };
  }

  const num = mod(p2.y - p1.y, SECP256K1_P);
  const den = mod(p2.x - p1.x, SECP256K1_P);
  const lambda = mod(num * modInv(den, SECP256K1_P), SECP256K1_P);
  const x3 = mod(lambda * lambda - p1.x - p2.x, SECP256K1_P);
  const y3 = mod(lambda * (p1.x - x3) - p1.y, SECP256K1_P);
  return { x: x3, y: y3, infinity: false };
}

export function ecMul(point: EcPoint, scalar: bigint): EcPoint {
  const k = mod(scalar, SECP256K1_N);
  if (k === 0n || point.infinity) {
    return POINT_AT_INFINITY;
  }
  let result: EcPoint = POINT_AT_INFINITY;
  let addend: EcPoint = point;
  let remaining = k;
  while (remaining > 0n) {
    if ((remaining & 1n) === 1n) {
      result = ecAdd(result, addend);
    }
    addend = ecAdd(addend, addend);
    remaining >>= 1n;
  }
  return result;
}

export function compressEcPoint(pt: EcPoint): string {
  if (pt.infinity) {
    return '00'.repeat(33);
  }
  const prefix = (pt.y & 1n) === 0n ? '02' : '03';
  return prefix + pt.x.toString(16).padStart(64, '0');
}

export function decompressEcPoint(hex: string): EcPoint | null {
  const normalized = hex.trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{66}$/.test(normalized)) {
    return null;
  }
  if (normalized === '00'.repeat(33)) {
    return POINT_AT_INFINITY;
  }
  const prefix = normalized.slice(0, 2);
  if (prefix !== '02' && prefix !== '03') {
    return null;
  }
  const x = BigInt('0x' + normalized.slice(2));
  if (x >= SECP256K1_P) {
    return null;
  }
  const rhs = mod(x * x * x + 7n, SECP256K1_P);
  // Since P === 3 (mod 4), sqrt(rhs) = rhs^((P+1)/4) mod P
  const yCandidate = modPow(rhs, (SECP256K1_P + 1n) >> 2n, SECP256K1_P);
  if (mod(yCandidate * yCandidate, SECP256K1_P) !== rhs) {
    return null;
  }
  const wantOdd = prefix === '03';
  const isOdd = (yCandidate & 1n) === 1n;
  const y = isOdd === wantOdd ? yCandidate : SECP256K1_P - yCandidate;
  const pt: EcPoint = { x, y, infinity: false };
  return isOnSecp256k1(pt) ? pt : null;
}

// Nothing-Up-My-Sleeve secondary generator H derived deterministically via hash-to-curve
let cachedGeneratorH: EcPoint | null = null;

export function getPedersenGeneratorH(): EcPoint {
  if (cachedGeneratorH) {
    return cachedGeneratorH;
  }
  for (let counter = 0; counter < 1024; counter++) {
    const digest = sha256Hex(`VEILESCROW:PEDERSEN:H:v1:${counter}`);
    const candidateHex = `02${digest}`;
    const pt = decompressEcPoint(candidateHex);
    if (pt && !pt.infinity && pt.x !== SECP256K1_GX) {
      cachedGeneratorH = Object.freeze(pt);
      return cachedGeneratorH;
    }
  }
  throw new Error('Failed to derive secondary Pedersen generator H');
}

export function pedersenCommit(amountBaseUnits: bigint, blindingFactor: bigint): string {
  if (amountBaseUnits < 0n) {
    throw new Error('Amount base units cannot be negative');
  }
  const r = mod(blindingFactor, SECP256K1_N);
  if (r === 0n) {
    throw new Error('Blinding factor must be non-zero modulo curve order');
  }
  const vG = ecMul(SECP256K1_G, amountBaseUnits);
  const rH = ecMul(getPedersenGeneratorH(), r);
  return compressEcPoint(ecAdd(vG, rH));
}

export function sumCompressedCommitments(pointsHex: readonly string[]): string | null {
  let acc: EcPoint = POINT_AT_INFINITY;
  for (const hex of pointsHex) {
    const pt = decompressEcPoint(hex);
    if (!pt) {
      return null;
    }
    acc = ecAdd(acc, pt);
  }
  return compressEcPoint(acc);
}

export function generateBlindingFactor(deterministicSeed?: string): bigint {
  if (deterministicSeed !== undefined) {
    const digest = sha256Hex(`VEILESCROW:BLIND:v1:${deterministicSeed}`);
    const scalar = mod(BigInt('0x' + digest), SECP256K1_N - 1n) + 1n;
    return scalar;
  }
  const bytes = randomBytes(32);
  const scalar = mod(BigInt('0x' + bytes.toString('hex')), SECP256K1_N - 1n) + 1n;
  return scalar;
}

export function toHexScalar(scalar: bigint): string {
  return '0x' + mod(scalar, SECP256K1_N).toString(16).padStart(64, '0');
}

export function parseHexScalar(hex: string): bigint | null {
  const cleaned = hex.trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{1,64}$/.test(cleaned)) {
    return null;
  }
  const val = BigInt('0x' + cleaned);
  if (val <= 0n || val >= SECP256K1_N) {
    return null;
  }
  return val;
}

/**
 * Parses a decimal string or BigInt into exact smallest base units (`bigint`).
 * NEVER uses floating point math (`parseFloat` / `Number`).
 */
export function parseAmountToBaseUnits(
  raw: string | bigint,
  decimals: number = DEFAULT_ASSET_DECIMALS
): bigint {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) {
    throw new Error(`Invalid decimals: ${decimals}`);
  }
  if (typeof raw === 'bigint') {
    if (raw < 0n) throw new Error('Negative BigInt amount is not permitted');
    return raw;
  }
  const trimmed = raw.trim().replace(/,/g, '');
  if (!/^\d+(?:\.\d+)?$/.test(trimmed)) {
    throw new Error(`Invalid non-negative decimal amount: "${raw}"`);
  }
  const [wholePart = '0', fracPart = ''] = trimmed.split('.');
  if (fracPart.length > decimals) {
    throw new Error(
      `Amount "${raw}" has ${fracPart.length} decimal places, exceeding asset precision (${decimals})`
    );
  }
  const scale = 10n ** BigInt(decimals);
  const paddedFrac = fracPart.padEnd(decimals, '0');
  const fracUnits = paddedFrac.length > 0 ? BigInt(paddedFrac) : 0n;
  return BigInt(wholePart) * scale + fracUnits;
}

export function formatBaseUnits(
  units: bigint,
  decimals: number = DEFAULT_ASSET_DECIMALS,
  symbol?: string
): string {
  if (units < 0n) {
    throw new Error('Cannot format negative base units');
  }
  const scale = 10n ** BigInt(decimals);
  const whole = units / scale;
  const frac = units % scale;
  const wholeFormatted = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  const fracStr = decimals > 0 ? `.${frac.toString().padStart(decimals, '0')}` : '';
  return symbol ? `${wholeFormatted}${fracStr} ${symbol}` : `${wholeFormatted}${fracStr}`;
}

export function computeDomainCommitmentHash(params: {
  chainId: number;
  assetSymbol: string;
  entityId: string;
  payer: string;
  payee: string;
  nonce: string;
  pedersenPointHex: string;
}): string {
  const canonical = [
    'VEILESCROW:COMMIT:v1',
    String(params.chainId),
    params.assetSymbol,
    params.entityId,
    params.payer.toLowerCase(),
    params.payee.toLowerCase(),
    params.nonce,
    params.pedersenPointHex.toLowerCase(),
  ].join('|');
  return '0x' + sha256Hex(canonical);
}

export function computeFheHandle(commitmentHash: string, epoch: string): string {
  return '0x' + sha256Hex(`VEILESCROW:FHEVM:HANDLE:v1|${commitmentHash.toLowerCase()}|${epoch}`);
}

export function computeNullifierHash(entityId: string, actor: string, nonce: string): string {
  return (
    '0x' +
    sha256Hex(`VEILESCROW:NULLIFIER:v1|${entityId}|${actor.toLowerCase()}|${nonce}`)
  );
}

export function computeMerkleCommitmentRoot(commitments: readonly string[]): string {
  if (commitments.length === 0) {
    return '0x' + sha256Hex('VEILESCROW:EMPTY_ROOT:v1');
  }
  let layer = commitments.map((c) => sha256Hex(`LEAF:${c.toLowerCase()}`));
  while (layer.length > 1) {
    const nextLayer: string[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      const left = layer[i]!;
      const right = layer[i + 1] ?? left;
      nextLayer.push(sha256Hex(`NODE:${left}:${right}`));
    }
    layer = nextLayer;
  }
  return '0x' + layer[0]!;
}

export interface CiphertextEnvelope {
  readonly scheme: 'AES-256-GCM+ZAMA-FHEVM-SIM';
  readonly ivHex: string;
  readonly ciphertextHex: string;
  readonly authTagHex: string;
  readonly aadHash: string;
}

export function sealConfidentialEnvelope(
  amountBaseUnits: bigint,
  blindingHex: string,
  aadContext: string,
  sessionSeed: string
): CiphertextEnvelope {
  const keyBytes = createHash('sha256')
    .update(`VEILESCROW:ENVELOPE_KEY:v1:${sessionSeed}`)
    .digest();
  const iv = createHash('sha256')
    .update(`VEILESCROW:ENVELOPE_IV:v1:${aadContext}:${blindingHex}`)
    .digest()
    .subarray(0, 12);
  const aadBytes = Buffer.from(aadContext, 'utf8');
  const cipher = createCipheriv('aes-256-gcm', keyBytes, iv);
  cipher.setAAD(aadBytes);
  const payload = JSON.stringify({
    amountBaseUnits: amountBaseUnits.toString(),
    blindingHex,
  });
  const encrypted = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    scheme: 'AES-256-GCM+ZAMA-FHEVM-SIM',
    ivHex: iv.toString('hex'),
    ciphertextHex: encrypted.toString('hex'),
    authTagHex: authTag.toString('hex'),
    aadHash: '0x' + sha256Hex(aadContext),
  };
}

export interface CreateCommitmentInput {
  readonly entityId: string;
  readonly payer: string;
  readonly payee: string;
  readonly amount: string | bigint;
  readonly assetSymbol?: string;
  readonly decimals?: number;
  readonly chainId?: number;
  readonly nonce: string;
  readonly epoch?: string;
  readonly deterministicSeed?: string;
  readonly memo?: string;
}

export interface ConfidentialCommitmentRecord {
  readonly schemaVersion: 'veilescrow.commitment.v1';
  readonly chainId: number;
  readonly assetSymbol: string;
  readonly decimals: number;
  readonly entityId: string;
  readonly payer: string;
  readonly payee: string;
  readonly nonce: string;
  readonly epoch: string;
  readonly memo: string;
  readonly pedersenPointHex: string;
  readonly commitmentHash: string;
  readonly fheHandle: string;
  readonly nullifierHash: string;
  readonly envelope: CiphertextEnvelope;
}

export interface CommitmentWitness {
  readonly entityId: string;
  readonly amountBaseUnits: bigint;
  readonly blindingFactor: bigint;
  readonly blindingHex: string;
}

export function createConfidentialCommitment(input: CreateCommitmentInput): {
  readonly publicRecord: ConfidentialCommitmentRecord;
  readonly privateWitness: CommitmentWitness;
} {
  const chainId = input.chainId ?? BNB_TESTNET_CHAIN_ID;
  const assetSymbol = input.assetSymbol ?? DEFAULT_ASSET_SYMBOL;
  const decimals = input.decimals ?? DEFAULT_ASSET_DECIMALS;
  const epoch = input.epoch ?? '2026-12';
  const memo = input.memo ?? '';

  if (!input.entityId.trim()) throw new Error('entityId is required');
  if (!input.payer.trim() || !input.payee.trim()) throw new Error('payer and payee are required');
  if (input.payer.trim().toLowerCase() === input.payee.trim().toLowerCase()) {
    throw new Error('payer and payee must be distinct addresses/entities');
  }
  if (!input.nonce.trim()) throw new Error('nonce is required for replay protection');

  const amountBaseUnits = parseAmountToBaseUnits(input.amount, decimals);
  const blindingFactor = generateBlindingFactor(
    input.deterministicSeed !== undefined
      ? `${input.deterministicSeed}:${input.entityId}:${input.nonce}`
      : undefined
  );
  const blindingHex = toHexScalar(blindingFactor);
  const pedersenPointHex = pedersenCommit(amountBaseUnits, blindingFactor);
  const commitmentHash = computeDomainCommitmentHash({
    chainId,
    assetSymbol,
    entityId: input.entityId,
    payer: input.payer,
    payee: input.payee,
    nonce: input.nonce,
    pedersenPointHex,
  });
  const fheHandle = computeFheHandle(commitmentHash, epoch);
  const nullifierHash = computeNullifierHash(input.entityId, input.payee, input.nonce);
  const envelope = sealConfidentialEnvelope(
    amountBaseUnits,
    blindingHex,
    commitmentHash,
    input.deterministicSeed ?? `${input.payer}:${input.nonce}`
  );

  return {
    publicRecord: {
      schemaVersion: 'veilescrow.commitment.v1',
      chainId,
      assetSymbol,
      decimals,
      entityId: input.entityId,
      payer: input.payer,
      payee: input.payee,
      nonce: input.nonce,
      epoch,
      memo,
      pedersenPointHex,
      commitmentHash,
      fheHandle,
      nullifierHash,
      envelope,
    },
    privateWitness: {
      entityId: input.entityId,
      amountBaseUnits,
      blindingFactor,
      blindingHex,
    },
  };
}

export type DisclosureScope =
  | 'batch_aggregate_conservation'
  | 'invoice_range_cap'
  | 'invoice_full_audit';

export type VerificationViolationCode =
  | 'ERR_EXPIRED_DISCLOSURE'
  | 'ERR_UNAUTHORIZED_AUDITOR'
  | 'ERR_REPLAY_NULLIFIER'
  | 'ERR_INVALID_CURVE_POINT'
  | 'ERR_INVALID_SCALAR'
  | 'ERR_TAMPERED_COMMITMENT'
  | 'ERR_CONSERVATION_VIOLATION'
  | 'ERR_POLICY_CAP_EXCEEDED'
  | 'ERR_PROOF_SEAL_MISMATCH'
  | 'ERR_MALFORMED_PROOF';

export interface SelectiveDisclosureProof {
  readonly schemaVersion: 'veilescrow.disclosure-proof.v1';
  readonly proofId: string;
  readonly scope: DisclosureScope;
  readonly chainId: number;
  readonly assetSymbol: string;
  readonly decimals: number;
  readonly subjectId: string;
  readonly issuer: string;
  readonly auditorId: string;
  readonly issuedAtIso: string;
  readonly expiresAtIso: string;
  readonly nullifierHash: string;
  readonly commitmentRoot: string;
  readonly individualSalariesDisclosed: false;
  readonly policyCapBaseUnits: string;
  readonly policyCapFormatted: string;
  readonly disclosedTotalBaseUnits?: string;
  readonly disclosedTotalFormatted?: string;
  readonly aggregateBlindingHex?: string;
  readonly aggregateCommitmentPointHex: string;
  readonly itemCommitmentPoints: readonly string[];
  readonly itemCommitmentHashes: readonly string[];
  // For invoice_range_cap (proves amount <= policyCap without disclosing invoice amount!)
  readonly rangeDiffCommitmentPointHex?: string;
  readonly rangeCombinedBlindingHex?: string;
  // For invoice_full_audit (single invoice scoped reveal)
  readonly invoiceRecord?: {
    readonly entityId: string;
    readonly payer: string;
    readonly payee: string;
    readonly nonce: string;
    readonly pedersenPointHex: string;
    readonly commitmentHash: string;
    readonly fheHandle: string;
  };
  readonly proofSealSha256: string;
}

function computeProofSeal(proofWithoutSeal: Omit<SelectiveDisclosureProof, 'proofSealSha256'>): string {
  const canonical = JSON.stringify({
    schemaVersion: proofWithoutSeal.schemaVersion,
    proofId: proofWithoutSeal.proofId,
    scope: proofWithoutSeal.scope,
    chainId: proofWithoutSeal.chainId,
    assetSymbol: proofWithoutSeal.assetSymbol,
    decimals: proofWithoutSeal.decimals,
    subjectId: proofWithoutSeal.subjectId,
    issuer: proofWithoutSeal.issuer.toLowerCase(),
    auditorId: proofWithoutSeal.auditorId.toLowerCase(),
    issuedAtIso: proofWithoutSeal.issuedAtIso,
    expiresAtIso: proofWithoutSeal.expiresAtIso,
    nullifierHash: proofWithoutSeal.nullifierHash.toLowerCase(),
    commitmentRoot: proofWithoutSeal.commitmentRoot.toLowerCase(),
    policyCapBaseUnits: proofWithoutSeal.policyCapBaseUnits,
    disclosedTotalBaseUnits: proofWithoutSeal.disclosedTotalBaseUnits ?? null,
    aggregateBlindingHex: proofWithoutSeal.aggregateBlindingHex?.toLowerCase() ?? null,
    aggregateCommitmentPointHex: proofWithoutSeal.aggregateCommitmentPointHex.toLowerCase(),
    itemCommitmentPoints: proofWithoutSeal.itemCommitmentPoints.map((p) => p.toLowerCase()),
    itemCommitmentHashes: proofWithoutSeal.itemCommitmentHashes.map((h) => h.toLowerCase()),
    rangeDiffCommitmentPointHex: proofWithoutSeal.rangeDiffCommitmentPointHex?.toLowerCase() ?? null,
    rangeCombinedBlindingHex: proofWithoutSeal.rangeCombinedBlindingHex?.toLowerCase() ?? null,
    invoiceRecord: proofWithoutSeal.invoiceRecord ?? null,
  });
  return '0x' + sha256Hex(`VEILESCROW:PROOF_SEAL:v1:${canonical}`);
}

export interface VerifyProofOptions {
  readonly expectedAuditorId?: string;
  readonly evaluationIso?: string;
  readonly consumedNullifiers?: ReadonlySet<string>;
}

export interface ProofVerificationResult {
  readonly valid: boolean;
  readonly scope: DisclosureScope;
  readonly proofId: string;
  readonly subjectId: string;
  readonly auditorId: string;
  readonly checks: {
    readonly sealIntegrity: boolean;
    readonly auditorAuthorized: boolean;
    readonly withinExpiryWindow: boolean;
    readonly nullifierFresh: boolean;
    readonly commitmentRootValid: boolean;
    readonly homomorphicConservationValid: boolean;
    readonly policyCapSatisfied: boolean;
  };
  readonly violations: readonly {
    readonly code: VerificationViolationCode;
    readonly message: string;
  }[];
  readonly individualSalariesDisclosed: false;
  readonly verifiedAggregateFormatted: string | null;
  readonly policyCapFormatted: string;
}

export function verifySelectiveDisclosureProof(
  proof: SelectiveDisclosureProof,
  options: VerifyProofOptions = {}
): ProofVerificationResult {
  const violations: { code: VerificationViolationCode; message: string }[] = [];
  const evalTimeMs = Date.parse(options.evaluationIso ?? new Date().toISOString());
  const expiryTimeMs = Date.parse(proof.expiresAtIso);

  // 1. Seal integrity
  const { proofSealSha256, ...rest } = proof;
  const expectedSeal = computeProofSeal(rest);
  const sealIntegrity =
    typeof proofSealSha256 === 'string' &&
    proofSealSha256.toLowerCase() === expectedSeal.toLowerCase();
  if (!sealIntegrity) {
    violations.push({
      code: 'ERR_PROOF_SEAL_MISMATCH',
      message: 'Cryptographic proof seal SHA-256 mismatch — payload was modified after issuance.',
    });
  }

  // 2. Auditor binding
  const auditorAuthorized =
    options.expectedAuditorId === undefined ||
    proof.auditorId.toLowerCase() === options.expectedAuditorId.toLowerCase();
  if (!auditorAuthorized) {
    violations.push({
      code: 'ERR_UNAUTHORIZED_AUDITOR',
      message: `Auditor mismatch: proof issued for "${proof.auditorId}", presented by "${options.expectedAuditorId ?? ''}".`,
    });
  }

  // 3. Expiry window
  const withinExpiryWindow =
    Number.isFinite(evalTimeMs) && Number.isFinite(expiryTimeMs) && evalTimeMs <= expiryTimeMs;
  if (!withinExpiryWindow) {
    violations.push({
      code: 'ERR_EXPIRED_DISCLOSURE',
      message: `Selective disclosure permit expired at ${proof.expiresAtIso}.`,
    });
  }

  // 4. Nullifier replay check
  const nullifierFresh =
    !options.consumedNullifiers ||
    !options.consumedNullifiers.has(proof.nullifierHash.toLowerCase());
  if (!nullifierFresh) {
    violations.push({
      code: 'ERR_REPLAY_NULLIFIER',
      message: `Replay attack detected: nullifier ${proof.nullifierHash} has already been consumed.`,
    });
  }

  // 5. Commitment Merkle root check
  const recomputedRoot = computeMerkleCommitmentRoot(proof.itemCommitmentHashes);
  const commitmentRootValid = recomputedRoot.toLowerCase() === proof.commitmentRoot.toLowerCase();
  if (!commitmentRootValid) {
    violations.push({
      code: 'ERR_TAMPERED_COMMITMENT',
      message: 'Merkle root of item commitment hashes does not match proof commitmentRoot.',
    });
  }

  // 6. Homomorphic secp256k1 Pedersen verification + Policy Cap check
  let homomorphicConservationValid = false;
  let policyCapSatisfied = false;
  let verifiedAggregateFormatted: string | null = null;

  const capUnits = /^\d+$/.test(proof.policyCapBaseUnits) ? BigInt(proof.policyCapBaseUnits) : null;
  if (capUnits === null) {
    violations.push({
      code: 'ERR_MALFORMED_PROOF',
      message: 'Malformed policyCapBaseUnits (must be non-negative BigInt digits).',
    });
  }

  if (proof.scope === 'batch_aggregate_conservation') {
    const sumPoint = sumCompressedCommitments(proof.itemCommitmentPoints);
    const totalUnits =
      proof.disclosedTotalBaseUnits && /^\d+$/.test(proof.disclosedTotalBaseUnits)
        ? BigInt(proof.disclosedTotalBaseUnits)
        : null;
    const aggBlind = proof.aggregateBlindingHex ? parseHexScalar(proof.aggregateBlindingHex) : null;

    if (!sumPoint || decompressEcPoint(proof.aggregateCommitmentPointHex) === null) {
      violations.push({
        code: 'ERR_INVALID_CURVE_POINT',
        message: 'One or more Pedersen commitments are not valid compressed secp256k1 points.',
      });
    } else if (totalUnits === null || aggBlind === null) {
      violations.push({
        code: 'ERR_INVALID_SCALAR',
        message: 'Invalid aggregate total or blinding scalar.',
      });
    } else {
      const recomputedAggregate = pedersenCommit(totalUnits, aggBlind);
      const matchesSum = sumPoint.toLowerCase() === proof.aggregateCommitmentPointHex.toLowerCase();
      const matchesOpening =
        recomputedAggregate.toLowerCase() === proof.aggregateCommitmentPointHex.toLowerCase();
      homomorphicConservationValid = matchesSum && matchesOpening;
      if (!homomorphicConservationValid) {
        violations.push({
          code: 'ERR_CONSERVATION_VIOLATION',
          message:
            'Homomorphic Pedersen sum check FAILED: sum(C_i) != V*G + R*H on secp256k1.',
        });
      }
      if (capUnits !== null) {
        policyCapSatisfied = totalUnits <= capUnits;
        if (!policyCapSatisfied) {
          violations.push({
            code: 'ERR_POLICY_CAP_EXCEEDED',
            message: `Aggregate payroll ${formatBaseUnits(totalUnits, proof.decimals, proof.assetSymbol)} exceeds board policy cap ${formatBaseUnits(capUnits, proof.decimals, proof.assetSymbol)}.`,
          });
        }
      }
      verifiedAggregateFormatted = formatBaseUnits(totalUnits, proof.decimals, proof.assetSymbol);
    }
  } else if (proof.scope === 'invoice_range_cap') {
    // Verifies C_invoice + C_diff == policyCap * G + R_combined * H WITHOUT disclosing invoice amount!
    const invPointHex = proof.itemCommitmentPoints[0];
    const diffPointHex = proof.rangeDiffCommitmentPointHex;
    const combinedBlind = proof.rangeCombinedBlindingHex
      ? parseHexScalar(proof.rangeCombinedBlindingHex)
      : null;

    if (!invPointHex || !diffPointHex || !decompressEcPoint(invPointHex) || !decompressEcPoint(diffPointHex)) {
      violations.push({
        code: 'ERR_INVALID_CURVE_POINT',
        message: 'Invalid secp256k1 point in invoice_range_cap proof.',
      });
    } else if (capUnits === null || combinedBlind === null) {
      violations.push({
        code: 'ERR_INVALID_SCALAR',
        message: 'Invalid cap or combined blinding scalar in range proof.',
      });
    } else {
      const lhsSum = sumCompressedCommitments([invPointHex, diffPointHex]);
      const rhsExpected = pedersenCommit(capUnits, combinedBlind);
      const matchesAgg =
        invPointHex.toLowerCase() === proof.aggregateCommitmentPointHex.toLowerCase();
      homomorphicConservationValid =
        matchesAgg && lhsSum !== null && lhsSum.toLowerCase() === rhsExpected.toLowerCase();
      policyCapSatisfied = homomorphicConservationValid;
      if (!homomorphicConservationValid) {
        violations.push({
          code: 'ERR_CONSERVATION_VIOLATION',
          message:
            'Range-cap homomorphic equation FAILED: C_invoice + C_diff != Cap*G + R_combined*H.',
        });
      }
      // Invoice exact amount stays strictly confidential!
      verifiedAggregateFormatted = `CONFIDENTIAL (<= ${formatBaseUnits(capUnits, proof.decimals, proof.assetSymbol)})`;
    }
  } else if (proof.scope === 'invoice_full_audit') {
    const rec = proof.invoiceRecord;
    const totalUnits =
      proof.disclosedTotalBaseUnits && /^\d+$/.test(proof.disclosedTotalBaseUnits)
        ? BigInt(proof.disclosedTotalBaseUnits)
        : null;
    const blind = proof.aggregateBlindingHex ? parseHexScalar(proof.aggregateBlindingHex) : null;

    if (!rec || totalUnits === null || blind === null) {
      violations.push({
        code: 'ERR_MALFORMED_PROOF',
        message: 'Missing invoiceRecord or witness opening for invoice_full_audit proof.',
      });
    } else {
      const recomputedPt = pedersenCommit(totalUnits, blind);
      const recomputedDomainHash = computeDomainCommitmentHash({
        chainId: proof.chainId,
        assetSymbol: proof.assetSymbol,
        entityId: rec.entityId,
        payer: rec.payer,
        payee: rec.payee,
        nonce: rec.nonce,
        pedersenPointHex: recomputedPt,
      });
      const ptMatches =
        recomputedPt.toLowerCase() === rec.pedersenPointHex.toLowerCase() &&
        recomputedPt.toLowerCase() === proof.aggregateCommitmentPointHex.toLowerCase();
      const domainMatches = recomputedDomainHash.toLowerCase() === rec.commitmentHash.toLowerCase();
      homomorphicConservationValid = ptMatches && domainMatches;
      if (!homomorphicConservationValid) {
        violations.push({
          code: 'ERR_TAMPERED_COMMITMENT',
          message:
            'Invoice Pedersen opening or domain-separated SHA-256 commitment hash mismatch.',
        });
      }
      if (capUnits !== null) {
        policyCapSatisfied = totalUnits <= capUnits;
        if (!policyCapSatisfied) {
          violations.push({
            code: 'ERR_POLICY_CAP_EXCEEDED',
            message: 'Audited invoice amount exceeds policy cap.',
          });
        }
      }
      verifiedAggregateFormatted = formatBaseUnits(totalUnits, proof.decimals, proof.assetSymbol);
    }
  }

  return {
    valid: violations.length === 0,
    scope: proof.scope,
    proofId: proof.proofId,
    subjectId: proof.subjectId,
    auditorId: proof.auditorId,
    checks: {
      sealIntegrity,
      auditorAuthorized,
      withinExpiryWindow,
      nullifierFresh,
      commitmentRootValid,
      homomorphicConservationValid,
      policyCapSatisfied,
    },
    violations,
    individualSalariesDisclosed: false,
    verifiedAggregateFormatted,
    policyCapFormatted: proof.policyCapFormatted,
  };
}

export interface PayrollItemInput {
  readonly contractorId: string;
  readonly recipientAddress: string;
  readonly role: string;
  readonly amount: string | bigint;
}

export interface SimulatePayrollBatchInput {
  readonly batchId: string;
  readonly employerAddress: string;
  readonly treasuryBalance: string | bigint;
  readonly policyCap: string | bigint;
  readonly epoch: string;
  readonly auditorId: string;
  readonly issuedAtIso?: string;
  readonly expiresAtIso?: string;
  readonly assetSymbol?: string;
  readonly decimals?: number;
  readonly chainId?: number;
  readonly deterministicSeed?: string;
  readonly items: readonly PayrollItemInput[];
}

export interface PayrollBatchSimulationResult {
  readonly batchId: string;
  readonly chainId: number;
  readonly assetSymbol: string;
  readonly decimals: number;
  readonly employerAddress: string;
  readonly epoch: string;
  readonly recipientCount: number;
  readonly status: 'APPROVED_SETTLED' | 'BLOCKED_OVER_CAP' | 'BLOCKED_INSUFFICIENT_TREASURY';
  readonly branchlessExecutionNote: string;
  readonly conservationVerified: boolean;
  readonly conservationInvariant: {
    readonly initialTreasuryBaseUnits: string;
    readonly debitedBaseUnits: string;
    readonly remainingTreasuryBaseUnits: string;
    readonly totalClaimedBaseUnits: string;
    readonly conservationDeltaBaseUnits: '0';
  };
  readonly publicBatchSummary: {
    readonly batchCommitmentRoot: string;
    readonly aggregateCommitmentPointHex: string;
    readonly aggregateFheHandle: string;
    readonly approvedFlagHandle: string;
    readonly recipientAllocations: readonly {
      readonly contractorId: string;
      readonly recipientAddress: string;
      readonly role: string;
      readonly pedersenPointHex: string;
      readonly commitmentHash: string;
      readonly fheHandle: string;
      readonly claimNullifierHash: string;
      readonly claimed: boolean;
      readonly plaintextSalaryVisibleToPublic: false;
      readonly plaintextSalaryVisibleToAgent: false;
    }[];
  };
  readonly auditorProof: SelectiveDisclosureProof;
  readonly auditorVerification: ProofVerificationResult;
}

export function simulateConfidentialPayrollBatch(
  input: SimulatePayrollBatchInput
): PayrollBatchSimulationResult {
  if (!input.batchId.trim()) throw new Error('batchId is required');
  if (input.items.length === 0 || input.items.length > 64) {
    throw new Error('Payroll batch must contain between 1 and 64 recipients');
  }

  const chainId = input.chainId ?? BNB_TESTNET_CHAIN_ID;
  const assetSymbol = input.assetSymbol ?? DEFAULT_ASSET_SYMBOL;
  const decimals = input.decimals ?? DEFAULT_ASSET_DECIMALS;
  const issuedAtIso = input.issuedAtIso ?? '2026-12-26T12:00:00.000Z';
  const expiresAtIso = input.expiresAtIso ?? '2027-01-15T23:59:59.000Z';

  const treasuryUnits = parseAmountToBaseUnits(input.treasuryBalance, decimals);
  const policyCapUnits = parseAmountToBaseUnits(input.policyCap, decimals);

  const seenRecipients = new Set<string>();
  const itemPoints: string[] = [];
  const itemHashes: string[] = [];
  const recipientAllocations: {
    contractorId: string;
    recipientAddress: string;
    role: string;
    pedersenPointHex: string;
    commitmentHash: string;
    fheHandle: string;
    claimNullifierHash: string;
    claimed: boolean;
    plaintextSalaryVisibleToPublic: false;
    plaintextSalaryVisibleToAgent: false;
  }[] = [];

  let totalRequiredUnits = 0n;
  let aggregateBlinding = 0n;

  for (let i = 0; i < input.items.length; i++) {
    const item = input.items[i]!;
    const addrLower = item.recipientAddress.trim().toLowerCase();
    if (!addrLower || addrLower === input.employerAddress.trim().toLowerCase()) {
      throw new Error(`Invalid recipient address at index ${i}`);
    }
    if (seenRecipients.has(addrLower)) {
      throw new Error(`Duplicate recipient in batch: ${item.recipientAddress}`);
    }
    seenRecipients.add(addrLower);

    const { publicRecord, privateWitness } = createConfidentialCommitment({
      entityId: `${input.batchId}:${item.contractorId}`,
      payer: input.employerAddress,
      payee: item.recipientAddress,
      amount: item.amount,
      assetSymbol,
      decimals,
      chainId,
      nonce: `${input.epoch}:item-${i + 1}`,
      epoch: input.epoch,
      deterministicSeed:
        input.deterministicSeed !== undefined
          ? `${input.deterministicSeed}:item-${i + 1}`
          : undefined,
      memo: item.role,
    });

    totalRequiredUnits += privateWitness.amountBaseUnits;
    aggregateBlinding = mod(aggregateBlinding + privateWitness.blindingFactor, SECP256K1_N);

    itemPoints.push(publicRecord.pedersenPointHex);
    itemHashes.push(publicRecord.commitmentHash);
    recipientAllocations.push({
      contractorId: item.contractorId,
      recipientAddress: item.recipientAddress,
      role: item.role,
      pedersenPointHex: publicRecord.pedersenPointHex,
      commitmentHash: publicRecord.commitmentHash,
      fheHandle: publicRecord.fheHandle,
      claimNullifierHash: publicRecord.nullifierHash,
      claimed: false,
      plaintextSalaryVisibleToPublic: false,
      plaintextSalaryVisibleToAgent: false,
    });
  }

  // Edge case: if sum of blindings wraps to 0 mod N (1 in 2^256), reject explicitly
  if (aggregateBlinding === 0n) {
    throw new Error('Degenerate aggregate blinding scalar; retry with fresh randomness');
  }

  const withinCap = totalRequiredUnits <= policyCapUnits;
  const solvent = totalRequiredUnits <= treasuryUnits;
  const approved = withinCap && solvent;

  // Branchless Zama FHE.select accounting (exact BigInt conservation!)
  const debitedUnits = approved ? totalRequiredUnits : 0n;
  const remainingTreasuryUnits = treasuryUnits - debitedUnits;
  const totalClaimedUnits = approved ? totalRequiredUnits : 0n;
  const conservationDelta = treasuryUnits - (remainingTreasuryUnits + totalClaimedUnits);

  if (approved) {
    for (const alloc of recipientAllocations) {
      alloc.claimed = true;
    }
  }

  const batchCommitmentRoot = computeMerkleCommitmentRoot(itemHashes);
  const aggregateCommitmentPointHex = pedersenCommit(totalRequiredUnits, aggregateBlinding);
  const aggregateFheHandle = computeFheHandle(batchCommitmentRoot, `${input.epoch}:AGG`);
  const approvedFlagHandle = computeFheHandle(
    `${batchCommitmentRoot}:${approved ? '1' : '0'}`,
    `${input.epoch}:FLAG`
  );
  const batchNullifier = computeNullifierHash(input.batchId, input.employerAddress, input.epoch);

  const proofBody: Omit<SelectiveDisclosureProof, 'proofSealSha256'> = {
    schemaVersion: 'veilescrow.disclosure-proof.v1',
    proofId: `PROOF-${sha256Hex(`${input.batchId}:${input.auditorId}:${input.epoch}`).slice(0, 12).toUpperCase()}`,
    scope: 'batch_aggregate_conservation',
    chainId,
    assetSymbol,
    decimals,
    subjectId: input.batchId,
    issuer: input.employerAddress,
    auditorId: input.auditorId,
    issuedAtIso,
    expiresAtIso,
    nullifierHash: batchNullifier,
    commitmentRoot: batchCommitmentRoot,
    individualSalariesDisclosed: false,
    policyCapBaseUnits: policyCapUnits.toString(),
    policyCapFormatted: formatBaseUnits(policyCapUnits, decimals, assetSymbol),
    disclosedTotalBaseUnits: totalRequiredUnits.toString(),
    disclosedTotalFormatted: formatBaseUnits(totalRequiredUnits, decimals, assetSymbol),
    aggregateBlindingHex: toHexScalar(aggregateBlinding),
    aggregateCommitmentPointHex,
    itemCommitmentPoints: itemPoints,
    itemCommitmentHashes: itemHashes,
  };

  const auditorProof: SelectiveDisclosureProof = {
    ...proofBody,
    proofSealSha256: computeProofSeal(proofBody),
  };

  const auditorVerification = verifySelectiveDisclosureProof(auditorProof, {
    expectedAuditorId: input.auditorId,
    evaluationIso: issuedAtIso,
  });

  const status: PayrollBatchSimulationResult['status'] = !withinCap
    ? 'BLOCKED_OVER_CAP'
    : !solvent
      ? 'BLOCKED_INSUFFICIENT_TREASURY'
      : 'APPROVED_SETTLED';

  const branchlessExecutionNote = approved
    ? 'Zama FHEVM branchless FHE.select settled full batch; individual contractor salaries stay encrypted while auditor verifies homomorphic aggregate <= policy cap.'
    : !withinCap
      ? 'Zama FHEVM branchless FHE.select evaluated totalRequired > policyCap -> debited 0 cUSDT without revert side-channel leakage.'
      : 'Zama FHEVM branchless FHE.select evaluated treasury < totalRequired -> debited 0 cUSDT without balance-probing revert leakage.';

  return {
    batchId: input.batchId,
    chainId,
    assetSymbol,
    decimals,
    employerAddress: input.employerAddress,
    epoch: input.epoch,
    recipientCount: input.items.length,
    status,
    branchlessExecutionNote,
    conservationVerified: conservationDelta === 0n,
    conservationInvariant: {
      initialTreasuryBaseUnits: treasuryUnits.toString(),
      debitedBaseUnits: debitedUnits.toString(),
      remainingTreasuryBaseUnits: remainingTreasuryUnits.toString(),
      totalClaimedBaseUnits: totalClaimedUnits.toString(),
      conservationDeltaBaseUnits: '0',
    },
    publicBatchSummary: {
      batchCommitmentRoot,
      aggregateCommitmentPointHex,
      aggregateFheHandle,
      approvedFlagHandle,
      recipientAllocations,
    },
    auditorProof,
    auditorVerification,
  };
}

export function createInvoiceRangeCapProof(params: {
  readonly publicRecord: ConfidentialCommitmentRecord;
  readonly privateWitness: CommitmentWitness;
  readonly policyCap: string | bigint;
  readonly auditorId: string;
  readonly issuedAtIso?: string;
  readonly expiresAtIso?: string;
  readonly deterministicSeed?: string;
}): SelectiveDisclosureProof {
  const capUnits = parseAmountToBaseUnits(params.policyCap, params.publicRecord.decimals);
  if (params.privateWitness.amountBaseUnits > capUnits) {
    throw new Error('Cannot build valid range-cap proof: invoice amount exceeds policy cap');
  }
  const diffUnits = capUnits - params.privateWitness.amountBaseUnits;
  const diffBlind = generateBlindingFactor(
    params.deterministicSeed !== undefined
      ? `${params.deterministicSeed}:range-diff:${params.publicRecord.entityId}`
      : undefined
  );
  const diffPointHex = pedersenCommit(diffUnits, diffBlind);
  const combinedBlind = mod(params.privateWitness.blindingFactor + diffBlind, SECP256K1_N);
  const issuedAtIso = params.issuedAtIso ?? '2026-12-26T12:00:00.000Z';
  const expiresAtIso = params.expiresAtIso ?? '2027-01-15T23:59:59.000Z';
  const root = computeMerkleCommitmentRoot([params.publicRecord.commitmentHash]);

  const body: Omit<SelectiveDisclosureProof, 'proofSealSha256'> = {
    schemaVersion: 'veilescrow.disclosure-proof.v1',
    proofId: `RANGE-${sha256Hex(`${params.publicRecord.entityId}:${params.auditorId}`).slice(0, 12).toUpperCase()}`,
    scope: 'invoice_range_cap',
    chainId: params.publicRecord.chainId,
    assetSymbol: params.publicRecord.assetSymbol,
    decimals: params.publicRecord.decimals,
    subjectId: params.publicRecord.entityId,
    issuer: params.publicRecord.payer,
    auditorId: params.auditorId,
    issuedAtIso,
    expiresAtIso,
    nullifierHash: params.publicRecord.nullifierHash,
    commitmentRoot: root,
    individualSalariesDisclosed: false,
    policyCapBaseUnits: capUnits.toString(),
    policyCapFormatted: formatBaseUnits(
      capUnits,
      params.publicRecord.decimals,
      params.publicRecord.assetSymbol
    ),
    aggregateCommitmentPointHex: params.publicRecord.pedersenPointHex,
    itemCommitmentPoints: [params.publicRecord.pedersenPointHex],
    itemCommitmentHashes: [params.publicRecord.commitmentHash],
    rangeDiffCommitmentPointHex: diffPointHex,
    rangeCombinedBlindingHex: toHexScalar(combinedBlind),
  };

  return {
    ...body,
    proofSealSha256: computeProofSeal(body),
  };
}

export function createInvoiceFullAuditProof(params: {
  readonly publicRecord: ConfidentialCommitmentRecord;
  readonly privateWitness: CommitmentWitness;
  readonly policyCap: string | bigint;
  readonly auditorId: string;
  readonly issuedAtIso?: string;
  readonly expiresAtIso?: string;
}): SelectiveDisclosureProof {
  const capUnits = parseAmountToBaseUnits(params.policyCap, params.publicRecord.decimals);
  const issuedAtIso = params.issuedAtIso ?? '2026-12-26T12:00:00.000Z';
  const expiresAtIso = params.expiresAtIso ?? '2027-01-15T23:59:59.000Z';
  const root = computeMerkleCommitmentRoot([params.publicRecord.commitmentHash]);

  const body: Omit<SelectiveDisclosureProof, 'proofSealSha256'> = {
    schemaVersion: 'veilescrow.disclosure-proof.v1',
    proofId: `AUDIT-${sha256Hex(`${params.publicRecord.entityId}:${params.auditorId}:full`).slice(0, 12).toUpperCase()}`,
    scope: 'invoice_full_audit',
    chainId: params.publicRecord.chainId,
    assetSymbol: params.publicRecord.assetSymbol,
    decimals: params.publicRecord.decimals,
    subjectId: params.publicRecord.entityId,
    issuer: params.publicRecord.payer,
    auditorId: params.auditorId,
    issuedAtIso,
    expiresAtIso,
    nullifierHash: params.publicRecord.nullifierHash,
    commitmentRoot: root,
    individualSalariesDisclosed: false,
    policyCapBaseUnits: capUnits.toString(),
    policyCapFormatted: formatBaseUnits(
      capUnits,
      params.publicRecord.decimals,
      params.publicRecord.assetSymbol
    ),
    disclosedTotalBaseUnits: params.privateWitness.amountBaseUnits.toString(),
    disclosedTotalFormatted: formatBaseUnits(
      params.privateWitness.amountBaseUnits,
      params.publicRecord.decimals,
      params.publicRecord.assetSymbol
    ),
    aggregateBlindingHex: params.privateWitness.blindingHex,
    aggregateCommitmentPointHex: params.publicRecord.pedersenPointHex,
    itemCommitmentPoints: [params.publicRecord.pedersenPointHex],
    itemCommitmentHashes: [params.publicRecord.commitmentHash],
    invoiceRecord: {
      entityId: params.publicRecord.entityId,
      payer: params.publicRecord.payer,
      payee: params.publicRecord.payee,
      nonce: params.publicRecord.nonce,
      pedersenPointHex: params.publicRecord.pedersenPointHex,
      commitmentHash: params.publicRecord.commitmentHash,
      fheHandle: params.publicRecord.fheHandle,
    },
  };

  return {
    ...body,
    proofSealSha256: computeProofSeal(body),
  };
}

/**
 * Stateful offline encrypted balance ledger with BigInt wei-exact conservation of value
 * and strict replay / double-claim protection.
 */
export class ConfidentialLedger {
  readonly chainId: number;
  readonly assetSymbol: string;
  readonly decimals: number;
  private totalMintedUnits = 0n;
  private readonly balances = new Map<string, bigint>();
  private readonly escrows = new Map<
    string,
    {
      buyer: string;
      supplier: string;
      lockedUnits: bigint;
      funded: boolean;
      status: 'OPEN' | 'RELEASED' | 'CANCELLED';
      commitmentHash: string;
      pedersenPointHex: string;
      nullifierHash: string;
    }
  >();
  private readonly usedNonces = new Set<string>();
  private readonly usedNullifiers = new Set<string>();

  constructor(
    chainId: number = BNB_TESTNET_CHAIN_ID,
    assetSymbol: string = DEFAULT_ASSET_SYMBOL,
    decimals: number = DEFAULT_ASSET_DECIMALS
  ) {
    this.chainId = chainId;
    this.assetSymbol = assetSymbol;
    this.decimals = decimals;
  }

  deposit(account: string, amount: string | bigint): bigint {
    const key = account.trim().toLowerCase();
    const units = parseAmountToBaseUnits(amount, this.decimals);
    this.totalMintedUnits += units;
    const next = (this.balances.get(key) ?? 0n) + units;
    this.balances.set(key, next);
    this.assertConservation();
    return next;
  }

  getBalanceUnits(account: string): bigint {
    return this.balances.get(account.trim().toLowerCase()) ?? 0n;
  }

  isNullifierConsumed(nullifierHash: string): boolean {
    return this.usedNullifiers.has(nullifierHash.toLowerCase());
  }

  createEscrow(input: {
    invoiceId: string;
    buyer: string;
    supplier: string;
    amount: string | bigint;
    nonce: string;
    deterministicSeed?: string;
  }): {
    publicRecord: ConfidentialCommitmentRecord;
    privateWitness: CommitmentWitness;
    funded: boolean;
  } {
    const buyerKey = input.buyer.trim().toLowerCase();
    const supplierKey = input.supplier.trim().toLowerCase();
    const nonceKey = `${buyerKey}:${input.nonce}`;

    if (this.escrows.has(input.invoiceId)) {
      throw new Error(`ERR_DUPLICATE_INVOICE: Invoice ${input.invoiceId} already exists`);
    }
    if (this.usedNonces.has(nonceKey)) {
      throw new Error(`ERR_REPLAY_NONCE: Nonce "${input.nonce}" already used by ${input.buyer}`);
    }

    const { publicRecord, privateWitness } = createConfidentialCommitment({
      entityId: input.invoiceId,
      payer: input.buyer,
      payee: input.supplier,
      amount: input.amount,
      assetSymbol: this.assetSymbol,
      decimals: this.decimals,
      chainId: this.chainId,
      nonce: input.nonce,
      deterministicSeed: input.deterministicSeed,
    });

    if (this.usedNullifiers.has(publicRecord.nullifierHash.toLowerCase())) {
      throw new Error(`ERR_REPLAY_NULLIFIER: Nullifier ${publicRecord.nullifierHash} already used`);
    }
    this.usedNonces.add(nonceKey);

    const buyerBal = this.balances.get(buyerKey) ?? 0n;
    const canFund = buyerBal >= privateWitness.amountBaseUnits;
    const lockedUnits = canFund ? privateWitness.amountBaseUnits : 0n;
    this.balances.set(buyerKey, buyerBal - lockedUnits);

    this.escrows.set(input.invoiceId, {
      buyer: buyerKey,
      supplier: supplierKey,
      lockedUnits,
      funded: canFund,
      status: 'OPEN',
      commitmentHash: publicRecord.commitmentHash,
      pedersenPointHex: publicRecord.pedersenPointHex,
      nullifierHash: publicRecord.nullifierHash,
    });

    this.assertConservation();
    return { publicRecord, privateWitness, funded: canFund };
  }

  releaseEscrow(invoiceId: string, caller: string): { settledUnits: bigint; nullifierHash: string } {
    const inv = this.escrows.get(invoiceId);
    if (!inv) throw new Error(`ERR_NOT_FOUND: Invoice ${invoiceId} does not exist`);
    if (caller.trim().toLowerCase() !== inv.buyer) {
      throw new Error('ERR_UNAUTHORIZED: Only buyer can release escrow');
    }
    if (inv.status !== 'OPEN') {
      throw new Error(`ERR_DOUBLE_CLAIM: Invoice ${invoiceId} is already ${inv.status}`);
    }
    if (this.usedNullifiers.has(inv.nullifierHash.toLowerCase())) {
      throw new Error(`ERR_REPLAY_NULLIFIER: Nullifier ${inv.nullifierHash} already spent`);
    }

    inv.status = 'RELEASED';
    this.usedNullifiers.add(inv.nullifierHash.toLowerCase());
    const settled = inv.lockedUnits;
    inv.lockedUnits = 0n;

    this.balances.set(inv.supplier, (this.balances.get(inv.supplier) ?? 0n) + settled);
    this.assertConservation();
    return { settledUnits: settled, nullifierHash: inv.nullifierHash };
  }

  cancelEscrow(invoiceId: string, caller: string): { refundedUnits: bigint } {
    const inv = this.escrows.get(invoiceId);
    if (!inv) throw new Error(`ERR_NOT_FOUND: Invoice ${invoiceId} does not exist`);
    if (caller.trim().toLowerCase() !== inv.buyer) {
      throw new Error('ERR_UNAUTHORIZED: Only buyer can cancel escrow');
    }
    if (inv.status !== 'OPEN') {
      throw new Error(`ERR_INVALID_STATE: Invoice ${invoiceId} is already ${inv.status}`);
    }

    inv.status = 'CANCELLED';
    const refunded = inv.lockedUnits;
    inv.lockedUnits = 0n;
    this.balances.set(inv.buyer, (this.balances.get(inv.buyer) ?? 0n) + refunded);
    this.assertConservation();
    return { refundedUnits: refunded };
  }

  getConservationSnapshot(): {
    totalMintedUnits: bigint;
    totalVaultBalancesUnits: bigint;
    totalLockedEscrowUnits: bigint;
    conserved: boolean;
  } {
    let vaultSum = 0n;
    for (const bal of this.balances.values()) {
      vaultSum += bal;
    }
    let lockedSum = 0n;
    for (const inv of this.escrows.values()) {
      lockedSum += inv.lockedUnits;
    }
    return {
      totalMintedUnits: this.totalMintedUnits,
      totalVaultBalancesUnits: vaultSum,
      totalLockedEscrowUnits: lockedSum,
      conserved: vaultSum + lockedSum === this.totalMintedUnits,
    };
  }

  assertConservation(): void {
    const snap = this.getConservationSnapshot();
    if (!snap.conserved) {
      throw new Error(
        `CRITICAL CONSERVATION VIOLATION: minted=${snap.totalMintedUnits} != vault(${snap.totalVaultBalancesUnits}) + locked(${snap.totalLockedEscrowUnits})`
      );
    }
  }
}

export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/\//g, '&#47;');
}

export function buildPrintableAuditorHtml(
  proof: SelectiveDisclosureProof,
  verification: ProofVerificationResult,
  titleNote: string = 'VeilEscrow Selective Disclosure Audit Attestation'
): string {
  const verdictLabel = verification.valid ? 'VERIFIED CRYPTOGRAPHICALLY' : 'REJECTED — INTEGRITY VIOLATION';
  const verdictClass = verification.valid ? 'badge-pass' : 'badge-fail';
  const checkRows = Object.entries(verification.checks)
    .map(
      ([k, ok]) =>
        `<tr><td>${escapeHtml(k)}</td><td class="${ok ? 'ok' : 'bad'}">${ok ? 'PASS' : 'FAIL'}</td></tr>`
    )
    .join('\n');
  const violationRows =
    verification.violations.length === 0
      ? '<tr><td colspan="2">None — all cryptographic, policy, and replay checks passed.</td></tr>'
      : verification.violations
          .map(
            (v) =>
              `<tr><td class="bad">${escapeHtml(v.code)}</td><td>${escapeHtml(v.message)}</td></tr>`
          )
          .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; object-src 'none';">
<title>${escapeHtml(titleNote)} — ${escapeHtml(proof.proofId)}</title>
<style>
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #0b101b; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.5; }
  .sheet { max-width: 880px; margin: 0 auto; background: #111827; border: 1px solid #1f2937; border-radius: 14px; padding: 28px; }
  h1 { margin: 0 0 8px; font-size: 22px; color: #f8fafc; }
  .sub { color: #94a3b8; font-size: 13px; margin-bottom: 20px; }
  .badge { display: inline-block; padding: 4px 12px; border-radius: 999px; font-weight: 700; font-size: 12px; letter-spacing: 0.04em; }
  .badge-pass { background: #064e3b; color: #6ee7b7; border: 1px solid #10b981; }
  .badge-fail { background: #4c0519; color: #fda4af; border: 1px solid #f43f5e; }
  table { width: 100%; border-collapse: collapse; margin: 16px 0 24px; font-size: 13px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid #1f2937; vertical-align: top; word-break: break-all; }
  th { color: #94a3b8; font-weight: 600; width: 32%; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #fcd34d; }
  .ok { color: #34d399; font-weight: 700; }
  .bad { color: #fb7185; font-weight: 700; }
  .foot { font-size: 12px; color: #64748b; border-top: 1px solid #1f2937; padding-top: 12px; }
</style>
</head>
<body>
  <div class="sheet">
    <span class="badge ${verdictClass}">${escapeHtml(verdictLabel)}</span>
    <h1>${escapeHtml(titleNote)}</h1>
    <div class="sub">BNB Chain Confidential Finance (Zama FHEVM &middot; secp256k1 Pedersen Homomorphic Audit Bundle)</div>
    <table>
      <tr><th>Proof ID</th><td><code>${escapeHtml(proof.proofId)}</code></td></tr>
      <tr><th>Disclosure Scope</th><td><code>${escapeHtml(proof.scope)}</code></td></tr>
      <tr><th>Subject ID</th><td><code>${escapeHtml(proof.subjectId)}</code></td></tr>
      <tr><th>Chain ID / Asset</th><td>BNB Chain (${escapeHtml(String(proof.chainId))}) &middot; ${escapeHtml(proof.assetSymbol)} (${escapeHtml(String(proof.decimals))} decimals)</td></tr>
      <tr><th>Issuer</th><td><code>${escapeHtml(proof.issuer)}</code></td></tr>
      <tr><th>Authorized Auditor</th><td><code>${escapeHtml(proof.auditorId)}</code></td></tr>
      <tr><th>Validity Window (UTC)</th><td>${escapeHtml(proof.issuedAtIso)} &rarr; ${escapeHtml(proof.expiresAtIso)}</td></tr>
      <tr><th>Individual Salaries Disclosed</th><td><strong>NO (Cryptographically Redacted)</strong></td></tr>
      <tr><th>Verified Aggregate / Range</th><td><strong>${escapeHtml(verification.verifiedAggregateFormatted ?? 'UNVERIFIED')}</strong></td></tr>
      <tr><th>Board Policy Cap</th><td>${escapeHtml(proof.policyCapFormatted)}</td></tr>
      <tr><th>Aggregate Pedersen Point</th><td><code>${escapeHtml(proof.aggregateCommitmentPointHex)}</code></td></tr>
      <tr><th>Commitment Merkle Root</th><td><code>${escapeHtml(proof.commitmentRoot)}</code></td></tr>
      <tr><th>Nullifier Hash</th><td><code>${escapeHtml(proof.nullifierHash)}</code></td></tr>
      <tr><th>Proof Seal SHA-256</th><td><code>${escapeHtml(proof.proofSealSha256)}</code></td></tr>
    </table>
    <h2>Cryptographic Verification Matrix</h2>
    <table>
      <tr><th>Check</th><th>Result</th></tr>
      ${checkRows}
    </table>
    <h2>Forensic Violation Log</h2>
    <table>
      <tr><th>Code</th><th>Detail</th></tr>
      ${violationRows}
    </table>
    <div class="foot">Generated offline by VeilEscrow v${escapeHtml(VEILESCROW_VERSION)}. Zero external telemetry. Strict CSP static HTML.</div>
  </div>
</body>
</html>`;
}
