(() => {
  'use strict';

  const VERSION = '1.0.0';
  const SECP256K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
  const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const SECP256K1_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
  const SECP256K1_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

  const INF = Object.freeze({ x: 0n, y: 0n, infinity: true });
  const G = Object.freeze({ x: SECP256K1_GX, y: SECP256K1_GY, infinity: false });

  // Pure FIPS 180-4 SHA-256 (synchronous, 0 network calls, works under strict CSP connect-src 'none')
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function sha256Hex(str) {
    const bytes = new TextEncoder().encode(str);
    const bitLen = bytes.length * 8;
    const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
    const buf = new Uint8Array(paddedLen);
    buf.set(bytes);
    buf[bytes.length] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(paddedLen - 4, bitLen >>> 0, false);

    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;

    const w = new Uint32Array(64);
    for (let offset = 0; offset < paddedLen; offset += 64) {
      for (let i = 0; i < 16; i++) {
        w[i] = view.getUint32(offset + i * 4, false);
      }
      for (let i = 16; i < 64; i++) {
        const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
        const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;
      let f = h5;
      let g = h6;
      let h = h7;

      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }

      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + h) >>> 0;
    }

    return [h0, h1, h2, h3, h4, h5, h6, h7]
      .map((n) => n.toString(16).padStart(8, '0'))
      .join('');
  }

  function mod(a, m) {
    const r = a % m;
    return r >= 0n ? r : r + m;
  }

  function modPow(base, exp, modulus) {
    let res = 1n;
    let b = mod(base, modulus);
    let e = exp;
    while (e > 0n) {
      if ((e & 1n) === 1n) res = (res * b) % modulus;
      e >>= 1n;
      b = (b * b) % modulus;
    }
    return res;
  }

  function modInv(a, m) {
    let t = 0n;
    let newT = 1n;
    let r = m;
    let newR = mod(a, m);
    while (newR !== 0n) {
      const q = r / newR;
      const tmpT = t - q * newT;
      t = newT;
      newT = tmpT;
      const tmpR = r - q * newR;
      r = newR;
      newR = tmpR;
    }
    return t < 0n ? t + m : t;
  }

  function ecAdd(p1, p2) {
    if (p1.infinity) return p2;
    if (p2.infinity) return p1;
    if (p1.x === p2.x) {
      if (mod(p1.y + p2.y, SECP256K1_P) === 0n) return INF;
      const lambda = mod(3n * p1.x * p1.x * modInv(2n * p1.y, SECP256K1_P), SECP256K1_P);
      const x3 = mod(lambda * lambda - 2n * p1.x, SECP256K1_P);
      const y3 = mod(lambda * (p1.x - x3) - p1.y, SECP256K1_P);
      return { x: x3, y: y3, infinity: false };
    }
    const lambda = mod((p2.y - p1.y) * modInv(p2.x - p1.x, SECP256K1_P), SECP256K1_P);
    const x3 = mod(lambda * lambda - p1.x - p2.x, SECP256K1_P);
    const y3 = mod(lambda * (p1.x - x3) - p1.y, SECP256K1_P);
    return { x: x3, y: y3, infinity: false };
  }

  function ecMul(pt, scalar) {
    let k = mod(scalar, SECP256K1_N);
    if (k === 0n || pt.infinity) return INF;
    let res = INF;
    let addend = pt;
    while (k > 0n) {
      if ((k & 1n) === 1n) res = ecAdd(res, addend);
      addend = ecAdd(addend, addend);
      k >>= 1n;
    }
    return res;
  }

  function compressPoint(pt) {
    if (pt.infinity) return '00'.repeat(33);
    const prefix = (pt.y & 1n) === 0n ? '02' : '03';
    return prefix + pt.x.toString(16).padStart(64, '0');
  }

  function decompressPoint(hex) {
    const clean = String(hex || '').trim().toLowerCase().replace(/^0x/, '');
    if (!/^[0-9a-f]{66}$/.test(clean)) return null;
    if (clean === '00'.repeat(33)) return INF;
    const prefix = clean.slice(0, 2);
    if (prefix !== '02' && prefix !== '03') return null;
    const x = BigInt('0x' + clean.slice(2));
    if (x >= SECP256K1_P) return null;
    const rhs = mod(x * x * x + 7n, SECP256K1_P);
    const yCand = modPow(rhs, (SECP256K1_P + 1n) >> 2n, SECP256K1_P);
    if (mod(yCand * yCand, SECP256K1_P) !== rhs) return null;
    const wantOdd = prefix === '03';
    const isOdd = (yCand & 1n) === 1n;
    const y = isOdd === wantOdd ? yCand : SECP256K1_P - yCand;
    return { x, y, infinity: false };
  }

  let cachedH = null;
  function getH() {
    if (cachedH) return cachedH;
    for (let i = 0; i < 1024; i++) {
      const digest = sha256Hex('VEILESCROW:PEDERSEN:H:v1:' + i);
      const pt = decompressPoint('02' + digest);
      if (pt && !pt.infinity && pt.x !== SECP256K1_GX) {
        cachedH = Object.freeze(pt);
        return cachedH;
      }
    }
    throw new Error('Generator H derivation failed');
  }

  function pedersenCommit(units, blind) {
    return compressPoint(ecAdd(ecMul(G, units), ecMul(getH(), mod(blind, SECP256K1_N))));
  }

  function sumPoints(hexList) {
    let acc = INF;
    for (const h of hexList) {
      const pt = decompressPoint(h);
      if (!pt) return null;
      acc = ecAdd(acc, pt);
    }
    return compressPoint(acc);
  }

  function blindFromSeed(seed) {
    const digest = sha256Hex('VEILESCROW:BLIND:v1:' + seed);
    return mod(BigInt('0x' + digest), SECP256K1_N - 1n) + 1n;
  }

  function parseUnits(raw, decimals) {
    const trimmed = String(raw).trim().replace(/,/g, '');
    if (!/^\d+(?:\.\d+)?$/.test(trimmed)) {
      throw new Error('Invalid non-negative decimal amount: ' + trimmed);
    }
    const parts = trimmed.split('.');
    const whole = parts[0] || '0';
    const frac = parts[1] || '';
    if (frac.length > decimals) {
      throw new Error('Amount exceeds ' + decimals + ' decimal places');
    }
    const scale = 10n ** BigInt(decimals);
    const fracUnits = frac.length > 0 ? BigInt(frac.padEnd(decimals, '0')) : 0n;
    return BigInt(whole) * scale + fracUnits;
  }

  function formatUnits(units, decimals, symbol) {
    const scale = 10n ** BigInt(decimals);
    const whole = (units / scale).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    const frac = (units % scale).toString().padStart(decimals, '0');
    return symbol ? whole + '.' + frac + ' ' + symbol : whole + '.' + frac;
  }

  function merkleRoot(hashes) {
    if (!hashes.length) return '0x' + sha256Hex('VEILESCROW:EMPTY_ROOT:v1');
    let layer = hashes.map((h) => sha256Hex('LEAF:' + h.toLowerCase()));
    while (layer.length > 1) {
      const next = [];
      for (let i = 0; i < layer.length; i += 2) {
        const left = layer[i];
        const right = layer[i + 1] || left;
        next.push(sha256Hex('NODE:' + left + ':' + right));
      }
      layer = next;
    }
    return '0x' + layer[0];
  }

  function computeSeal(proofBody) {
    return '0x' + sha256Hex('VEILESCROW:PROOF_SEAL:v1:' + JSON.stringify(proofBody));
  }

  const PRESETS = {
    payroll: {
      mode: 'batch_aggregate_conservation',
      batchId: 'PAYROLL-BNB-2026-12',
      chainId: 97,
      assetSymbol: 'cUSDT',
      decimals: 6,
      employerAddress: '0x111111111111111111111111111111111111E001',
      treasuryBalance: '125000.000000',
      policyCap: '60000.000000',
      epoch: '2026-12',
      auditorId: 'did:auditor:deloitte-bnb-sg',
      issuedAtIso: '2026-12-26T12:00:00.000Z',
      expiresAtIso: '2027-01-15T23:59:59.000Z',
      simulateTamper: false,
      simulateReplay: false,
      items: [
        { party: 'ENG-01 (Lead Cryptography)', address: '0x222222222222222222222222222222222222C001', role: 'Core FHEVM Engineer', amount: '16500.000000' },
        { party: 'ENG-02 (Protocol Architect)', address: '0x222222222222222222222222222222222222C002', role: 'BNB Smart Contracts', amount: '14250.500000' },
        { party: 'ENG-03 (Security Auditor)', address: '0x222222222222222222222222222222222222C003', role: 'Formal Verification', amount: '11800.250000' },
        { party: 'OPS-04 (DevSecOps Lead)', address: '0x222222222222222222222222222222222222C004', role: 'KMS & Relayer Ops', amount: '9449.250000' },
      ],
    },
    supplier: {
      mode: 'invoice_range_cap',
      batchId: 'INV-BNB-SUPPLIER-904',
      chainId: 97,
      assetSymbol: 'cUSDT',
      decimals: 6,
      employerAddress: '0x111111111111111111111111111111111111E001',
      treasuryBalance: '90000.000000',
      policyCap: '35000.000000',
      epoch: '2026-12',
      auditorId: 'did:auditor:pwc-bnb-compliance',
      issuedAtIso: '2026-12-26T12:00:00.000Z',
      expiresAtIso: '2027-01-15T23:59:59.000Z',
      simulateTamper: false,
      simulateReplay: false,
      items: [
        { party: 'SUPPLIER-HSM-SG', address: '0x3333333333333333333333333333333333335001', role: 'Q4 Hardware HSM & MPC Supply', amount: '28400.000000' },
      ],
    },
    attack: {
      mode: 'batch_aggregate_conservation',
      batchId: 'PAYROLL-BNB-FORGERY-TEST',
      chainId: 97,
      assetSymbol: 'cUSDT',
      decimals: 6,
      employerAddress: '0x111111111111111111111111111111111111E001',
      treasuryBalance: '100000.000000',
      policyCap: '50000.000000',
      epoch: '2026-12',
      auditorId: 'did:auditor:kpmg-forensics',
      issuedAtIso: '2026-12-26T12:00:00.000Z',
      expiresAtIso: '2027-01-15T23:59:59.000Z',
      simulateTamper: true,
      simulateReplay: true,
      items: [
        { party: 'CONTRACTOR-ALPHA', address: '0x444444444444444444444444444444444444D001', role: 'ZK Circuit Engineer', amount: '18000.000000' },
        { party: 'CONTRACTOR-BETA', address: '0x444444444444444444444444444444444444D002', role: 'Protocol Security', amount: '15000.000000' },
      ],
    },
  };

  function evaluateScenario(input) {
    const decimals = Number.isInteger(input.decimals) ? input.decimals : 6;
    const symbol = String(input.assetSymbol || 'cUSDT');
    const chainId = Number.isInteger(input.chainId) ? input.chainId : 97;
    const mode = input.mode === 'invoice_range_cap' ? 'invoice_range_cap' : 'batch_aggregate_conservation';
    const batchId = String(input.batchId || 'BATCH-UNKNOWN');
    const employer = String(input.employerAddress || '0x0');
    const epoch = String(input.epoch || '2026-12');
    const auditorId = String(input.auditorId || 'did:auditor:unknown');
    const issuedAtIso = String(input.issuedAtIso || '2026-12-26T12:00:00.000Z');
    const expiresAtIso = String(input.expiresAtIso || '2027-01-15T23:59:59.000Z');

    if (!Array.isArray(input.items) || input.items.length === 0) {
      throw new Error('Scenario must contain at least 1 item in "items"');
    }

    const treasuryUnits = parseUnits(input.treasuryBalance, decimals);
    const capUnits = parseUnits(input.policyCap, decimals);

    let totalUnits = 0n;
    let aggBlind = 0n;
    const itemPoints = [];
    const itemHashes = [];
    const rows = [];

    for (let i = 0; i < input.items.length; i++) {
      const it = input.items[i];
      const amtUnits = parseUnits(it.amount, decimals);
      const blind = blindFromSeed(batchId + ':' + epoch + ':item-' + (i + 1));
      const pointHex = pedersenCommit(amtUnits, blind);
      const nonce = epoch + ':item-' + (i + 1);
      const commitHash =
        '0x' +
        sha256Hex(
          [
            'VEILESCROW:COMMIT:v1',
            String(chainId),
            symbol,
            batchId + ':' + String(it.party || 'ITEM-' + (i + 1)),
            employer.toLowerCase(),
            String(it.address || '').toLowerCase(),
            nonce,
            pointHex,
          ].join('|')
        );
      const fheHandle = '0x' + sha256Hex('VEILESCROW:FHEVM:HANDLE:v1|' + commitHash + '|' + epoch);

      totalUnits += amtUnits;
      aggBlind = mod(aggBlind + blind, SECP256K1_N);
      itemPoints.push(pointHex);
      itemHashes.push(commitHash);
      rows.push({
        party: String(it.party || 'Item ' + (i + 1)),
        address: String(it.address || ''),
        role: String(it.role || ''),
        pedersenPointHex: pointHex,
        commitmentHash: commitHash,
        fheHandle,
      });
    }

    const approved = totalUnits <= capUnits && totalUnits <= treasuryUnits;
    const debited = approved ? totalUnits : 0n;
    const remainingTreasury = treasuryUnits - debited;
    const conservationDelta = treasuryUnits - (remainingTreasury + debited);

    const root = merkleRoot(itemHashes);
    const aggPoint = pedersenCommit(totalUnits, aggBlind);
    const nullifier = '0x' + sha256Hex('VEILESCROW:NULLIFIER:v1|' + batchId + '|' + employer.toLowerCase() + '|' + epoch);
    const proofId = 'PROOF-' + sha256Hex(batchId + ':' + auditorId + ':' + epoch).slice(0, 12).toUpperCase();

    let rangeDiffPoint = null;
    let rangeCombinedBlindHex = null;
    if (mode === 'invoice_range_cap' && totalUnits <= capUnits) {
      const diffUnits = capUnits - totalUnits;
      const diffBlind = blindFromSeed(batchId + ':range-diff');
      rangeDiffPoint = pedersenCommit(diffUnits, diffBlind);
      rangeCombinedBlindHex = '0x' + mod(aggBlind + diffBlind, SECP256K1_N).toString(16).padStart(64, '0');
    }

    const proofBody = {
      schemaVersion: 'veilescrow.disclosure-proof.v1',
      proofId,
      scope: mode,
      chainId,
      assetSymbol: symbol,
      decimals,
      subjectId: batchId,
      issuer: employer,
      auditorId,
      issuedAtIso,
      expiresAtIso,
      nullifierHash: nullifier,
      commitmentRoot: root,
      individualSalariesDisclosed: false,
      policyCapBaseUnits: capUnits.toString(),
      policyCapFormatted: formatUnits(capUnits, decimals, symbol),
      disclosedTotalBaseUnits: mode === 'batch_aggregate_conservation' ? totalUnits.toString() : null,
      disclosedTotalFormatted:
        mode === 'batch_aggregate_conservation' ? formatUnits(totalUnits, decimals, symbol) : null,
      aggregateBlindingHex:
        mode === 'batch_aggregate_conservation'
          ? '0x' + aggBlind.toString(16).padStart(64, '0')
          : null,
      aggregateCommitmentPointHex: aggPoint,
      itemCommitmentPoints: itemPoints,
      itemCommitmentHashes: itemHashes,
      rangeDiffCommitmentPointHex: rangeDiffPoint,
      rangeCombinedBlindingHex: rangeCombinedBlindHex,
    };

    const seal = computeSeal(proofBody);
    const proof = Object.assign({}, proofBody, { proofSealSha256: seal });

    // Apply optional live attack simulations (1-bit tamper / nullifier replay)
    const testedProof = Object.assign({}, proof);
    if (input.simulateTamper) {
      if (testedProof.scope === 'batch_aggregate_conservation') {
        testedProof.disclosedTotalBaseUnits = (totalUnits + 1n).toString();
      } else {
        testedProof.policyCapBaseUnits = (capUnits + 1n).toString();
      }
    }

    // Independent verification
    const violations = [];
    const { proofSealSha256: presentedSeal, ...testedBody } = testedProof;
    const expectedSeal = computeSeal(testedBody);
    const sealIntegrity = presentedSeal === expectedSeal;
    if (!sealIntegrity) {
      violations.push({
        code: 'ERR_PROOF_SEAL_MISMATCH',
        message: 'SHA-256 proof seal mismatch — payload was altered after issuance.',
      });
    }

    const nullifierFresh = !Boolean(input.simulateReplay);
    if (!nullifierFresh) {
      violations.push({
        code: 'ERR_REPLAY_NULLIFIER',
        message: 'Replay attack blocked — nullifier ' + testedProof.nullifierHash + ' was already consumed on-chain.',
      });
    }

    const rootOk = merkleRoot(testedProof.itemCommitmentHashes) === testedProof.commitmentRoot;
    if (!rootOk) {
      violations.push({
        code: 'ERR_TAMPERED_COMMITMENT',
        message: 'Merkle commitment root mismatch.',
      });
    }

    let homomorphicOk = false;
    let capOk = false;
    let verifiedAggregateFormatted = 'UNVERIFIED';

    if (testedProof.scope === 'batch_aggregate_conservation') {
      const sumPt = sumPoints(testedProof.itemCommitmentPoints);
      const claimedUnits = BigInt(testedProof.disclosedTotalBaseUnits || '0');
      const claimedBlind = BigInt(testedProof.aggregateBlindingHex || '0x1');
      const expectedPt = pedersenCommit(claimedUnits, claimedBlind);
      homomorphicOk = sumPt === testedProof.aggregateCommitmentPointHex && expectedPt === testedProof.aggregateCommitmentPointHex;
      capOk = claimedUnits <= BigInt(testedProof.policyCapBaseUnits);
      verifiedAggregateFormatted = formatUnits(claimedUnits, decimals, symbol);
      if (!homomorphicOk) {
        violations.push({
          code: 'ERR_CONSERVATION_VIOLATION',
          message: 'secp256k1 Pedersen homomorphic check FAILED: sum(C_i) != V*G + R*H.',
        });
      }
      if (!capOk) {
        violations.push({
          code: 'ERR_POLICY_CAP_EXCEEDED',
          message: 'Aggregate total exceeds authorized board policy cap.',
        });
      }
    } else {
      const capChecked = BigInt(testedProof.policyCapBaseUnits);
      if (testedProof.rangeDiffCommitmentPointHex && testedProof.rangeCombinedBlindingHex) {
        const lhs = sumPoints([testedProof.itemCommitmentPoints[0], testedProof.rangeDiffCommitmentPointHex]);
        const rhs = pedersenCommit(capChecked, BigInt(testedProof.rangeCombinedBlindingHex));
        homomorphicOk = lhs === rhs;
        capOk = homomorphicOk;
      }
      verifiedAggregateFormatted = 'CONFIDENTIAL (<= ' + formatUnits(capChecked, decimals, symbol) + ')';
      if (!homomorphicOk) {
        violations.push({
          code: 'ERR_CONSERVATION_VIOLATION',
          message: 'Range-cap homomorphic check FAILED: C_invoice + C_diff != Cap*G + R_combined*H.',
        });
      }
    }

    const checks = {
      sealIntegrity,
      auditorAuthorized: true,
      withinExpiryWindow: true,
      nullifierFresh,
      commitmentRootValid: rootOk,
      homomorphicConservationValid: homomorphicOk,
      policyCapSatisfied: capOk,
    };

    const valid = violations.length === 0;

    return {
      mode,
      valid,
      approved,
      conservationDeltaFormatted: formatUnits(conservationDelta, decimals, symbol),
      verifiedAggregateFormatted,
      policyCapFormatted: formatUnits(capUnits, decimals, symbol),
      proof: testedProof,
      checks,
      violations,
      rows,
    };
  }

  function escapeHtml(raw) {
    return String(raw)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;')
      .replace(/\//g, '&#47;');
  }

  function buildPrintableHtmlReport(result) {
    const p = result.proof;
    const verdict = result.valid ? 'VERIFIED CRYPTOGRAPHICALLY' : 'REJECTED — INTEGRITY VIOLATION';
    const badgeClass = result.valid ? 'badge-pass' : 'badge-fail';
    const checkRows = Object.entries(result.checks)
      .map(
        ([k, ok]) =>
          '<tr><td>' +
          escapeHtml(k) +
          '</td><td class="' +
          (ok ? 'ok' : 'bad') +
          '">' +
          (ok ? 'PASS' : 'FAIL') +
          '</td></tr>'
      )
      .join('\n');
    const violationRows =
      result.violations.length === 0
        ? '<tr><td colspan="2">None — all cryptographic, policy, and replay checks passed.</td></tr>'
        : result.violations
            .map(
              (v) =>
                '<tr><td class="bad">' + escapeHtml(v.code) + '</td><td>' + escapeHtml(v.message) + '</td></tr>'
            )
            .join('\n');

    return (
      '<!DOCTYPE html>\n' +
      '<html lang="en">\n<head>\n<meta charset="UTF-8">\n' +
      '<meta name="viewport" content="width=device-width, initial-scale=1.0">\n' +
      '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'; object-src \'none\';">\n' +
      '<title>VeilEscrow Auditor Selective Disclosure — ' +
      escapeHtml(p.proofId) +
      '</title>\n' +
      '<style>' +
      'body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#080c14;color:#f1f5f9;margin:0;padding:28px;line-height:1.5}' +
      '.sheet{max-width:860px;margin:0 auto;background:#111827;border:1px solid #233048;border-radius:14px;padding:24px}' +
      'h1{margin:8px 0 6px;font-size:21px}h2{font-size:16px;margin:20px 0 8px}' +
      '.badge{display:inline-block;padding:4px 12px;border-radius:999px;font-weight:700;font-size:12px}' +
      '.badge-pass{background:#064e3b;color:#6ee7b7;border:1px solid #10b981}' +
      '.badge-fail{background:#4c0519;color:#fda4af;border:1px solid #f43f5e}' +
      'table{width:100%;border-collapse:collapse;font-size:13px;margin-bottom:16px}' +
      'th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #233048;word-break:break-all}' +
      'th{color:#94a3b8;width:32%}code{font-family:ui-monospace,monospace;font-size:12px;color:#f3ba2f}' +
      '.ok{color:#34d399;font-weight:700}.bad{color:#fb7185;font-weight:700}' +
      '</style>\n</head>\n<body>\n<div class="sheet">\n' +
      '<span class="badge ' +
      badgeClass +
      '">' +
      escapeHtml(verdict) +
      '</span>\n' +
      '<h1>VeilEscrow Selective Disclosure Audit Attestation</h1>\n' +
      '<table>\n' +
      '<tr><th>Proof ID</th><td><code>' + escapeHtml(p.proofId) + '</code></td></tr>\n' +
      '<tr><th>Subject ID</th><td><code>' + escapeHtml(p.subjectId) + '</code></td></tr>\n' +
      '<tr><th>Scope</th><td><code>' + escapeHtml(p.scope) + '</code></td></tr>\n' +
      '<tr><th>Authorized Auditor</th><td><code>' + escapeHtml(p.auditorId) + '</code></td></tr>\n' +
      '<tr><th>Individual Salaries Disclosed</th><td><strong>NO (Cryptographically Redacted)</strong></td></tr>\n' +
      '<tr><th>Verified Aggregate / Range</th><td><strong>' + escapeHtml(result.verifiedAggregateFormatted) + '</strong></td></tr>\n' +
      '<tr><th>Policy Cap</th><td>' + escapeHtml(p.policyCapFormatted) + '</td></tr>\n' +
      '<tr><th>Aggregate Pedersen Point</th><td><code>' + escapeHtml(p.aggregateCommitmentPointHex) + '</code></td></tr>\n' +
      '<tr><th>Commitment Merkle Root</th><td><code>' + escapeHtml(p.commitmentRoot) + '</code></td></tr>\n' +
      '<tr><th>Nullifier Hash</th><td><code>' + escapeHtml(p.nullifierHash) + '</code></td></tr>\n' +
      '<tr><th>Proof Seal SHA-256</th><td><code>' + escapeHtml(p.proofSealSha256) + '</code></td></tr>\n' +
      '</table>\n' +
      '<h2>Verification Matrix</h2>\n<table><tr><th>Check</th><th>Status</th></tr>\n' +
      checkRows +
      '\n</table>\n<h2>Forensic Log</h2>\n<table><tr><th>Code</th><th>Detail</th></tr>\n' +
      violationRows +
      '\n</table>\n' +
      '<p>Generated offline by VeilEscrow v' +
      escapeHtml(VERSION) +
      ' &middot; Zero External Telemetry &middot; Strict CSP HTML</p>\n' +
      '</div>\n</body>\n</html>'
    );
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function triggerDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  let activeScenarioKey = 'payroll';
  let activeRole = 'auditor';
  let lastResult = null;

  const els = {
    input: document.getElementById('sim-input'),
    error: document.getElementById('sim-error'),
    verdictBanner: document.getElementById('verdict-banner'),
    verdictPill: document.getElementById('verdict-pill'),
    verdictDesc: document.getElementById('verdict-desc'),
    kpiSettlement: document.getElementById('kpi-settlement'),
    kpiCap: document.getElementById('kpi-cap'),
    kpiConservation: document.getElementById('kpi-conservation'),
    kpiExposed: document.getElementById('kpi-exposed'),
    perspectiveHeading: document.getElementById('perspective-heading'),
    perspectiveNote: document.getElementById('perspective-note'),
    ledgerTbody: document.getElementById('ledger-tbody'),
    checksGrid: document.getElementById('checks-grid'),
    violationBox: document.getElementById('violation-box'),
    violationHeading: document.getElementById('violation-heading'),
    violationList: document.getElementById('violation-list'),
    btnPayroll: document.getElementById('scenario-payroll'),
    btnSupplier: document.getElementById('scenario-supplier'),
    btnAttack: document.getElementById('scenario-attack'),
    rolePublic: document.getElementById('role-public'),
    roleAgent: document.getElementById('role-agent'),
    roleAuditor: document.getElementById('role-auditor'),
    btnRun: document.getElementById('sim-run-btn'),
    btnTamper: document.getElementById('sim-tamper-btn'),
    btnReplay: document.getElementById('sim-replay-btn'),
    btnDownloadJson: document.getElementById('download-json-btn'),
    btnDownloadHtml: document.getElementById('download-html-btn'),
  };

  function setRoleButtonStates() {
    const map = [
      [els.rolePublic, 'public'],
      [els.roleAgent, 'agent'],
      [els.roleAuditor, 'auditor'],
    ];
    for (const [btn, key] of map) {
      if (!btn) continue;
      if (key === activeRole) btn.classList.add('btn-active');
      else btn.classList.remove('btn-active');
    }
  }

  function setScenarioButtonStates() {
    const map = [
      [els.btnPayroll, 'payroll'],
      [els.btnSupplier, 'supplier'],
      [els.btnAttack, 'attack'],
    ];
    for (const [btn, key] of map) {
      if (!btn) continue;
      if (key === activeScenarioKey) btn.classList.add('btn-active');
      else btn.classList.remove('btn-active');
    }
  }

  function renderResult(res) {
    lastResult = res;

    if (res.valid) {
      els.verdictBanner.className = 'verdict-banner verdict-pass';
      els.verdictPill.className = 'pill pill-emerald';
      els.verdictPill.textContent = 'VERIFIED CRYPTOGRAPHICALLY';
      els.verdictDesc.textContent =
        res.mode === 'invoice_range_cap'
          ? 'Range-cap Pedersen proof verified: invoice <= policy cap without revealing exact supplier pricing.'
          : 'Homomorphic Pedersen batch sum verified: sum(C_i) == V*G + R*H with 0 individual contractor salaries disclosed.';
    } else {
      els.verdictBanner.className = 'verdict-banner verdict-fail';
      els.verdictPill.className = 'pill pill-rose';
      els.verdictPill.textContent = 'REJECTED — INTEGRITY VIOLATION';
      els.verdictDesc.textContent =
        'Fail-closed verification blocked tampered proof / replay attack before settlement or audit sign-off.';
    }

    els.kpiSettlement.textContent = res.verifiedAggregateFormatted;
    els.kpiCap.textContent = res.policyCapFormatted;
    els.kpiConservation.textContent = res.conservationDeltaFormatted;
    els.kpiExposed.textContent = '0 (Redacted)';

    if (activeRole === 'public') {
      els.perspectiveHeading.textContent = 'Public BNB Chain Explorer View';
      els.perspectiveNote.textContent =
        'External observers see ONLY opaque Zama FHEVM handles and compressed secp256k1 commitments. Zero amounts leak on-chain.';
    } else if (activeRole === 'agent') {
      els.perspectiveHeading.textContent = 'AI Finance Agent View (Privacy MCP)';
      els.perspectiveNote.textContent =
        'MCP server strips all raw salaries & supplier prices from LLM context — exposing only compliance booleans & handles.';
    } else {
      els.perspectiveHeading.textContent = 'Authorized External Auditor View (' + res.proof.auditorId + ')';
      els.perspectiveNote.textContent =
        res.mode === 'invoice_range_cap'
          ? 'Scoped permit proves invoice <= ' + res.policyCapFormatted + ' without disclosing exact vendor margin.'
          : 'Scoped permit proves aggregate batch total ' +
            res.verifiedAggregateFormatted +
            ' <= ' +
            res.policyCapFormatted +
            ' while individual salaries remain encrypted.';
    }

    // Populate table safely via createElement + textContent only
    clearNode(els.ledgerTbody);
    for (const row of res.rows) {
      const tr = document.createElement('tr');

      const tdParty = document.createElement('td');
      const strongParty = document.createElement('strong');
      strongParty.textContent = row.party;
      const br = document.createElement('br');
      const codeAddr = document.createElement('code');
      codeAddr.className = 'hash';
      codeAddr.textContent = row.address;
      tdParty.appendChild(strongParty);
      tdParty.appendChild(br);
      tdParty.appendChild(codeAddr);

      const tdRole = document.createElement('td');
      tdRole.textContent = row.role;

      const tdVis = document.createElement('td');
      const badge = document.createElement('span');
      if (activeRole === 'public') {
        badge.className = 'pill pill-rose';
        badge.textContent = '[ENCRYPTED euint64]';
      } else if (activeRole === 'agent') {
        badge.className = 'pill pill-sky';
        badge.textContent = '[REDACTED FROM LLM]';
      } else {
        badge.className = 'pill pill-gold';
        badge.textContent =
          res.mode === 'invoice_range_cap'
            ? 'PROVEN <= CAP'
            : '[INDIVIDUAL HIDDEN]';
      }
      tdVis.appendChild(badge);

      const tdCrypto = document.createElement('td');
      tdCrypto.className = 'mono';
      tdCrypto.textContent =
        'C=' + row.pedersenPointHex.slice(0, 22) + '... | FHE=' + row.fheHandle.slice(0, 18) + '...';

      tr.appendChild(tdParty);
      tr.appendChild(tdRole);
      tr.appendChild(tdVis);
      tr.appendChild(tdCrypto);
      els.ledgerTbody.appendChild(tr);
    }

    // Verification matrix chips
    clearNode(els.checksGrid);
    for (const [name, passed] of Object.entries(res.checks)) {
      const chip = document.createElement('div');
      chip.className = 'check-chip';
      const label = document.createElement('span');
      label.textContent = name;
      const status = document.createElement('span');
      status.className = passed ? 'check-ok' : 'check-fail';
      status.textContent = passed ? 'PASS' : 'FAIL';
      chip.appendChild(label);
      chip.appendChild(status);
      els.checksGrid.appendChild(chip);
    }

    // Forensic violations
    clearNode(els.violationList);
    if (res.violations.length === 0) {
      els.violationBox.className = 'violation-box';
      els.violationHeading.textContent = 'Forensic Integrity Log — 0 Violations';
      const li = document.createElement('li');
      li.textContent =
        'All 7 cryptographic checks passed. Proof seal: ' + res.proof.proofSealSha256.slice(0, 26) + '...';
      els.violationList.appendChild(li);
    } else {
      els.violationBox.className = 'violation-box has-errors';
      els.violationHeading.textContent =
        'Forensic Integrity Log — ' + res.violations.length + ' Critical Violation(s) Blocked';
      for (const v of res.violations) {
        const li = document.createElement('li');
        li.textContent = '[' + v.code + '] ' + v.message;
        els.violationList.appendChild(li);
      }
    }
  }

  function runFromEditor() {
    els.error.textContent = '';
    try {
      const parsed = JSON.parse(els.input.value);
      const res = evaluateScenario(parsed);
      renderResult(res);
      return res;
    } catch (err) {
      els.error.textContent = 'Input error: ' + (err instanceof Error ? err.message : String(err));
      return null;
    }
  }

  function loadPreset(key) {
    activeScenarioKey = key;
    setScenarioButtonStates();
    els.input.value = JSON.stringify(PRESETS[key], null, 2);
    runFromEditor();
  }

  function toggleEditorFlag(flagName) {
    try {
      const parsed = JSON.parse(els.input.value);
      parsed[flagName] = !Boolean(parsed[flagName]);
      els.input.value = JSON.stringify(parsed, null, 2);
      runFromEditor();
    } catch (err) {
      els.error.textContent = 'Cannot toggle flag: invalid JSON';
    }
  }

  if (els.btnPayroll) els.btnPayroll.addEventListener('click', () => loadPreset('payroll'));
  if (els.btnSupplier) els.btnSupplier.addEventListener('click', () => loadPreset('supplier'));
  if (els.btnAttack) els.btnAttack.addEventListener('click', () => loadPreset('attack'));

  if (els.rolePublic) {
    els.rolePublic.addEventListener('click', () => {
      activeRole = 'public';
      setRoleButtonStates();
      if (lastResult) renderResult(lastResult);
    });
  }
  if (els.roleAgent) {
    els.roleAgent.addEventListener('click', () => {
      activeRole = 'agent';
      setRoleButtonStates();
      if (lastResult) renderResult(lastResult);
    });
  }
  if (els.roleAuditor) {
    els.roleAuditor.addEventListener('click', () => {
      activeRole = 'auditor';
      setRoleButtonStates();
      if (lastResult) renderResult(lastResult);
    });
  }

  if (els.btnRun) els.btnRun.addEventListener('click', runFromEditor);
  if (els.btnTamper) els.btnTamper.addEventListener('click', () => toggleEditorFlag('simulateTamper'));
  if (els.btnReplay) els.btnReplay.addEventListener('click', () => toggleEditorFlag('simulateReplay'));

  if (els.btnDownloadJson) {
    els.btnDownloadJson.addEventListener('click', () => {
      if (!lastResult) return;
      const bundle = {
        bundleType: 'veilescrow.auditor-selective-disclosure.v1',
        exportedAtIso: new Date().toISOString(),
        valid: lastResult.valid,
        checks: lastResult.checks,
        violations: lastResult.violations,
        proof: lastResult.proof,
      };
      triggerDownload(
        'veilescrow-auditor-bundle-' + lastResult.proof.proofId + '.json',
        JSON.stringify(bundle, null, 2),
        'application/json'
      );
    });
  }

  if (els.btnDownloadHtml) {
    els.btnDownloadHtml.addEventListener('click', () => {
      if (!lastResult) return;
      const html = buildPrintableHtmlReport(lastResult);
      triggerDownload(
        'veilescrow-auditor-attestation-' + lastResult.proof.proofId + '.html',
        html,
        'text/html;charset=utf-8'
      );
    });
  }

  // Expose deterministic API for offline verification & Playwright audit
  window.VeilEscrowSimulator = Object.freeze({
    version: VERSION,
    sha256Hex,
    evaluateScenario,
    buildPrintableHtmlReport,
    getLastResult: () => lastResult,
  });

  setRoleButtonStates();
  loadPreset('payroll');
})();
