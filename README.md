# VeilEscrow — Confidential B2B Invoice Escrow & Batch Payroll on BNB Chain

> **Privacy-first B2B treasury infrastructure combining Zama FHEVM encrypted settlement (`cUSDT`), `secp256k1` Pedersen homomorphic selective disclosure proofs, a Zero-Plaintext Privacy MCP Server, and a 100% offline Strict-CSP browser simulator.**

- **Public Repository:** [https://github.com/NGrey9/veilescrow-bnb](https://github.com/NGrey9/veilescrow-bnb)
- **Live Zero-Install Browser Simulator (Strict CSP `connect-src 'none'`):** [https://ngrey9.github.io/veilescrow-bnb/](https://ngrey9.github.io/veilescrow-bnb/)
- **HackQuest Submission Dossier:** [HACKQUEST_SUBMISSION.md](./HACKQUEST_SUBMISSION.md)

---

## 1. Hackathon Scope, Track Eligibility & Build Window Compliance

- **Event:** [BNB Privacy Hackathon on HackQuest](https://www.hackquest.io/hackathons/BNB-Privacy-Hackathon) (`$65,000 USD` across 9 partner tracks)
- **Official Build Window:** `2026-12-15 12:00 UTC` &rarr; `2027-01-15 23:59 UTC` *(winner announcement: `2027-01-22 23:59 UTC`)*
- **Compliance Status:** Built greenfield inside the official Build Window starting `2026-12-26`, using zero third-party runtime npm dependencies (`"dependencies": {}`) and clean, auditable code.
- **Primary Target Track (Highest EV):** **Zama Confidential Onchain Finance (`10,000 cUSDT` across 5 prize tiers: `$3.5k / $2.5k / $2k / $1k / $1k`)**.
  - Confidentiality is native to every state transition: balances, invoice amounts, individual contractor salaries, and board policy caps remain encrypted as Zama FHEVM `euint64` ciphertext handles with branchless `FHE.select` execution.
- **Companion Architecture & Multi-Track Policy Note:**
  - `VeilEscrow` also ships a native `stdio` JSON-RPC 2.0 **Privacy MCP Server** (`veilescrow-mcp`, MCP `2025-11-25`) aligned with the **Hinkal Privacy MCP (`$2,500`)** agentic confidential payment workflow so autonomous finance agents never observe raw plaintext salaries or invoice amounts.
  - Because HackQuest partner-track submission policies designate one primary partner track per entry unless organizers explicitly permit multi-track cross-listing, **VeilEscrow targets Zama Confidential Finance (`10,000 cUSDT`) as its Primary Track**, while documenting the Privacy MCP layer as an interoperable agentic privacy interface (eligible for secondary Hinkal track consideration only where expressly permitted by HackQuest organizers).
- **HackQuest 4 Required Deliverables Readiness:**
  1. **Public GitHub Repository:** [https://github.com/NGrey9/veilescrow-bnb](https://github.com/NGrey9/veilescrow-bnb) — Full Solidity contracts, Foundry tests, TypeScript cryptographic engine, CLI, Privacy MCP server, and zero-install web simulator.
  2. **Live Web App URL:** [https://ngrey9.github.io/veilescrow-bnb/](https://ngrey9.github.io/veilescrow-bnb/) — Zero-install static web simulator under `docs/` (`connect-src 'none'`, GitHub Pages subpath `/veilescrow-bnb/` ready).
  3. **X Launch Post:** Copy-ready announcement included in [HACKQUEST_SUBMISSION.md](./HACKQUEST_SUBMISSION.md).
  4. **Video Pitch & Demo (`<= 3 minutes`):** Exact timecoded script included in [HACKQUEST_SUBMISSION.md](./HACKQUEST_SUBMISSION.md).

---

## 2. Why VeilEscrow? The B2B On-Chain Privacy Problem

Organizations paying global contractors and B2B suppliers in stablecoins on public blockchains expose sensitive commercial intelligence on day one:
- **Salary Leakage:** Every contractor can inspect every peer's compensation and competitors can poach key engineers using public payroll addresses.
- **Supplier Margin Exposure:** Public B2B invoices disclose procurement pricing, vendor rebates, and monthly treasury burn rate.
- **AI Finance Agent Context Leakage:** Connecting standard blockchain MCP servers to autonomous finance agents leaks raw payroll spreadsheets and vendor quotes straight into LLM prompts and third-party logs.
- **Audit vs. Privacy Paradox:** External auditors and board controllers must verify that payroll stayed within approved budget caps and conserved funds exactly, yet standard privacy mixers block compliant selective auditing.

**VeilEscrow solves all four simultaneously:**
1. **On-Chain Branchless FHEVM Settlement (`contracts/`):** `ConfidentialInvoiceEscrow.sol` and `ConfidentialPayrollBatch.sol` use `FHE.ge`, `FHE.le`, and `FHE.select` over encrypted `euint64` (`cUSDT`, 6 decimals) handles so insufficient-balance or over-cap calls evaluate cleanly to encrypted `0` without reverting &mdash; eliminating balance-probing side channels.
2. **Homomorphic Aggregate-Only Auditing (`src/core/confidential-engine.ts`):** Every invoice and salary publishes a compressed `secp256k1` Pedersen commitment $C_i = v_i \cdot G + r_i \cdot H$ using exact `BigInt` arithmetic (`0` floating-point drift). Auditors verify $\sum C_i \equiv V \cdot G + R \cdot H$ and $V \le \text{PolicyCap}$ **without ever learning any individual contractor's salary**.
3. **Zero-Plaintext Privacy MCP Server (`src/mcp-server.ts`):** AI Finance Agents invoke `veilescrow_create_commitment`, `veilescrow_verify_disclosure_proof`, and `veilescrow_simulate_batch_payroll` over JSON-RPC 2.0 `stdio` and receive strictly redacted compliance attestations, commitments, and FHE handles &mdash; **never raw plaintext amounts**.
4. **Zero-Install Offline Browser Simulator (`docs/`):** Strict CSP (`connect-src 'none'`), pure client-side `secp256k1` + FIPS 180-4 SHA-256 verification, 3-perspective visibility inspector (`Public Explorer` / `AI Agent` / `Authorized Auditor`), tamper/replay forensic demo, and 1-click `.json` + XSS-hardened printable `.html` Auditor Bundle downloads.

---

## 3. Repository Structure

```text
veilescrow-bnb/
├── .github/workflows/
│   └── ci.yml                          # GitHub Actions CI (Node 24 + Foundry + Playwright Subpath Audit)
├── contracts/
│   ├── fhe/
│   │   ├── FHE.sol                     # Zama FHEVM-compatible library surface (euint64, ebool, externalEuint64, FHE.*)
│   │   ├── MockFHECoprocessor.sol      # Deterministic offline coprocessor + ACL + replay-guarded input verifier
│   │   └── ZamaBscConfig.sol           # BNB Chain Testnet (97) / Mainnet (56) / Local (31337) config base
│   ├── ConfidentialInvoiceEscrow.sol   # Branchless B2B encrypted invoice escrow + time-bounded auditor permits
│   └── ConfidentialPayrollBatch.sol    # Up to 64-payee batch payroll + homomorphic cap check + aggregate-only ACL
├── test/
│   └── VeilEscrow.t.sol                # Zero-dep Foundry suite (9 tests including 2x 256-run fuzz conservation proofs)
├── src/
│   ├── core/confidential-engine.ts     # Pure Node 24 BigInt secp256k1 Pedersen + SHA-256 + AES-256-GCM + Ledger
│   ├── cli.ts                          # Zero-dep CLI (demo, commit, verify)
│   └── mcp-server.ts                   # Native Privacy MCP stdio JSON-RPC 2.0 server (MCP 2025-11-25)
├── tests/
│   ├── confidential-engine.test.ts     # Node 24 unit + wei-exact conservation + tamper/replay + XSS + CLI tests
│   ├── mcp-server.test.ts              # Live subprocess stdio E2E MCP test with zero-plaintext leak assertions
│   └── playwright-subpath-audit.py     # Chromium subpath audit (/veilescrow-bnb/, 1440x900 + 390x844 + active XSS probe)
├── docs/
│   ├── .nojekyll
│   ├── favicon.svg
│   ├── index.html                      # Strict CSP (connect-src 'none') Zero-Install Simulator
│   ├── styles.css                      # Responsive dark slate/gold/emerald UI (0 horizontal overflow)
│   └── app.js                          # Pure DOM (createElement + textContent), 0 innerHTML/eval/CDN
├── foundry.toml
├── package.json                        # Zero runtime dependencies ("dependencies": {})
├── tsconfig.json                       # Strict ES2024 + NodeNext + erasableSyntaxOnly
├── HACKQUEST_SUBMISSION.md
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
├── LICENSE
└── README.md
```

---

## 4. Production Zama BSC Testnet Deployment Mapping

To keep offline Foundry compilation and fuzz testing 100% deterministic and zero-dependency (`foundry.toml` `offline = true`), `contracts/fhe/FHE.sol` and `contracts/fhe/ZamaBscConfig.sol` provide a drop-in local interface matching Zama's production Solidity libraries.

When deploying onto live **BNB Smart Chain Testnet (Chain ID `97`)** with `@fhevm/solidity` installed:
1. Replace `./fhe/FHE.sol` import with `@fhevm/solidity/lib/FHE.sol`.
2. Replace `./fhe/ZamaBscConfig.sol` import with `@fhevm/solidity/config/ZamaConfig.sol` (`ZamaBscConfig`).
3. Use Zama Relayer SDK (`createEncryptedInput`) on the frontend to generate live `externalEuint64` handles and ZKPoK `inputProof` payloads bound to `(chainId = 97, contractAddress, msg.sender)`.

---

## 5. Quickstart & Full Verification Suite

All checks run 100% locally with **Node.js `>=24.0.0`**, **Python 3 + Playwright**, and **Foundry (`forge`)**:

```bash
# 1. Run TypeScript cryptographic engine, ledger, CLI, and live MCP stdio E2E tests
node --test ./tests/*.test.ts

# 2. Strict TypeScript typecheck (0 errors)
tsc -p tsconfig.json --noEmit

# 3. Run offline CLI demonstration (3 B2B scenarios)
node ./src/cli.ts demo

# 4. Run Privacy MCP Server over stdio (JSON-RPC 2.0, MCP 2025-11-25)
node ./src/mcp-server.ts

# 5. Compile & run Solidity FHEVM unit + 512-run fuzz conservation tests (Foundry)
forge test -vv

# 6. Run Playwright Chromium Subpath Audit (/veilescrow-bnb/, Desktop + Mobile + XSS Probe)
python ./tests/playwright-subpath-audit.py
```

### MCP Client Configuration Example (Claude Desktop / Cursor / Windsurf)

```json
{
  "mcpServers": {
    "veilescrow-privacy": {
      "command": "node",
      "args": ["./src/mcp-server.ts"]
    }
  }
}
```

Exposed MCP tools:
- `veilescrow_create_commitment` &mdash; Generates `secp256k1` Pedersen commitment, domain-separated SHA-256 hash, Zama FHEVM handle, AES-256-GCM envelope, and optional range-cap proof **without echoing plaintext amounts into agent context**.
- `veilescrow_verify_disclosure_proof` &mdash; Verifies Selective Disclosure Proof integrity, auditor identity, expiry, nullifier replay registry, and homomorphic `secp256k1` conservation.
- `veilescrow_simulate_batch_payroll` &mdash; Executes a BigInt wei-exact confidential payroll batch simulation with branchless policy-cap gating and strictly redacted per-contractor allocations.

---

## 6. Security & Privacy Guarantees

| Threat Vector | VeilEscrow Defense |
| :--- | :--- |
| **Balance probing via revert** | Branchless `FHE.ge` + `FHE.select` evaluates underfunded/over-cap calls to encrypted `0` with identical control flow. |
| **Individual salary leak to auditor** | On-chain ACL (`grantBatchAuditorAccess`) and off-chain `batch_aggregate_conservation` proofs grant visibility strictly to aggregate totals, never individual contractor handles. |
| **LLM prompt/context leakage** | Privacy MCP tools strip raw amounts and blinding scalars before returning JSON-RPC responses (`plaintextAmountDisclosed: false`, `individualSalariesDisclosed: false`). |
| **Replay & double-claim attacks** | Single-use `usedNonces`, `usedWithdrawNullifiers`, `usedClaimNullifiers`, and `hasClaimed` registries block replays fail-closed. |
| **1-bit proof or commitment forgery** | Domain-separated SHA-256 seals + `secp256k1` curve membership checks + additive Pedersen homomorphism (`sum(C_i) == V*G + R*H`) detect any single-bit alteration immediately. |
| **Floating-point rounding drift** | 100% `BigInt` base-unit accounting (supports 6-decimal `cUSDT` and 18-decimal wei far above `Number.MAX_SAFE_INTEGER`) with strict `delta == 0n` conservation invariant. |
| **Browser XSS & data exfiltration** | Strict CSP (`connect-src 'none'`, `script-src 'self'`), 0 CDNs, 0 `innerHTML`/`eval`/inline `on*`/`style=`, and full HTML entity escaping on printable Auditor Bundles. |

---

## Governance & License

- **Security Policy:** [SECURITY.md](./SECURITY.md)
- **Contributing Guide:** [CONTRIBUTING.md](./CONTRIBUTING.md)
- **Release History:** [CHANGELOG.md](./CHANGELOG.md)
- **License:** MIT License &copy; 2026 Nguyen Thanh Nhan / VeriStack Studio. See [LICENSE](./LICENSE).
