# HackQuest Submission Dossier — VeilEscrow (BNB Privacy Hackathon)

> **Event:** BNB Privacy Hackathon on HackQuest (`$65,000 USD` prize pool, 9 partner tracks)  
> **Build Window:** `2026-12-15 12:00 UTC` &rarr; `2027-01-15 23:59 UTC`  
> **Primary Track:** **Zama Confidential Onchain Finance (`10,000 cUSDT`)**  
> **Companion Privacy Layer:** Native Privacy MCP Server (`MCP 2025-11-25`, aligned with Hinkal-style shielded AI agent execution)  
> **Target Network:** BNB Smart Chain Testnet (Chain ID `97`) &amp; Confidential Stablecoin (`cUSDT`, 6 decimals)

---

## 1. Project Metadata (HackQuest Form Copy-Ready)

- **Project Name:** `VeilEscrow`
- **One-Line Tagline:** Confidential B2B Invoice Escrow &amp; Batch Contractor Payroll on BNB Chain powered by Zama FHEVM, `secp256k1` Pedersen Homomorphic Audit Proofs, and a Zero-Plaintext Privacy MCP Server.
- **Public GitHub Repository:** [https://github.com/NGrey9/veilescrow-bnb](https://github.com/NGrey9/veilescrow-bnb)
- **Live Zero-Install Web Simulator:** [https://ngrey9.github.io/veilescrow-bnb/](https://ngrey9.github.io/veilescrow-bnb/)
- **Category:** Confidential Onchain Finance &middot; Institutional Payments &middot; Agentic Privacy Infrastructure
- **License:** MIT (Open Source, 0 external runtime dependencies)

---

## 2. Problem Statement

Global Web3 teams, DAOs, and cross-border B2B enterprises increasingly settle contractor payroll and vendor invoices in stablecoins on BNB Chain due to sub-second finality and ultra-low fees. However, **public-ledger transparency creates a severe institutional adoption blocker**:

1. **Full Compensation Leakage:** Paying 10 contractors from a public treasury wallet broadcasts every individual's salary to teammates, recruiters, and competitors permanently.
2. **Commercial Margin Exposure:** B2B supplier invoices reveal exact unit pricing, vendor dependencies, and monthly runway to market rivals.
3. **Side-Channel Balance Probing:** Naive confidential contracts that `require(balance >= amount)` leak whether a company's treasury is below a target threshold whenever a transaction reverts.
4. **AI Finance Agent Data Leaks:** Modern treasury teams connect AI agents via MCP to automate invoice checks and payroll audits, inadvertently injecting raw salaries and vendor quotes into plaintext LLM context windows.
5. **The Compliance Gap:** Pure anonymity pools make it impossible for CFOs to prove to board members or external auditors that payroll respected budget caps and conserved funds without leaking individual employee pay.

---

## 3. Architecture & Technical Innovation

`VeilEscrow` bridges **Zama FHEVM on-chain confidentiality** with **cryptographically verifiable selective disclosure** and **zero-plaintext AI agent tooling**:

```text
+-----------------------------------------------------------------------------+
|  Layer 4: Zero-Install Strict-CSP Simulator (docs/index.html, connect-src   |
|  'none') — 3 B2B Scenarios, 3-Role Inspector, JSON & Printable HTML Bundles |
+------------------------------------+----------------------------------------+
                                     |
+------------------------------------v----------------------------------------+
|  Layer 3: Native Privacy MCP Server (src/mcp-server.ts, JSON-RPC 2.0 stdio) |
|  - veilescrow_create_commitment          (0 plaintext amount echoed!)       |
|  - veilescrow_verify_disclosure_proof    (secp256k1 + nullifier replay guard)|
|  - veilescrow_simulate_batch_payroll     (0 individual salaries in LLM ctx) |
+------------------------------------+----------------------------------------+
                                     |
+------------------------------------v----------------------------------------+
|  Layer 2: Offline Cryptographic Engine (src/core/confidential-engine.ts)    |
|  - Real secp256k1 Pedersen Commitments: C_i = v_i * G + r_i * H (NUMS H)    |
|  - Homomorphic Batch Audit: sum(C_i) == V*G + R*H & V <= PolicyCap          |
|  - Range-Cap Proof: C_inv + C_diff == Cap*G + R_comb*H (0 exact price leak) |
|  - Pure BigInt wei-exact Ledger (0 float errors) + AES-256-GCM Envelopes    |
+------------------------------------+----------------------------------------+
                                     |
+------------------------------------v----------------------------------------+
|  Layer 1: Zama FHEVM Solidity Contracts on BNB Chain (contracts/)           |
|  - ConfidentialInvoiceEscrow.sol : Branchless FHE.select escrow + disputes  |
|  - ConfidentialPayrollBatch.sol  : Up to 64 payees, homomorphic cap check,  |
|    nullifier double-claim guard, & aggregate-only Selective Auditor ACL     |
+-----------------------------------------------------------------------------+
```

### Why Judges Will Care (Genuine Cryptographic Depth)
- **Zero-Leak Branchless Execution (`FHE.select`):** Both `ConfidentialInvoiceEscrow.sol` and `ConfidentialPayrollBatch.sol` evaluate solvency and policy caps inside encrypted registers (`FHE.ge`, `FHE.le`, `FHE.select`) so underfunded or over-cap calls settle encrypted `0` with identical gas/control path &mdash; zero balance probing!
- **Strict Aggregate-Only Auditor ACL:** In `ConfidentialPayrollBatch.sol`, `grantBatchAuditorAccess()` grants time-bounded, scope-locked permits **strictly on `(totalRequired, batchApproved)`** &mdash; NEVER on `_allocations[batchId][contractor]`. Verified in Foundry (`testPayrollBatchHomomorphicSumClaimAndAggregateOnlyAudit`) where auditor decrypt succeeds on aggregate total and **reverts** on every individual contractor handle!
- **True `secp256k1` Elliptic Curve Pedersen Homomorphism:** Not fake hashing &mdash; `VeilEscrow` derives a verifiable Nothing-Up-My-Sleeve generator $H$ on `secp256k1`, performs real compressed EC point addition and scalar multiplication in pure `BigInt`, and verifies $\sum C_i \equiv V \cdot G + R \cdot H$ both in Node.js and offline in Chromium!
- **Fail-Closed Tamper & Replay Protection:** Single-bit modification of totals, caps, commitments, blinding scalars, or reusing a consumed nullifier triggers deterministic rejection codes (`ERR_PROOF_SEAL_MISMATCH`, `ERR_CONSERVATION_VIOLATION`, `ERR_REPLAY_NULLIFIER`, `ERR_EXPIRED_DISCLOSURE`, `ERR_UNAUTHORIZED_AUDITOR`).

---

## 4. Zama Confidential Track & BNB Chain Fit

- **Native Zama FHEVM Design:** Built directly around Zama's `euint64`, `ebool`, `externalEuint64`, `FHE.fromExternal`, `FHE.add`, `FHE.sub`, `FHE.ge`, `FHE.le`, `FHE.select`, `FHE.allow`, `FHE.allowThis`, and `ZamaBscConfig` for BNB Smart Chain Testnet (`chainId 97`) and confidential `cUSDT`.
- **High-Frequency Institutional Fit on BNB Chain:** Batching up to 64 confidential contractor payouts in a single BNB Chain transaction keeps settlement costs negligible while preserving enterprise confidentiality.
- **Agentic Privacy Future-Proofing:** Ships a live `stdio` Privacy MCP server (`MCP 2025-11-25`) aligned with emerging shielded AI treasury rails (e.g., Hinkal MCP patterns), proving how AI finance copilots can verify payroll policy compliance with zero salary exposure.

---

## 5. 3-Minute Video Pitch & Live Demo Script (`<= 180 seconds`)

| Timestamp | Visual / Screen | Narration Script |
| :---: | :--- | :--- |
| **0:00 – 0:25** | Title slide + public block explorer showing exposed payroll txs | *"Every time a Web3 company pays contractors or B2B suppliers on a public chain, every salary, vendor rate, and burn figure is permanently exposed to competitors. Even worse, plugging AI treasury agents into standard RPCs leaks those plaintext numbers straight into LLM context. Meet VeilEscrow — confidential B2B payroll and invoice escrow built for BNB Chain and Zama FHEVM."* |
| **0:25 – 0:55** | Open `https://ngrey9.github.io/veilescrow-bnb/` zero-install simulator on **Scenario 1: Confidential Contractor Payroll Batch** | *"Running 100% client-side under Strict CSP `connect-src 'none'`, Scenario 1 simulates a 4-contractor `cUSDT` payroll batch totaling `52,000 cUSDT` against a `60,000 cUSDT` board cap. Every contractor gets a real `secp256k1` Pedersen commitment and Zama FHEVM `euint64` handle. Exact `BigInt` conservation delta is `0`, individual salaries exposed is `0`, yet the auditor cryptographically verifies `sum(C_i) == V*G + R*H` and `V <= Cap`."* |
| **0:55 – 1:30** | Click **Scenario 2: Private B2B Supplier Escrow** & toggle **Public Explorer &rarr; AI Agent (Privacy MCP) &rarr; Authorized Auditor** | *"In Scenario 2, watch how visibility adapts by role. Public explorers see only `[ENCRYPTED euint64]` handles. Our AI Finance Agent sees `[REDACTED FROM LLM]` — zero raw invoice amounts ever enter the prompt. And our Authorized External Auditor verifies a range-cap Pedersen proof proving the vendor invoice is under the `35,000 cUSDT` cap without even revealing the supplier's exact price."* |
| **1:30 – 2:00** | Click **Scenario 3: Tampered Proof / Replay Attack Blocked** + click **Download Printable Report (.html)** | *"What if a malicious insider alters a payroll proof by even 1 micro-unit or replays a spent claim nullifier? VeilEscrow fails closed instantly — flagging `ERR_PROOF_SEAL_MISMATCH`, `ERR_CONSERVATION_VIOLATION`, and `ERR_REPLAY_NULLIFIER`. Auditors can export self-contained JSON bundles or XSS-hardened printable HTML attestations in one click."* |
| **2:00 – 2:40** | Split terminal running `forge test -vv` and `node --test ./tests/*.test.ts` | *"Under the hood, our Solidity contracts `ConfidentialInvoiceEscrow.sol` and `ConfidentialPayrollBatch.sol` use branchless `FHE.select` so insufficient balances never leak through reverts. Foundry executes 9 tests including 512 fuzz runs proving conservation of value and strict aggregate-only auditor ACL isolation, while our Node 24 suite verifies the live Privacy MCP stdio server end-to-end."* |
| **2:40 – 3:00** | Architecture summary slide + GitHub / Live Simulator links | *"VeilEscrow brings institutional-grade confidential B2B finance to BNB Chain: zero salary leakage, zero AI context leakage, and mathematically verifiable selective audits. Try the zero-install simulator right in your browser today."* |

---

## 6. X (Twitter) Launch Post Draft

> Just shipped **VeilEscrow** for the #BNBPrivacyHackathon on @HackQuest_!
>
> Public chains leak contractor salaries, B2B supplier margins & burn rates.
>
> VeilEscrow combines:
> - Branchless **@zama_fhe FHEVM** `cUSDT` escrow & 64-payee batch payroll on @BNBCHAIN
> - Real `secp256k1` Pedersen homomorphic Selective Auditor Proofs (`0` individual salaries exposed)
> - Zero-Plaintext **Privacy MCP Server** for AI Finance Agents
> - 100% offline Strict-CSP Browser Simulator (`connect-src 'none'`)
>
> Repo: https://github.com/NGrey9/veilescrow-bnb
> Live Simulator: https://ngrey9.github.io/veilescrow-bnb/
>
> Verified with Foundry fuzzing (512 runs), Node 24 E2E MCP tests, and Playwright Chromium audits.

---

## 7. Verified Test & Audit Evidence

Every component was independently built and verified locally with zero mocks skipping cryptography:

| Verification Layer | Command Executed | Actual Verified Result |
| :--- | :--- | :--- |
| **Solidity FHEVM + Fuzzing** | `forge test -vv` (Solc `0.8.24`, Cancun, `via_ir`) | **9/9 PASS** (`0` warnings, `0` failures; includes `2 × 256 = 512` fuzz runs proving conservation of value, branchless underfunded/over-cap non-leak, replay rejection, & aggregate-only auditor ACL) |
| **TypeScript Strict Typecheck** | `tsc -p tsconfig.json --noEmit` | **EXIT 0** (`0` errors under `strict`, `noUncheckedIndexedAccess`, `erasableSyntaxOnly`, `verbatimModuleSyntax`) |
| **Crypto Engine, Ledger, CLI & Live MCP E2E** | `node --test ./tests/*.test.ts` | **9/9 PASS** (`secp256k1` 18-decimal wei-exact homomorphism `> Number.MAX_SAFE_INTEGER`, conservation invariant, 1-bit tamper/replay/expiry/wrong-auditor rejection, live `stdio` MCP subprocess proving zero plaintext salary/amount leakage) |
| **Playwright Chromium Subpath Audit** | `python ./tests/playwright-subpath-audit.py` | **EXIT 0** on `/veilescrow-bnb/` (`1440×900` + `390×844`, `0` console/page/network/overflow errors, NIST SHA-256 vector verified, 3/3 scenarios + role switcher verified, active XSS probe `window.__xss === undefined` on both live DOM & exported printable HTML) |
| **Secret & Hygiene Gate** | Static repo scanner inside audit suite | **0** GH013 private keys, **0** external CDN links, **0** DOM XSS sinks (`innerHTML`/`eval`/inline `on*`/`style=`), **0** unresolved placeholders |

---

## 8. Prize & Compliance Record-Keeping Note

In accordance with applicable local digital-asset regulations (including Vietnam's Digital Technology Industry Law 2026 and Resolution 05/2025/NQ-CP for individual builders in Vietnam), any stablecoin (`cUSDT` / `USDC`) hackathon award payout must be documented with full official HackQuest award confirmation letters, competition rules, KYC documentation, and on-chain transaction hashes, consulting qualified legal/tax counsel prior to fiat conversion.
