# Changelog

All notable changes to **VeilEscrow (`veilescrow-bnb`)** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-26

### Added
- **Zama FHEVM Confidential Smart Contracts (`contracts/`):**
  - `ConfidentialInvoiceEscrow.sol`: Branchless `FHE.ge` + `FHE.select` encrypted `cUSDT` B2B invoice escrow with non-leaking underfunded handling, dispute resolution, replay-guarded nonces/nullifiers, and time-bounded selective auditor permits.
  - `ConfidentialPayrollBatch.sol`: Up to 64-payee encrypted contractor payroll batch settlement with homomorphic aggregate cap verification, nullifier double-claim protection, and strict aggregate-only auditor ACL isolation (`grantBatchAuditorAccess` never exposes individual contractor handles).
  - `contracts/fhe/FHE.sol`, `MockFHECoprocessor.sol`, and `ZamaBscConfig.sol`: Deterministic offline FHEVM-compatible contract surface mapped cleanly to BNB Smart Chain Testnet (`chainId 97`), Mainnet (`56`), and local Foundry (`31337`).
  - `test/VeilEscrow.t.sol`: Zero-dependency Foundry test suite (`9/9` tests including `2 x 256 = 512` fuzz conservation proofs, branchless non-leak assertions, replay/double-claim reverts, and aggregate-only auditor ACL isolation).
- **Offline `secp256k1` Pedersen Cryptographic Engine & CLI (`src/core/confidential-engine.ts`, `src/cli.ts`):**
  - Verifiable NUMS `secp256k1` Pedersen generator $H$, pure `BigInt` compressed point arithmetic supporting 6-decimal `cUSDT` and 18-decimal wei (`> Number.MAX_SAFE_INTEGER`) with zero floating-point drift.
  - Selective disclosure proof generators and fail-closed verifiers (`batch_aggregate_conservation`, `invoice_range_cap`, `invoice_full_audit`) plus AES-256-GCM encrypted envelopes and `ConfidentialLedger`.
  - Zero-dependency CLI (`demo`, `commit`, `verify`) with deterministic CI exit codes (`0` valid, `2` tampered/invalid).
- **Native Zero-Plaintext Privacy MCP Server (`src/mcp-server.ts`):**
  - JSON-RPC 2.0 `stdio` MCP server (`MCP 2025-11-25`) exposing `veilescrow_create_commitment`, `veilescrow_verify_disclosure_proof`, and `veilescrow_simulate_batch_payroll` while strictly redacting plaintext salaries, invoice amounts, and blinding factors from LLM context.
- **Zero-Install Offline Browser Simulator (`docs/`):**
  - Strict CSP (`connect-src 'none'`, `script-src 'self'`), pure client-side `secp256k1` + FIPS 180-4 SHA-256 verification, 3 B2B BNB Chain scenarios, 3-role visibility inspector (`Public Chain Explorer`, `AI Finance Agent`, `Authorized External Auditor`), live 1-bit tamper & replay injectors, and 1-click `.json` + XSS-hardened printable `.html` Auditor Bundle exports.
  - GitHub Pages ready (`docs/.nojekyll`, `docs/favicon.svg`, subpath `/veilescrow-bnb/`).
- **Hackathon Submission, OpenSSF Governance & CI:**
  - Complete HackQuest dossier (`HACKQUEST_SUBMISSION.md`), `README.md`, MIT `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `.gitignore`, `.gitattributes`, and `.github/workflows/ci.yml` (Node 24 + Foundry + Playwright Chromium subpath audit).
