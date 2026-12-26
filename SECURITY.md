# Security Policy

## Supported Versions

Security updates are maintained for the active `1.x` release line:

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities publicly in GitHub Issues, Discussions, or Pull Requests before coordinated triage is complete.

Report vulnerabilities privately through either channel:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   [https://github.com/NGrey9/veilescrow-bnb/security/advisories/new](https://github.com/NGrey9/veilescrow-bnb/security/advisories/new)
2. **Direct Maintainer Security Email:**
   `nguyennhanqng123@gmail.com` (subject prefix: `[VeilEscrow BNB Security]`)

Please include:
- Affected component (`contracts/`, `src/core/confidential-engine.ts`, `src/cli.ts`, `src/mcp-server.ts`, or `docs/`) and version or commit SHA.
- Minimal sanitized reproduction steps (Foundry test snippet, JSON proof payload, or MCP JSON-RPC request — never transmit real production private keys or confidential payroll files) and observed vs. expected behavior.
- Potential cryptographic or privacy impact (e.g., FHEVM branchless balance side-channel, auditor ACL privilege escalation to individual contractor handles, `secp256k1` Pedersen soundness flaw, nullifier replay bypass, MCP plaintext salary/amount disclosure, or browser simulator XSS).

## Response & Remediation SLA

We follow coordinated vulnerability disclosure practices aligned with OpenSSF guidelines:

- **Initial Acknowledgement:** Within **48 hours** of report receipt.
- **Triage & Severity Classification:** Within **5 business days**, confirming reproducibility and remediation target.
- **Critical Smart Contract, Cryptographic, or Privacy-Leak Bugs:** Prioritized for emergency patch and regression test coverage within **24–72 hours** of verification.
- **Standard Coordinated Disclosure Window:** **90 calendar days** from initial report, or earlier by mutual agreement once a verified fix is published.
- **Credit:** Reporters are credited in `CHANGELOG.md` and GitHub Security Advisories unless anonymity is requested.

## Security Architecture & Verified Invariants

VeilEscrow enforces the following invariants verified across Foundry, Node 24, and Playwright Chromium audits:

1. **Branchless FHEVM Settlement (`contracts/`):** `ConfidentialInvoiceEscrow.sol` and `ConfidentialPayrollBatch.sol` use `FHE.ge`, `FHE.le`, and `FHE.select` so underfunded or over-cap calls evaluate to encrypted `0` without reverting, eliminating balance-probing side channels.
2. **Strict Aggregate-Only Auditor ACL:** `grantBatchAuditorAccess()` grants time-bounded access exclusively to aggregate batch totals and approval status — never to individual contractor salary handles.
3. **Zero-Plaintext Privacy MCP Server (`src/mcp-server.ts`):** All JSON-RPC 2.0 `stdio` tools strip plaintext amounts and blinding factors before responding (`plaintextAmountDisclosed: false`, `individualSalariesDisclosed: false`).
4. **Fail-Closed Cryptographic Verification (`src/core/confidential-engine.ts`):** Domain-separated SHA-256 seals, `secp256k1` curve membership checks, additive Pedersen homomorphism (`sum(C_i) == V*G + R*H`), exact `BigInt` base-unit accounting, and single-use nullifier registries reject 1-bit forgery or replay immediately.
5. **Strict-CSP Offline Browser Simulator (`docs/`):** Enforces `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'self'; object-src 'none';` with zero CDNs, zero unsafe DOM HTML sinks, zero inline handlers/styles, and XSS-escaped printable Auditor HTML bundles.
6. **Zero External Runtime Dependencies & Zero Committed Secrets:** `"dependencies": {}` in `package.json`, zero committed private keys or live deployment credentials, and deterministic offline Foundry execution.
