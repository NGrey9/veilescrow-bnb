# Contributing to VeilEscrow

Thank you for contributing to **VeilEscrow** — confidential B2B invoice escrow and batch contractor payroll infrastructure on BNB Chain powered by Zama FHEVM, `secp256k1` Pedersen homomorphic audit proofs, and a Zero-Plaintext Privacy MCP Server.

## Prerequisites

- **Node.js `>= 24.0.0`** (runs native TypeScript directly with zero runtime dependencies)
- **Foundry (`forge`)** with Solidity `0.8.24` (`cancun`, `via_ir`) for smart contract compilation and fuzzing
- **Git**
- *(For Browser Subpath & XSS Audit)* **Python `>= 3.10`** with **Playwright** (`pip install playwright && python -m playwright install chromium`)

## Core Engineering Principles

1. **Zero External Runtime Dependencies:** Keep `"dependencies": {}` in `package.json` and `libs = []` in `foundry.toml`. Use Node 24 built-ins (`node:crypto`, `node:fs`, `node:test`) and self-contained cryptographic primitives so every layer stays offline-verifiable and auditable.
2. **Branchless FHEVM & Strict ACL Isolation:** Never introduce balance-dependent reverts on encrypted state transitions, and never expose individual contractor salary ciphertext handles to aggregate auditor permits.
3. **Exact `BigInt` Accounting & Real Elliptic Curve Math:** Preserve exact `BigInt` base-unit accounting (`delta == 0n` conservation invariant) and real `secp256k1` Pedersen curve validation with zero floating-point drift.
4. **Zero-Plaintext MCP Context Guarantee:** Every tool added to `src/mcp-server.ts` must strictly redact raw salaries, invoice amounts, and blinding factors from JSON-RPC responses.
5. **Strict CSP & Zero Unsafe DOM Sinks in `docs/`:** Maintain the exact Strict CSP (`connect-src 'none'`), zero external CDNs, zero `innerHTML`/`outerHTML`/`eval`/inline `on*`/`style=`, and relative `./` paths for GitHub Pages subpath compatibility (`/veilescrow-bnb/`).
6. **Never Commit Secrets or Private Keys:** Never commit static private key PEM blocks, seed phrases, or live testnet wallet credentials.
7. **AI-Assisted Contributions:** AI-assisted pull requests are welcome provided you have personally audited every line, verified cryptographic and smart-contract invariants, passed all local checks, and noted material AI assistance in the PR description.

## Local Verification Workflow

Run every check locally before opening a pull request:

```bash
# 1. Verify zero-dependency browser JS syntax
node --check docs/app.js

# 2. Strict TypeScript typecheck
tsc -p tsconfig.json --noEmit

# 3. Run full Node 24 cryptographic engine, ledger, CLI & live MCP stdio E2E suite
node --test ./tests/*.test.ts

# 4. Run Solidity FHEVM unit + 512-run fuzz conservation suite
forge test -vv

# 5. Run Playwright Chromium Subpath Audit (/veilescrow-bnb/, 1440x900 + 390x844 + XSS probe)
python ./tests/playwright-subpath-audit.py
```

## Pull Request Process

1. Fork [https://github.com/NGrey9/veilescrow-bnb](https://github.com/NGrey9/veilescrow-bnb) and create a focused branch from `main`.
2. Add or update Foundry (`test/`), Node 24 (`tests/`), or Playwright tests for every new contract invariant, cryptographic check, or UI flow.
3. Confirm GitHub Actions CI passes across Node 24 (`ubuntu-latest`, `windows-latest`), Foundry (`forge test -vv`), and Playwright Chromium subpath jobs.
4. Update `README.md`, `HACKQUEST_SUBMISSION.md`, or `CHANGELOG.md` for user-visible changes.

## Licensing

By contributing to VeilEscrow, you agree that your contributions will be licensed under the [MIT License](./LICENSE).

## Security Issues

Please follow [SECURITY.md](./SECURITY.md) for private vulnerability disclosures rather than opening public issues.
