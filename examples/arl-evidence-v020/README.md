# `arl-evidence/2` (v0.2.0) — Independent Zero-Dependency Checker & Pinned Fixtures

Offline, zero-dependency Python 3 verifier for the `arl-evidence/2` evidence bundle format discussed in [x402-foundation/x402#4593](https://github.com/x402-foundation/x402/issues/4593).

## Provenance
- **Upstream corpus:** `armanalabsai/arlcoin.io` commit `3ce324e` (`spec/arl-evidence/v0.2.0/vectors.json`)
- **Pinned `vectors.json` SHA-256:** `cb57bd0f70a3fc74dc52159e69ab0d191877dbc411e12ccc90ece952d1525a2f`
- **Public conformance record:** [invinoveritas.dev/ledger](https://invinoveritas.dev/ledger) entry `#556`

## What Is Checked (18/18 Vectors + 6/6 Seeded Mutants)
Implemented from scratch in Python 3 stdlib (including vendored pure-Python Keccak-256; zero `@arl/protocol` imports and zero third-party packages):
- **3 valid fixtures:** `reexec-completed`, `reexec-rejected`, `reexec-overturned` (verifying `outcome`, `approvals`, `rejections`, and `overturned` flags)
- **15 invalid vectors:** canonical Keccak-256 bindings (`policy_hash`, `task_hash`, `specHash`, `submittedDeliverable`), job/budget/config agreement, vote validity, plus the four dispute/committee negatives (`overturned-without-ruling`, `ruling-flag-mismatch`, `duplicate-committee-member`, `rejected-while-threshold-reachable`)
- **Not evaluated:** on-chain RPC log verification (`arl-verifier verify-bundle`) and live contract deployment state.

## Run
```bash
python3 -I examples/arl-evidence-v020/check_arl_evidence.py --mutants
```
