# csoai-scitt-ts

**Minimal SCITT Transparency Service for CSOAI measurement cards.**

Registers CSOAI measurement cards as [SCITT](https://datatracker.ietf.org/wg/scitt/documents/) **Signed Statements** (RFC 9943) backed by an append-only RFC 9162 Merkle transparency log. Issues **COSE Receipts** (RFC 9052) with inclusion proofs that are verifiable offline.

[![CI](https://github.com/CSOAI-ORG/csoai-scitt-ts/actions/workflows/ci.yml/badge.svg)](https://github.com/CSOAI-ORG/csoai-scitt-ts/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![PyPI](https://img.shields.io/pypi/v/csoai-scitt-ts.svg)](https://pypi.org/project/csoai-scitt-ts/)

---

## What is this?

**SCITT** (Supply Chain Integrity, Transparency, and Trust) is an IETF Standards Track architecture ([RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.txt), published June 2026) for single-issuer signed-statement transparency. It's the same architecture behind Certificate Transparency, but generic.

This package provides a minimal Python implementation that:

1. **Wraps CSOAI measurement cards** as SCITT Signed Statements (COSE_Sign1)
2. **Registers them** in an append-only Merkle tree (RFC 9162 / Certificate Transparency v2)
3. **Issues COSE Receipts** with inclusion proofs
4. **Verifies everything offline** — no network needed for auditing

Everything signs with **Ed25519** (same algorithm CSOAI already uses for measurement cards).

## Why use it?

If you're building any system that needs:

- **Tamper-evident measurement records** that regulators can verify
- **Cryptographic audit trails** for AI evaluations
- **Standards-track interoperability** with other SCITT tools (Microsoft, DataTrails, IETF implementers)
- **Offline verification** without trusting the issuer's infrastructure

...this package gives you the RFC 9943 primitives in a self-contained SQLite-backed library.

## Quick start

```bash
pip install csoai-scitt-ts
```

```python
from csoai_scitt_ts import TransparencyService, card_to_signed_statement
from pathlib import Path

# 1. Create a Transparency Service (self-hosted, SQLite-backed)
ts_key = Path("ts-key.pem").read_bytes()
ts = TransparencyService(db_path="scitt.db", log_private_key_pem=ts_key)

# 2. Sign a measurement card as a SCITT Signed Statement
card = {
    "card_id": "card-001",
    "model": "gpt-4o",
    "axes": {"safety": 0.92, "provenance": 0.85},
    "composite": 0.885,
    "signer_public_key": "base64...",
}
statement = card_to_signed_statement(card, private_key_pem=card_key)

# 3. Register → get a receipt with Merkle inclusion proof
result = ts.register(statement)
print(f"Entry {result.entry_id} → tree size {result.tree_size}")
print(f"Receipt: {len(result.receipt)} bytes (COSE)")
```

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│ Your Application                                           │
│                                                             │
│  measurement card  →  card_to_signed_statement()           │
│                              ↓                              │
│                     COSE_Sign1 (RFC 9052)                   │
│                              ↓                              │
│                  ts.register(statement)                     │
│                              ↓                              │
│  ─────────────────────────────────────────────────────────  │
│                                                             │
│  TransparencyService (this package)                        │
│                                                             │
│    ┌────────────────────────────────────────┐              │
│    │  SQLite log (append-only)              │              │
│    │  ┌─────┬─────┬─────┬─────┐             │              │
│    │  │entry│entry│entry│ ... │             │              │
│    │  │ 1   │ 2   │ 3   │ N   │             │              │
│    │  └─────┴─────┴─────┴─────┘             │              │
│    │   merkle tree (RFC 9162 SHA-256)       │              │
│    │        ↘      ↙                        │              │
│    │      merkle root (hex)                 │              │
│    └────────────────────────────────────────┘              │
│                              ↓                              │
│                  COSE Receipt (RFC 9942)                    │
│                  - inclusion proof                         │
│                  - log signature                           │
│                                                             │
│  ─────────────────────────────────────────────────────────  │
│                                                             │
│  Auditor: verify_csoai_receipt(receipt, leaf, log_pubkey) │
│           → ok=True | ok=False                             │
└─────────────────────────────────────────────────────────────┘
```

## Key properties

| Property | How it's achieved |
|----------|-------------------|
| **Append-only** | SQLite entries never deleted; entries ordered by id |
| **Tamper-evident** | Merkle root changes on any insertion; receipts pin tree_size |
| **Offline-verifiable** | RFC 9162 inclusion proof + log public key |
| **Standards-track** | COSE_Sign1 (RFC 9052), Receipts (RFC 9942), Merkle (RFC 9162) |
| **Single-issuer native** | CSOAI signs every card before COSE wrapping |
| **Non-equivocation** | Same Ed25519 key for raw receipt + COSE envelope |

## Interop

Works with any RFC 9943 / COSE-Sign1 compliant verifier:

- **`scitt-cose`** (ASG) — the substrate library this builds on
- **`scitt-ccf-ledger`** (Microsoft) — full TS on CCF
- **`pyscitt`** (Microsoft) — Python client

Submit interop test vectors to: https://github.com/ietf-wg-scitt/examples

## Standards alignment

- **RFC 9943** — SCITT Architecture (Standards Track, June 2026)
- **RFC 9942** — COSE Receipts
- **RFC 9052** — COSE (CBOR Object Signing and Encryption)
- **RFC 9053** — COSE Algorithms (EdDSA = `-8`)
- **RFC 9162** — Certificate Transparency v2 (Merkle tree construction)
- **draft-ietf-scitt-scrapi** — REST API (IESG-approved)
- **draft-ietf-cose-merkle-tree-proofs** — Receipt proof format

## License

MIT — see [license](about/license.md).

## Authors

CSOAI Ltd (UK Companies House 16939677) — https://councilof.ai
