# SPDX-License-Identifier: MIT
"""csoai-scitt-ts — Minimal SCITT Transparency Service for CSOAI measurement cards.

Registers CSOAI measurement cards as SCITT Signed Statements (RFC 9943,
COSE_Sign1 / RFC 9052) backed by an append-only RFC 9162 Merkle transparency
log stored in SQLite.  Issues COSE Receipts with inclusion proofs that are
verifiable offline.

Dependencies: ``cbor2``, ``cryptography``, ``scitt-cose`` (the generic
SCITT+COSE substrate).
"""
from __future__ import annotations

__version__ = "0.1.0"
