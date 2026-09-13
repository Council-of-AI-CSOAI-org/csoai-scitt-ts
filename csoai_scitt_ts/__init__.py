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

from .receipt import get_receipts_from_statement, make_transparent_statement
from .service import RegistrationResult, TransparencyService
from .statement import (
    CSOAI_CONTENT_TYPE,
    CSOAI_ISSUER,
    canonical_card_bytes,
    card_subject,
    card_to_signed_statement,
    parse_card_statement,
)
from .verify import (
    VerificationResult,
    verify_csoai_receipt,
    verify_transparent_statement,
)

__version__ = "0.1.0"

__all__ = [
    "TransparencyService",
    "RegistrationResult",
    "card_to_signed_statement",
    "parse_card_statement",
    "canonical_card_bytes",
    "card_subject",
    "make_transparent_statement",
    "get_receipts_from_statement",
    "verify_csoai_receipt",
    "verify_transparent_statement",
    "VerificationResult",
    "CSOAI_ISSUER",
    "CSOAI_CONTENT_TYPE",
]
