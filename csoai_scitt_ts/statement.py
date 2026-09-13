# SPDX-License-Identifier: MIT
"""Convert a CSOAI measurement card (JSON) into a SCITT Signed Statement.

A CSOAI measurement card is a JSON document conforming to the CSOAI card schema
(typically containing ``card_id``, ``subject``, ``axes``, ``scores``, etc.).
This module serialises the card to canonical JSON bytes and wraps it in a
COSE_Sign1 Signed Statement (RFC 9943) using EdDSA (Ed25519, COSE alg -8).

The resulting CBOR tag-18 object can be registered with the Transparency
Service or verified independently by any SCITT-compliant verifier.
"""
from __future__ import annotations

import hashlib
import json
from typing import Union

from scitt_cose import build_signed_statement, parse_signed_statement

PemLike = Union[bytes, str]

# CSOAI issuer identifier — the entity that signs measurement cards.
CSOAI_ISSUER = "https://csoai.org"

# Content type for CSOAI measurement cards.
CSOAI_CONTENT_TYPE = "application/vnd.csoai.measurement-card+json"


def canonical_card_bytes(card: dict) -> bytes:
    """Serialize a measurement card to canonical JSON bytes.

    Uses sorted keys and no whitespace so the byte representation is
    deterministic regardless of input key order.
    """
    return json.dumps(card, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def card_subject(card: dict) -> str:
    """Derive a SCITT subject identifier for a measurement card.

    Uses the card's ``card_id`` if present, otherwise falls back to a
    SHA-256 hex digest of the canonical bytes (first 16 chars).
    """
    if "card_id" in card:
        return str(card["card_id"])
    digest = hashlib.sha256(canonical_card_bytes(card)).hexdigest()
    return digest[:16]


def card_to_signed_statement(
    card: dict,
    *,
    private_key_pem: PemLike,
    issuer: str = CSOAI_ISSUER,
    subject: str | None = None,
    content_type: str = CSOAI_CONTENT_TYPE,
    extra_cwt_claims: dict | None = None,
) -> bytes:
    """Sign a CSOAI measurement card as a SCITT Signed Statement (COSE_Sign1).

    Parameters
    ----------
    card:
        The measurement card dict (will be canonical-serialised to JSON).
    private_key_pem:
        Ed25519 private key in PEM format.
    issuer:
        CWT issuer claim (default ``https://csoai.org``).
    subject:
        CWT subject claim; derived from the card if not supplied.
    content_type:
        COSE content-type label (default ``application/vnd.csoai.measurement-card+json``).
    extra_cwt_claims:
        Additional CWT claims to embed (int- or str-keyed).

    Returns
    -------
    bytes
        CBOR tag-18 COSE_Sign1 Signed Statement.
    """
    payload = canonical_card_bytes(card)
    if subject is None:
        subject = card_subject(card)

    return build_signed_statement(
        payload,
        alg="EdDSA",
        private_key_pem=private_key_pem,
        issuer=issuer,
        subject=subject,
        content_type=content_type,
        extra_cwt_claims=extra_cwt_claims,
    )


def parse_card_statement(
    statement: bytes,
    *,
    public_key_pem: PemLike | None = None,
) -> dict:
    """Parse (and optionally verify) a CSOAI Signed Statement.

    Returns the standard ``scitt_cose.parse_signed_statement`` result dict.
    When ``signature_verified is True``, the ``payload`` key contains the
    raw JSON bytes of the measurement card.
    """
    return parse_signed_statement(statement, public_key_pem=public_key_pem)
