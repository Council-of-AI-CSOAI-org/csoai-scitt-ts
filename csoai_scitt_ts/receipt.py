# SPDX-License-Identifier: MIT
"""SCITT Receipt generation and serialization for CSOAI.

This module provides helpers to work with COSE Receipts (COSE_Sign1 carrying
Merkle inclusion proofs) in the CSOAI context.

A SCITT Receipt proves that a particular Signed Statement was registered in a
Transparency Service at a specific tree size.  The receipt is a COSE_Sign1
whose payload is the Merkle root and whose unprotected header carries the
inclusion proof (RFC 9162 SHA-256).

Receipts are verifiable offline — a verifier needs only the receipt bytes,
the leaf entry hex, and the log's public key.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Union

from scitt_cose import (
    build_receipt,
    verify_receipt,
    ReceiptResult,
    attach_receipts,
    extract_receipts,
    merkle_root,
    inclusion_proof,
)

PemLike = Union[bytes, str]


def make_receipt(
    leaf_entry_hex: str,
    leaf_index: int,
    tree_entries_hex: list[str],
    log_private_key_pem: PemLike,
) -> bytes:
    """Create a COSE Receipt for a leaf in the Merkle tree.

    Parameters
    ----------
    leaf_entry_hex:
        Hex of the entry bytes at ``leaf_index``.
    leaf_index:
        0-based position of the leaf in the tree.
    tree_entries_hex:
        The full ordered list of entry hex strings.
    log_private_key_pem:
        Ed25519 private key (PEM) of the transparency log.

    Returns
    -------
    bytes
        CBOR tag-18 COSE Receipt.
    """
    return build_receipt(
        leaf_entry_hex=leaf_entry_hex,
        leaf_index=leaf_index,
        tree_entries_hex=tree_entries_hex,
        alg="EdDSA",
        log_private_key_pem=log_private_key_pem,
    )


def check_receipt(
    receipt: bytes,
    leaf_entry_hex: str,
    log_public_key_pem: PemLike,
) -> ReceiptResult:
    """Verify a COSE Receipt against the log's public key.

    Returns a :class:`ReceiptResult` with ``ok=True`` if the inclusion proof
    reconstructs the Merkle root and the log's signature verifies.
    """
    return verify_receipt(
        receipt,
        leaf_entry_hex=leaf_entry_hex,
        log_public_key_pem=log_public_key_pem,
    )


def make_transparent_statement(
    signed_statement: bytes,
    receipt: bytes,
) -> bytes:
    """Attach a receipt to a Signed Statement, producing a Transparent Statement.

    The receipt is placed in the unprotected header at label 394 per
    RFC 9943 / draft-ietf-cose-merkle-tree-proofs.
    """
    return attach_receipts(signed_statement, [receipt])


def get_receipts_from_statement(transparent_statement: bytes) -> list[bytes]:
    """Extract receipts from a Transparent Statement."""
    return extract_receipts(transparent_statement)
