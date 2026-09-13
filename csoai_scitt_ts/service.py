# SPDX-License-Identifier: MIT
"""Minimal SCITT Transparency Service backed by an append-only Merkle log.

The Transparency Service (TS) is the core of SCITT (RFC 9943).  It accepts
Signed Statements, appends them to an append-only Merkle tree, and returns
Registration Receipts containing inclusion proofs.

This implementation stores the log in SQLite (simple, portable, no external
database required).  The Merkle tree uses the RFC 9162 SHA-256 construction
(the same as Certificate Transparency v2), delegated to ``scitt_cose.merkle``.

Key design properties:

* **Append-only.** Entries are never deleted or reordered; new entries extend
  the tree and the Merkle root changes with every registration.
* **Deterministic.** Given the same sequence of signed statements, every
  replica produces the same Merkle root — enabling consistency proofs.
* **Ed25519-native.** The log signing key is Ed25519 (COSE alg -8), matching
  CSOAI's existing key infrastructure.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Union

import cbor2
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

from scitt_cose import (
    build_receipt,
    merkle_root,
    inclusion_proof,
    leaf_hash,
)

PemLike = Union[bytes, str]


@dataclass
class RegistrationResult:
    """Outcome of registering a Signed Statement with the TS."""

    entry_id: int
    leaf_hash_hex: str
    tree_size: int
    merkle_root_hex: str
    receipt: bytes  # COSE Receipt (CBOR tag-18)


class TransparencyService:
    """Append-only SCITT Transparency Service with SQLite storage.

    Parameters
    ----------
    db_path:
        Path to the SQLite database file.  Use ``":memory:"`` for testing.
    log_private_key_pem:
        Ed25519 private key (PEM) used to sign receipts and Merkle roots.
    """

    def __init__(self, db_path: str | Path, log_private_key_pem: PemLike) -> None:
        self._db_path = str(db_path)
        self._lock = threading.Lock()
        self._pem = log_private_key_pem if isinstance(log_private_key_pem, bytes) else log_private_key_pem.encode()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._init_schema()

    # -- lifecycle -----------------------------------------------------------

    def close(self) -> None:
        self._conn.close()

    # -- schema --------------------------------------------------------------

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS entries (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                leaf_hash   TEXT    NOT NULL,       -- hex(SHA-256(0x00 || entry_bytes))
                statement   BLOB    NOT NULL,       -- CBOR tag-18 COSE_Sign1
                entry_bytes BLOB    NOT NULL,       -- the raw bytes that were hashed
                created_at  REAL    NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_leaf_hash ON entries(leaf_hash);

            CREATE TABLE IF NOT EXISTS tree_state (
                id          INTEGER PRIMARY KEY CHECK (id = 1),
                tree_size   INTEGER NOT NULL,
                root_hex    TEXT    NOT NULL
            );
            """
        )
        # Seed the singleton tree-state row if absent.
        row = self._conn.execute("SELECT id FROM tree_state WHERE id = 1").fetchone()
        if row is None:
            self._conn.execute(
                "INSERT INTO tree_state (id, tree_size, root_hex) VALUES (1, 0, ?)",
                (hashlib.sha256(b"").hexdigest(),),
            )
            self._conn.commit()

    # -- public API ----------------------------------------------------------

    @property
    def tree_size(self) -> int:
        """Current number of entries in the log."""
        row = self._conn.execute("SELECT tree_size FROM tree_state WHERE id = 1").fetchone()
        return row[0] if row else 0

    @property
    def merkle_root(self) -> str:
        """Current Merkle root (hex)."""
        row = self._conn.execute("SELECT root_hex FROM tree_state WHERE id = 1").fetchone()
        return row[0] if row else hashlib.sha256(b"").hexdigest()

    def register(self, signed_statement: bytes) -> RegistrationResult:
        """Register a SCITT Signed Statement with the transparency log.

        1. Compute the leaf hash: ``SHA-256(0x00 || CBOR(signed_statement))``
           (RFC 9162 / RFC 6962 §2.1 leaf domain separation).
        2. Append to the SQLite log.
        3. Recompute the Merkle root over all entries.
        4. Generate an inclusion proof for this leaf.
        5. Mint a COSE Receipt (COSE_Sign1 over the root, carrying the proof).

        Returns a :class:`RegistrationResult` with the receipt.
        """
        with self._lock:
            # The entry bytes are the raw CBOR of the signed statement.
            entry_bytes = bytes(signed_statement)
            lh = hashlib.sha256(b"\x00" + entry_bytes).hexdigest()

            # Insert into the log.
            now = time.time()
            cur = self._conn.execute(
                "INSERT INTO entries (leaf_hash, statement, entry_bytes, created_at) VALUES (?, ?, ?, ?)",
                (lh, entry_bytes, entry_bytes, now),
            )
            entry_id = cur.lastrowid
            new_size = entry_id  # AUTOINCREMENT guarantees monotonic ids starting at 1.

            # Recompute the full Merkle root.
            all_entries = self._conn.execute(
                "SELECT entry_bytes FROM entries ORDER BY id ASC"
            ).fetchall()
            entry_hex_list = [row[0].hex() for row in all_entries]
            root_hex = merkle_root(entry_hex_list)

            # Update tree state.
            self._conn.execute(
                "UPDATE tree_state SET tree_size = ?, root_hex = ? WHERE id = 1",
                (new_size, root_hex),
            )
            self._conn.commit()

        # Generate inclusion proof (outside the lock — read-only over immutable entries).
        leaf_index = new_size - 1  # 0-based
        audit_path = inclusion_proof(entry_hex_list, leaf_index)

        # Mint COSE Receipt.
        receipt = build_receipt(
            leaf_entry_hex=entry_hex_list[leaf_index],
            leaf_index=leaf_index,
            tree_entries_hex=entry_hex_list,
            alg="EdDSA",
            log_private_key_pem=self._pem,
        )

        return RegistrationResult(
            entry_id=entry_id,
            leaf_hash_hex=lh,
            tree_size=new_size,
            merkle_root_hex=root_hex,
            receipt=receipt,
        )

    def get_entry(self, entry_id: int) -> dict | None:
        """Retrieve a registered entry by its 1-based id.

        Returns a dict with ``entry_id``, ``leaf_hash``, ``statement``,
        ``entry_bytes``, ``created_at``, or ``None`` if not found.
        """
        row = self._conn.execute(
            "SELECT id, leaf_hash, statement, entry_bytes, created_at FROM entries WHERE id = ?",
            (entry_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "entry_id": row[0],
            "leaf_hash": row[1],
            "statement": row[2],
            "entry_bytes": row[3],
            "created_at": row[4],
        }

    def get_leaf_hash(self, entry_id: int) -> str | None:
        """Return the leaf hash hex for a given entry, or None."""
        row = self._conn.execute(
            "SELECT leaf_hash FROM entries WHERE id = ?", (entry_id,)
        ).fetchone()
        return row[0] if row else None

    def get_all_entry_hex_list(self) -> list[str]:
        """Return the full ordered list of entry hex strings (for proof generation)."""
        rows = self._conn.execute(
            "SELECT entry_bytes FROM entries ORDER BY id ASC"
        ).fetchall()
        return [row[0].hex() for row in rows]

    def generate_receipt(self, entry_id: int) -> bytes | None:
        """Re-generate a receipt for an existing entry.

        Returns the COSE Receipt bytes, or None if the entry doesn't exist.
        """
        entry_hex_list = self.get_all_entry_hex_list()
        leaf_index = entry_id - 1
        if leaf_index < 0 or leaf_index >= len(entry_hex_list):
            return None
        return build_receipt(
            leaf_entry_hex=entry_hex_list[leaf_index],
            leaf_index=leaf_index,
            tree_entries_hex=entry_hex_list,
            alg="EdDSA",
            log_private_key_pem=self._pem,
        )

    def log_public_key_pem(self) -> bytes:
        """Return the log's Ed25519 public key in PEM format."""
        key = serialization.load_pem_private_key(self._pem, password=None)
        return key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
