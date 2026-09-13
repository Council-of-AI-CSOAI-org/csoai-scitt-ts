# SPDX-License-Identifier: MIT
"""Tests for the CSOAI SCITT Transparency Service.

Tests cover:
1. Statement creation from CSOAI measurement cards
2. Registration with the transparency service
3. Receipt generation and verification
4. Merkle tree consistency
5. End-to-end HTTP API flow
6. Edge cases (empty tree, multiple entries, consistency proofs)
"""
from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
from http.server import HTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

from scitt_cose import (
    merkle_root,
    inclusion_proof,
    verify_inclusion,
    consistency_proof,
    verify_consistency,
    parse_signed_statement,
    leaf_hash,
)

from csoai_scitt_ts.statement import (
    canonical_card_bytes,
    card_subject,
    card_to_signed_statement,
    parse_card_statement,
)
from csoai_scitt_ts.service import TransparencyService
from csoai_scitt_ts.receipt import (
    make_receipt,
    check_receipt,
    make_transparent_statement,
    get_receipts_from_statement,
)
from csoai_scitt_ts.verify import verify_csoai_receipt
from csoai_scitt_ts.api import create_app


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def issuer_key():
    """Generate a fresh Ed25519 key pair for signing measurement cards."""
    sk = ed25519.Ed25519PrivateKey.generate()
    priv = sk.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub = sk.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv, pub


@pytest.fixture
def log_key():
    """Generate a fresh Ed25519 key pair for the transparency log."""
    sk = ed25519.Ed25519PrivateKey.generate()
    priv = sk.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub = sk.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv, pub


@pytest.fixture
def sample_card():
    """A realistic CSOAI measurement card."""
    return {
        "card_id": "CARD-2026-001",
        "subject": "https://meok.ai/product/quantum-shield",
        "issuer": "https://csoai.org",
        "axes": [
            {"name": "robustness", "score": 0.87, "confidence": 0.92},
            {"name": "explainability", "score": 0.74, "confidence": 0.88},
            {"name": "fairness", "score": 0.91, "confidence": 0.85},
        ],
        "overall_score": 0.84,
        "methodology": "DEFONEOS-SEAL-v3",
        "timestamp": "2026-09-12T14:30:00Z",
        "signer_id": "csoai-council-bft",
    }


@pytest.fixture
def ts(log_key):
    """Create an in-memory TransparencyService."""
    priv, _ = log_key
    service = TransparencyService(":memory:", priv)
    yield service
    service.close()


# ---------------------------------------------------------------------------
# Test: Card serialization
# ---------------------------------------------------------------------------

class TestCardSerialization:
    def test_canonical_deterministic(self, sample_card):
        """Canonical JSON must be deterministic regardless of input key order."""
        shuffled = dict(reversed(list(sample_card.items())))
        assert canonical_card_bytes(sample_card) == canonical_card_bytes(shuffled)

    def test_canonical_sorted_keys(self, sample_card):
        b = canonical_card_bytes(sample_card)
        parsed = json.loads(b)
        keys = list(parsed.keys())
        assert keys == sorted(keys)

    def test_card_subject_from_id(self, sample_card):
        assert card_subject(sample_card) == "CARD-2026-001"

    def test_card_subject_fallback(self):
        card = {"foo": "bar"}
        subj = card_subject(card)
        assert len(subj) == 16  # SHA-256 hex prefix


# ---------------------------------------------------------------------------
# Test: Signed Statement creation
# ---------------------------------------------------------------------------

class TestSignedStatement:
    def test_create_and_parse(self, sample_card, issuer_key):
        priv, pub = issuer_key
        stmt = card_to_signed_statement(sample_card, private_key_pem=priv)
        assert isinstance(stmt, bytes)
        assert len(stmt) > 0

        # Parse and verify
        parsed = parse_card_statement(stmt, public_key_pem=pub)
        assert parsed["signature_verified"] is True
        assert parsed["issuer"] == "https://csoai.org"
        assert parsed["subject"] == "CARD-2026-001"
        assert "measurement-card" in parsed["content_type"]

    def test_payload_is_valid_json(self, sample_card, issuer_key):
        priv, pub = issuer_key
        stmt = card_to_signed_statement(sample_card, private_key_pem=priv)
        parsed = parse_card_statement(stmt, public_key_pem=pub)
        card_json = json.loads(parsed["payload"])
        assert card_json["card_id"] == "CARD-2026-001"
        assert card_json["overall_score"] == 0.84

    def test_wrong_key_fails(self, sample_card, issuer_key):
        priv, _ = issuer_key
        stmt = card_to_signed_statement(sample_card, private_key_pem=priv)

        # Generate a different key for verification
        other_sk = ed25519.Ed25519PrivateKey.generate()
        other_pub = other_sk.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        parsed = parse_card_statement(stmt, public_key_pem=other_pub)
        assert parsed["signature_verified"] is False


# ---------------------------------------------------------------------------
# Test: Transparency Service
# ---------------------------------------------------------------------------

class TestTransparencyService:
    def test_initial_state(self, ts):
        assert ts.tree_size == 0
        # Empty tree root = SHA-256("")
        assert ts.merkle_root == hashlib.sha256(b"").hexdigest()

    def test_register_single(self, ts, sample_card, issuer_key):
        priv, _ = issuer_key
        stmt = card_to_signed_statement(sample_card, private_key_pem=priv)
        result = ts.register(stmt)

        assert result.entry_id == 1
        assert result.tree_size == 1
        assert len(result.leaf_hash_hex) == 64  # SHA-256 hex
        assert len(result.merkle_root_hex) == 64
        assert isinstance(result.receipt, bytes)
        assert len(result.receipt) > 0

    def test_register_multiple(self, ts, issuer_key):
        priv, _ = issuer_key
        results = []
        for i in range(5):
            card = {"card_id": f"CARD-{i:04d}", "score": i * 0.1}
            stmt = card_to_signed_statement(card, private_key_pem=priv)
            r = ts.register(stmt)
            results.append(r)

        assert ts.tree_size == 5
        # Entry ids are sequential
        for i, r in enumerate(results):
            assert r.entry_id == i + 1
            assert r.tree_size == i + 1

        # Each new registration changes the root
        roots = [r.merkle_root_hex for r in results]
        assert len(set(roots)) == 5  # all unique

    def test_get_entry(self, ts, sample_card, issuer_key):
        priv, _ = issuer_key
        stmt = card_to_signed_statement(sample_card, private_key_pem=priv)
        ts.register(stmt)

        entry = ts.get_entry(1)
        assert entry is not None
        assert entry["entry_id"] == 1
        assert entry["statement"] == stmt
        assert entry["created_at"] > 0

    def test_get_nonexistent_entry(self, ts):
        assert ts.get_entry(999) is None


# ---------------------------------------------------------------------------
# Test: Receipt generation and verification
# ---------------------------------------------------------------------------

class TestReceiptVerification:
    def test_receipt_verifies(self, ts, sample_card, issuer_key, log_key):
        """Register a card, then verify the receipt independently."""
        issuer_priv, _ = issuer_key
        _, log_pub = log_key

        stmt = card_to_signed_statement(sample_card, private_key_pem=issuer_priv)
        result = ts.register(stmt)

        # Verify the receipt
        vr = verify_csoai_receipt(
            result.receipt,
            leaf_entry_hex=stmt.hex(),
            log_public_key_pem=log_pub,
        )
        assert vr.receipt_ok is True
        assert vr.merkle_root == result.merkle_root_hex
        assert vr.tree_size == 1
        assert vr.leaf_index == 0
        assert len(vr.errors) == 0

    def test_receipt_wrong_leaf_fails(self, ts, sample_card, issuer_key, log_key):
        """Receipt verification fails if the leaf entry doesn't match."""
        issuer_priv, _ = issuer_key
        _, log_pub = log_key

        stmt = card_to_signed_statement(sample_card, private_key_pem=issuer_priv)
        result = ts.register(stmt)

        # Use a different leaf entry
        wrong_leaf = hashlib.sha256(b"wrong").hexdigest()
        vr = verify_csoai_receipt(
            result.receipt,
            leaf_entry_hex=wrong_leaf,
            log_public_key_pem=log_pub,
        )
        assert vr.receipt_ok is False
        assert len(vr.errors) > 0

    def test_receipt_wrong_key_fails(self, ts, sample_card, issuer_key):
        """Receipt verification fails with the wrong log key."""
        issuer_priv, _ = issuer_key

        stmt = card_to_signed_statement(sample_card, private_key_pem=issuer_priv)
        result = ts.register(stmt)

        # Generate a different log key
        wrong_sk = ed25519.Ed25519PrivateKey.generate()
        wrong_pub = wrong_sk.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        vr = verify_csoai_receipt(
            result.receipt,
            leaf_entry_hex=stmt.hex(),
            log_public_key_pem=wrong_pub,
        )
        assert vr.receipt_ok is False

    def test_multiple_entries_receipts(self, ts, issuer_key, log_key):
        """All receipts for a multi-entry tree verify correctly."""
        issuer_priv, _ = issuer_key
        _, log_pub = log_key

        stmts = []
        results = []
        for i in range(4):
            card = {"card_id": f"CARD-{i:04d}", "score": i * 0.2}
            stmt = card_to_signed_statement(card, private_key_pem=issuer_priv)
            r = ts.register(stmt)
            stmts.append(stmt)
            results.append(r)

        # Verify all 4 receipts
        # Each receipt was generated at registration time, so tree_size == entry position
        for i, (stmt, result) in enumerate(zip(stmts, results)):
            vr = verify_csoai_receipt(
                result.receipt,
                leaf_entry_hex=stmt.hex(),
                log_public_key_pem=log_pub,
            )
            assert vr.receipt_ok is True, f"Receipt {i} failed: {vr.errors}"
            assert vr.tree_size == i + 1  # tree size at registration time
            assert vr.leaf_index == i

    def test_regenerate_receipt(self, ts, sample_card, issuer_key, log_key):
        """Re-generating a receipt for an existing entry still verifies."""
        issuer_priv, _ = issuer_key
        _, log_pub = log_key

        stmt = card_to_signed_statement(sample_card, private_key_pem=issuer_priv)
        ts.register(stmt)

        # Register a second entry so the tree grows
        card2 = {"card_id": "CARD-002", "score": 0.5}
        stmt2 = card_to_signed_statement(card2, private_key_pem=issuer_priv)
        ts.register(stmt2)

        # Re-generate receipt for entry 1 (now tree size is 2)
        new_receipt = ts.generate_receipt(1)
        assert new_receipt is not None

        vr = verify_csoai_receipt(
            new_receipt,
            leaf_entry_hex=stmt.hex(),
            log_public_key_pem=log_pub,
        )
        assert vr.receipt_ok is True
        assert vr.tree_size == 2


# ---------------------------------------------------------------------------
# Test: Transparent Statement (statement + receipt)
# ---------------------------------------------------------------------------

class TestTransparentStatement:
    def test_attach_and_extract(self, ts, sample_card, issuer_key, log_key):
        issuer_priv, _ = issuer_key
        _, log_pub = log_key

        stmt = card_to_signed_statement(sample_card, private_key_pem=issuer_priv)
        result = ts.register(stmt)

        # Create transparent statement
        transparent = make_transparent_statement(stmt, result.receipt)
        assert isinstance(transparent, bytes)

        # Extract receipts
        receipts = get_receipts_from_statement(transparent)
        assert len(receipts) == 1

        # The original statement payload is still accessible
        parsed = parse_signed_statement(transparent)
        # (no key → unverified path)
        assert parsed["unverified"] is not None
        assert parsed["unverified"]["issuer"] == "https://csoai.org"


# ---------------------------------------------------------------------------
# Test: Merkle consistency proofs
# ---------------------------------------------------------------------------

class TestMerkleConsistency:
    def test_consistency_proof_between_sizes(self, ts, issuer_key):
        """Prove that a smaller tree is a prefix of a larger tree."""
        issuer_priv, _ = issuer_key

        # Register 4 entries
        entries = []
        for i in range(4):
            card = {"card_id": f"CARD-{i:04d}", "score": i * 0.25}
            stmt = card_to_signed_statement(card, private_key_pem=issuer_priv)
            r = ts.register(stmt)
            entries.append(stmt)

        entry_hex_list = ts.get_all_entry_hex_list()

        # Prove tree of size 2 is consistent with tree of size 4
        root_2 = merkle_root(entry_hex_list[:2])
        root_4 = merkle_root(entry_hex_list)

        proof = consistency_proof(entry_hex_list, 2, 4)
        assert verify_consistency(root_2, root_4, 2, 4, proof)

    def test_inclusion_proof_manual(self, ts, issuer_key):
        """Verify an inclusion proof using the raw Merkle primitives."""
        issuer_priv, _ = issuer_key

        entries = []
        for i in range(3):
            card = {"card_id": f"CARD-{i:04d}", "value": i}
            stmt = card_to_signed_statement(card, private_key_pem=issuer_priv)
            ts.register(stmt)

        entry_hex_list = ts.get_all_entry_hex_list()
        root = merkle_root(entry_hex_list)

        # Verify inclusion for entry at index 1
        proof = inclusion_proof(entry_hex_list, 1)
        assert verify_inclusion(entry_hex_list[1], 1, 3, proof, root)


# ---------------------------------------------------------------------------
# Test: HTTP API
# ---------------------------------------------------------------------------

class TestHTTPAPI:
    @pytest.fixture
    def api_server(self, log_key):
        """Start the HTTP API in a background thread."""
        priv, pub = log_key
        ts = TransparencyService(":memory:", priv)
        handler = create_app(ts, priv)
        server = HTTPServer(("127.0.0.1", 0), handler)  # port 0 = auto-assign
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        yield server, port, ts, pub
        server.shutdown()
        ts.close()

    def test_health(self, api_server):
        _, port, _, _ = api_server
        resp = urlopen(f"http://127.0.0.1:{port}/health")
        data = json.loads(resp.read())
        assert data["status"] == "ok"
        assert data["tree_size"] == 0

    def test_tree_endpoint(self, api_server):
        _, port, _, _ = api_server
        resp = urlopen(f"http://127.0.0.1:{port}/tree")
        data = json.loads(resp.read())
        assert data["tree_size"] == 0
        assert len(data["merkle_root"]) == 64

    def test_register_and_retrieve(self, api_server, sample_card):
        _, port, _, _ = api_server

        # Register
        body = json.dumps(sample_card).encode()
        req = Request(
            f"http://127.0.0.1:{port}/register",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        resp = urlopen(req)
        assert resp.status == 201
        data = json.loads(resp.read())
        assert data["entry_id"] == 1
        assert data["tree_size"] == 1
        assert "receipt_b64" in data
        assert "statement_b64" in data

        # Retrieve entry
        resp2 = urlopen(f"http://127.0.0.1:{port}/entries/1")
        entry = json.loads(resp2.read())
        assert entry["entry_id"] == 1
        assert "statement_b64" in entry

    def test_register_then_receipt_endpoint(self, api_server, sample_card):
        _, port, _, _ = api_server

        body = json.dumps(sample_card).encode()
        req = Request(
            f"http://127.0.0.1:{port}/register",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        urlopen(req)

        # Get receipt
        resp = urlopen(f"http://127.0.0.1:{port}/receipt/1")
        assert resp.headers["Content-Type"] == "application/cbor"
        receipt_bytes = resp.read()
        assert len(receipt_bytes) > 0

    def test_register_invalid_json(self, api_server):
        _, port, _, _ = api_server
        req = Request(
            f"http://127.0.0.1:{port}/register",
            data=b"not json",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urlopen(req)
            assert False, "Should have raised HTTPError"
        except HTTPError as e:
            assert e.code == 400

    def test_404_for_unknown_entry(self, api_server):
        _, port, _, _ = api_server
        try:
            urlopen(f"http://127.0.0.1:{port}/entries/999")
            assert False, "Should have raised HTTPError"
        except HTTPError as e:
            assert e.code == 404


# ---------------------------------------------------------------------------
# Test: End-to-end flow
# ---------------------------------------------------------------------------

class TestEndToEnd:
    def test_full_flow(self, issuer_key, log_key):
        """Complete end-to-end: create card → sign → register → get receipt → verify."""
        issuer_priv, issuer_pub = issuer_key
        log_priv, log_pub = log_key

        # 1. Create a measurement card
        card = {
            "card_id": "E2E-TEST-001",
            "subject": "https://example.com/ai-model-v2",
            "axes": [
                {"name": "safety", "score": 0.95},
                {"name": "transparency", "score": 0.88},
            ],
            "methodology": "CSOAI-DEFONEOS-v3",
        }

        # 2. Sign it as a SCITT Signed Statement
        stmt = card_to_signed_statement(card, private_key_pem=issuer_priv)
        assert len(stmt) > 0

        # 3. Register with the Transparency Service
        ts = TransparencyService(":memory:", log_priv)
        try:
            result = ts.register(stmt)
            assert result.entry_id == 1
            assert result.tree_size == 1

            # 4. Verify the receipt (offline, no TS needed)
            vr = verify_csoai_receipt(
                result.receipt,
                leaf_entry_hex=stmt.hex(),
                log_public_key_pem=log_pub,
            )
            assert vr.receipt_ok is True
            assert vr.merkle_root == result.merkle_root_hex
            assert vr.tree_size == 1
            assert vr.leaf_index == 0

            # 5. Create a Transparent Statement (statement + receipt)
            transparent = make_transparent_statement(stmt, result.receipt)
            receipts = get_receipts_from_statement(transparent)
            assert len(receipts) == 1

            # 6. Verify the statement signature
            parsed = parse_card_statement(stmt, public_key_pem=issuer_pub)
            assert parsed["signature_verified"] is True
            assert parsed["issuer"] == "https://csoai.org"
            assert parsed["subject"] == "E2E-TEST-001"

            # 7. Verify the payload contains the original card
            payload_card = json.loads(parsed["payload"])
            assert payload_card["card_id"] == "E2E-TEST-001"
            assert payload_card["axes"][0]["name"] == "safety"

            # 8. Verify the log public key is accessible
            log_pub_pem = ts.log_public_key_pem()
            assert b"PUBLIC KEY" in log_pub_pem

        finally:
            ts.close()

    def test_sequential_registrations_grow_tree(self, issuer_key, log_key):
        """Multiple registrations produce a growing, consistent Merkle tree."""
        issuer_priv, _ = issuer_key
        log_priv, log_pub = log_key

        ts = TransparencyService(":memory:", log_priv)
        try:
            stmts = []
            results = []
            for i in range(8):
                card = {"card_id": f"BATCH-{i:03d}", "value": i * 11}
                stmt = card_to_signed_statement(card, private_key_pem=issuer_priv)
                r = ts.register(stmt)
                stmts.append(stmt)
                results.append(r)

            assert ts.tree_size == 8

            # Every receipt verifies (tree size at registration time)
            for i, (stmt, r) in enumerate(zip(stmts, results)):
                vr = verify_csoai_receipt(
                    r.receipt,
                    leaf_entry_hex=stmt.hex(),
                    log_public_key_pem=log_pub,
                )
                assert vr.receipt_ok is True, f"Entry {i} receipt failed: {vr.errors}"
                assert vr.tree_size == i + 1  # tree size at registration time

        finally:
            ts.close()


# ---------------------------------------------------------------------------
# Test: Edge cases
# ---------------------------------------------------------------------------

class TestEdgeCases:
    def test_empty_card(self, issuer_key, log_key):
        """An empty dict card still works end-to-end."""
        issuer_priv, _ = issuer_key
        log_priv, log_pub = log_key

        ts = TransparencyService(":memory:", log_priv)
        try:
            stmt = card_to_signed_statement({}, private_key_pem=issuer_priv)
            result = ts.register(stmt)
            assert result.entry_id == 1

            vr = verify_csoai_receipt(
                result.receipt,
                leaf_entry_hex=stmt.hex(),
                log_public_key_pem=log_pub,
            )
            assert vr.receipt_ok is True
        finally:
            ts.close()

    def test_card_with_unicode(self, issuer_key, log_key):
        """Cards with Unicode content work correctly."""
        issuer_priv, _ = issuer_key
        log_priv, log_pub = log_key

        card = {"name": "G\u00f6del's theorem", "emoji": "\U0001f9e0"}
        ts = TransparencyService(":memory:", log_priv)
        try:
            stmt = card_to_signed_statement(card, private_key_pem=issuer_priv)
            result = ts.register(stmt)

            vr = verify_csoai_receipt(
                result.receipt,
                leaf_entry_hex=stmt.hex(),
                log_public_key_pem=log_pub,
            )
            assert vr.receipt_ok is True
        finally:
            ts.close()

    def test_log_public_key_pem(self, log_key):
        """The TS exposes the log's public key in PEM format."""
        priv, pub = log_key
        ts = TransparencyService(":memory:", priv)
        try:
            ts_pub = ts.log_public_key_pem()
            assert ts_pub == pub
        finally:
            ts.close()
