# SPDX-License-Identifier: MIT
"""Minimal HTTP API for the CSOAI SCITT Transparency Service.

Endpoints::

    POST /register          — Register a CSOAI measurement card as a SCITT Signed Statement
    GET  /entries/{id}      — Retrieve a registered entry by id
    GET  /receipt/{id}      — Get the COSE Receipt for an entry
    GET  /tree              — Current tree size and Merkle root
    GET  /health            — Health check

Uses the standard library ``http.server`` — no external web framework required.
"""
from __future__ import annotations

import base64
import json
import re
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Any

from .service import TransparencyService
from .statement import card_to_signed_statement


class _Handler(BaseHTTPRequestHandler):
    """HTTP request handler for the SCITT Transparency Service."""

    # Set by the factory; shared across all requests.
    ts: TransparencyService
    private_key_pem: bytes

    def do_GET(self) -> None:
        if self.path == "/health":
            self._json(200, {"status": "ok", "tree_size": self.ts.tree_size})
            return
        if self.path == "/tree":
            self._json(200, {
                "tree_size": self.ts.tree_size,
                "merkle_root": self.ts.merkle_root,
            })
            return

        m = re.match(r"^/entries/(\d+)$", self.path)
        if m:
            entry_id = int(m.group(1))
            entry = self.ts.get_entry(entry_id)
            if entry is None:
                self._json(404, {"error": f"entry {entry_id} not found"})
                return
            self._json(200, {
                "entry_id": entry["entry_id"],
                "leaf_hash": entry["leaf_hash"],
                "created_at": entry["created_at"],
                "statement_b64": base64.b64encode(entry["statement"]).decode(),
            })
            return

        m = re.match(r"^/receipt/(\d+)$", self.path)
        if m:
            entry_id = int(m.group(1))
            receipt = self.ts.generate_receipt(entry_id)
            if receipt is None:
                self._json(404, {"error": f"entry {entry_id} not found"})
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/cbor")
            self.end_headers()
            self.wfile.write(receipt)
            return

        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path == "/register":
            content_len = int(self.headers.get("Content-Length", 0))
            if content_len == 0:
                self._json(400, {"error": "empty request body"})
                return
            body = self.rfile.read(content_len)
            try:
                card = json.loads(body)
            except json.JSONDecodeError as exc:
                self._json(400, {"error": f"invalid JSON: {exc}"})
                return
            if not isinstance(card, dict):
                self._json(400, {"error": "request body must be a JSON object"})
                return

            # Sign the card as a SCITT Signed Statement.
            try:
                signed_stmt = card_to_signed_statement(card, private_key_pem=self.private_key_pem)
            except Exception as exc:
                self._json(500, {"error": f"signing failed: {exc}"})
                return

            # Register with the Transparency Service.
            try:
                result = self.ts.register(signed_stmt)
            except Exception as exc:
                self._json(500, {"error": f"registration failed: {exc}"})
                return

            self._json(201, {
                "entry_id": result.entry_id,
                "leaf_hash": result.leaf_hash_hex,
                "tree_size": result.tree_size,
                "merkle_root": result.merkle_root_hex,
                "receipt_b64": base64.b64encode(result.receipt).decode(),
                "statement_b64": base64.b64encode(signed_stmt).decode(),
            })
            return

        self._json(404, {"error": "not found"})

    def _json(self, status: int, data: Any) -> None:
        body = json.dumps(data, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr logging (optional).
        pass


def create_app(
    ts: TransparencyService,
    private_key_pem: bytes,
) -> type[BaseHTTPRequestHandler]:
    """Create an HTTP handler class bound to a TransparencyService instance."""
    class BoundHandler(_Handler):
        pass
    BoundHandler.ts = ts
    BoundHandler.private_key_pem = private_key_pem
    return BoundHandler


def run_server(
    host: str = "0.0.0.0",
    port: int = 8443,
    db_path: str = ":memory:",
    log_private_key_pem: bytes | None = None,
) -> None:
    """Start the SCITT Transparency Service HTTP server.

    If ``log_private_key_pem`` is not provided, a fresh Ed25519 key is generated
    (for demo/testing purposes).
    """
    if log_private_key_pem is None:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.hazmat.primitives import serialization
        sk = ed25519.Ed25519PrivateKey.generate()
        log_private_key_pem = sk.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    ts = TransparencyService(db_path, log_private_key_pem)
    handler = create_app(ts, log_private_key_pem)
    server = HTTPServer((host, port), handler)
    print(f"CSOAI SCITT Transparency Service listening on {host}:{port}")
    print(f"  Log public key (PEM):\n{ts.log_public_key_pem().decode()}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        ts.close()
        server.server_close()
