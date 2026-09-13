# Quick Start

A complete, working example in 5 minutes.

## 1. Generate keys

```bash
openssl genpkey -algorithm ed25519 -out ts-key.pem
openssl genpkey -algorithm ed25519 -out card-key.pem

# Extract public keys (for verifiers)
openssl pkey -in ts-key.pem -pubout -out ts-key.pub.pem
openssl pkey -in card-key.pem -pubout -out card-key.pub.pem
```

## 2. Create a Transparency Service

```python
from csoai_scitt_ts import TransparencyService

ts = TransparencyService(
    db_path="scitt.db",
    log_private_key_pem=open("ts-key.pem", "rb").read(),
)
```

This creates (or opens) a SQLite-backed log at `scitt.db` and uses your TS key to sign Merkle roots.

## 3. Sign a measurement card

```python
from csoai_scitt_ts import card_to_signed_statement

card = {
    "card_id": "card-2026-09-13-001",
    "model": "gpt-4o",
    "axes": {
        "safety": 0.92,
        "provenance": 0.85,
        "jail": 0.88,
    },
    "composite": 0.883,
    "log_hash": "sha256:abc123...",
}

statement = card_to_signed_statement(
    card,
    private_key_pem=open("card-key.pem", "rb").read(),
    issuer="did:web:csoai.org#card-attestation-1",
)
```

This produces a COSE_Sign1 Signed Statement (RFC 9052, EdDSA algorithm `-8`).

## 4. Register and get a receipt

```python
result = ts.register(statement)

print(f"Entry ID:   {result.entry_id}")
print(f"Tree size:  {result.tree_size}")
print(f"Merkle root: {result.merkle_root_hex}")
print(f"Receipt:    {len(result.receipt)} bytes (COSE)")
```

Each registration appends to the Merkle log and returns a receipt with an inclusion proof.

## 5. Verify offline

An auditor — with no access to the TS — can verify a receipt:

```python
from csoai_scitt_ts import verify_csoai_receipt

# The auditor knows:
# - the receipt bytes (from the issuer)
# - the leaf entry hex (the SHA-256 of the statement)
# - the TS public key (published in `/.well-known/scitt-keys`)

verification = verify_csoai_receipt(
    receipt_bytes=result.receipt,
    leaf_hash_hex=result.leaf_hash_hex,
    log_public_key_pem=open("ts-key.pub.pem", "rb").read(),
)

print(verification.ok)  # True or False
```

If `ok=True`, the receipt is cryptographically valid: the leaf is in the Merkle tree at the claimed tree_size, signed by the TS key.

## Full example

```python
from csoai_scitt_ts import (
    TransparencyService,
    card_to_signed_statement,
    verify_csoai_receipt,
)

# Setup
ts = TransparencyService(
    db_path="scitt.db",
    log_private_key_pem=open("ts-key.pem", "rb").read(),
)
card_key = open("card-key.pem", "rb").read()

# Sign
card = {"card_id": "card-001", "model": "gpt-4o", "composite": 0.88}
statement = card_to_signed_statement(card, private_key_pem=card_key)

# Register
result = ts.register(statement)
print(f"Registered as entry #{result.entry_id}, tree size {result.tree_size}")

# Verify
v = verify_csoai_receipt(
    receipt_bytes=result.receipt,
    leaf_hash_hex=result.leaf_hash_hex,
    log_public_key_pem=open("ts-key.pub.pem", "rb").read(),
)
assert v.ok
print("✓ Receipt verified offline")
```

## Run the test suite

```bash
python -m pytest tests/ -v
```

31 tests should pass.

## What's in a receipt?

Each receipt contains:

1. **TS signature** over the inclusion proof (proves the TS vouches for inclusion)
2. **Inclusion proof** — RFC 9162 Merkle path from leaf to tree root
3. **tree_size** — pinned at registration time (immutability)
4. **leaf_hash** — the SHA-256(0x00 || statement) you registered

## Next steps

- [Concepts](concepts.md) — understand SCITT fundamentals before you build
- [HTTP API](../guide/architecture.md) — for production deployments
- [Integration](../examples/integration.md) — wire this into your pipeline
