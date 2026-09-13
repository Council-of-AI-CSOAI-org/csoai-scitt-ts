# Programmatic Usage

The most common pattern: sign a measurement card, register it, get a receipt.

## Minimal example

```python
from csoai_scitt_ts import (
    TransparencyService,
    card_to_signed_statement,
    verify_csoai_receipt,
)

# Setup
ts = TransparencyService(db_path="scitt.db", log_private_key_pem=open("ts-key.pem", "rb").read())
card_key_pem = open("card-key.pem", "rb").read()

# Sign
card = {
    "card_id": "card-001",
    "model": "gpt-4o",
    "axes": {"safety": 0.92, "provenance": 0.85},
    "composite": 0.885,
}
statement = card_to_signed_statement(card, private_key_pem=card_key_pem)

# Register
result = ts.register(statement)

# Get the receipt for the issuer
receipt_bytes = result.receipt
leaf_hash = result.leaf_hash_hex
print(f"Receipt: {len(receipt_bytes)} bytes")
print(f"Leaf hash: {leaf_hash}")
print(f"Tree size: {result.tree_size}")
```

## End-to-end audit

```python
# Auditor scenario: regulator receives a "Transparent Statement" from CSOAI
# They have nothing but the file and a pinned TS public key.

transparent_bytes = open("received.cose", "rb").read()
ts_pubkey = open("ts-key.pub.pem", "rb").read()

# 1. Parse the issuer signature (using issuer's public key)
issuer_pubkey = open("issuer-key.pub.pem", "rb").read()  # trust anchor
issuer_verified = verify_issuer_signature(transparent_bytes, issuer_pubkey)

# 2. Extract and verify receipts
receipts = get_receipts_from_statement(transparent_bytes)
for receipt in receipts:
    # Compute the leaf hash from the statement
    leaf_hash = compute_leaf_hash(transparent_bytes)
    v = verify_csoai_receipt(receipt, leaf_hash, ts_pubkey)
    if v.ok:
        print(f"✓ Valid receipt at tree_size {v.tree_size}")
        break
```

## Batched registration

For efficiency, register many statements in a loop:

```python
import json
from pathlib import Path

def register_corpus(ts, card_dir):
    """Register every JSON card in a directory."""
    results = []
    for card_path in sorted(Path(card_dir).glob("*.json")):
        card = json.loads(card_path.read_text())

        statement = card_to_signed_statement(card, private_key_pem=card_key)

        result = ts.register(statement)
        results.append({
            "card_path": str(card_path),
            "entry_id": result.entry_id,
            "leaf_hash": result.leaf_hash_hex,
            "tree_size": result.tree_size,
            "receipt": result.receipt,
        })
        print(f"Registered: {card_path.name} → entry {result.entry_id}")

    return results

results = register_corpus(ts, "cards/")
print(f"Total: {len(results)} cards, final tree size {ts.tree_size}")
```

## With explicit issuer/subject

```python
statement = card_to_signed_statement(
    card,
    private_key_pem=key,
    issuer="did:web:csoai.org#card-attestation-1",
    subject="gpt-4o-safety-2026-09-13-run42",
    content_type="application/vnd.csoai.measurement-card+json",
    extra_cwt_claims={
        6: 1757760000,  # iat: 2026-09-13T12:00:00Z
        7: "urn:uuid:12345678-1234-5678-1234-567812345678",  # cti: unique ID
    },
)
```

## Custom card schema

If you have a different card structure, override `subject` and `content_type`:

```python
# For a dataset manifest
manifest = {
    "id": "dataset-2026-09-13",
    "rows": 10000,
    "sha256": "abc123...",
}

statement = card_to_signed_statement(
    manifest,
    private_key_pem=key,
    subject="dataset-2026-09-13",
    content_type="application/vnd.csoai.dataset-manifest+json",
)
```

## Re-issue receipts after key rotation

```python
# If you rotated the TS key, old receipts are still valid
# (they prove inclusion at the original tree state)
# To re-issue with the new key:
from scitt_cose import regenerate_receipt, extract_inclusion_proof

old_receipt = open("old-receipt.cose", "rb").read()
old_leaf_hash = parse_receipt_for_leaf(old_receipt)

# Get the original tree state (from when the statement was registered)
original_index = entry_id - 1  # 0-indexed
all_leaves = get_all_leaves_from_db(ts.db)

new_receipt = regenerate_receipt(
    leaf_hash=old_leaf_hash,
    inclusion_proof=extract_inclusion_proof(old_leaf_hash, original_index, all_leaves),
    tree_size=entry_id,
    log_private_key_pem=new_ts_key,
)
```

## Async / concurrent

```python
import asyncio
from concurrent.futures import ThreadPoolExecutor

def register_one(card):
    statement = card_to_signed_statement(card, private_key_pem=key)
    return ts.register(statement)

# Register 100 cards concurrently
cards = load_many_cards()  # your loader
with ThreadPoolExecutor(max_workers=4) as executor:
    futures = [executor.submit(register_one, c) for c in cards]
    results = [f.result() for f in futures]

print(f"Registered {len(results)} cards")
print(f"Final tree size: {ts.tree_size}")
```

The service is thread-safe — `register()` holds a mutex but reads are unmutated.

## Multiple TS for diversity

```python
# Register with your own TS AND with a public one (like DataTrails)
own_ts = TransparencyService(db_path="own.db", log_private_key_pem=own_key)
external_ts_url = "https://api.datatrails.ai/audit/v1/ts"

# Internal TS
internal_result = own_ts.register(statement)

# External TS
external_result = requests.post(
    f"{external_ts_url}/entries",
    data=statement,
    headers={"Content-Type": "application/scitt-statement+cose"},
).json()

# Both receipts go to the relying party
transparent = make_transparent_statement(statement, [
    internal_result.receipt,
    bytes.fromhex(external_result["receipt"]),
])
```

An auditor can then verify either — for availability or for diversity guarantees.

## See also

- [Quick Start](../getting-started/quickstart.md) — the 5-minute intro
- [HTTP API](http-api.md) — for when you need REST endpoints
- [Integration](integration.md) — wiring into existing systems
