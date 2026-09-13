# `receipt` — Receipt generation

Functions for assembling Transparent Statements (Signed Statement + receipts).

## `make_transparent_statement()`

Bundle one or more receipts with a Signed Statement.

```python
from csoai_scitt_ts import make_transparent_statement

transparent: bytes = make_transparent_statement(
    signed_statement: bytes,
    receipts: list[bytes],
)
```

**Returns:** a COSE_Sign1 with the same signature/payload as `signed_statement` but with the receipts added to the unprotected header at label 394 (`receipts`).

**Example:**

```python
result = ts.register(statement)
transparent = make_transparent_statement(
    signed_statement=statement,
    receipts=[result.receipt],
)

# Verifier gets one object containing both the statement and its proof
with open("transparent.cose", "wb") as f:
    f.write(transparent)
```

## `get_receipts_from_statement()`

Extract all receipts from a Transparent Statement.

```python
from csoai_scitt_ts import get_receipts_from_statement

receipts: list[bytes] = get_receipts_from_statement(transparent_statement: bytes)
```

**Returns:** an empty list if no receipts, otherwise a list of receipt COSE_Sign1 bytes.

**Example:**

```python
receipts = get_receipts_from_statement(transparent)
if not receipts:
    print("Statement was never registered")

for r in receipts:
    v = verify_csoai_receipt(r, leaf_hash, ts_key)
    print(f"Receipt OK: {v.ok}")
```

## What is a "Transparent Statement"?

A Signed Statement gets a `receipts` array in its unprotected header:

```cbor
protected:   { ... original protected header ... }
unprotected: { 394: [ receipt_1_bytes, receipt_2_bytes, ... ] }
payload:     same as the Signed Statement's payload
signature:   same as the Signed Statement's signature
```

The TS signs receipts; the issuer signs the statement. Both signatures are independent. A relying party who gets a Transparent Statement can verify both with the right public keys.

## Why multiple receipts?

A statement may be registered with multiple TSes (for diversity), or re-registered after a TS migration (for continuity). The `receipts` array carries all of them.

A canonical verifier should:

1. Extract all receipts
2. Verify each with its corresponding TS public key
3. Accept if any valid receipt exists (for availability)
4. Compare Merkle roots for consistency (for non-equivocation)

## Example: receiving a Transparent Statement

```python
# Someone sent you a Transparent Statement
transparent = open("received.cose", "rb").read()

# Extract the original Signed Statement logic
from scitt_cose import parse_signed_statement

parsed = parse_signed_statement(transparent, public_key_pem=issuer_pubkey)
if parsed["signature_verified"]:
    print(f"Signed by: {parsed['issuer']}")

# Extract and verify receipts
receipts = get_receipts_from_statement(transparent)
for r in receipts:
    leaf_hash = compute_leaf_hash(transparent, payload_position=2)  # see Verify API
    v = verify_csoai_receipt(r, leaf_hash, ts_pubkey)
    if v.ok:
        print(f"✓ Receipt at tree_size {v.tree_size}")
```

## See also

- [Receipts guide](../guide/receipts.md) — format details
- [Verify API](verify.md) — verifying receipts
