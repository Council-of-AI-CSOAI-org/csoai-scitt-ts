# `verify` — Offline receipt verification

Functions for verifying SCITT receipts with no network access.

## `verify_csoai_receipt()`

Verify a receipt against a TS public key.

```python
from csoai_scitt_ts import verify_csoai_receipt

result: VerificationResult = verify_csoai_receipt(
    receipt_bytes: bytes,
    leaf_hash_hex: str,
    log_public_key_pem: bytes | str,
)
```

**Parameters:**

| Name | Type | Description |
|------|------|-------------|
| `receipt_bytes` | `bytes` | The COSE_Sign1 receipt to verify |
| `leaf_hash_hex` | `str` | The SHA-256 leaf hash (must be hex) |
| `log_public_key_pem` | `bytes` or `str` | TS public key in PEM format |

**Returns:** a `VerificationResult` (dataclass):

```python
@dataclass(frozen=True)
class VerificationResult:
    ok: bool                       # True iff every check passed
    tree_size: int | None          # tree size the receipt pins (if parseable)
    error: str | None              # error message (if not ok)
```

**Example:**

```python
result = verify_csoai_receipt(
    receipt_bytes=receipt_from_issuer,
    leaf_hash_hex="abc123...",
    log_public_key_pem=open("ts-key.pub.pem", "rb").read(),
)

if result.ok:
    print(f"✓ Verified at tree_size {result.tree_size}")
else:
    print(f"✗ {result.error}")
```

## What it checks

1. **Receipt parses** as COSE_Sign1
2. **Protected header** contains `vds = 1` (RFC 9162 SHA-256)
3. **TS signature** verifies against the provided public key
4. **Tree size** is reasonable (≥ 1)
5. **Inclusion proof** evaluates to a valid Merkle root given the leaf hash

If all 5 pass → `ok = True`.

## Errors and what they mean

| Error | Meaning |
|-------|---------|
| `"receipt could not be parsed"` | Not a COSE_Sign1 or malformed CBOR |
| `"missing vds header"` | Receipt doesn't declare which VDS it uses |
| `"unsupported vds: X"` | We only verify RFC 9162 SHA-256 (`vds=1`) |
| `"signature invalid"` | TS key changed, or receipt was forged |
| `"inclusion proof failed"` | Leaf hash is not in the claimed tree |
| `"tree_size too small"` | tree_size < 1 (should never happen for real receipts) |

## `verify_transparent_statement()`

Verify the receipts in a Transparent Statement AND verify the issuer's signature on the statement.

```python
from csoai_scitt_ts import verify_transparent_statement

result: VerificationResult = verify_transparent_statement(
    transparent_statement: bytes,
    issuer_public_key_pem: bytes | str,
    ts_public_key_pem: bytes | str,
)
```

**Returns:** `VerificationResult` with:

- `ok = True` if BOTH the issuer's signature verifies AND at least one receipt is valid
- `error` set otherwise

**Example:**

```python
result = verify_transparent_statement(
    transparent,
    issuer_public_key_pem=issuer_pubkey,
    ts_public_key_pem=ts_pubkey,
)
if result.ok:
    print(f"✓ Statement signed by issuer AND registered by TS at tree_size {result.tree_size}")
else:
    print(f"✗ {result.error}")
```

## Trust model

`verify_csoai_receipt` proves one thing only:

> "The TS that owns `log_public_key_pem` vouches for the inclusion of leaf `leaf_hash_hex` at tree_size `N`."

It does NOT prove:

- The TS is operated by a trustworthy organization (you trust the key, not the operator)
- The leaf's payload is truthful (separate concern)
- The leaf hasn't been tampered with (COSE_Sign1 signature on the Signed Statement handles that)

## Auditing pattern

```python
import json
import os
from pathlib import Path

# Receive a directory of {(statement, receipt, leaf_hash)} triples
def audit_directory(directory, ts_pubkey_pem):
    results = []
    for statement_dir in Path(directory).iterdir():
        transparent = (statement_dir / "transparent.cose").read_bytes()
        receipt = (statement_dir / "receipt.cose").read_bytes()
        leaf_hash = (statement_dir / "leaf_hash.txt").read_text().strip()

        v = verify_csoai_receipt(receipt, leaf_hash, ts_pubkey_pem)
        results.append({
            "id": statement_dir.name,
            "verified": v.ok,
            "tree_size": v.tree_size,
            "error": v.error,
        })

    failed = [r for r in results if not r["verified"]]
    if failed:
        print(f"⚠️ {len(failed)} statements failed verification:")
        for f in failed:
            print(f"  - {f['id']}: {f['error']}")
    else:
        print(f"✓ All {len(results)} statements verified")

    return results
```

## See also

- [Verification guide](../guide/verification.md) — conceptual overview
- [Receipts guide](../guide/receipts.md) — format details
- [Concepts](../getting-started/concepts.md) — trust model
