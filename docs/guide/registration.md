# Registration

How a Signed Statement becomes a logged attestation.

## The public API

```python
from csoai_scitt_ts import TransparencyService

ts = TransparencyService(db_path="scitt.db", log_private_key_pem=ts_key)

result = ts.register(signed_statement_bytes)
# Wait — this returns a RegistrationResult
```

`RegistrationResult` contains:

| Field | Type | Meaning |
|-------|------|---------|
| `entry_id` | int | SQLite row id (also the leaf index) |
| `leaf_hash_hex` | str | SHA-256(0x00 ‖ CBOR(statement)) |
| `tree_size` | int | N+1 after registration |
| `merkle_root_hex` | str | Root hash after registration |
| `receipt` | bytes | COSE_Sign1 receipt (the proof) |

## What happens inside (1-7)

### 1. Compute leaf hash

```
leaf_hash = SHA-256( 0x00 || statement_bytes )
```

The 0x00 prefix is RFC 9162 **leaf domain separation** — prevents an attacker from forging a leaf hash that equals an interior node hash.

### 2. Verify issuer signature

Currently a no-op (single-issuer, no policy engine). The full SCRAPI API verifies the issuer signature against the registration policy.

### 3. Insert into SQLite

```sql
INSERT INTO entries (leaf_hash, statement, entry_bytes, created_at) VALUES (?, ?, ?, ?)
```

Returns the new row id (`entry_id`).

### 4. Recompute Merkle root

For each new leaf, we recompute the entire tree — O(N log N) total but only O(log N) hashes change.

```
After appending leaf N at position N-1:
    - The path from position N-1 to root has O(log N) nodes that change
    - We recompute them all (1 root + O(log N) parents + the new leaf)
```

Implementation note: we use `scitt_cose.merkle_root(list_of_hex_leaves)` which handles padding (odd-number duplication) and empty-tree (SHA-256 of empty).

### 5. Generate inclusion proof

The path from leaf N at position N-1 to the root, as a sequence of `(sibling_hash, position)` pairs.

```python
from scitt_cose import inclusion_proof

proof = inclusion_proof(leaf_index, all_leaves_as_hex_strings)
```

### 6. Mint COSE receipt

```python
from scitt_cose import build_receipt

receipt = build_receipt(
    inclusion_proof=proof,
    tree_size=new_tree_size,
    leaf_hash=leaf_hash,
    log_private_key_pem=ts_key_pem,
)
```

The receipt is COSE_Sign1 with `protected: { 395: 1 }` (vds = RFC 9162 SHA-256) and signature over `(tree_size || leaf_hash || proof)`.

### 7. Update tree state

```sql
UPDATE tree_state SET tree_size = ?, root_hex = ? WHERE id = 1
```

Committed. WAL ensures concurrent reads see consistent state.

## Thread safety

The service is **thread-safe** via a single mutex around the register operation. Concurrent calls are serialized — you can register concurrently from multiple threads but expect sequential ordering of `entry_id`.

For multi-process: each process needs its own SQLite database (SQLite locks are process-level). Don't share the `db_path` across processes.

For multi-host: this is single-instance. For multi-host, use Microsoft's CCF or a clustered SCRAPI TS. The receipts are interoperable (RFC 9942), just the **issuance** is single-instance.

## Empty log

`tree_size = 0`, `merkle_root = SHA-256("")` (empty bytes hash).

First registration: `tree_size = 1`, root = leaf_hash, receipt proves inclusion of entry #0.

## Bounded size

There's no upper bound on entries, but a practical limit is reached around 1M entries where Merkle proofs are ~640 bytes (20 levels). Beyond that, consider rotating the log (start a new log every million entries, publish a chain between them).

## What you should NOT do

- **Don't expose the TS DB on a network filesystem** — SQLite locks don't work over NFS
- **Don't back up the SQLite file mid-operation** — use SQLite's backup API
- **Don't change `tree_size` manually** — it's a computed field
- **Don't reuse the TS key across runs without publishing the public key** — relying parties need it
- **Don't delete entries** — append-only is the whole point

## Example: batched registration

```python
import time

def register_batch(ts, statements):
    results = []
    for stmt in statements:
        result = ts.register(stmt)
        results.append(result)
        # Optional: commit every N entries for analytics
        if len(results) % 100 == 0:
            ts_size = ts.tree_size
            print(f"Registered {len(results)}: tree size now {ts_size}")
    return results
```

## Next steps

- [Receipts](receipts.md) — what comes out
- [Verification](verification.md) — how auditors use receipts
