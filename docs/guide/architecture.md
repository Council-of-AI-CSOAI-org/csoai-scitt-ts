# Architecture

How the csoai-scitt-ts package is structured internally.

## Module layout

```
csoai_scitt_ts/
├── __init__.py        # Public API exports
├── statement.py       # COSE_Sign1 Signed Statement creation
├── service.py         # TransparencyService (append-only Merkle log)
├── receipt.py         # Receipt generation, Transparent Statement assembly
├── verify.py          # Offline receipt verification
├── api.py             # HTTP API (optional)
├── cli.py             # CLI: `csoai-scitt-ts serve`
└── _internal/         # Helpers (merkle.py, persistence.py, etc.)
```

## Data model

```
┌─────────────────────────────────────────────────────────────┐
│ cssoai card (JSON dict)                                     │
│  { card_id, model, axes, composite, ... }                  │
└──────────────────────────┬──────────────────────────────────┘
                           │
        canonical JSON serialization
                           │
                           ↓
┌─────────────────────────────────────────────────────────────┐
│ Payload bytes (UTF-8, sorted keys, no whitespace)          │
└──────────────────────────┬──────────────────────────────────┘
                           │
                  COSE_Sign1 wrapping
                  (RFC 9052, EdDSA alg -8)
                           │
                           ↓
┌─────────────────────────────────────────────────────────────┐
│ Signed Statement (CBOR tag 18, COSE_Sign1)                 │
│  protected: { 1: EdDSA, 3: content_type, 4: kid,            │
│              15: { 1: issuer, 2: subject }}                 │
│  payload:   [card bytes]                                    │
│  signature: Ed25519(signature)                              │
└──────────────────────────┬──────────────────────────────────┘
                           │
                     TS.register()
                           │
                           ↓
┌─────────────────────────────────────────────────────────────┐
│ SQLite log entry                                            │
│  id, leaf_hash, statement (BLOB), entry_bytes, created_at  │
└──────────────────────────┬──────────────────────────────────┘
                           │
                  Merkle tree update
                           │
                           ↓
┌─────────────────────────────────────────────────────────────┐
│ Receipt (COSE_Sign1)                                        │
│  protected: { 395: 1 }    # vds = RFC 9162 SHA-256          │
│  signature: Ed25519(TS_key, tree_size||leaf_hash||proof)    │
│  inclusion_proof: RFC 9162 Merkle path                     │
└─────────────────────────────────────────────────────────────┘
```

## The Merkle tree

The TS maintains a single append-only Merkle tree over all registered leaf hashes:

```
                 root
                /    \
           H(A,B)   H(C,D)
           /  \      /  \
          A    B    C    D
         (4 leaf hashes)
```

- **Leaf hashes** are `SHA256(0x00 || CBOR(statement))`
- **Interior nodes** are `SHA256(0x01 || left || right)`
- **Root** changes whenever a new leaf is added (or an old one removed, which we never do)

When you register the Nth statement, we:

1. Compute its leaf hash
2. Insert it at position N-1
3. Recompute every node on the path from the new leaf to the root
4. Generate an inclusion proof (the path)
5. Sign a receipt over `(tree_size, leaf_hash, inclusion_proof)`

## Tree size

The Merkle root alone is not a unique identifier for the log state — you also need to know what tree_size that root corresponds to. Hence every receipt pins `tree_size` at the moment the leaf was appended.

```
tree_size = 1        tree_size = 2        tree_size = 3

   root_1              root_2              root_3
     |                   |                   |
     A                 A   B              A   B   C
                     
 same tree, different tree_sizes → different roots
```

An auditor with two receipts from the same TS can use the tree_size + Merkle root to detect any drift.

## Consistency proofs

A consistency proof proves that an older tree's contents are a strict subset of a newer tree's contents. The format is:

```
consistency_proof(tree_size_old, tree_size_new):
    - partial path from tree_size_old to tree_size_new
```

This lets an auditor verify:

> "Every leaf that was in the tree at size=1000 is still in the tree at size=5000"

If the TS shows tree_size grows monotonically and consistency proofs always verify, the TS is non-equivocating.

## The signing key

The TS has ONE signing key (`log_private_key_pem`). Every receipt and every Merkle root signature uses this key.

In production:
- The TS key is an Ed25519 key
- The corresponding public key is published at `/.well-known/scitt-keys` or similar
- Relying parties pin the public key once (at first use); they trust no other key

The CSOAI measurement card key is a DIFFERENT key (the issuer key, not the TS key). Both keys are Ed25519.

## Performance

For a SQLite-backed log with N entries:

| Operation | Time | Space |
|-----------|------|-------|
| `register()` | O(log N) for tree updates | O(log N) for inclusion proof |
| `get_entry(id)` | O(1) | O(statement size) |
| `get_receipt(id)` | O(log N) | O(log N) for proof |
| `verify_receipt()` | O(log N) | O(1) |

Tree size 1M → O(20) hashes per receipt. ~640 bytes per proof. Easily scales.

## SQLite schema

```sql
CREATE TABLE entries (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    leaf_hash   TEXT    NOT NULL,       -- hex(SHA256(0x00 || CBOR(statement)))
    statement   BLOB    NOT NULL,       -- raw COSE_Sign1 bytes
    entry_bytes BLOB    NOT NULL,       -- dedupe key (same as statement currently)
    created_at  REAL    NOT NULL        -- Unix timestamp
);

CREATE TABLE tree_state (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    tree_size   INTEGER NOT NULL,
    root_hex    TEXT    NOT NULL
);

CREATE INDEX idx_leaf_hash ON entries(leaf_hash);
```

Single-instance (singleton) tree state. Append-only entries. WAL mode for concurrent reads.

## When NOT to use this

This package is single-instance. For:

- **High-throughput** (>1000 RPS) — use Microsoft CCF, not SQLite
- **Multi-tenant** — needs a full SCITT SCRAPI implementation with policy engine
- **Cross-org auditing** — pair with periodic Merkle root publication to a public chain or transparency log aggregator

For most measurement workloads (10s-1000s of registrations per day), SQLite is plenty.

## Next steps

- [Statements](../guide/statements.md) — the COSE_Sign1 envelope format
- [Registration](../guide/registration.md) — what happens when you call `ts.register()`
- [Receipts](../guide/receipts.md) — what's in a receipt
