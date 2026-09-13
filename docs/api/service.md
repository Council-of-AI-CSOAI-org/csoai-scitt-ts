# `service` — TransparencyService

The append-only Merkle transparency service.

## `TransparencyService`

```python
from csoai_scitt_ts import TransparencyService

ts = TransparencyService(
    db_path: str | Path,
    log_private_key_pem: bytes | str,
)
```

**Parameters:**

| Name | Type | Description |
|------|------|-------------|
| `db_path` | `str` or `Path` | SQLite database path (`":memory:"` for ephemeral) |
| `log_private_key_pem` | `bytes` or `str` | Ed25519 private key in PEM format |

The service opens (or creates) the database at `db_path` and uses the provided key for signing receipts and Merkle roots.

**Properties:**

| Property | Type | Description |
|----------|------|-------------|
| `tree_size` | `int` | Number of entries currently in the log |
| `merkle_root` | `str` | Current Merkle root (hex) |

## `register()`

Register a Signed Statement with the log.

```python
result: RegistrationResult = ts.register(signed_statement: bytes)
```

**Returns:** a `RegistrationResult` with:

| Field | Type | Meaning |
|-------|------|---------|
| `entry_id` | `int` | SQLite row id (1-indexed, == new tree_size) |
| `leaf_hash_hex` | `str` | SHA-256(0x00 ‖ CBOR(statement)) |
| `tree_size` | `int` | New tree size after registration |
| `merkle_root_hex` | `str` | New Merkle root after registration |
| `receipt` | `bytes` | COSE_Sign1 receipt for this entry |

**Example:**

```python
result = ts.register(statement)
print(f"Entry #{result.entry_id}")
print(f"Tree size: {result.tree_size}")
print(f"Receipt: {len(result.receipt)} bytes")
# Save the receipt for the relying party
with open(f"receipt-{result.entry_id}.cose", "wb") as f:
    f.write(result.receipt)
```

## `close()`

Close the database connection.

```python
ts.close()
```

Safe to call multiple times. Not required if using `with`:

```python
with TransparencyService(db_path, key_pem) as ts:
    ts.register(statement)
# auto-closed
```

## `RegistrationResult`

A frozen dataclass:

```python
@dataclass(frozen=True)
class RegistrationResult:
    entry_id: int
    leaf_hash_hex: str
    tree_size: int
    merkle_root_hex: str
    receipt: bytes
```

Immutable. Safe to share across threads.

## Performance characteristics

| N entries | `register()` time | receipt size |
|-----------|-------------------|--------------|
| 1 | ~2 ms | 89 bytes |
| 1K | ~3 ms | 129 bytes |
| 1M | ~5 ms | ~639 bytes (20 levels) |

The dominant cost is recomputing the Merkle root (O(N log N) for the tree, but usually cached after first build).

## Thread safety

`register()` holds a single mutex around the entire operation. Concurrent calls from multiple threads are **serialized** — they happen in submission order, with monotonic `entry_id` assignments.

`get_entry()` and `verify`-related reads are unmutating and safe under any concurrency.

## Multi-process

This package does not support multiple processes writing to the same `db_path`. SQLite's process-level locks would either deadlock or lose writes.

For multi-process, run separate TS instances per process and unify receipts downstream.

## What this class does NOT do

- No registration policy enforcement (single-issuer, no checking)
- No issuer signature verification (we trust the issuer)
- No rate limiting
- No automatic Merkle root publication to external chains

Those are layered on top by SCRAPI for production deployments.

## See also

- [Registration guide](../guide/registration.md) — conceptual overview
- [Receipts guide](../guide/receipts.md) — what comes out
- [Verification guide](../guide/verification.md) — how receipts are checked
