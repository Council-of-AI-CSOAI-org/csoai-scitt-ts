# Receipts

A SCITT receipt is the cryptographic proof that your statement was registered.

## What is a receipt?

A receipt is itself a COSE_Sign1 message. The TS signs:

```
(receipt payload) = {
    tree_size:    <N>,             # pinned at registration time
    leaf_hash:    SHA-256(0x00 || CBOR(statement)),
    inclusion_proof: [
        (sibling_hash_1, "left"|"right"),
        (sibling_hash_2, "left"|"right"),
        ...
    ],
}
```

with the TS's Ed25519 key.

The signature **commits** the TS to: "At tree_size N, this leaf_hash was in the tree."

## CBOR structure

Receipt = COSE_Sign1:

```
receipt = [
    protected: bytes  .cbor { 395: 1 },           # vds = RFC 9162 SHA-256
    unprotected: {},                              # nothing
    payload: nil,                                 # detached
    signature: bytes,                             # Ed25519 signature
]

# The "payload" of the signature is conceptually:
#   (tree_size || leaf_hash || inclusion_proof)
# constructed according to draft-ietf-cose-merkle-tree-proofs
```

Compact: ~89 bytes for a 1M-entry tree.

## What you do with it

```python
result = ts.register(statement)
# Attach the receipt to the statement somehow
# Option 1: bundle them as a Transparent Statement

from csoai_scitt_ts import make_transparent_statement, verify_csoai_receipt

# Option 2: return both separately to the relying party
receipt_bytes = result.receipt
leaf_hash = result.leaf_hash_hex

# Option 3: put them in your HTTP response headers
```

A relying party who has:

- the Signed Statement (from the issuer)
- the receipt bytes (from the issuer)
- the leaf_hash (from the issuer)
- the TS public key (from the issuer's published `.well-known/scitt-keys`)

...can verify the receipt **with no network access**. That's the SCITT promise.

## Attaching to a Signed Statement

The unprotected header field `receipts` (label 394) holds an array of receipts:

```python
from csoai_scitt_ts import make_transparent_statement

transparent = make_transparent_statement(
    signed_statement=statement_bytes,
    receipts=[receipt_bytes],
)
# Returns COSE_Sign1 with the same payload but receipts in unprotected header
```

Now the relying party gets ONE object containing both the statement and its proof.

## Reading a receipt

```python
from scitt_cose import parse_receipt

parsed = parse_receipt(
    receipt_bytes,
    log_public_key_pem=ts_pubkey_pem,    # optional but recommended
)

print(parsed["tree_size"])
print(parsed["leaf_hash"])
print(parsed["inclusion_proof"])
```

If `signature_verified` is True, the receipt was signed by the TS key.

## Generating a new receipt from cached data

If you have the tree state cached:

```python
from scitt_cose import regenerate_receipt, extract_inclusion_proof

proof = extract_inclusion_proof(
    leaf_hash=leaf_hash,
    leaf_index=entry_id - 1,   # 0-indexed
    all_leaves=all_leaf_hashes,
)

new_receipt = regenerate_receipt(
    leaf_hash=leaf_hash,
    inclusion_proof=proof,
    tree_size=ts.tree_size,
    log_private_key_pem=ts_key,
)
```

Useful for re-issuing receipts after a TS key rotation.

## Receipt format details

### vds and vdp labels (RFC draft-ietf-cose-merkle-tree-proofs)

| Label | Name | Value |
|-------|------|-------|
| 395 | `vds` | Verifiable Data Structure type — `1` = RFC 9162 SHA-256 |
| 396 | `vdp` | Verifiable Data Proof (the inclusion path) |

### Inclusion proof structure

Each proof entry is a 2-tuple:

```cbor
[
    [sibling_hash: bytes],
    position: "left" | "right"    / which side the sibling is on /
]
```

Position matters — if the sibling is on the LEFT, the current node is the right child; you append the sibling on the right of `(left || sibling)`. Vice versa.

## What makes a receipt non-equivocating?

If the TS signs two different receipts for the same `leaf_hash` but different `tree_size` values, that's not necessarily equivocation (the leaf could have moved in the tree — except it doesn't, because we never delete).

If the TS signs two receipts with:

- same `leaf_hash`
- same `tree_size`
- **different** Merkle roots (because the inclusion proofs lead to different roots)

...that's definitively equivocation. The TS key must be compromised or the TS is malicious.

An auditor who sees both receipts can prove the equivocation publicly: "Look, this TS signed two different trees at tree_size=N — the keys are compromised."

## See also

- [Verification](verification.md) — how to check a receipt
- [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.txt) — COSE Receipts
- [draft-ietf-cose-merkle-tree-proofs](https://datatracker.ietf.org/doc/draft-ietf-cose-merkle-tree-proofs/) — the receipt proof format
