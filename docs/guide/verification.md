# Verification

The whole point of SCITT is that receipts are **verifiable offline**. An auditor needs:
1. The receipt bytes
2. The leaf hash (SHA-256 of the statement)
3. The TS public key

That's it. No network, no API call, no warm body.

## Quick verification

```python
from csoai_scitt_ts import verify_csoai_receipt

result = verify_csoai_receipt(
    receipt_bytes=receipt_from_issuer,
    leaf_hash_hex="abc123...",           # the leaf the issuer claims
    log_public_key_pem=ts_pubkey_bytes, # published in .well-known
)

if result.ok:
    print("✓ Statement was registered by this TS")
    print(f"  tree_size: {result.tree_size}")
else:
    print(f"✗ {result.error}")
    # Possible errors:
    # - "missing vds header" (malformed receipt)
    # - "signature invalid" (TS key changed OR receipt was forged)
    # - "inclusion proof failed" (leaf not in claimed tree)
```

`result.ok` is True only if:

1. The receipt structure is valid COSE
2. The TS signature on the receipt verifies
3. The inclusion proof computes to a valid Merkle root
4. The `leaf_hash_hex` matches the claimed leaf

## What "offline" means

Everything needed for verification is in those three items. You don't need:

- Connection to the TS
- Any other entry's hash
- Time of registration
- Any other receipt

You **do** need to trust that the TS public key is the right one. This is a key pinning problem — see below.

## Trust on first use (TOFU)

Without a prior, an auditor has a bootstrap problem: how do they know the TS public key they have is the real one?

For CSOAI, this is solved by:

1. **The DID document** at `csoai.org/.well-known/did.json` lists all verification keys including the SCITT TS key
2. **HTTPS + Cert Transparency + DNSSEC** protect the `csoai.org` domain
3. **Out-of-band confirmation** — the verifier could call CSOAI, ask for the key fingerprint

In practice: a regulator verifies once, caches the public key, and uses it for all future receipts.

## Full audit workflow

```
Issuer publishes:
  - Signed Statement (with payload = measurement card)
  - Receipt
  - leaf_hash_hex (implicit or explicit)

Auditor receives:
  - Same three items
  - Plus: trust anchor (CSOAI's pinned TS public key)

Steps:
  1. Parse the Signed Statement (COSE_Sign1)
     - Verify issuer signature against pinned issuer public key
     - Confirm iss, sub claims
  2. Recompute leaf_hash = SHA-256(0x00 || CBOR(statement))
  3. Parse the Receipt (COSE_Sign1)
     - Verify TS signature against pinned TS public key
     - Confirm vds = 1 (RFC 9162 SHA-256)
  4. Apply the inclusion proof to leaf_hash
     - Walk Merkle path to root
     - Compare against claimed tree_size
  5. If all 4 steps pass → ✓ statement was registered
```

This is what `verify_csoai_receipt()` does in one call. Steps 1-3 are preconditions.

## Detecting equivocation

If the TS ever produces two different receipts for the same `tree_size` leading to different Merkle roots, the TS key is compromised.

```python
receipt_A = ...
receipt_B = ...

# Both should verify
vA = verify_csoai_receipt(receipt_A, leaf_hash, ts_key)
vB = verify_csoai_receipt(receipt_B, leaf_hash, ts_key)

assert vA.ok and vB.ok

# But they should produce the same root for the same tree_size
# If scitt_cose exposes this — compare the proof evaluations
```

A real auditor saves receipts publicly and watches for collisions.

## Consistency between receipts

Two receipts issued at different `tree_size` values for the SAME `leaf_hash` should both verify, and the larger tree should contain all leaves of the smaller tree.

```python
# Receipt 1: tree_size = 100, receipt says leaf is in tree of 100 entries
# Receipt 2: tree_size = 200, receipt says leaf is in tree of 200 entries
# Both are valid; they're consistent iff tree_size=100 is a subset of tree_size=200

# scitt_cose provides consistency proofs for this
```

Implementations of SCITT verifiers should maintain a list of (tree_size, Merkle root) pairs from multiple receipts and refuse to accept newer roots that aren't proven-consistent with older ones.

## What verification does NOT tell you

A verified receipt proves:

- ✓ The TS vouches for inclusion at `tree_size`
- ✓ The leaf hash matches your computed hash
- ✓ The receipt signature is from the TS key

It does NOT prove:

- ✗ The statement's payload is truthful
- ✗ The issuer's key is trustworthy (you need a separate chain)
- ✗ The TS hasn't been compromised

For the first: SCITT measures transparency, not truth. Trust the issuer's signatures on the statement itself.
For the other two: trust anchors are your problem.

## Trust model summary

| Component | Trusts |
|-----------|--------|
| Signed Statement | Issuer's signature → issuer's public key → DID |
| Receipt | TS's signature → TS's public key → pinned once |
| Verification | Local — all math, no network |

That's it. The auditor's only needed trust is in two public keys.

## See also

- [Receipts](receipts.md) — format details
- [Standards: RFC 9942](../standards/rfc9943.md) — COSE Receipts spec
- [Concepts](../getting-started/concepts.md) — why verification matters
