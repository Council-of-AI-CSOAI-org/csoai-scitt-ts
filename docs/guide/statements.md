# Statements

A SCITT **Signed Statement** is a COSE_Sign1 message that wraps opaque payload with a cryptographic identity. This page explains the exact format used in this package.

## CDDL shape (RFC 9943)

```cddl
COSE_Sign1 = [
  protected   : bstr .cbor Protected_Header,
  unprotected : Unprotected_Header,    / receipts go here later /
  payload     : bstr / nil,
  signature   : bstr
]
```

In CBOR this is tagged: `tag 18(COSE_Sign1)`. Every byte carries meaning.

## Protected header (CSOAI)

```python
Protected_Header = {
    1:   "EdDSA",                                    # alg (alg = -8 for Ed25519)
    3:   "application/vnd.csoai.measurement-card+json",
    4:   kid_bytes,                                  # key identifier
    15: {                                            # CWT claims (RFC 9597)
        1:   "did:web:csoai.org#card-attestation-1", # iss
        2:   "card-2026-09-13-001",                  # sub
    }
}
```

| Label | Name | Meaning |
|-------|------|---------|
| 1 | `alg` | Cryptographic algorithm — `"EdDSA"` |
| 3 | `content_type` | IANA media type of payload |
| 4 | `kid` | Key identifier (first 8 bytes of SHA-256(pubkey)) |
| 15 | CWT claims wrapper | Required for SCITT |

## The CWT claims (label 15)

Per RFC 9597, claim keys 1–7 are reserved:

| Claim key | Name | Meaning |
|-----------|------|---------|
| 1 | `iss` | Issuer (URI; we use `did:web:` form) |
| 2 | `sub` | Subject of the statement |
| 3 | `aud` | Audience |
| 4 | `exp` | Expiration (seconds since epoch) |
| 5 | `nbf` | Not before |
| 6 | `iat` | Issued at |
| 7 | `cti` | CWT ID (unique identifier) |

For SCITT, `iss` and `sub` are **mandatory**.

## Why label 15?

COSE_Sign1 has reserved labels 1–7 for its own use. RFC 9597 defines label 15 as the wrapper for CWT claims. **Do not** put CWT claims directly in the protected header — they must go inside the label-15 wrapper.

This is a common interop bug. The SCITT TS implements RFC 9597 correctly; verify_receipt cross-checks against the expected label-15 wrapping.

## Subject derivation (CSOAI policy)

For a measurement card, the `sub` is the card's `card_id`:

```python
card = {
    "card_id": "card-2026-09-13-001",
    "model": "gpt-4o",
    ...
}
statement = card_to_signed_statement(card, ...)
# COSE sub claim = "card-2026-09-13-001"
```

If the card has no `card_id`, we fall back to the first 16 hex chars of `SHA256(card_bytes)`.

## Content type

The default is:

```
application/vnd.csoai.measurement-card+json
```

You can override with a different IANA-registered media type, or a custom one prefixed with `application/vnd.`:

```python
statement = card_to_signed_statement(
    card,
    private_key_pem=key,
    content_type="application/vnd.csoai.dataset-manifest+json",
)
```

## Issuer

Default issuer:

```
https://csoai.org
```

We strongly recommend using a `did:web:` form to leverage the existing DID document at `.well-known/did.json`:

```python
statement = card_to_signed_statement(
    card,
    private_key_pem=key,
    issuer="did:web:csoai.org#card-attestation-1",
)
```

The `#card-attestation-1` fragment references a specific verification method in the DID document. This is how regulators verify which exact key signed.

## Creating a Signed Statement

```python
from csoai_scitt_ts import card_to_signed_statement

statement = card_to_signed_statement(
    card_dict,
    private_key_pem=card_key_pem,
    issuer="did:web:csoai.org#card-attestation-1",
    subject="gpt-4o-safety-eval-001",       # overrides card_id as subject
    content_type="application/vnd.csoai.measurement-card+json",
    extra_cwt_claims={7: "urn:uuid:..."},   # adds a CWT ID if needed
)
```

All parameters are optional except `card_dict` and `private_key_pem`.

## Parsing a Signed Statement

```python
from csoai_scitt_ts import parse_card_statement

# Parse without verification (trading off security for speed)
parsed = parse_card_statement(statement_bytes)

# Parse with verification (needs public key)
parsed = parse_card_statement(
    statement_bytes,
    public_key_pem=card_pubkey_pem,
)

if parsed["signature_verified"]:
    payload_bytes = parsed["payload"]
    # Parse the JSON payload
    import json
    card = json.loads(payload_bytes)
```

## Why wrap the existing Ed25519 receipt?

The CSOAI measurement card already has a raw Ed25519 signature over its canonical JSON. SCITT doesn't replace that — it **wraps** it:

```
Signed Statement (COSE_Sign1)
  └─ payload = canonical JSON of the receipt
        └─ (which already contains the original Ed25519 signature inside)
```

Same key signs both. Same algorithm (Ed25519). Just one more layer.

The advantage: anyone who already validates CSOAI's raw Ed25519 receipt (today) can keep doing so. Anyone using SCITT/COSE tools (tomorrow) can validate the wrapper. **Both audiences.**

## See also

- [RFC 9943 §6.1](https://www.rfc-editor.org/rfc/rfc9943.txt) — the exact COSE_Sign1 CDDL
- [RFC 9597](https://www.rfc-editor.org/rfc/rfc9597.txt) — CWT claims in COSE headers
- [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.txt) — COSE (base)
- [Receipts](receipts.md) — what comes next after signing
