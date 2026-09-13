# `statement` — COSE_Sign1 envelope

Functions for creating and parsing SCITT Signed Statements.

## `card_to_signed_statement()`

Create a Signed Statement from a CSOAI measurement card.

```python
from csoai_scitt_ts import card_to_signed_statement

statement: bytes = card_to_signed_statement(
    card: dict,
    *,
    private_key_pem: bytes | str,
    issuer: str = "https://csoai.org",
    subject: str | None = None,
    content_type: str = "application/vnd.csoai.measurement-card+json",
    extra_cwt_claims: dict | None = None,
)
```

**Parameters:**

| Name | Type | Default | Description |
|------|------|---------|-------------|
| `card` | `dict` | (required) | The measurement card as a dict |
| `private_key_pem` | `bytes` or `str` | (required) | Ed25519 private key in PEM format |
| `issuer` | `str` | `"https://csoai.org"` | CWT issuer claim |
| `subject` | `str` or `None` | `None` | CWT subject; derived from `card_id` if not given |
| `content_type` | `str` | card media type | COSE content-type label |
| `extra_cwt_claims` | `dict` | `None` | Additional CWT claims (int- or str-keyed) |

**Returns:** `bytes` — CBOR tag-18 COSE_Sign1 Signed Statement.

**Example:**

```python
card = {
    "card_id": "card-001",
    "model": "gpt-4o",
    "axes": {"safety": 0.92, "provenance": 0.85},
    "composite": 0.885,
    "signer_public_key": "base64...",
}

statement = card_to_signed_statement(
    card,
    private_key_pem=open("card-key.pem", "rb").read(),
    issuer="did:web:csoai.org#card-attestation-1",
    subject="card-001",
)
```

## `parse_card_statement()`

Parse (and optionally verify) a Signed Statement.

```python
from csoai_scitt_ts import parse_card_statement

result: dict = parse_card_statement(
    statement: bytes,
    *,
    public_key_pem: bytes | str | None = None,
)
```

**Returns:** a dict with:

| Key | Type | Meaning |
|-----|------|---------|
| `signature_verified` | `bool` | True iff a key was provided and signature checks |
| `issuer` | `str` | CWT iss claim |
| `subject` | `str` | CWT sub claim |
| `content_type` | `str` | COSE content-type label |
| `payload` | `bytes` | The raw payload bytes |
| `protected_headers` | `dict` | Decoded protected header |

**Example:**

```python
result = parse_card_statement(statement, public_key_pem=pubkey)
if result["signature_verified"]:
    card = json.loads(result["payload"])
    print(f"From {result['issuer']}: {card}")
```

## `canonical_card_bytes()`

Serialize a card to canonical JSON bytes (deterministic).

```python
from csoai_scitt_ts import canonical_card_bytes

bytes: bytes = canonical_card_bytes(card: dict)
```

Uses sorted keys, no whitespace, UTF-8 encoding. Same input → same bytes.

## `card_subject()`

Derive the CWT subject for a card.

```python
from csoai_scitt_ts import card_subject

str: str = card_subject(card: dict)
```

Returns `card["card_id"]` if present, otherwise `SHA256(card_bytes)[:16]`.

## `CSOAI_ISSUER`

The default issuer string: `https://csoai.org`.

## `CSOAI_CONTENT_TYPE`

The default content type: `application/vnd.csoai.measurement-card+json`.

## Errors

This module raises:

| Error | When |
|-------|------|
| `ValueError` | If `card` is not a dict |
| `TypeError` | If `private_key_pem` is not bytes/str |
| `cbor2.CBOREncodeError` | If the statement contains non-CBOR-encodable values |

For signing errors, the underlying `cryptography` library will raise its own errors.

## See also

- [Statements guide](../guide/statements.md) — conceptual overview
- [Service API](service.md) — registering statements
