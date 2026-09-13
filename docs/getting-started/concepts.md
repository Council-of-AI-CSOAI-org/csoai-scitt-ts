# SCITT Concepts

Before you build with this package, understand what SCITT is and isn't.

## The problem SCITT solves

When an issuer (like CSOAI) publishes a measurement, a relying party needs to know:

1. **Who signed it** — which entity's Ed25519 key
2. **Has it been tampered with** — does the signature still verify
3. **Is it on the record** — was it registered with a transparency log
4. **Did the issuer lie about it later** — non-equivocation (can't make two contradicting statements)
5. **Can I verify without the issuer's help** — offline verifiability

Naive approaches fail:
- **Self-hosted signature only** — issuer can deny they said it (equivocation)
- **Trusting the issuer's server** — not offline-verifiable, no consistency guarantee
- **Blockchains** — overkill, expensive, slow

SCITT provides a minimal, standards-track answer.

## The actors

```
        ┌──────────────────────────────────┐
        │  Transparency Service (TS)       │
        │  ┌────────────────────────────┐  │
        │  │ Append-only Merkle tree    │  │
        │  │ (RFC 9162)                  │  │
        │  └────────────────────────────┘  │
        └──────────────────────────────────┘
              ↑                ↓
       register()        receipt (COSE)
              ↑                ↓
   ┌──────────────────┐   ┌─────────────────┐
   │ Issuer (you!)   │──▶│ Relying Party   │
   │ signs statements │   │ verifies receipts│
   └──────────────────┘   └─────────────────┘
                              ↑
                              │ audit
                  ┌──────────────────┐
                  │ Auditor           │
                  │ checks consistency │
                  │ across log heads   │
                  └──────────────────┘
```

**Issuer** — the entity producing signed statements (CSOAI, in our case).
**Transparency Service (TS)** — maintains the append-only log.
**Relying Party** — uses a receipt to verify the statement was registered.
**Auditor** — replays the log to prove consistency.

## The data flow

```
1. Issuer produces a statement (e.g., measurement card JSON)
2. Issuer signs it with COSE_Sign1 → "Signed Statement"
3. Issuer POSTs to TS: POST /scitt/v1/entries (body = Signed Statement)
4. TS:
   a. Verifies the issuer's signature
   b. Checks the registration policy
   c. Computes leaf_hash = SHA-256(0x00 || CBOR(statement))
   d. Appends to log
   e. Recomputes Merkle root
   f. Generates inclusion proof
   g. Signs a COSE receipt containing the proof
   h. Returns { entry_id, tree_size, merkle_root, receipt }
5. Issuer attaches the receipt to the statement → "Transparent Statement"
6. Relying Party:
   a. Receives the Transparent Statement
   b. Verifies the issuer's signature on the statement
   c. Verifies the TS's signature on the receipt
   d. Checks the inclusion proof (leaf_hash against Merkle path)
   e. Done — knows the statement was registered
```

## The Signed Statement format

A SCITT Signed Statement is a COSE_Sign1 message:

```
COSE_Sign1 = [
  protected   : bstr .cbor Protected_Header,
  unprotected : Unprotected_Header,    / receipts go here /
  payload     : bstr / nil,            / nil = detached /
  signature   : bstr
]

Protected_Header (for CSOAI):
  1: "EdDSA"                              (alg = -8 = Ed25519)
  3: "application/vnd.csoai.measurement-card+json"   (content type)
  4: kid_bytes                            (key identifier)
  15: { 1: "did:web:csoai.org#...",        (issuer = CWT claim iss)
        2: "card-2026-09-13-001" }         (subject = CWT claim sub)
```

The `iss` + `sub` CWT claims (label 15) are mandatory per RFC 9597.

## The receipt format

A SCITT Receipt is also a COSE_Sign1 message:

```
Receipt = COSE_Sign1(
  protected = { 395: 1 },     / vds = RFC 9162 SHA-256 /
  payload   = nil,            / detached (proves issuance, not the data) /
  signature = TS_sig(
    inclusion_proof + tree_size + leaf_hash
  )
)
```

Inclusion proof = RFC 9162 Merkle path from leaf to root.

## Why "RFC 9162"?

RFC 9162 is **Certificate Transparency v2**. CT was the first deployed single-issuer signed-statement transparency system (used by every web browser for TLS certs). SCITT reuses the exact same Merkle tree construction because:

1. It works
2. The proof size is O(log N) — about 32 hashes for a 4 billion-leaf log
3. There are multiple open-source verifier implementations
4. The proof format is well-specified

We **domain-separate** leaves (`SHA256(0x00 || entry)`) from nodes (`SHA256(0x01 || left || right)`) — same as RFC 9162 §2.1.

## What this package is NOT

- **Not a verifier of arbitrary CT logs** — it's purpose-built for SCITT (payload is opaque CBOR)
- **Not multi-tenant** — single TS operator, single set of accepted issuers
- **Not privacy-preserving** — statements are public on the log
- **Not a general blockchain** — append-only Merkle log, no consensus

If you need multi-issuer or anonymous credentials, look at Microsoft's CCF-based TS.

## Real-world example

CSOAI measures AI safety. After running an Inspect eval:

1. The scorer produces 8 behavioral axis scores
2. It Ed25519-signs the measurement receipt
3. **THIS package** wraps the receipt as a COSE_Sign1 statement
4. Registers it in the TS
5. Returns a receipt an auditor can verify offline

A regulator 6 months later can:

1. Pull the public root.json from councilof.ai
2. Get the receipt from any relying party
3. Verify with no network access (just the receipt + leaf hash + TS public key)

**That's the SCITT promise.**

## See also

- [RFC 9943 (SCITT Architecture)](https://www.rfc-editor.org/rfc/rfc9943.txt)
- [RFC 9162 (Certificate Transparency v2)](https://www.rfc-editor.org/rfc/rfc9162.txt)
- [IETF SCITT Working Group](https://datatracker.ietf.org/wg/scitt/about/)
