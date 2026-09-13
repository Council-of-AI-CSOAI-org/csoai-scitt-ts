# Changelog

All notable changes to `csoai-scitt-ts` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] — 2026-09-13

### Added
- Initial release
- `card_to_signed_statement()` — wrap a CSOAI measurement card in COSE_Sign1 (RFC 9052)
- `parse_card_statement()` — parse and optionally verify a COSE_Sign1 statement
- `TransparencyService` — append-only Merkle transparency log (RFC 9162)
- `RegistrationResult` — dataclass returned by `register()`
- `make_transparent_statement()` — attach receipts to a Signed Statement
- `get_receipts_from_statement()` — extract receipts from a Transparent Statement
- `verify_csoai_receipt()` — offline receipt verification
- `verify_transparent_statement()` — verify both issuer signature and TS signature
- SQLite-backed storage with WAL mode for thread safety
- Optional HTTP API (`csoai-scitt-ts serve`) for SCRAPI-compatible endpoints
- CLI entry point: `csoai-scitt-ts serve --db <path> --key <pem>`
- 31 tests passing (COSE building, Merkle tree, registration, receipt verification)
- CI workflow (multi-Python 3.10–3.13, Ruff lint, automatic PyPI publish via Trusted Publishing)

### Standards compliance
- RFC 9943 (SCITT Architecture, Standards Track, June 2026)
- RFC 9052 (COSE)
- RFC 9053 (EdDSA algorithm `-8`)
- RFC 9162 (Certificate Transparency v2 — Merkle tree)
- RFC 9597 (CWT claims in COSE headers)
- draft-ietf-cose-merkle-tree-proofs (receipt proof format)

### Known limitations
- Single-instance (no multi-host clustering)
- No registration policy enforcement
- No issuer signature verification at registration
- No consistency proofs across log snapshots (deferred to SCRAPI)

[0.1.0]: https://github.com/CSOAI-ORG/csoai-scitt-ts/releases/tag/v0.1.0
