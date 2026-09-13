# Installation

## Requirements

- Python 3.10 or later
- Ed25519 private key in PEM format (for production)
- ~50MB disk space for the package and a SQLite-backed TS

## Install from PyPI

```bash
pip install csoai-scitt-ts
```

## Install from source

```bash
git clone https://github.com/CSOAI-ORG/csoai-scitt-ts.git
cd csoai-scitt-ts
pip install -e ".[dev]"
```

## Dependencies

| Library | Purpose |
|---------|---------|
| `cbor2` | CBOR encoding for COSE |
| `cryptography` | Ed25519 signing |
| `scitt-cose` | COSE_Sign1 + Merkle primitives (ASG substrate) |

## Verify installation

```bash
python3 -c "from csoai_scitt_ts import TransparencyService; print('OK')"
```

You should see:

```
OK
```

## Next steps

- [Quick Start](quickstart.md) — get a receipt in 5 minutes
- [Concepts](concepts.md) — understand SCITT fundamentals
