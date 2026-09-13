# HTTP API

The csoai-scitt-ts package includes an optional HTTP API that follows the SCRAPI draft (IESG-approved).

## Starting the server

```bash
csoai-scitt-ts serve --db scitt.db --key ts-key.pem --port 8080
```

Or programmatically:

```python
import uvicorn
from csoai_scitt_ts import TransparencyService
from csoai_scitt_ts.api import create_app

ts = TransparencyService(db_path="scitt.db", log_private_key_pem=open("ts-key.pem", "rb").read())
app = create_app(ts)

uvicorn.run(app, host="0.0.0.0", port=8080)
```

## Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/health` | Liveness check |
| GET | `/scitt/v1/tree` | Current Merkle tree head |
| GET | `/scitt/v1/entries` | List recent entries |
| GET | `/scitt/v1/entries/{id}` | Retrieve a specific entry |
| POST | `/scitt/v1/entries` | Register a new Signed Statement |
| GET | `/scitt/v1/entries/{id}/receipt` | Get the receipt for an entry |

## Health check

```bash
curl http://localhost:8080/health
```

```json
{"status": "healthy", "tree_size": 42, "merkle_root": "abc123..."}
```

## Current tree state

```bash
curl http://localhost:8080/scitt/v1/tree
```

```json
{
    "tree_size": 42,
    "merkle_root": "abc123def456...",
    "timestamp": "2026-09-13T14:00:00Z",
    "signature": "..."    // Ed25519 sig over the above fields
}
```

The TS signs this response. Relying parties can verify it against the TS public key.

## List entries

```bash
curl "http://localhost:8080/scitt/v1/entries?limit=10&since=35"
```

```json
{
    "entries": [
        {"id": 41, "tree_size": 41, "leaf_hash": "...", "created_at": "..."},
        ...
    ],
    "pagination": {"next": "?since=45", "has_more": true}
}
```

## Register a Signed Statement

```bash
curl -X POST http://localhost:8080/scitt/v1/entries \
  -H "Content-Type: application/scitt-statement+cose" \
  --data-binary @statement.cose
```

```json
{
    "entry_id": 43,
    "tree_size": 43,
    "leaf_hash": "abc123...",
    "merkle_root": "def456...",
    "receipt": "base64-of-COSE-Sign1-receipt",
    "timestamp": "2026-09-13T14:05:00Z"
}
```

The body is the raw CBOR tag 18 (COSE_Sign1) bytes. The response includes the receipt as base64.

## Get an entry

```bash
curl http://localhost:8080/scitt/v1/entries/43 -o entry-43.cose
```

The response body is the original signed statement bytes.

## Get the receipt

```bash
curl http://localhost:8080/scitt/v1/entries/43/receipt -o receipt-43.cose
```

The response body is the COSE_Sign1 receipt bytes.

## Error responses

| Status | Meaning |
|--------|---------|
| 200 | Success |
| 201 | Created (after POST) |
| 400 | Bad request (invalid COSE) |
| 404 | Entry not found |
| 413 | Payload too large |
| 500 | Server error |

Errors include a JSON body:

```json
{"error": "malformed COSE_Sign1: missing protected header"}
```

## Authentication

This implementation does NOT include issuer authentication at registration — that's a SCRAPI policy concern. For production:

- **TLS client certs** at the load balancer level
- **API keys** in a header
- **OAuth 2.0** with your existing identity provider

We just expose the protocol; you bolt on auth.

## Deployment pattern

```nginx
# nginx proxy in front
location /scitt/v1/ {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header X-Forwarded-For $remote_addr;
    
    # Only accept COSE content types
    if ($content_type !~ "application/scitt-") {
        return 415;
    }
    
    # Rate limit
    limit_req zone=scitt burst=100 nodelay;
}
```

## Docker

```dockerfile
FROM python:3.12-slim
RUN pip install csoai-scitt-ts
COPY ts-key.pem /keys/
COPY scitt.db /data/

CMD ["csoai-scitt-ts", "serve", "--db", "/data/scitt.db", "--key", "/keys/ts-key.pem", "--port", "8080"]
```

```bash
docker build -t csoai-scitt-ts .
docker run -p 8080:8080 -v /local/scitt.db:/data csoai-scitt-ts
```

## Security considerations

- **Always run behind HTTPS** (TLS termination at the load balancer)
- **Don't expose the TS signing key** outside the container
- **Back up the SQLite DB regularly** using `sqlite3 .backup`
- **Pin the public key** in your `.well-known/did.json` and let relying parties fetch it via that

## Production: full SCRAPI

This package provides a minimal TS (POST /entries, GET /entries/{id}). For full SCRAPI features:

- Multiple registration policies
- Issuer authentication
- Service info discovery (`/.well-known/scitt.json`)
- Consistency proofs
- Batch operations

...consider pairing with:
- Microsoft's `scitt-ccf-ledger` (for CCF/SEV-SNP deployment)
- DataTrails (commercial TS)
- A custom SCRAPI implementation on top of this package

## See also

- [Programmatic](programmatic.md) — Python API
- [Integration](integration.md) — wiring into existing systems
- [draft-ietf-scitt-scrapi](https://datatracker.ietf.org/doc/draft-ietf-scitt-scrapi/) — the spec
