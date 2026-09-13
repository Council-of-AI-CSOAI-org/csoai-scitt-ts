# Integration Patterns

How to wire this into existing systems.

## Pattern 1: As an Inspect AI scorer plugin

The CSOAI repo has a separate package: [`inspect-gspc-scitt`](https://github.com/CSOAI-ORG/inspect-gspc-scitt). It uses csoai-scitt-ts under the hood.

```bash
pip install inspect-gspc-scitt
```

```python
from inspect_ai import Task
from inspect_gspc_scitt import gspc_scitt_scorer

task = Task(
    dataset=...,
    solver=generate(),
    scorer=gspc_scitt_scorer(
        signing_key_path="keys/card-attestation-1.pem",
        ts_url="https://councilof.ai/scitt/v1",  # or ts_service=local
    ),
)
```

Each Inspect run produces a SCITT-registered attestation in the score metadata.

## Pattern 2: As a sigstore/Rekor alternative

Rekor uses transparency logs for software artifacts. The concept is the same; the implementation differs. If you want OCI artifact signing with SCITT:

```python
from csoai_scitt_ts import (
    TransparencyService,
    card_to_signed_statement,
)
import hashlib

ts = TransparencyService(
    db_path="replacement-for-rekor.db",
    log_private_key_pem=open("ts-key.pem", "rb").read(),
)

def sign_oci_layer(layer_tarball):
    digest = hashlib.sha256(layer_tarball).hexdigest()
    
    manifest = {
        "kind": "csoai.oci-layer-manifest/0.1",
        "digest": f"sha256:{digest}",
        "size": len(layer_tarball),
        "media_type": "application/vnd.oci.image.layer.v1.tar",
    }
    
    statement = card_to_signed_statement(
        manifest,
        private_key_pem=card_key,
        content_type="application/vnd.csoai.oci-layer-manifest+json",
        issuer="did:web:csoai.org#card-attestation-1",
    )
    
    return ts.register(statement)

result = sign_oci_layer(layer_bytes)
print(f"Layer signed at entry {result.entry_id}")
```

Drop-in replacement for Rekor's HTTP API.

## Pattern 3: As a measurement-provider attestation layer

For any system that produces evaluation results, this works:

```python
class MyModelEvaluator:
    def __init__(self, ts, signing_key):
        self.ts = ts
        self.signing_key = signing_key

    def evaluate(self, prompt, response):
        scores = self.compute_scores(prompt, response)
        
        card = {
            "card_id": f"eval-{uuid4()}",
            "model": response.model,
            "axes": scores,
            "composite": sum(scores.values()) / len(scores),
            "prompt_hash": hashlib.sha256(prompt.encode()).hexdigest(),
        }
        
        statement = card_to_signed_statement(card, private_key_pem=self.signing_key)
        result = self.ts.register(statement)
        
        return {
            "card": card,
            "receipt_bytes": result.receipt,
            "tree_size": result.tree_size,
            "leaf_hash": result.leaf_hash_hex,
        }
```

## Pattern 4: Integration with Hugging Face

HF has a Hub and Spaces for AI models. A SCITT-backed CSOAI scanner could go:

```python
def attest_hf_model(model_id, hf_token):
    import requests
    from csoai_scitt_ts import card_to_signed_statement, TransparencyService
    
    # Fetch model card from HF
    hf_card = requests.get(
        f"https://huggingface.co/api/models/{model_id}",
        headers={"Authorization": f"Bearer {hf_token}"},
    ).json()
    
    # Convert to CSOAI measurement card
    card = {
        "card_id": f"hf-{model_id}",
        "model": model_id,
        "axes": {
            "provenance": compute_provenance_score(hf_card),
            "openness": compute_openness_score(hf_card),
            "safety": compute_safety_score(hf_card),
        },
        "composite": ...,
    }
    
    statement = card_to_signed_statement(
        card,
        private_key_pem=open("keys/card.pem", "rb").read(),
    )
    
    result = ts.register(statement)
    
    # Push back to HF as a signed dataset
    requests.post(
        f"https://huggingface.co/api/datasets",
        json={
            "name": f"csoai-{model_id}",
            "tags": ["csoai", "scitt", "signed"],
        },
        headers={"Authorization": f"Bearer {hf_token}"},
    )
    
    return result
```

## Pattern 5: With existing databases

If you already have a separate measurement database (PostgreSQL, MongoDB, etc.):

```python
# Primary store: existing DB
existing_db = MyPostgresDB(...)

# Mirror to SCITT TS for cryptographic attestation
ts = TransparencyService(db_path="scitt.db", log_private_key_pem=ts_key)

def commit_with_attestation(measurement):
    # Write to primary
    existing_db.write(measurement)
    
    # Mirror to SCITT
    statement = card_to_signed_statement(measurement, signing_key_pem=key)
    result = ts.register(statement)
    
    # Store SCITT metadata alongside the primary record
    existing_db.update(
        measurement.card_id,
        scitt={
            "entry_id": result.entry_id,
            "tree_size": result.tree_size,
            "leaf_hash": result.leaf_hash_hex,
            "receipt": result.receipt,
        }
    )
```

This way:
- Your existing DB is the source of truth
- The TS is the cryptographic attestation layer
- Receipts pin the DB row to a tree state
- An auditor can verify any DB row via the SCITT receipt

## Pattern 6: As a compliance evidence pack

For EU AI Act (or any other regulation) compliance:

```python
def emit_compliance_evidence(regulation, item, scores):
    card = {
        "card_id": f"compliance-{regulation}-{item.id}",
        "model": item.model,
        "regulation": regulation,
        "axes": scores,
        "composite": sum(scores.values()) / len(scores),
    }
    
    statement = card_to_signed_statement(
        card,
        private_key_pem=issuer_key,
        extra_cwt_claims={
            1: "did:web:csoai.org#compliance-1",  # issuer
            2: f"{regulation}-item-{item.id}",      # subject
            3: "did:web:regulator.eu",             # audience
            4: int(time.time()) + 86400 * 365,     # exp: 1 year
            7: f"urn:uuid:{uuid4()}",              # cti
        },
    )
    
    return ts.register(statement)
```

The regulator gets:
- A signed card claiming "this model passes this regulation"
- A SCITT receipt proving it was registered

The regulator can:
1. Verify CSOAI's signature on the card
2. Verify the TS's signature on the receipt
3. Check the inclusion proof against the SCITT log
4. All offline, no API call needed

## Pattern 7: GitHub Actions / CI integration

```yaml
- name: Register evaluation results
  if: github.event_name == 'push' && github.ref == 'refs/heads/main'
  run: |
    uv run python -c "
    from csoai_scitt_ts import (
        TransparencyService,
        card_to_signed_statement,
    )
    import json
    from pathlib import Path
    
    ts_key = Path('${{ secrets.SCITT_TS_KEY }}').read_bytes()
    card_key = Path('${{ secrets.CARD_KEY }}').read_bytes()
    ts = TransparencyService(db_path='scitt.db', log_private_key_pem=ts_key)
    
    for card_path in sorted(Path('results/').glob('*.json')):
        card = json.loads(card_path.read_text())
        statement = card_to_signed_statement(card, private_key_pem=card_key)
        result = ts.register(statement)
        Path(f'receipts/{card_path.stem}.cose').write_bytes(result.receipt)
        print(f'Registered {card_path.name} -> entry {result.entry_id}')
    
    # Backup the DB
    import shutil
    shutil.copy('scitt.db', 'scitt.db.bak')
    "
    
    - name: Upload receipts artifact
      uses: actions/upload-artifact@v4
      with:
        name: scitt-receipts
        path: receipts/
```

## Pattern 8: Periodic Merkle root publication

For auditability beyond the SCITT log:

```python
import schedule

def publish_root_to_bitcoin():
    """Anchor the SCITT Merkle root to Bitcoin via OpenTimestamps."""
    from ots_client import OtsClient
    
    root_hex = ts.merkle_root
    tree_size = ts.tree_size
    
    # Create an OTS file for the root + size
    snapshot = {
        "tree_size": tree_size,
        "merkle_root": root_hex,
        "timestamp": datetime.utcnow().isoformat(),
    }
    
    snapshot_bytes = json.dumps(snapshot, sort_keys=True).encode()
    
    # Upgrade OTS stamps for Bitcoin confirmation
    ots_file_path = f"snapshots/{tree_size}.ots"
    OtsClient().upgrade(ots_file_path)
    
    print(f"Anchored root {root_hex[:16]}... (tree_size={tree_size}) to Bitcoin")

schedule.every(15).minutes.do(publish_root_to_bitcoin)

while True:
    schedule.run_pending()
    time.sleep(60)
```

This way, even if someone compromises the SCITT TS, the historical Merkle roots are independently verifiable against Bitcoin.

## See also

- [Programmatic](programmatic.md) — Python API
- [HTTP API](http-api.md) — REST endpoints
- [Architecture](../guide/architecture.md) — the overall design
