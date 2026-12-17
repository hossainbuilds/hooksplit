# Operations, Backups, Metrics & Benchmarks

---

## 1. Online Zero-Downtime SQLite Backups

Never copy a live `.db` file with `cp` while `.db-wal` writes are active without checkpointing. Use HookSplit's online backup command, which leverages SQLite's page-consistent `sqlite3.Connection.backup()` API and runs `PRAGMA integrity_check` on the snapshot automatically:

```bash
# Local CLI:
hooksplit db backup /backups/hooksplit-$(date +%F).db --db /data/hooksplit.db

# Inside running Docker Compose stack:
docker compose exec hooksplit hooksplit db backup /data/backup-$(date +%F).db --db /data/hooksplit.db
```

> **Disaster Recovery Requirement:** Back up both your SQLite snapshot **and** `HOOKSPLIT_SECRET_KEY` (stored in a separate secret vault). Without `HOOKSPLIT_SECRET_KEY`, stored events and payloads remain readable, but `endpoints.encrypted_secrets` cannot be decrypted.

---

## 2. Event Retention & Disk Management

HookSplit runs a background `RetentionWorker` hourly and also exposes manual pruning:

- `HOOKSPLIT_RETENTION_DAYS` (default `14`): TTL for `delivered`, `rejected`, and `failed_sync` events.
- `HOOKSPLIT_DLQ_RETENTION_DAYS` (default `30`): Extended TTL for `dead_letter` events awaiting operator inspection.

```bash
# Preview how many events qualify for pruning
hooksplit db prune --dry-run --db /data/hooksplit.db

# Execute bounded-batch pruning + incremental vacuum
hooksplit db prune --db /data/hooksplit.db
```

---

## 3. Health Probes & Prometheus Metrics

- **`GET /healthz`** *(Unauthenticated)*: Process liveness (`200 {"status": "ok"}`).
- **`GET /readyz`** *(Unauthenticated)*: Verifies both the SQLite read pool and the single-writer thread respond within `<2.0s` (`200 {"status": "ready", "sqlite": "ok"}`, or `503` when degraded).
- **`GET /metrics`** *(Requires `metrics` or `admin` Bearer token)*: Prometheus `0.0.4` text exposition.

Mint a dedicated least-privilege Prometheus scrape token:

```bash
hooksplit token create --name prometheus --role metrics --db /data/hooksplit.db
```

Scrape configuration (`prometheus.yml`):

```yaml
scrape_configs:
  - job_name: "hooksplit"
    metrics_path: "/metrics"
    authorization:
      type: Bearer
      credentials: "hst_..."
    static_configs:
      - targets: ["hooks.yourdomain.com"]
```

**Exported Metrics:**
- `hooksplit_build_info{version}`
- `hooksplit_uptime_seconds`
- `hooksplit_sqlite_size_bytes`
- `hooksplit_tap_active_subscribers`
- `hooksplit_tap_dropped_frames_total`
- `hooksplit_endpoints_configured{provider,delivery_mode,circuit_state,enabled}`
- `hooksplit_events_stored{endpoint_slug,provider,status}`
- `hooksplit_delivery_attempts_stored{attempt_kind,outcome}`

---

## 4. Reproducible Benchmark Methodology

Execute [`benchmarks/run_bench.py`](../benchmarks/run_bench.py):

```bash
python benchmarks/run_bench.py --full-events 150 --normal-events 300 --concurrency 16
```

Workload simulated by `run_bench.py`:
1. Provisions an on-disk SQLite WAL database with a `github` HMAC-SHA256 verified endpoint.
2. Simulates a `100%` downstream `503 Service Unavailable` outage while firing `16` concurrent signed `1,973`-byte JSON webhooks (exercising raw stream buffering, HMAC-SHA256 digest verification, header redaction, SQLite WAL write transaction, and `FTS5` payload indexing).
3. Verifies `100%` queue persistence during the outage, restores downstream health (`200 OK`), drains the delivery worker, and asserts `dropped_events == 0`.
