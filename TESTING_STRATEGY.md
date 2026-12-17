# HookSplit — Verification & Testing Strategy (`TESTING_STRATEGY.md`)

> **Status:** Stage One QA & Verification Blueprint (Pre-Implementation)  
> **Mandate:** Operating Principle 2.C — *Never claim a feature works unless its automated tests and runtime checks were executed and observed passing. Report environment-blocked items explicitly as `NOT VERIFIED`.*

---

## 1. Verification Pyramid & Tooling

All checks run inside an isolated virtual environment (`d:\Uncensored-dev\hooksplit\.venv`):

1. **Static Analysis & Type Safety (Gate 1):**
   - `ruff check src tests` (linting, unused imports, bugbear `B`, security `S`/bandit rules, async `ASYNC` rules).
   - `ruff format --check src tests` (deterministic code formatting).
   - `mypy --strict src` (100% typed public & internal Python interfaces).
2. **Deterministic Unit Tests (`tests/unit/` — Gate 2):**
   - Zero network sockets, zero wall-clock sleeps (injected monotonic/epoch clocks).
   - Covers all 8 provider cryptographic verifiers, setup handshakes, Fernet encryption, Argon2id/SHA-256 auth, backoff/jitter math, circuit breaker transitions, JSON-path/header tap filters, and FTS5 query escaping.
3. **Database & Crash-Recovery Tests (`tests/integration/test_storage_*.py` — Gate 3):**
   - Real on-disk temporary SQLite WAL files (`tmp_path`), testing `STRICT` constraints, concurrent read pool + single-writer serialization, stale lease (`locked_until_ms`) crash recovery, online `backup()` consistency under active writes, and incremental retention pruning.
4. **Adversarial Security Suite (`tests/security/` — Gate 4):**
   - Direct tests mapping 1-to-1 to `T-01` through `T-21` in [`SECURITY_THREAT_MODEL.md`](file:///d:/Uncensored-dev/hooksplit/SECURITY_THREAT_MODEL.md).
5. **End-to-End ASGI & Subprocess Integration Tests (`tests/integration/` — Gate 5):**
   - In-process Starlette ASGI + ephemeral local downstream HTTP servers verifying full ingestion -> SQLite persistence -> async worker delivery -> retry/429 `Retry-After` -> dead-letter promotion -> WebSocket `tap` mirroring -> guarded replay -> Web UI CSRF/CSP -> MCP `stdio` JSON-RPC handshake.

---

## 2. Mandatory Webhook & Protocol Test Matrix

Every provider adapter (`generic`, `stripe`, `github`, `telegram`, `whatsapp`, `discord`, `shopify`, `slack`) MUST pass the following byte-level test matrix before its phase can pass:

| Test Case | Expected Outcome |
|---|---|
| Exact vendor test vector (raw bytes with irregular whitespace & UTF-8 multibyte chars) | `signature_valid = 1`, `200 OK`, persisted `BLOB` matches `sha256` of input bytes |
| 1-byte whitespace mutation in body (`{"a":1}` vs `{"a": 1}`) with original signature | `signature_valid = 0`, `401 Unauthorized` |
| Missing signature header / empty signature header | `401 Unauthorized` |
| Wrong prefix / malformed encoding (non-hex for Stripe/GitHub/Discord; invalid Base64 for Shopify) | `401 Unauthorized` (zero unhandled `500` exceptions) |
| Expired timestamp (`now - 301s`) & future timestamp (`now + 301s`) for Stripe, Slack, Discord | `401 Unauthorized` (`signature_timestamp_expired`) |
| Valid vs. invalid setup handshake (`GET hub.challenge`, Slack signed `url_verification`, Discord signed `PING`) | `200 OK` exact challenge on valid; `401`/`403` on invalid signature/token |
| Duplicate `provider_event_id` delivery | Recorded with matching `provider_event_id`, visible in duplicate query |
| Oversized streamed body (`MAX_BODY_BYTES + 1` without `Content-Length`) | `413 Content Too Large`, zero DB row inserted |
| Downstream `500` -> `429 Retry-After: 2` -> `200 OK` | Retries honor `Retry-After`, final `status = delivered`, `attempt_count = 3` |
| Downstream terminal failures exceeding `max_attempts` | Transitions to `dead_letter` with `dead_letter_reason = max_attempts_exhausted` |
| Downstream `503` while SQLite disk write mocked to raise `sqlite3.OperationalError` | Gateway returns `503 Service Unavailable` (`INV-03` persist-before-acknowledge) |

---

## 3. Reproducible Performance & Resource Benchmark Protocol (Phase 8)

No throughput or latency figure may be published in `README.md` or release notes without running `benchmarks/run_bench.py` and recording:
1. Exact CPU model, OS build, Python version, SQLite version, and storage medium.
2. Exact configuration (`HOOKSPLIT_SQLITE_SYNCHRONOUS=FULL` vs `NORMAL`, payload size `2 KiB` JSON, HMAC-SHA256 verification active).
3. Measured p50, p95, p99 ingestion latency, sustained requests/sec, peak RSS memory (MiB), and zero dropped events under downstream outage simulation.

---

## 4. Phase Verification Checklist

Before generating any Phase Completion Report:
1. Run `ruff check src tests` -> exit code `0`.
2. Run `ruff format --check src tests` -> exit code `0`.
3. Run `mypy --strict src` -> exit code `0`.
4. Run `pytest -v --cov=hooksplit --cov-report=term-missing` -> `0` failed, `>=85%` line coverage on implemented modules.
5. Execute independent adversarial code review against `DESIGN_INVARIANTS.md` (`INV-01`..`INV-12`) and document every finding and fix.
