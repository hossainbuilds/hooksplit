# Contributing to HookSplit

Thank you for contributing to HookSplit. Every change is held to strict reliability, security, and maintainability gates because developers rely on HookSplit to protect production webhook traffic.

---

## Local Development Setup

Requires **Python `3.11+`** (`3.11`, `3.12`, or `3.13`) with stdlib `sqlite3` `FTS5` enabled.

```bash
git clone https://github.com/hossainbuilds/hooksplit.git
cd hooksplit

python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install --upgrade pip
pip install -e ".[dev,mcp]"
```

---

## Mandatory Quality Gates

Every pull request must pass all four local checks with **zero errors and zero warnings**:

```bash
ruff check src tests benchmarks
ruff format --check src tests benchmarks
mypy --strict src
pytest -v --cov=hooksplit --cov-report=term-missing
```

---

## Architectural Rules

Before modifying core modules, review [`DESIGN_INVARIANTS.md`](./DESIGN_INVARIANTS.md) and [`SECURITY_THREAT_MODEL.md`](./SECURITY_THREAT_MODEL.md):

1. **Never parse or decode inbound request bodies before signature verification and raw `BLOB` persistence (`INV-01`).**
2. **Always use `hooksplit.crypto.constant_time_equal` (or `Ed25519PublicKey.verify`) for secret/digest comparisons (`INV-02`).**
3. **Never bypass `SafeDeliveryClient` / `SafeNetworkBackend` for server-side outbound HTTP deliveries (`INV-04`).**
4. **Never add `|safe` Jinja2 filters, inline event handlers, inline `style=` attributes, or external CDN URLs to `/ui` templates (`INV-11`).**
5. **Never weaken `validate_loopback_only_url` inside `hooksplit tap` or `hooksplit mcp` (`INV-05`, `INV-06`).**

---

## Adding a New Webhook Provider Adapter

1. Implement the `ProviderAdapter` protocol (`validate_secrets_config`, `handle_handshake`, `verify`, `extract_metadata`) in `src/hooksplit/providers/<provider>.py`.
2. Reject ambiguous duplicate signature or timestamp headers (`headers.get_all(...)`) deterministically.
3. Register the provider in:
   - `VALID_PROVIDERS` (`src/hooksplit/storage/models.py` + SQLite migration if adding a `CHECK` constraint value)
   - `src/hooksplit/providers/registry.py`
   - `src/hooksplit/providers/fixtures.py` (`AVAILABLE_FIXTURES` + `build_signed_fixture` so `hooksplit trigger` supports the new provider out of the box)
4. Add official vendor documentation test vectors **plus** full negative tests (1-byte body mutation, missing header, duplicate header, malformed hex/Base64, expired timestamp, unsigned handshake) in `tests/unit/` and `docs/providers.md`.

---

## Commit & Pull Request Guidelines

- Keep pull requests focused on a single concern.
- Include negative and failure-mode tests alongside happy-path tests.
- Never commit real API keys, webhook secrets, `.env` files, or `.db` SQLite databases.
