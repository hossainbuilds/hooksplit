"""Integration and security tests for repositories (T-13, T-14, T-15, T-16) and Phase 1 CLI."""

from __future__ import annotations

import io
import subprocess
import sys
from pathlib import Path

import pytest

from hooksplit import __version__
from hooksplit.cli.main import main as cli_main
from hooksplit.crypto import PasswordHasher, SecretBox
from hooksplit.exceptions import ConflictError, NotFoundError, StorageError
from hooksplit.storage import (
    ApiTokenRepository,
    AuditLogRepository,
    DeliveryAttemptInput,
    EndpointCreateInput,
    EndpointRepository,
    EndpointSecrets,
    EndpointUpdateInput,
    EventCreateInput,
    EventRepository,
    SQLiteEngine,
)


def test_endpoint_secrets_encrypted_at_rest_on_disk(tmp_path: Path, secret_box: SecretBox) -> None:
    db_file = tmp_path / "encrypted_check.db"
    raw_secret = "whsec_SUPER_CONFIDENTIAL_STRIPE_KEY_991122"
    raw_verify = "meta_verify_secret_token_8844"

    with SQLiteEngine(db_file, synchronous="FULL") as engine:
        engine.migrate()
        ep_repo = EndpointRepository(engine, secret_box)
        created = ep_repo.create(
            EndpointCreateInput(
                slug="stripe-live",
                name="Stripe Live",
                provider="stripe",
                target_url="https://api.example.com/webhooks/stripe",
                secrets=EndpointSecrets(
                    signing_secret=raw_secret,
                    verify_token=raw_verify,
                ),
            )
        )
        assert created.secrets_configured == ("signing_secret", "verify_token")
        assert raw_secret not in repr(created)

        bundle = ep_repo.get_with_secrets_by_slug("stripe-live")
        assert bundle.secrets.signing_secret == raw_secret
        assert bundle.secrets.verify_token == raw_verify
        assert raw_secret not in repr(bundle)

        # Duplicate slug raises ConflictError
        with pytest.raises(ConflictError):
            ep_repo.create(
                EndpointCreateInput(
                    slug="stripe-live",
                    name="Duplicate",
                    provider="stripe",
                    target_url="https://api.example.com/hook",
                )
            )

        # Path traversal / invalid slug rejected (T-14)
        for bad_slug in ["../etc", "a", "UPPER_BAD", "-leading", "trailing-", "a/b"]:
            with pytest.raises(StorageError, match="Invalid endpoint slug"):
                ep_repo.create(
                    EndpointCreateInput(
                        slug=bad_slug,
                        name="Bad",
                        provider="generic",
                        target_url="https://api.example.com/hook",
                    )
                )

    # T-15 Verification: scan raw SQLite file bytes on disk to confirm zero plaintext secret leakage
    disk_bytes = db_file.read_bytes()
    assert raw_secret.encode("utf-8") not in disk_bytes
    assert raw_verify.encode("utf-8") not in disk_bytes


def test_event_lifecycle_raw_bytes_fts5_leases_and_pruning(
    sqlite_engine: SQLiteEngine, secret_box: SecretBox
) -> None:
    ep_repo = EndpointRepository(sqlite_engine, secret_box)
    ev_repo = EventRepository(sqlite_engine)

    ep = ep_repo.create(
        EndpointCreateInput(
            slug="github-hooks",
            name="GitHub",
            provider="github",
            target_url="https://app.example.com/gh",
            redact_json_paths=("pusher.secret_token",),
        )
    )

    # Exact raw bytes with irregular whitespace & UTF-8 Bangla text preserved bit-for-bit (INV-01)
    exact_raw = (
        b'{\n  "action" :  "opened", '
        b'"note": "\xe0\xa6\xac\xe0\xa6\xbe\xe0\xa6\x82\xe0\xa6\xb2\xe0\xa6\xbe", '
        b'"customer_ref": "ORD-778899", "pusher": {"secret_token": "ghp_SHOULD_REDACT"} }'
    )
    ev = ev_repo.create(
        EventCreateInput(
            endpoint_id=ep.id,
            provider="github",
            provider_event_id="deliv_001",
            provider_event_type="pull_request",
            http_method="POST",
            query_string="source=gh",
            headers=(
                ("Content-Type", "application/json"),
                ("Authorization", "Bearer top_secret_hdr"),
                ("X-GitHub-Delivery", "deliv_001"),
            ),
            raw_body=exact_raw,
            signature_valid=1,
            status="queued",
            redact_json_paths=ep.redact_json_paths,
        ),
        now_ms=1_000_000,
    )

    fetched = ev_repo.get_by_id(ev.id)
    assert fetched.raw_body == exact_raw
    assert dict(fetched.headers)["Authorization"] == "[REDACTED]"

    # FTS5 finds customer_ref and Bangla UTF-8, skips redacted JSON, and neutralizes OR 1=1 SQLi
    assert [e.id for e in ev_repo.search(fts_query="ORD-778899")] == [ev.id]
    assert [e.id for e in ev_repo.search(fts_query="বাংলা")] == [ev.id]
    assert ev_repo.search(fts_query="ghp_SHOULD_REDACT") == []
    assert ev_repo.search(fts_query='NEAR("ORD", * OR 1=1 --') == []
    assert (
        len(
            ev_repo.search(
                endpoint_id=ep.id,
                status="queued",
                provider_event_id="deliv_001",
                provider_event_type="pull_request",
                signature_valid=1,
                since_ms=999_999,
                until_ms=1_000_001,
            )
        )
        == 1
    )

    # Claim due lease -> simulate worker crash -> recover stale lease
    claimed = ev_repo.claim_due_events(
        worker_id="worker-1", limit=10, lease_duration_ms=5_000, now_ms=1_000_100
    )
    assert [c.id for c in claimed] == [ev.id]
    assert ev_repo.claim_due_events(worker_id="worker-2", now_ms=1_001_000) == []

    recovered = ev_repo.recover_stale_leases(now_ms=1_006_000)
    assert recovered == 1
    reclaimed = ev_repo.claim_due_events(worker_id="worker-2", now_ms=1_006_001)
    assert [c.id for c in reclaimed] == [ev.id]

    # Local/sandbox replay MUST NOT alter production status + truncates 100KB response to 64KB
    huge_resp = b"X" * 100_000
    local_att = ev_repo.record_attempt_and_transition(
        DeliveryAttemptInput(
            event_id=ev.id,
            attempt_number=1,
            attempt_kind="manual_replay",
            destination_url="http://127.0.0.1:8000/gh",
            is_production_target=False,
            request_started_at_ms=1_006_100,
            duration_ms=25,
            response_status=200,
            response_body_excerpt=huge_resp,
            outcome="success",
        ),
        new_event_status="delivered",
        now_ms=1_006_125,
    )
    assert local_att.response_body_excerpt is not None
    assert len(local_att.response_body_excerpt) == 65_536
    assert ev_repo.get_by_id(ev.id).status == "delivering"

    # Production delivery attempt transitions event to delivered
    ev_repo.record_attempt_and_transition(
        DeliveryAttemptInput(
            event_id=ev.id,
            attempt_number=2,
            attempt_kind="scheduled",
            destination_url=ep.target_url,
            is_production_target=True,
            request_started_at_ms=1_006_200,
            duration_ms=40,
            response_status=200,
            outcome="success",
        ),
        new_event_status="delivered",
        now_ms=1_006_240,
    )
    after_prod = ev_repo.get_by_id(ev.id)
    assert after_prod.status == "delivered"
    assert after_prod.attempt_count == 1
    assert len(ev_repo.list_attempts(ev.id)) == 2

    # Add an old dead_letter event and verify differential retention pruning
    dlq_ev = ev_repo.create(
        EventCreateInput(
            endpoint_id=ep.id,
            provider="github",
            http_method="POST",
            query_string="",
            headers=(),
            raw_body=b'{"dlq":true}',
            signature_valid=1,
            status="dead_letter",
        ),
        now_ms=1_000_000,
    )

    dry = ev_repo.prune(standard_cutoff_ms=2_000_000, dlq_cutoff_ms=500_000, dry_run=True)
    assert dry.standard_events_deleted == 1
    assert dry.dead_letter_events_deleted == 0

    real_prune = ev_repo.prune(standard_cutoff_ms=2_000_000, dlq_cutoff_ms=500_000)
    assert real_prune.standard_events_deleted == 1
    assert real_prune.dead_letter_events_deleted == 0
    with pytest.raises(NotFoundError):
        ev_repo.get_by_id(ev.id)
    assert ev_repo.get_by_id(dlq_ev.id).status == "dead_letter"

    # Deleting endpoint with stored event fails unless purge_events=True
    with pytest.raises(ConflictError):
        ep_repo.delete_by_slug("github-hooks", purge_events=False)
    ep_repo.delete_by_slug("github-hooks", purge_events=True)
    with pytest.raises(NotFoundError):
        ep_repo.get_by_slug("github-hooks")


def test_api_token_and_audit_repositories(sqlite_engine: SQLiteEngine) -> None:
    tok_repo = ApiTokenRepository(sqlite_engine)
    audit_repo = AuditLogRepository(sqlite_engine)

    rec, raw_tok = tok_repo.create(
        name="laptop-tap",
        role="tap",
        scoped_endpoint_ids=["ep_1"],
        expires_at_ms=5_000,
        now_ms=1_000,
    )
    assert raw_tok.startswith("hst_")
    assert rec.role == "tap"
    assert rec.scoped_endpoint_ids == ("ep_1",)

    # Valid auth before expiry updates last_used_at_ms
    authed = tok_repo.authenticate(raw_tok, now_ms=2_000)
    assert authed is not None and authed.last_used_at_ms == 2_000

    # Expired token rejected
    assert tok_repo.authenticate(raw_tok, now_ms=5_001) is None

    # Revoked token rejected even before expiry
    tok_repo.revoke(rec.id, now_ms=3_000)
    assert tok_repo.authenticate(raw_tok, now_ms=3_500) is None

    # Raw token is NOT present on disk (SHA-256 only)
    assert raw_tok.encode("utf-8") not in sqlite_engine.db_path.read_bytes()

    entry = audit_repo.append(
        actor="admin",
        action="token.revoke",
        target_type="token",
        target_id=rec.id,
        detail={"reason": "test"},
        client_ip="127.0.0.1",
        now_ms=3_000,
    )
    assert audit_repo.list_recent(limit=5)[0].id == entry.id


def test_cli_init_admin_and_db_commands(tmp_path: Path) -> None:
    # 1. init-admin --password-stdin
    out = io.StringIO()
    err = io.StringIO()
    rc = cli_main(
        ["init-admin", "--password-stdin"],
        stdin=io.StringIO("SuperSecurePass2026!\n"),
        stdout=out,
        stderr=err,
    )
    assert rc == 0
    rendered = out.getvalue()
    assert "HOOKSPLIT_SECRET_KEY=" in rendered
    assert "HOOKSPLIT_ADMIN_PASSWORD_HASH='$argon2id$" in rendered
    assert "HOOKSPLIT_ADMIN_TOKEN=hst_" in rendered
    for line in rendered.splitlines():
        if line.startswith("HOOKSPLIT_ADMIN_PASSWORD_HASH="):
            extracted_hash = line.split("=", 1)[1].strip("'")
            assert PasswordHasher().verify_password(extracted_hash, "SuperSecurePass2026!")

    # Short password returns exit code 2 cleanly without traceback
    bad_err = io.StringIO()
    assert (
        cli_main(
            ["init-admin", "--password-stdin"],
            stdin=io.StringIO("123\n"),
            stdout=io.StringIO(),
            stderr=bad_err,
        )
        == 2
    )
    assert "at least 8" in bad_err.getvalue()

    # 2. db migrate -> db backup -> db prune --dry-run
    db_path = tmp_path / "cli_test.db"
    bak_path = tmp_path / "cli_backup.db"

    mig_out = io.StringIO()
    assert cli_main(["db", "migrate", "--db", str(db_path)], stdout=mig_out) == 0
    assert "Applied migrations [0001]" in mig_out.getvalue()

    mig_again = io.StringIO()
    assert cli_main(["db", "migrate", "--db", str(db_path)], stdout=mig_again) == 0
    assert "already up to date" in mig_again.getvalue()

    bak_out = io.StringIO()
    assert cli_main(["db", "backup", str(bak_path), "--db", str(db_path)], stdout=bak_out) == 0
    assert bak_path.is_file()

    prune_out = io.StringIO()
    assert cli_main(["db", "prune", "--dry-run", "--db", str(db_path)], stdout=prune_out) == 0
    assert "[DRY RUN]" in prune_out.getvalue()


def test_endpoint_update_and_circuit_state(
    sqlite_engine: SQLiteEngine, secret_box: SecretBox
) -> None:
    ep_repo = EndpointRepository(sqlite_engine, secret_box)
    ep = ep_repo.create(
        EndpointCreateInput(
            slug="slack-events",
            name="Slack Events",
            provider="slack",
            target_url="https://bot.example.com/slack",
        )
    )
    updated = ep_repo.update_by_slug(
        "slack-events",
        EndpointUpdateInput(
            name="Slack Prod",
            target_url="https://bot2.example.com/slack",
            is_enabled=False,
            secrets=EndpointSecrets(signing_secret="slack_sec_1"),
        ),
    )
    assert updated.name == "Slack Prod"
    assert updated.target_url == "https://bot2.example.com/slack"
    assert updated.is_enabled is False
    assert updated.secrets_configured == ("signing_secret",)

    ep_repo.update_circuit_state(ep.id, "open", 10, 9_999_999)
    reloaded = ep_repo.get_by_id(ep.id)
    assert reloaded.circuit_state == "open"
    assert reloaded.consecutive_failures == 10
    assert reloaded.circuit_open_until_ms == 9_999_999
    assert len(ep_repo.list_all()) == 1


def test_discord_delivery_policy_and_same_ms_cursor_pagination(
    sqlite_engine: SQLiteEngine, secret_box: SecretBox
) -> None:
    ep_repo = EndpointRepository(sqlite_engine, secret_box)
    ev_repo = EventRepository(sqlite_engine)

    # discord_auto_defer rejected on non-discord provider
    with pytest.raises(StorageError, match="discord"):
        ep_repo.create(
            EndpointCreateInput(
                slug="bad-stripe-defer",
                name="Bad Mode",
                provider="stripe",
                delivery_mode="discord_auto_defer",
                target_url="https://api.example.com/hook",
            )
        )

    # Discord sync_passthrough defaults timeout_ms to 2500 and rejects >2500 (INV-07)
    discord_ep = ep_repo.create(
        EndpointCreateInput(
            slug="discord-interactions",
            name="Discord Bot",
            provider="discord",
            delivery_mode="sync_passthrough",
            target_url="https://bot.example.com/interactions",
        )
    )
    assert discord_ep.timeout_ms == 2500

    with pytest.raises(StorageError, match="2500"):
        ep_repo.update_by_slug(
            "discord-interactions",
            EndpointUpdateInput(timeout_ms=5000),
        )

    # Insert 5 events at the exact same millisecond and walk all 5 via composite cursor
    inserted_ids: list[str] = []
    for idx in range(5):
        ev = ev_repo.create(
            EventCreateInput(
                endpoint_id=discord_ep.id,
                provider="discord",
                http_method="POST",
                query_string="",
                headers=(),
                raw_body=f'{{"seq":{idx}}}'.encode(),
                signature_valid=1,
                status="delivered",
            ),
            now_ms=2_000_000,
        )
        inserted_ids.append(ev.id)

    visited: list[str] = []
    before_ms: int | None = None
    before_id: str | None = None
    while True:
        page = ev_repo.search(
            endpoint_id=discord_ep.id,
            before_received_ms=before_ms,
            before_id=before_id,
            limit=2,
        )
        if not page:
            break
        visited.extend(item.id for item in page)
        before_ms = page[-1].received_at_ms
        before_id = page[-1].id

    assert len(visited) == 5
    assert set(visited) == set(inserted_ids)
    assert visited == sorted(inserted_ids, reverse=True)

    # Subprocess python -m hooksplit --version smoke check
    proc = subprocess.run(
        [sys.executable, "-m", "hooksplit", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"hooksplit {__version__}" in proc.stdout
