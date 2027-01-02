"""HookSplit command-line interface (init-admin, db, serve, endpoint, events, replay, token)."""

from __future__ import annotations

import argparse
import asyncio
import base64
import getpass
import json
import os
import re
import shlex
import sys
import time
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TextIO, cast
from urllib.parse import urlencode

import httpx
import uvicorn

from hooksplit import __version__
from hooksplit.app import create_app
from hooksplit.config import AppConfig
from hooksplit.crypto import (
    PasswordHasher,
    generate_api_token,
    generate_secret_key,
    resolve_or_create_dev_secret_box,
)
from hooksplit.engine import DeliveryWorker
from hooksplit.exceptions import HookSplitError
from hooksplit.logging_config import configure_logging
from hooksplit.network import PrivateTargetPolicy, SafeDeliveryClient, validate_loopback_only_url
from hooksplit.providers import (
    AVAILABLE_FIXTURES,
    DEFAULT_FIXTURE_SECRET,
    build_signed_fixture,
    derive_discord_test_keypair,
    get_provider_adapter,
    parse_fixture_spec,
    send_signed_fixture,
    supported_provider_names,
)
from hooksplit.storage import (
    DEFAULT_REDACTED_HEADERS,
    ApiTokenRepository,
    DeliveryMode,
    EndpointCreateInput,
    EndpointRepository,
    EndpointSecrets,
    EndpointUpdateInput,
    EventRepository,
    EventStatus,
    ProviderName,
    SQLiteEngine,
    TokenRole,
    redact_payload_for_text_view,
    resolve_endpoint_identifiers,
)
from hooksplit.storage.models import VALID_DELIVERY_MODES, VALID_TOKEN_ROLES
from hooksplit.tap import TapFilterSpec, parse_cli_where_filters, run_tap_session


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hooksplit",
        description="HookSplit — Self-hosted inbound webhook gateway.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"hooksplit {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command")

    # hooksplit serve
    serve_parser = subparsers.add_parser("serve", help="Start the HookSplit ASGI webhook gateway.")
    serve_parser.add_argument(
        "--host", type=str, default=None, help="Bind host (default 127.0.0.1)."
    )
    serve_parser.add_argument("--port", type=int, default=None, help="Bind port (default 8787).")
    _add_common_db_args(serve_parser)

    # hooksplit init-admin
    init_parser = subparsers.add_parser(
        "init-admin",
        help="Generate HOOKSPLIT_SECRET_KEY, Argon2id password hash, and bootstrap admin token.",
    )
    init_parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read the admin password from standard input instead of an interactive TTY prompt.",
    )
    init_parser.add_argument(
        "--no-token",
        action="store_true",
        help="Omit generating a bootstrap HOOKSPLIT_ADMIN_TOKEN.",
    )

    # hooksplit db ...
    db_parser = subparsers.add_parser(
        "db",
        help="Database schema migration, online backup, and retention pruning operations.",
    )
    db_sub = db_parser.add_subparsers(dest="db_command", required=True)

    mig_parser = db_sub.add_parser("migrate", help="Apply pending SQLite WAL migrations.")
    _add_common_db_args(mig_parser)

    bak_parser = db_sub.add_parser(
        "backup",
        help="Create a consistent online backup of the SQLite WAL database.",
    )
    bak_parser.add_argument("dest", type=Path, help="Destination backup file path.")
    _add_common_db_args(bak_parser)

    prune_parser = db_sub.add_parser(
        "prune",
        help="Prune expired events according to configured retention days.",
    )
    prune_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Report how many expired events qualify without deleting rows.",
    )
    _add_common_db_args(prune_parser)

    # hooksplit endpoint ...
    ep_parser = subparsers.add_parser("endpoint", help="Manage inbound webhook endpoints.")
    ep_sub = ep_parser.add_subparsers(dest="ep_command", required=True)

    ep_create = ep_sub.add_parser("create", help="Create a new inbound webhook endpoint.")
    ep_create.add_argument("--slug", required=True, help="URL slug (/in/<slug>).")
    ep_create.add_argument("--name", default=None, help="Human-readable label (defaults to slug).")
    ep_create.add_argument(
        "--provider",
        required=True,
        choices=list(supported_provider_names()),
        help="Webhook provider adapter.",
    )
    ep_create.add_argument("--target", required=True, help="Downstream HTTP/HTTPS target URL.")
    ep_create.add_argument(
        "--delivery-mode",
        default=None,
        choices=sorted(VALID_DELIVERY_MODES),
        help="Delivery mode (defaults to sync_passthrough for discord, async_queue otherwise).",
    )
    ep_create.add_argument(
        "--signing-secret-env",
        default=None,
        help="Name of environment variable holding the endpoint signing secret.",
    )
    ep_create.add_argument(
        "--signing-secret-stdin",
        action="store_true",
        help="Read the endpoint signing secret from standard input.",
    )
    ep_create.add_argument(
        "--verify-token-env",
        default=None,
        help="Environment variable holding secondary verify_token (e.g. Meta WhatsApp).",
    )
    ep_create.add_argument(
        "--public-key-hex",
        default=None,
        help="64-character hexadecimal Ed25519 Application Public Key (Discord).",
    )
    ep_create.add_argument(
        "--allow-unverified",
        action="store_true",
        help="Store events with invalid signatures instead of rejecting with 401.",
    )
    _add_target_and_db_args(ep_create)

    ep_list = ep_sub.add_parser("list", help="List configured webhook endpoints.")
    _add_target_and_db_args(ep_list)

    ep_pause = ep_sub.add_parser("pause", help="Disable an endpoint (/in/<slug> returns 404).")
    ep_pause.add_argument("slug", help="Endpoint slug.")
    _add_target_and_db_args(ep_pause)

    ep_resume = ep_sub.add_parser("resume", help="Re-enable a paused endpoint.")
    ep_resume.add_argument("slug", help="Endpoint slug.")
    _add_target_and_db_args(ep_resume)

    ep_del = ep_sub.add_parser("delete", help="Delete an endpoint.")
    ep_del.add_argument("slug", help="Endpoint slug.")
    ep_del.add_argument(
        "--purge-events",
        action="store_true",
        help="Also delete all stored historical events for this endpoint.",
    )
    _add_target_and_db_args(ep_del)

    # hooksplit token ...
    tok_parser = subparsers.add_parser("token", help="Manage RBAC bearer API tokens.")
    tok_sub = tok_parser.add_subparsers(dest="tok_command", required=True)

    tok_create = tok_sub.add_parser("create", help="Mint a new RBAC bearer token.")
    tok_create.add_argument("--name", required=True, help="Token label (e.g. laptop-tap).")
    tok_create.add_argument(
        "--role",
        required=True,
        choices=sorted(VALID_TOKEN_ROLES),
        help="Token RBAC role.",
    )
    tok_create.add_argument(
        "--endpoints",
        default=None,
        help="Optional comma-separated endpoint slugs or IDs scoping this token.",
    )
    _add_target_and_db_args(tok_create)

    tok_list = tok_sub.add_parser("list", help="List issued API tokens (prefixes only).")
    _add_target_and_db_args(tok_list)

    tok_rev = tok_sub.add_parser("revoke", help="Revoke an API token by ID.")
    tok_rev.add_argument("token_id", help="Token ID (tok_...).")
    _add_target_and_db_args(tok_rev)

    # hooksplit events ...
    ev_parser = subparsers.add_parser("events", help="Search and inspect stored webhook events.")
    ev_sub = ev_parser.add_subparsers(dest="ev_command", required=True)

    ev_list = ev_sub.add_parser("list", help="List and search stored webhook events.")
    ev_list.add_argument("--endpoint", default=None, help="Filter by endpoint slug.")
    ev_list.add_argument("--status", default=None, help="Filter by event status.")
    ev_list.add_argument("--search", default=None, help="Full-text search query (FTS5).")
    for flag, direction in (("--since", "after"), ("--until", "before")):
        ev_list.add_argument(
            flag,
            metavar="TIME",
            help=f"Received at or {direction} a UTC timestamp (2026-12-01T00:00:00Z) "
            "or a duration ago (30s, 15m, 1h, 7d).",
        )
    ev_list.add_argument("--limit", type=int, default=25, help="Max results (1..100).")
    _add_target_and_db_args(ev_list)

    ev_insp = ev_sub.add_parser("inspect", help="Inspect an event and its delivery attempts.")
    ev_insp.add_argument("event_id", help="Event ID (evt_...).")
    ev_insp.add_argument(
        "--raw",
        action="store_true",
        help="Write exact unredacted raw payload bytes (UTF-8 decoded with replacement) to stdout.",
    )
    _add_target_and_db_args(ev_insp)

    ev_export = ev_sub.add_parser(
        "export", help="Print a local curl command containing the raw payload (may be sensitive)."
    )
    ev_export.add_argument("event_id", help="Event ID (evt_...).")
    ev_export.add_argument("--format", choices=("curl",), default="curl")
    ev_export.add_argument("--target", default="http://127.0.0.1:8000/webhook")
    _add_target_and_db_args(ev_export)

    # hooksplit replay ...
    rep_parser = subparsers.add_parser(
        "replay",
        help="Replay a stored webhook event to localhost or production.",
    )
    rep_parser.add_argument("event_id", help="Event ID (evt_...).")
    rep_target = rep_parser.add_mutually_exclusive_group(required=True)
    rep_target.add_argument(
        "--to-local",
        default=None,
        help="Loopback HTTP URL for safe local debugging (e.g. http://127.0.0.1:8000/webhook).",
    )
    rep_target.add_argument(
        "--to-production",
        action="store_true",
        help="Replay to the endpoint's configured production target_url.",
    )
    rep_parser.add_argument(
        "--confirm-production",
        action="store_true",
        help="Mandatory safety interlock confirming production replay (INV-06).",
    )
    _add_target_and_db_args(rep_parser)

    # hooksplit tap ...
    tap_parser = subparsers.add_parser(
        "tap",
        help="Mirror live webhooks over authenticated WebSocket to a localhost dev server.",
    )
    tap_parser.add_argument(
        "slug",
        nargs="?",
        default="*",
        help="Endpoint slug (or comma-separated slugs, or '*' for all accessible endpoints).",
    )
    tap_parser.add_argument(
        "--to",
        required=True,
        dest="to_local",
        help="Local loopback target URL (e.g. http://127.0.0.1:8000/webhook).",
    )
    tap_parser.add_argument(
        "--server",
        default="http://127.0.0.1:8787",
        help="HookSplit server base URL (default http://127.0.0.1:8787).",
    )
    tap_parser.add_argument(
        "--token-env",
        default="HOOKSPLIT_TOKEN",
        help="Environment variable holding tap/operator/admin Bearer token.",
    )
    tap_parser.add_argument(
        "--where",
        action="append",
        default=[],
        help="Filter by JSON dot-path (e.g. type=payment_intent.succeeded) or header:Name=val.",
    )
    tap_parser.add_argument(
        "--header",
        action="append",
        default=[],
        help="Filter by inbound HTTP header (e.g. X-GitHub-Event=push).",
    )
    tap_parser.add_argument(
        "--timeout-ms",
        type=int,
        default=5_000,
        help="Local HTTP request timeout in milliseconds (default 5000).",
    )
    tap_parser.add_argument(
        "--max-events",
        type=int,
        default=None,
        help="Exit automatically after forwarding N matching events.",
    )

    providers = subparsers.add_parser("providers", help="Inspect built-in webhook providers.")
    provider_commands = providers.add_subparsers(dest="providers_command", required=True)
    provider_list = provider_commands.add_parser("list", help="List headers and fixture support.")
    provider_list.add_argument("--json", action="store_true", help="Print machine-readable JSON.")

    # hooksplit trigger ...
    trig_parser = subparsers.add_parser(
        "trigger",
        help="Simulate and send cryptographically signed provider webhook fixtures.",
    )
    trig_parser.add_argument(
        "fixture",
        nargs="?",
        default=None,
        help="Fixture identifier '<provider>:<event_type>' (e.g. stripe:payment_intent.succeeded).",
    )
    trig_parser.add_argument(
        "--list",
        action="store_true",
        dest="list_fixtures",
        help="List all built-in providers and fixture event types.",
    )
    trig_parser.add_argument(
        "--print-public-key",
        action="store_true",
        help="Print deterministic Discord Ed25519 public_key_hex for the given --secret.",
    )
    trig_parser.add_argument(
        "--to",
        default=None,
        dest="to_url",
        help="Target webhook URL (e.g. http://127.0.0.1:8787/in/stripe-dev).",
    )
    trig_parser.add_argument(
        "--secret",
        default=None,
        help=f"Signing secret or Ed25519 seed (default {DEFAULT_FIXTURE_SECRET!r}).",
    )
    trig_parser.add_argument(
        "--secret-env",
        default=None,
        help="Environment variable holding the signing secret.",
    )
    trig_parser.add_argument(
        "--override",
        action="append",
        default=[],
        help="Override JSON dot-path value before signing (e.g. data.object.amount=9900).",
    )
    trig_parser.add_argument(
        "--malformed-sig",
        action="store_true",
        help="Corrupt the cryptographic signature to test 401 rejection.",
    )
    trig_parser.add_argument(
        "--expired-ts",
        action="store_true",
        help="Backdate signature timestamp by 1 hour to test replay-window rejection.",
    )
    trig_parser.add_argument(
        "--duplicate",
        action="store_true",
        help="Transmit the exact same signed fixture twice to test idempotency.",
    )

    # hooksplit mcp ...
    mcp_parser = subparsers.add_parser(
        "mcp",
        help="Run the HookSplit MCP stdio server for AI-assisted webhook debugging.",
    )
    _add_target_and_db_args(mcp_parser)

    return parser


def _add_common_db_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", type=Path, default=None, help="Path to SQLite database file.")
    parser.add_argument("--config", type=Path, default=None, help="Path to hooksplit.toml.")


def _add_target_and_db_args(parser: argparse.ArgumentParser) -> None:
    _add_common_db_args(parser)
    parser.add_argument(
        "--server",
        type=str,
        default=None,
        help="Remote HookSplit server base URL (if omitted, operates directly on local --db).",
    )
    parser.add_argument(
        "--token-env",
        type=str,
        default="HOOKSPLIT_TOKEN",
        help="Environment variable containing Bearer token for --server (default HOOKSPLIT_TOKEN).",
    )


def _load_config(args: argparse.Namespace) -> AppConfig:
    overrides: dict[str, Any] = {}
    if getattr(args, "db", None) is not None:
        overrides["db_path"] = args.db
    if getattr(args, "host", None) is not None:
        overrides["host"] = args.host
    if getattr(args, "port", None) is not None:
        overrides["port"] = args.port
    return AppConfig.load(config_file=getattr(args, "config", None), overrides=overrides)


def _remote_headers(args: argparse.Namespace) -> dict[str, str]:
    env_name = str(getattr(args, "token_env", "HOOKSPLIT_TOKEN"))
    token = (
        os.environ.get(env_name, "").strip() or os.environ.get("HOOKSPLIT_ADMIN_TOKEN", "").strip()
    )
    if not token:
        raise HookSplitError(
            f"Remote --server requires a bearer token in ${env_name} or $HOOKSPLIT_ADMIN_TOKEN"
        )
    return {"Authorization": f"Bearer {token}"}


def _remote_request(
    method: str,
    server: str,
    path: str,
    *,
    headers: dict[str, str],
    json_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    url = f"{server.rstrip('/')}{path}"
    try:
        resp = httpx.request(method, url, headers=headers, json=json_body, timeout=10.0)
    except httpx.HTTPError as exc:
        raise HookSplitError(f"HTTP request to {url} failed: {exc}") from exc
    try:
        data = resp.json()
    except ValueError:
        data = {}
    if resp.status_code >= 400:
        err_msg = (
            data.get("error", {}).get("message") if isinstance(data, dict) else None
        ) or f"HTTP {resp.status_code}"
        raise HookSplitError(f"Server error ({resp.status_code}): {err_msg}")
    return data if isinstance(data, dict) else {}


def _cmd_serve(args: argparse.Namespace) -> int:
    cfg = _load_config(args)
    configure_logging(cfg.log_format)
    app = create_app(cfg)
    uvicorn.run(
        app,
        host=cfg.host,
        port=cfg.port,
        ws="websockets-sansio",
        server_header=False,
        date_header=True,
        log_level="info",
    )
    return 0


def _cmd_init_admin(
    args: argparse.Namespace,
    *,
    stdin: TextIO,
    stdout: TextIO,
) -> int:
    if args.password_stdin:
        password = stdin.readline().rstrip("\r\n")
    else:
        first = getpass.getpass("Admin password (min 8 characters): ")
        confirm = getpass.getpass("Confirm admin password: ")
        if first != confirm:
            raise HookSplitError("Passwords did not match")
        password = first

    hasher = PasswordHasher()
    pwd_hash = hasher.hash_password(password)
    secret_key = generate_secret_key()

    stdout.write("# Add these variables to your environment or container secrets:\n")
    stdout.write(f"HOOKSPLIT_SECRET_KEY={secret_key}\n")
    stdout.write(f"HOOKSPLIT_ADMIN_PASSWORD_HASH='{pwd_hash}'\n")
    if not args.no_token:
        token = generate_api_token()
        stdout.write(f"HOOKSPLIT_ADMIN_TOKEN={token.raw_token}\n")
    return 0


def _cmd_db_migrate(args: argparse.Namespace, *, stdout: TextIO) -> int:
    cfg = _load_config(args)
    with SQLiteEngine(cfg.db_path, synchronous=cfg.sqlite_synchronous) as engine:
        applied = engine.migrate()
        if applied:
            versions = ", ".join(f"{v:04d}" for v in applied)
            stdout.write(f"Applied migrations [{versions}] on {engine.db_path}\n")
        else:
            stdout.write(f"Database schema already up to date ({engine.db_path})\n")
    return 0


def _cmd_db_backup(args: argparse.Namespace, *, stdout: TextIO) -> int:
    cfg = _load_config(args)
    if not cfg.db_path.is_file():
        raise HookSplitError(f"Source database does not exist: {cfg.db_path}")
    with SQLiteEngine(cfg.db_path, synchronous=cfg.sqlite_synchronous) as engine:
        dest = engine.backup(args.dest)
        stdout.write(f"Verified online SQLite backup written to {dest}\n")
    return 0


def _cmd_db_prune(args: argparse.Namespace, *, stdout: TextIO) -> int:
    cfg = _load_config(args)
    if not cfg.db_path.is_file():
        raise HookSplitError(f"Database does not exist: {cfg.db_path}")
    now_ms = int(time.time() * 1000)
    std_cutoff = now_ms - (cfg.retention_days * 86_400_000)
    dlq_cutoff = now_ms - (cfg.dlq_retention_days * 86_400_000)
    audit_cutoff = now_ms - (max(cfg.dlq_retention_days, 90) * 86_400_000)
    with SQLiteEngine(cfg.db_path, synchronous=cfg.sqlite_synchronous) as engine:
        engine.migrate()
        repo = EventRepository(engine)
        stats = repo.prune(
            standard_cutoff_ms=std_cutoff,
            dlq_cutoff_ms=dlq_cutoff,
            audit_cutoff_ms=audit_cutoff,
            dry_run=bool(args.dry_run),
        )
    prefix = "[DRY RUN] Would prune" if stats.dry_run else "Pruned"
    stdout.write(
        f"{prefix} {stats.standard_events_deleted} standard event(s), "
        f"{stats.dead_letter_events_deleted} dead-letter event(s), and "
        f"{stats.audit_logs_deleted} audit log(s).\n"
    )
    return 0


def _resolve_cli_endpoint_secrets(args: argparse.Namespace, stdin: TextIO) -> EndpointSecrets:
    signing_secret: str | None = None
    if args.signing_secret_stdin:
        secret = stdin.readline().rstrip("\r\n")
        if not secret:
            raise HookSplitError("Empty signing secret read from stdin")
        signing_secret = secret
    elif args.signing_secret_env:
        val = os.environ.get(args.signing_secret_env, "")
        if not val:
            raise HookSplitError(
                f"Environment variable {args.signing_secret_env!r} is empty or unset"
            )
        signing_secret = val

    verify_token: str | None = None
    if getattr(args, "verify_token_env", None):
        v_val = os.environ.get(args.verify_token_env, "")
        if not v_val:
            raise HookSplitError(
                f"Environment variable {args.verify_token_env!r} is empty or unset"
            )
        verify_token = v_val

    pub_hex = getattr(args, "public_key_hex", None)
    return EndpointSecrets(
        signing_secret=signing_secret,
        verify_token=verify_token,
        public_key_hex=str(pub_hex).strip() if pub_hex else None,
    )


def _cmd_endpoint(args: argparse.Namespace, *, stdin: TextIO, stdout: TextIO) -> int:
    sub = str(args.ep_command)
    if args.server:
        headers = _remote_headers(args)
        if sub == "create":
            secrets = _resolve_cli_endpoint_secrets(args, stdin)
            effective_mode = (
                args.delivery_mode
                if args.delivery_mode is not None
                else ("sync_passthrough" if args.provider == "discord" else "async_queue")
            )
            data = _remote_request(
                "POST",
                args.server,
                "/api/v1/endpoints",
                headers=headers,
                json_body={
                    "slug": args.slug,
                    "name": args.name or args.slug,
                    "provider": args.provider,
                    "target_url": args.target,
                    "delivery_mode": effective_mode,
                    "reject_invalid_sig": not bool(args.allow_unverified),
                    "secrets": secrets.to_dict(),
                },
            )
            stdout.write(f"Created endpoint {data['slug']} ({data['id']})\n")
            return 0
        if sub == "list":
            data = _remote_request("GET", args.server, "/api/v1/endpoints", headers=headers)
            for ep in data.get("endpoints", []):
                state = "enabled" if ep.get("is_enabled") else "paused"
                stdout.write(
                    f"{ep['slug']}\t{ep['provider']}\t{state}\t{ep['target_url']}\t"
                    f"queued={ep.get('queued_count', 0)}\n"
                )
            return 0
        if sub in {"pause", "resume"}:
            enabled = sub == "resume"
            _remote_request(
                "PATCH",
                args.server,
                f"/api/v1/endpoints/{args.slug}",
                headers=headers,
                json_body={"is_enabled": enabled},
            )
            stdout.write(f"Endpoint {args.slug} {'enabled' if enabled else 'paused'}\n")
            return 0
        if sub == "delete":
            q = "?purge_events=true" if args.purge_events else ""
            _remote_request(
                "DELETE",
                args.server,
                f"/api/v1/endpoints/{args.slug}{q}",
                headers=headers,
            )
            stdout.write(f"Deleted endpoint {args.slug}\n")
            return 0

    cfg = _load_config(args)
    box = resolve_or_create_dev_secret_box(
        configured_key=cfg.secret_key,
        db_path=cfg.db_path,
        is_loopback=cfg.is_loopback,
    )
    with SQLiteEngine(cfg.db_path, synchronous=cfg.sqlite_synchronous) as engine:
        engine.migrate()
        repo = EndpointRepository(engine, box)
        if sub == "create":
            secrets = _resolve_cli_endpoint_secrets(args, stdin)
            reject_invalid = not bool(args.allow_unverified)
            effective_mode = (
                args.delivery_mode
                if args.delivery_mode is not None
                else ("sync_passthrough" if args.provider == "discord" else "async_queue")
            )
            adapter = get_provider_adapter(args.provider)
            err = adapter.validate_secrets_config(secrets, reject_invalid_sig=reject_invalid)
            if err is not None:
                raise HookSplitError(err)
            created = repo.create(
                EndpointCreateInput(
                    slug=args.slug,
                    name=args.name or args.slug,
                    provider=cast(ProviderName, args.provider),
                    target_url=args.target,
                    delivery_mode=cast(DeliveryMode, effective_mode),
                    reject_invalid_sig=reject_invalid,
                    secrets=secrets,
                )
            )
            stdout.write(f"Created endpoint {created.slug} ({created.id})\n")
            return 0
        if sub == "list":
            for ep in repo.list_all():
                state = "enabled" if ep.is_enabled else "paused"
                stdout.write(f"{ep.slug}\t{ep.provider}\t{state}\t{ep.target_url}\n")
            return 0
        if sub in {"pause", "resume"}:
            enabled = sub == "resume"
            repo.update_by_slug(args.slug, EndpointUpdateInput(is_enabled=enabled))
            stdout.write(f"Endpoint {args.slug} {'enabled' if enabled else 'paused'}\n")
            return 0
        if sub == "delete":
            repo.delete_by_slug(args.slug, purge_events=bool(args.purge_events))
            stdout.write(f"Deleted endpoint {args.slug}\n")
            return 0
    return 1


def _cmd_token(args: argparse.Namespace, *, stdout: TextIO) -> int:
    sub = str(args.tok_command)
    raw_endpoints = getattr(args, "endpoints", None)
    scoped = (
        [part.strip() for part in str(raw_endpoints).split(",") if part.strip()]
        if raw_endpoints is not None
        else None
    )
    if args.server:
        headers = _remote_headers(args)
        if sub == "create":
            data = _remote_request(
                "POST",
                args.server,
                "/api/v1/tokens",
                headers=headers,
                json_body={
                    "name": args.name,
                    "role": args.role,
                    "scoped_endpoint_ids": scoped,
                },
            )
            stdout.write(f"Token ID: {data['id']}\nRole: {data['role']}\nSecret: {data['token']}\n")
            return 0
        if sub == "list":
            data = _remote_request("GET", args.server, "/api/v1/tokens", headers=headers)
            for tok in data.get("tokens", []):
                status = "revoked" if tok.get("revoked_at_ms") else "active"
                stdout.write(
                    f"{tok['id']}\t{tok['name']}\t{tok['role']}\t{tok['token_prefix']}...\t{status}\n"
                )
            return 0
        if sub == "revoke":
            _remote_request(
                "DELETE", args.server, f"/api/v1/tokens/{args.token_id}", headers=headers
            )
            stdout.write(f"Revoked token {args.token_id}\n")
            return 0

    cfg = _load_config(args)
    with SQLiteEngine(cfg.db_path, synchronous=cfg.sqlite_synchronous) as engine:
        engine.migrate()
        repo = ApiTokenRepository(engine)
        if sub == "create":
            resolved_scoped = (
                resolve_endpoint_identifiers(engine, scoped) if scoped is not None else None
            )
            rec, raw_tok = repo.create(
                name=args.name,
                role=cast(TokenRole, args.role),
                scoped_endpoint_ids=resolved_scoped,
            )
            stdout.write(f"Token ID: {rec.id}\nRole: {rec.role}\nSecret: {raw_tok}\n")
            return 0
        if sub == "list":
            for rec in repo.list_all():
                status = "revoked" if rec.revoked_at_ms else "active"
                stdout.write(f"{rec.id}\t{rec.name}\t{rec.role}\t{rec.token_prefix}...\t{status}\n")
            return 0
        if sub == "revoke":
            repo.revoke(args.token_id)
            stdout.write(f"Revoked token {args.token_id}\n")
            return 0
    return 1


def _parse_event_time(value: str | None, *, now: datetime) -> int | None:
    if value is None:
        return None
    try:
        duration = re.fullmatch(r"([0-9]+)([smhd])", value)
        if duration:
            seconds = {"s": 1, "m": 60, "h": 3600, "d": 86400}
            instant = now - timedelta(seconds=int(duration[1]) * seconds[duration[2]])
        else:
            instant = datetime.fromisoformat(value)
            if "T" not in value or instant.tzinfo != UTC:
                raise ValueError
    except (ValueError, OverflowError) as exc:
        raise HookSplitError(
            "Expected an ISO-8601 UTC timestamp (2026-12-01T00:00:00Z) "
            "or a duration (30s, 15m, 1h, 7d)"
        ) from exc
    return (instant - datetime(1970, 1, 1, tzinfo=UTC)) // timedelta(milliseconds=1)


_HTTP_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_EXPORT_BLOCKED_HEADERS = DEFAULT_REDACTED_HEADERS | {
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "x-gitlab-token",
}


def _format_curl(
    method: str, headers: Sequence[tuple[str, str]], raw_body: bytes, target: str
) -> str:
    """Build a shell command without executing it or forwarding sensitive headers."""
    if not _HTTP_TOKEN.fullmatch(method):
        raise HookSplitError("Invalid stored HTTP method")
    blocked = _EXPORT_BLOCKED_HEADERS | {
        token.strip().lower()
        for name, value in headers
        if name.strip().lower() == "connection"
        for token in value.split(",")
    }
    args = ["curl", "--disable", "--globoff", "--noproxy", "*", "--request", method]
    for name, value in headers:
        clean = name.strip()
        lower = clean.lower()
        if (
            lower in blocked
            or lower.startswith("x-hooksplit-")
            or value.strip() == "[REDACTED]"
            or not _HTTP_TOKEN.fullmatch(clean)
            or any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in value)
        ):
            continue
        args.extend(("--header", f"{clean}: {value}" if value else f"{clean};"))
    if raw_body:
        # Feed the bytes on stdin so curl never treats payloads starting with @ as a filename.
        # Base64 additionally handles NUL and invalid UTF-8 without lossy conversion.
        try:
            payload = raw_body.decode("utf-8")
            if "\x00" in payload:
                raise UnicodeError
        except UnicodeError:
            encoded = base64.b64encode(raw_body).decode("ascii")
            prefix = f"printf '%s' {shlex.quote(encoded)} | base64 -d | "
        else:
            prefix = f"printf '%s' {shlex.quote(payload)} | "
        args.extend(("--data-binary", "@-"))
    else:
        prefix = ""
    args.extend(("--", validate_loopback_only_url(target)))
    return prefix + shlex.join(args)


def _cmd_events(args: argparse.Namespace, *, stdout: TextIO) -> int:
    sub = str(args.ev_command)
    if sub == "list":
        now = datetime.now(UTC)
        since_ms = _parse_event_time(args.since, now=now)
        until_ms = _parse_event_time(args.until, now=now)
        if since_ms is not None and until_ms is not None and since_ms > until_ms:
            raise HookSplitError("--since must not be later than --until")
    if sub == "export":
        validate_loopback_only_url(args.target)
    if args.server:
        headers = _remote_headers(args)
        if sub == "export":
            data = _remote_request(
                "GET", args.server, f"/api/v1/events/{args.event_id}", headers=headers
            )
            url = f"{args.server.rstrip('/')}/api/v1/events/{args.event_id}/raw"
            try:
                response = httpx.get(url, headers=headers, timeout=10.0)
            except httpx.HTTPError as exc:
                raise HookSplitError(f"HTTP request failed: {exc}") from exc
            if response.status_code >= 400:
                raise HookSplitError(f"Server error ({response.status_code})")
            pairs = [(str(name), str(value)) for name, value in data["headers"]]
            command = _format_curl(str(data["http_method"]), pairs, response.content, args.target)
            stdout.write(command + "\n")
            return 0
        if sub == "list":
            params: dict[str, Any] = {"limit": args.limit}
            if args.endpoint:
                params["endpoint_slug"] = args.endpoint
            if args.status:
                params["status"] = args.status
            if args.search:
                params["q"] = args.search
            if since_ms is not None:
                params["since_ms"] = since_ms
            if until_ms is not None:
                params["until_ms"] = until_ms
            qs = urlencode(params)
            data = _remote_request("GET", args.server, f"/api/v1/events?{qs}", headers=headers)
            for ev in data.get("events", []):
                stdout.write(
                    f"{ev['id']}\t{ev['endpoint_slug']}\t{ev['status']}\t"
                    f"attempts={ev['attempt_count']}\t{ev['body_size_bytes']}B\n"
                )
            return 0
        if sub == "inspect":
            if args.raw:
                url = f"{args.server.rstrip('/')}/api/v1/events/{args.event_id}/raw"
                try:
                    resp = httpx.get(url, headers=headers, timeout=10.0)
                except httpx.HTTPError as exc:
                    raise HookSplitError(f"HTTP request failed: {exc}") from exc
                if resp.status_code >= 400:
                    raise HookSplitError(f"Server error ({resp.status_code})")
                stdout.write(resp.content.decode("utf-8", errors="replace"))
                return 0
            data = _remote_request(
                "GET", args.server, f"/api/v1/events/{args.event_id}", headers=headers
            )
            stdout.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
            return 0

    cfg = _load_config(args)
    box = resolve_or_create_dev_secret_box(
        configured_key=cfg.secret_key,
        db_path=cfg.db_path,
        is_loopback=cfg.is_loopback,
    )
    with SQLiteEngine(cfg.db_path, synchronous=cfg.sqlite_synchronous) as engine:
        engine.migrate()
        ep_repo = EndpointRepository(engine, box)
        ev_repo = EventRepository(engine)
        if sub == "list":
            ep_id: str | None = None
            if args.endpoint:
                ep_id = ep_repo.get_by_slug(args.endpoint).id
            slug_map = {e.id: e.slug for e in ep_repo.list_all()}
            rows = ev_repo.search(
                endpoint_id=ep_id,
                status=cast(EventStatus, args.status) if args.status else None,
                fts_query=args.search,
                since_ms=since_ms,
                until_ms=until_ms,
                limit=args.limit,
            )
            for ev in rows:
                stdout.write(
                    f"{ev.id}\t{slug_map.get(ev.endpoint_id, '')}\t{ev.status}\t"
                    f"attempts={ev.attempt_count}\t{ev.body_size_bytes}B\n"
                )
            return 0
        if sub == "export":
            event = ev_repo.get_by_id(args.event_id)
            endpoint = ep_repo.get_by_id(event.endpoint_id)
            extra = {name.strip().lower() for name in endpoint.redact_headers}
            safe_headers = [(k, v) for k, v in event.headers if k.strip().lower() not in extra]
            stdout.write(
                _format_curl(event.http_method, safe_headers, event.raw_body, args.target) + "\n"
            )
            return 0
        if sub == "inspect":
            event = ev_repo.get_by_id(args.event_id)
            if args.raw:
                stdout.write(event.raw_body.decode("utf-8", errors="replace"))
                return 0
            ep = ep_repo.get_by_id(event.endpoint_id)
            attempts = ev_repo.list_attempts(event.id)
            preview = redact_payload_for_text_view(event.raw_body, ep.redact_json_paths)
            doc = {
                "id": event.id,
                "endpoint_slug": ep.slug,
                "provider": event.provider,
                "status": event.status,
                "signature_valid": event.signature_valid,
                "attempt_count": event.attempt_count,
                "headers": [[k, v] for k, v in event.headers],
                "payload_preview": preview if preview is not None else event.raw_body[:256].hex(),
                "attempts": [
                    {
                        "attempt_number": a.attempt_number,
                        "kind": a.attempt_kind,
                        "destination_url": a.destination_url,
                        "outcome": a.outcome,
                        "response_status": a.response_status,
                        "duration_ms": a.duration_ms,
                    }
                    for a in attempts
                ],
            }
            stdout.write(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
            return 0
    return 1


def _cmd_replay(args: argparse.Namespace, *, stdout: TextIO) -> int:
    is_prod = bool(args.to_production)
    if is_prod and not args.confirm_production:
        raise HookSplitError(
            "Replaying to production requires --confirm-production safety flag (INV-06)"
        )

    if args.server:
        headers = _remote_headers(args)
        payload: dict[str, Any] = (
            {"destination": "production", "confirm_production": True}
            if is_prod
            else {
                "destination": "custom_local",
                "custom_url": args.to_local,
                "confirm_production": False,
            }
        )
        data = _remote_request(
            "POST",
            args.server,
            f"/api/v1/events/{args.event_id}/replay",
            headers=headers,
            json_body=payload,
        )
        att = data["attempt"]
        stdout.write(
            f"Replay {att['outcome']} (HTTP {att['response_status']}) "
            f"-> event_status={data['event_status']}\n"
        )
        return 0

    cfg = _load_config(args)
    box = resolve_or_create_dev_secret_box(
        configured_key=cfg.secret_key,
        db_path=cfg.db_path,
        is_loopback=cfg.is_loopback,
    )
    with SQLiteEngine(cfg.db_path, synchronous=cfg.sqlite_synchronous) as engine:
        engine.migrate()
        ep_repo = EndpointRepository(engine, box)
        ev_repo = EventRepository(engine)
        event = ev_repo.get_by_id(args.event_id)
        ep_meta = ep_repo.get_by_id(event.endpoint_id)
        bundle = ep_repo.get_with_secrets_by_slug(ep_meta.slug)
        dest_url = (
            bundle.endpoint.target_url
            if is_prod
            else validate_loopback_only_url(str(args.to_local))
        )
        policy = PrivateTargetPolicy.from_entries(cfg.allow_private_targets)

        async def _run_local_or_prod() -> tuple[str, int | None, str]:
            client = SafeDeliveryClient(policy=policy)
            try:
                worker = DeliveryWorker(
                    endpoint_repo=ep_repo,
                    event_repo=ev_repo,
                    delivery_client=client,
                )
                att, _res = await worker.execute_delivery(
                    event=event,
                    bundle=bundle,
                    destination_url=dest_url,
                    is_production_target=is_prod,
                    attempt_kind="manual_replay",
                )
                refreshed = ev_repo.get_by_id(event.id)
                return att.outcome, att.response_status, refreshed.status
            finally:
                await client.aclose()

        outcome, status_code, ev_status = asyncio.run(_run_local_or_prod())
        stdout.write(f"Replay {outcome} (HTTP {status_code}) -> event_status={ev_status}\n")
        return 0


def _cmd_tap(args: argparse.Namespace, *, stdout: TextIO) -> int:
    auth_hdr = _remote_headers(args)
    raw_tok = auth_hdr["Authorization"].partition(" ")[2].strip()
    raw_slug_arg = str(args.slug or "*").strip()
    slugs = (
        []
        if raw_slug_arg == "*"
        else [s.strip().lower() for s in raw_slug_arg.split(",") if s.strip()]
    )
    hdr_filters, json_filters = parse_cli_where_filters(
        list(args.where or []),
        list(args.header or []),
    )
    filter_spec = TapFilterSpec.from_wire(
        endpoints=slugs,
        header_filters=hdr_filters,
        json_path_equals=json_filters,
    )
    max_ev: int | None = args.max_events
    if max_ev is not None and max_ev < 1:
        raise HookSplitError("--max-events must be >= 1")

    try:
        asyncio.run(
            run_tap_session(
                server_url=str(args.server),
                bearer_token=raw_tok,
                local_url=str(args.to_local),
                filter_spec=filter_spec,
                stdout=stdout,
                timeout_ms=int(args.timeout_ms),
                max_events=max_ev,
            )
        )
    except KeyboardInterrupt:
        stdout.write("\nTap session closed.\n")
    return 0


# Public header names only. Include paired timestamps and accepted generic aliases.
_SIGNATURE_HEADERS = {
    "discord": ("X-Signature-Ed25519", "X-Signature-Timestamp"),
    "generic": (
        "X-HookSplit-Signature",
        "X-Webhook-Signature",
        "X-Signature-256",
        "X-Hub-Signature-256",
    ),
    "github": ("X-Hub-Signature-256",),
    "gitlab": ("X-Gitlab-Token",),
    "shopify": ("X-Shopify-Hmac-Sha256",),
    "slack": ("X-Slack-Signature", "X-Slack-Request-Timestamp"),
    "stripe": ("Stripe-Signature",),
    "telegram": ("X-Telegram-Bot-Api-Secret-Token",),
    "whatsapp": ("X-Hub-Signature-256",),
}


def _cmd_providers_list(args: argparse.Namespace, *, stdout: TextIO) -> int:
    rows: list[dict[str, Any]] = [
        {
            "provider": name,
            "signature_headers": _SIGNATURE_HEADERS.get(name, ()),
            "signed_fixtures": name in AVAILABLE_FIXTURES,
        }
        for name in supported_provider_names()
    ]
    if args.json:
        stdout.write(json.dumps(rows, indent=2) + "\n")
    else:
        stdout.write(f"{'Provider':<12} {'Signed fixtures':<17} Signature headers\n")
        for row in rows:
            supported = "yes" if row["signed_fixtures"] else "no"
            headers = ", ".join(row["signature_headers"]) or "-"
            stdout.write(f"{row['provider']:<12} {supported:<17} {headers}\n")
    return 0


def _cmd_trigger(args: argparse.Namespace, *, stdout: TextIO) -> int:
    if args.list_fixtures:
        for prov in sorted(AVAILABLE_FIXTURES):
            events_csv = ", ".join(AVAILABLE_FIXTURES[prov])
            stdout.write(f"{prov:<10} : {events_csv}\n")
        return 0

    secret = DEFAULT_FIXTURE_SECRET
    if args.secret_env:
        env_val = os.environ.get(str(args.secret_env), "")
        if not env_val:
            raise HookSplitError(f"Environment variable {args.secret_env!r} is empty or unset")
        secret = env_val
    elif args.secret is not None:
        secret = str(args.secret)

    if args.print_public_key:
        _priv, pub_hex = derive_discord_test_keypair(secret)
        stdout.write(f"{pub_hex}\n")
        return 0

    if not args.fixture:
        raise HookSplitError("Fixture spec '<provider>:<event_type>' is required (or pass --list)")
    if not args.to_url:
        raise HookSplitError("--to <target_url> is required when triggering a fixture")

    overrides_map: dict[str, str] = {}
    for raw_ov in list(args.override or []):
        k, sep, v = str(raw_ov).partition("=")
        if not sep or not k.strip():
            raise HookSplitError(f"Invalid --override {raw_ov!r}; expected 'json.path=value'")
        overrides_map[k.strip()] = v

    provider, ev_type = parse_fixture_spec(str(args.fixture))
    fixture = build_signed_fixture(
        provider,
        ev_type,
        secret=secret,
        overrides=overrides_map or None,
        malformed_sig=bool(args.malformed_sig),
        expired_ts=bool(args.expired_ts),
    )

    try:
        results = asyncio.run(
            send_signed_fixture(
                fixture,
                target_url=str(args.to_url),
                duplicate=bool(args.duplicate),
            )
        )
    except httpx.HTTPError as exc:
        raise HookSplitError(f"Trigger delivery to {args.to_url!r} failed: {exc}") from exc

    for res in results:
        stdout.write(
            f"[TRIGGER #{res.attempt_index}] {fixture.provider}:{fixture.event_type} "
            f"-> HTTP {res.status_code} ({res.duration_ms}ms) {res.response_body_preview}\n"
        )
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    try:
        from hooksplit.mcp_server import (
            run_mcp_stdio_from_remote,
            run_mcp_stdio_from_sqlite,
        )
    except ImportError as exc:
        raise HookSplitError(
            "MCP server support requires the optional 'mcp' package. "
            "Install with: pip install 'hooksplit[mcp]'"
        ) from exc

    if args.server:
        auth_hdr = _remote_headers(args)
        raw_tok = auth_hdr["Authorization"].partition(" ")[2].strip()
        run_mcp_stdio_from_remote(server_url=str(args.server), bearer_token=raw_tok)
        return 0

    cfg = _load_config(args)
    run_mcp_stdio_from_sqlite(
        db_path=cfg.db_path,
        configured_secret_key=cfg.secret_key,
        sqlite_synchronous=cfg.sqlite_synchronous,
    )
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr

    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command is None:
        parser.print_help(out_stream)
        return 0

    try:
        if args.command == "serve":
            return _cmd_serve(args)
        if args.command == "init-admin":
            return _cmd_init_admin(args, stdin=in_stream, stdout=out_stream)
        if args.command == "db":
            if args.db_command == "migrate":
                return _cmd_db_migrate(args, stdout=out_stream)
            if args.db_command == "backup":
                return _cmd_db_backup(args, stdout=out_stream)
            if args.db_command == "prune":
                return _cmd_db_prune(args, stdout=out_stream)
        if args.command == "endpoint":
            return _cmd_endpoint(args, stdin=in_stream, stdout=out_stream)
        if args.command == "token":
            return _cmd_token(args, stdout=out_stream)
        if args.command == "events":
            return _cmd_events(args, stdout=out_stream)
        if args.command == "replay":
            return _cmd_replay(args, stdout=out_stream)
        if args.command == "tap":
            return _cmd_tap(args, stdout=out_stream)
        if args.command == "providers":
            return _cmd_providers_list(args, stdout=out_stream)
        if args.command == "trigger":
            return _cmd_trigger(args, stdout=out_stream)
        if args.command == "mcp":
            return _cmd_mcp(args)
    except HookSplitError as exc:
        err_stream.write(f"Error: {exc}\n")
        return 2

    parser.print_help(err_stream)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
