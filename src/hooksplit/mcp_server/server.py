"""HookSplit MCP stdio server for closed-loop AI webhook debugging (INV-06, INV-09, T-16, T-21)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import urlencode, urlsplit

import httpx
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from hooksplit import __version__
from hooksplit.crypto import SecretBox, resolve_or_create_dev_secret_box
from hooksplit.exceptions import (
    ConfigError,
    CryptoError,
    HookSplitError,
    NotFoundError,
    SSRFBlockedError,
)
from hooksplit.mcp_server.redaction import (
    UNTRUSTED_PAYLOAD_NOTICE,
    format_redacted_headers_for_mcp,
    format_redacted_payload_for_mcp,
    scrub_secret_patterns,
    wrap_untrusted_webhook_data,
)
from hooksplit.network import validate_loopback_only_url
from hooksplit.providers import (
    DEFAULT_FIXTURE_SECRET,
    build_signed_fixture,
    parse_fixture_spec,
    send_signed_fixture,
)
from hooksplit.storage import (
    DEFAULT_REDACTED_HEADERS,
    EventRepository,
    SQLiteEngine,
)

_HOP_OR_REDACTED_HEADERS: frozenset[str] = (
    frozenset(
        {
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "host",
            "content-length",
        }
    )
    | DEFAULT_REDACTED_HEADERS
)


@dataclass(frozen=True, slots=True)
class MCPEndpointMeta:
    """Redacted endpoint summary exposed to MCP tools (never holds raw secret values)."""

    id: str
    slug: str
    name: str
    provider: str
    delivery_mode: str
    target_url: str
    secrets_configured: tuple[str, ...]
    circuit_state: str
    consecutive_failures: int
    is_enabled: bool
    queued_count: int
    dead_letter_count: int
    redact_headers: tuple[str, ...]
    redact_json_paths: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class MCPReplayPayload:
    """Stored webhook request material needed to replay locally to 127.0.0.1."""

    event_id: str
    endpoint_slug: str
    provider: str
    http_method: str
    query_string: str
    headers: tuple[tuple[str, str], ...]
    raw_body: bytes
    redact_headers: tuple[str, ...]


class MCPDataSource(Protocol):
    """Backend data contract supporting both local SQLite (--db) and remote HTTP (--server)."""

    async def list_endpoints(self) -> list[MCPEndpointMeta]: ...

    async def list_failed_events(
        self,
        *,
        endpoint_slug: str | None,
        limit: int,
    ) -> list[dict[str, Any]]: ...

    async def inspect_event(self, event_id: str) -> dict[str, Any]: ...

    async def load_replay_payload(self, event_id: str) -> MCPReplayPayload: ...


def _parse_json_str_tuple(raw: str) -> tuple[str, ...]:
    try:
        loaded = json.loads(raw)
    except json.JSONDecodeError:
        return ()
    if not isinstance(loaded, list):
        return ()
    return tuple(str(x) for x in loaded)


class LocalSQLiteMCPSource:
    """Direct read-only SQLite WAL data source for local 'hooksplit mcp --db' workflows."""

    def __init__(
        self,
        engine: SQLiteEngine,
        *,
        secret_box: SecretBox | None = None,
    ) -> None:
        self._engine = engine
        self._secret_box = secret_box
        self._event_repo = EventRepository(engine)

    def _read_endpoints_sync(self) -> list[MCPEndpointMeta]:
        def _query(conn: sqlite3.Connection) -> list[MCPEndpointMeta]:
            counts_rows = conn.execute(
                """
                SELECT endpoint_id,
                       SUM(
                           CASE
                               WHEN status IN ('queued', 'retry_scheduled', 'delivering') THEN 1
                               ELSE 0
                           END
                       ) AS q_cnt,
                       SUM(CASE WHEN status = 'dead_letter' THEN 1 ELSE 0 END) AS dlq_cnt
                FROM events
                GROUP BY endpoint_id;
                """
            ).fetchall()
            counts = {
                str(r["endpoint_id"]): (int(r["q_cnt"] or 0), int(r["dlq_cnt"] or 0))
                for r in counts_rows
            }

            ep_rows = conn.execute("SELECT * FROM endpoints ORDER BY created_at_ms ASC;").fetchall()
            items: list[MCPEndpointMeta] = []
            for row in ep_rows:
                ep_id = str(row["id"])
                q_cnt, dlq_cnt = counts.get(ep_id, (0, 0))
                configured_slots: tuple[str, ...] = ()
                if self._secret_box is not None:
                    try:
                        dec = self._secret_box.decrypt_json(bytes(row["encrypted_secrets"]))
                        configured_slots = tuple(
                            sorted(k for k, v in dec.items() if isinstance(v, str) and v)
                        )
                    except CryptoError:
                        configured_slots = ("encrypted",)
                else:
                    configured_slots = ("encrypted",)

                items.append(
                    MCPEndpointMeta(
                        id=ep_id,
                        slug=str(row["slug"]),
                        name=str(row["name"]),
                        provider=str(row["provider"]),
                        delivery_mode=str(row["delivery_mode"]),
                        target_url=str(row["target_url"]),
                        secrets_configured=configured_slots,
                        circuit_state=str(row["circuit_state"]),
                        consecutive_failures=int(row["consecutive_failures"]),
                        is_enabled=bool(row["is_enabled"]),
                        queued_count=q_cnt,
                        dead_letter_count=dlq_cnt,
                        redact_headers=_parse_json_str_tuple(str(row["redact_headers_json"])),
                        redact_json_paths=_parse_json_str_tuple(str(row["redact_json_paths"])),
                    )
                )
            return items

        return self._engine.run_read(_query)

    async def list_endpoints(self) -> list[MCPEndpointMeta]:
        return await asyncio.to_thread(self._read_endpoints_sync)

    async def list_failed_events(
        self,
        *,
        endpoint_slug: str | None,
        limit: int,
    ) -> list[dict[str, Any]]:
        clamped = max(1, min(limit, 50))
        eps = await self.list_endpoints()
        by_slug = {ep.slug: ep for ep in eps}
        by_id = {ep.id: ep for ep in eps}

        ep_id_filter: str | None = None
        if endpoint_slug:
            norm = endpoint_slug.strip().lower()
            target = by_slug.get(norm)
            if target is None:
                raise NotFoundError(f"Endpoint {endpoint_slug!r} not found")
            ep_id_filter = target.id

        dlq_events = await asyncio.to_thread(
            lambda: self._event_repo.search(
                endpoint_id=ep_id_filter,
                status="dead_letter",
                limit=clamped,
            )
        )
        sync_failed = await asyncio.to_thread(
            lambda: self._event_repo.search(
                endpoint_id=ep_id_filter,
                status="failed_sync",
                limit=clamped,
            )
        )
        merged = sorted(
            [*dlq_events, *sync_failed],
            key=lambda e: (e.received_at_ms, e.id),
            reverse=True,
        )[:clamped]

        return [
            {
                "event_id": ev.id,
                "endpoint_slug": by_id[ev.endpoint_id].slug if ev.endpoint_id in by_id else "",
                "provider": ev.provider,
                "provider_event_id": ev.provider_event_id,
                "provider_event_type": ev.provider_event_type,
                "signature_valid": ev.signature_valid,
                "signature_error": ev.signature_error,
                "status": ev.status,
                "attempt_count": ev.attempt_count,
                "dead_letter_reason": ev.dead_letter_reason,
                "last_response_status": ev.last_response_status,
                "last_error": scrub_secret_patterns(ev.last_error or "") or None,
                "received_at_ms": ev.received_at_ms,
            }
            for ev in merged
        ]

    async def inspect_event(self, event_id: str) -> dict[str, Any]:
        clean_id = event_id.strip()
        event = await asyncio.to_thread(self._event_repo.get_by_id, clean_id)
        eps = await self.list_endpoints()
        ep_meta = next((ep for ep in eps if ep.id == event.endpoint_id), None)
        redact_hdrs = ep_meta.redact_headers if ep_meta else ()
        redact_paths = ep_meta.redact_json_paths if ep_meta else ()

        attempts = await asyncio.to_thread(self._event_repo.list_attempts, event.id)
        payload_preview, is_binary = format_redacted_payload_for_mcp(
            event.raw_body,
            redact_paths,
            max_chars=32_768,
        )

        attempt_summaries: list[dict[str, Any]] = []
        for att in attempts:
            resp_preview: str | None = None
            if att.response_body_excerpt is not None:
                resp_text, _ = format_redacted_payload_for_mcp(
                    att.response_body_excerpt,
                    max_chars=4096,
                )
                resp_preview = wrap_untrusted_webhook_data(
                    f"attempt_{att.attempt_number}_response",
                    resp_text,
                )
            attempt_summaries.append(
                {
                    "attempt_number": att.attempt_number,
                    "attempt_kind": att.attempt_kind,
                    "destination_url": att.destination_url,
                    "is_production_target": att.is_production_target,
                    "outcome": att.outcome,
                    "response_status": att.response_status,
                    "duration_ms": att.duration_ms,
                    "error_detail": scrub_secret_patterns(att.error_detail or "") or None,
                    "response_body_wrapped": resp_preview,
                }
            )

        return {
            "event_id": event.id,
            "endpoint_slug": ep_meta.slug if ep_meta else "",
            "provider": event.provider,
            "provider_event_id": event.provider_event_id,
            "provider_event_type": event.provider_event_type,
            "http_method": event.http_method,
            "query_string_wrapped": (
                wrap_untrusted_webhook_data("query_string", event.query_string)
                if event.query_string
                else None
            ),
            "signature_valid": event.signature_valid,
            "signature_error": event.signature_error,
            "status": event.status,
            "attempt_count": event.attempt_count,
            "dead_letter_reason": event.dead_letter_reason,
            "body_size_bytes": event.body_size_bytes,
            "body_sha256": event.body_sha256,
            "is_binary": is_binary,
            "headers_wrapped": wrap_untrusted_webhook_data(
                "redacted_headers",
                json.dumps(
                    format_redacted_headers_for_mcp(event.headers, redact_hdrs),
                    ensure_ascii=False,
                ),
            ),
            "payload_wrapped": wrap_untrusted_webhook_data(
                "binary_hex_preview" if is_binary else "redacted_payload",
                payload_preview,
            ),
            "delivery_attempts": attempt_summaries,
        }

    async def load_replay_payload(self, event_id: str) -> MCPReplayPayload:
        clean_id = event_id.strip()
        event = await asyncio.to_thread(self._event_repo.get_by_id, clean_id)
        eps = await self.list_endpoints()
        ep_meta = next((ep for ep in eps if ep.id == event.endpoint_id), None)
        return MCPReplayPayload(
            event_id=event.id,
            endpoint_slug=ep_meta.slug if ep_meta else "",
            provider=event.provider,
            http_method=event.http_method,
            query_string=event.query_string,
            headers=event.headers,
            raw_body=event.raw_body,
            redact_headers=ep_meta.redact_headers if ep_meta else (),
        )


class RemoteHTTPMCPSource:
    """Remote HTTP API data source for 'hooksplit mcp --server <url>' with mcp_local token."""

    def __init__(
        self,
        server_url: str,
        bearer_token: str,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        cleaned_url = server_url.strip().rstrip("/")
        parsed = urlsplit(cleaned_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ConfigError(
                f"Invalid HookSplit remote server URL {server_url!r}; expected http:// or https://"
            )
        self._base_url = cleaned_url
        self._token = bearer_token.strip()
        self._injected_client = http_client

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token}"}

    async def _get_json(self, path: str, params: Mapping_or_None = None) -> dict[str, Any]:
        url = f"{self._base_url}{path}"
        if params:
            url = f"{url}?{urlencode(params)}"
        owns = self._injected_client is None
        client = self._injected_client if self._injected_client is not None else httpx.AsyncClient()
        try:
            resp = await client.get(url, headers=self._auth_headers(), timeout=10.0)
        finally:
            if owns:
                await client.aclose()
        if resp.status_code == 404:
            raise NotFoundError(f"Remote resource not found: {path}")
        if resp.status_code >= 400:
            raise HookSplitError(f"Remote HookSplit error ({resp.status_code}) on {path}")
        data = resp.json()
        return data if isinstance(data, dict) else {}

    async def list_endpoints(self) -> list[MCPEndpointMeta]:
        data = await self._get_json("/api/v1/endpoints")
        raw_eps = data.get("endpoints", [])
        out: list[MCPEndpointMeta] = []
        if not isinstance(raw_eps, list):
            return out
        for item in raw_eps:
            if not isinstance(item, dict):
                continue
            out.append(
                MCPEndpointMeta(
                    id=str(item.get("id", "")),
                    slug=str(item.get("slug", "")),
                    name=str(item.get("name", "")),
                    provider=str(item.get("provider", "")),
                    delivery_mode=str(item.get("delivery_mode", "")),
                    target_url=str(item.get("target_url", "")),
                    secrets_configured=tuple(str(s) for s in item.get("secrets_configured", [])),
                    circuit_state=str(item.get("circuit_state", "closed")),
                    consecutive_failures=int(item.get("consecutive_failures", 0)),
                    is_enabled=bool(item.get("is_enabled", True)),
                    queued_count=int(item.get("queued_count", 0)),
                    dead_letter_count=int(item.get("dead_letter_count", 0)),
                    redact_headers=tuple(str(h) for h in item.get("redact_headers", [])),
                    redact_json_paths=tuple(str(p) for p in item.get("redact_json_paths", [])),
                )
            )
        return out

    async def list_failed_events(
        self,
        *,
        endpoint_slug: str | None,
        limit: int,
    ) -> list[dict[str, Any]]:
        clamped = max(1, min(limit, 50))
        merged: list[dict[str, Any]] = []
        for st in ("dead_letter", "failed_sync"):
            params: dict[str, str] = {"status": st, "limit": str(clamped)}
            if endpoint_slug:
                params["endpoint_slug"] = endpoint_slug.strip().lower()
            data = await self._get_json("/api/v1/events", params=params)
            evs = data.get("events", [])
            if isinstance(evs, list):
                for ev in evs:
                    if isinstance(ev, dict):
                        merged.append(
                            {
                                "event_id": ev.get("id"),
                                "endpoint_slug": ev.get("endpoint_slug"),
                                "provider": ev.get("provider"),
                                "provider_event_id": ev.get("provider_event_id"),
                                "provider_event_type": ev.get("provider_event_type"),
                                "signature_valid": ev.get("signature_valid"),
                                "signature_error": ev.get("signature_error"),
                                "status": ev.get("status"),
                                "attempt_count": ev.get("attempt_count"),
                                "dead_letter_reason": ev.get("dead_letter_reason"),
                                "last_response_status": ev.get("last_response_status"),
                                "last_error": scrub_secret_patterns(str(ev.get("last_error") or ""))
                                or None,
                                "received_at_ms": ev.get("received_at_ms", 0),
                            }
                        )
        merged.sort(key=lambda x: int(x.get("received_at_ms") or 0), reverse=True)
        return merged[:clamped]

    async def inspect_event(self, event_id: str) -> dict[str, Any]:
        clean_id = event_id.strip()
        detail = await self._get_json(f"/api/v1/events/{clean_id}")
        raw_hdrs = detail.get("headers", [])
        hdr_pairs = [
            (str(p[0]), str(p[1])) for p in raw_hdrs if isinstance(p, list) and len(p) == 2
        ]
        preview_str = scrub_secret_patterns(str(detail.get("payload_preview") or ""))
        is_binary = bool(detail.get("is_binary", False))

        att_list: list[dict[str, Any]] = []
        for att in detail.get("delivery_attempts", []):
            if not isinstance(att, dict):
                continue
            r_prev = att.get("response_body_preview")
            att_list.append(
                {
                    "attempt_number": att.get("attempt_number"),
                    "attempt_kind": att.get("attempt_kind"),
                    "destination_url": att.get("destination_url"),
                    "is_production_target": att.get("is_production_target"),
                    "outcome": att.get("outcome"),
                    "response_status": att.get("response_status"),
                    "duration_ms": att.get("duration_ms"),
                    "error_detail": scrub_secret_patterns(str(att.get("error_detail") or ""))
                    or None,
                    "response_body_wrapped": (
                        wrap_untrusted_webhook_data(
                            f"attempt_{att.get('attempt_number')}_response",
                            str(r_prev),
                        )
                        if r_prev is not None
                        else None
                    ),
                }
            )

        q_str = str(detail.get("query_string") or "")
        return {
            "event_id": detail.get("id"),
            "endpoint_slug": detail.get("endpoint_slug"),
            "provider": detail.get("provider"),
            "provider_event_id": detail.get("provider_event_id"),
            "provider_event_type": detail.get("provider_event_type"),
            "http_method": detail.get("http_method"),
            "query_string_wrapped": (
                wrap_untrusted_webhook_data("query_string", q_str) if q_str else None
            ),
            "signature_valid": detail.get("signature_valid"),
            "signature_error": detail.get("signature_error"),
            "status": detail.get("status"),
            "attempt_count": detail.get("attempt_count"),
            "dead_letter_reason": detail.get("dead_letter_reason"),
            "body_size_bytes": detail.get("body_size_bytes"),
            "body_sha256": detail.get("body_sha256"),
            "is_binary": is_binary,
            "headers_wrapped": wrap_untrusted_webhook_data(
                "redacted_headers",
                json.dumps(format_redacted_headers_for_mcp(hdr_pairs), ensure_ascii=False),
            ),
            "payload_wrapped": wrap_untrusted_webhook_data(
                "binary_hex_preview" if is_binary else "redacted_payload",
                preview_str,
            ),
            "delivery_attempts": att_list,
        }

    async def load_replay_payload(self, event_id: str) -> MCPReplayPayload:
        clean_id = event_id.strip()
        detail = await self._get_json(f"/api/v1/events/{clean_id}")
        raw_hdrs = detail.get("headers", [])
        hdr_pairs = tuple(
            (str(p[0]), str(p[1])) for p in raw_hdrs if isinstance(p, list) and len(p) == 2
        )

        # Attempt exact raw binary download if token has operator/admin privileges;
        # fall back cleanly to UTF-8 payload_preview for mcp_local-scoped tokens (INV-09).
        raw_bytes: bytes | None = None
        owns = self._injected_client is None
        client = self._injected_client if self._injected_client is not None else httpx.AsyncClient()
        try:
            raw_resp = await client.get(
                f"{self._base_url}/api/v1/events/{clean_id}/raw",
                headers=self._auth_headers(),
                timeout=10.0,
            )
            if raw_resp.status_code == 200:
                raw_bytes = raw_resp.content
        finally:
            if owns:
                await client.aclose()

        if raw_bytes is None:
            if detail.get("is_binary"):
                raise HookSplitError(
                    "Binary payload replay over remote HTTP requires an operator/admin token "
                    "or local --db access"
                )
            raw_bytes = str(detail.get("payload_preview") or "").encode("utf-8")

        return MCPReplayPayload(
            event_id=str(detail.get("id", clean_id)),
            endpoint_slug=str(detail.get("endpoint_slug", "")),
            provider=str(detail.get("provider", "")),
            http_method=str(detail.get("http_method", "POST")),
            query_string=str(detail.get("query_string", "")),
            headers=hdr_pairs,
            raw_body=raw_bytes,
            redact_headers=(),
        )


Mapping_or_None = dict[str, str] | None


def _build_local_replay_headers(payload: MCPReplayPayload) -> list[tuple[str, str]]:
    blocked = _HOP_OR_REDACTED_HEADERS | {h.strip().lower() for h in payload.redact_headers}
    out: list[tuple[str, str]] = []
    for h_name, h_val in payload.headers:
        clean_name = h_name.strip()
        if not clean_name or clean_name.lower() in blocked:
            continue
        if clean_name.lower().startswith("x-hooksplit-"):
            continue
        if h_val == "[REDACTED]":
            continue
        out.append((clean_name, h_val))

    out.extend(
        [
            ("X-HookSplit-Replay", "true"),
            ("X-HookSplit-MCP-Replay", "true"),
            ("X-HookSplit-Event-Id", payload.event_id),
            ("X-HookSplit-Provider", payload.provider),
            ("X-HookSplit-Endpoint", payload.endpoint_slug),
        ]
    )
    return out


def create_mcp_server(
    source: MCPDataSource,
    *,
    local_http_client: httpx.AsyncClient | None = None,
) -> MCPServer:
    """Create the HookSplit MCP server registering all 5 security-hardened tools."""
    server = MCPServer(
        name="hooksplit",
        title="HookSplit Webhook Inspector & Localhost Replay MCP",
        description=(
            "Inspect failed webhooks, view redacted payloads, trigger signed fixtures, "
            "and replay events safely to localhost without touching production."
        ),
        instructions=UNTRUSTED_PAYLOAD_NOTICE,
        version=__version__,
    )

    readonly_annot = ToolAnnotations(
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )
    loopback_annot = ToolAnnotations(
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=False,
        open_world_hint=False,
    )

    @server.tool(
        name="list_endpoints",
        description=(
            "List configured inbound webhook endpoints, providers, delivery modes, "
            "circuit breaker states, and dead-letter counts (secrets masked)."
        ),
        annotations=readonly_annot,
    )
    async def list_endpoints() -> str:
        endpoints = await source.list_endpoints()
        payload = {
            "endpoints": [
                {
                    "slug": ep.slug,
                    "inbound_path": f"/in/{ep.slug}",
                    "name": ep.name,
                    "provider": ep.provider,
                    "delivery_mode": ep.delivery_mode,
                    "target_url": ep.target_url,
                    "secrets_configured": list(ep.secrets_configured),
                    "circuit_state": ep.circuit_state,
                    "consecutive_failures": ep.consecutive_failures,
                    "is_enabled": ep.is_enabled,
                    "queued_count": ep.queued_count,
                    "dead_letter_count": ep.dead_letter_count,
                }
                for ep in endpoints
            ]
        }
        return json.dumps(payload, indent=2, ensure_ascii=False)

    @server.tool(
        name="list_failed_events",
        description=(
            "List recent dead_letter and failed_sync webhook events with HTTP status codes, "
            "signature verification outcomes, and scrubbed failure reasons."
        ),
        annotations=readonly_annot,
    )
    async def list_failed_events(
        endpoint_slug: str | None = None,
        limit: int = 20,
    ) -> str:
        try:
            events = await source.list_failed_events(endpoint_slug=endpoint_slug, limit=limit)
        except HookSplitError as exc:
            raise ToolError(scrub_secret_patterns(str(exc))) from exc
        return json.dumps(
            {
                "count": len(events),
                "failed_events": events,
            },
            indent=2,
            ensure_ascii=False,
        )

    @server.tool(
        name="inspect_event",
        description=(
            "Inspect a stored webhook event's redacted headers, redacted payload preview, "
            "signature status, and delivery attempt response excerpts."
        ),
        annotations=readonly_annot,
    )
    async def inspect_event(event_id: str) -> str:
        try:
            detail = await source.inspect_event(event_id)
        except HookSplitError as exc:
            raise ToolError(scrub_secret_patterns(str(exc))) from exc
        return f"{UNTRUSTED_PAYLOAD_NOTICE}\n\n{json.dumps(detail, indent=2, ensure_ascii=False)}"

    @server.tool(
        name="replay_event_to_localhost",
        description=(
            "Replay a stored webhook event's raw bytes directly to a local loopback URL "
            "(http://127.0.0.1:<port>/... or http://localhost:<port>/...). "
            "Non-loopback URLs are strictly rejected."
        ),
        annotations=loopback_annot,
    )
    async def replay_event_to_localhost(event_id: str, local_url: str) -> str:
        # INV-06 / T-21: Hard unconditional loopback-only check BEFORE reading any event data.
        try:
            validated_url = validate_loopback_only_url(local_url)
        except SSRFBlockedError as exc:
            raise ToolError(
                f"Rejected non-loopback target URL {local_url!r}: {exc} (INV-06)"
            ) from exc

        try:
            replay_data = await source.load_replay_payload(event_id)
        except HookSplitError as exc:
            raise ToolError(scrub_secret_patterns(str(exc))) from exc
        target = (
            f"{validated_url}{'&' if '?' in validated_url else '?'}{replay_data.query_string}"
            if replay_data.query_string
            else validated_url
        )
        headers = _build_local_replay_headers(replay_data)

        owns = local_http_client is None
        client = local_http_client if local_http_client is not None else httpx.AsyncClient()
        started = time.perf_counter()
        try:
            resp = await client.request(
                method=replay_data.http_method,
                url=target,
                headers=headers,
                content=replay_data.raw_body,
                timeout=10.0,
                follow_redirects=False,
            )
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            resp_preview, _ = format_redacted_payload_for_mcp(resp.content, max_chars=4096)
        except (httpx.HTTPError, OSError) as exc:
            raise ToolError(
                f"Localhost replay request to {validated_url!r} failed: "
                f"{scrub_secret_patterns(str(exc))}"
            ) from exc
        finally:
            if owns:
                await client.aclose()

        summary = {
            "event_id": replay_data.event_id,
            "local_url": validated_url,
            "http_status": resp.status_code,
            "duration_ms": elapsed_ms,
            "production_state_modified": False,
            "localhost_response_wrapped": wrap_untrusted_webhook_data(
                "localhost_response",
                resp_preview,
            ),
        }
        return f"{UNTRUSTED_PAYLOAD_NOTICE}\n\n{json.dumps(summary, indent=2, ensure_ascii=False)}"

    @server.tool(
        name="trigger_test_fixture",
        description=(
            "Send a freshly signed vendor-accurate test webhook fixture (stripe, github, "
            "whatsapp, discord, telegram, shopify, slack, generic) strictly to a local "
            "loopback URL (127.0.0.1 / localhost / ::1)."
        ),
        annotations=loopback_annot,
    )
    async def trigger_test_fixture(
        provider: str,
        local_url: str,
        event_type: str = "",
        signing_secret: str = DEFAULT_FIXTURE_SECRET,
    ) -> str:
        # INV-06 / T-21: Hard unconditional loopback-only check.
        try:
            validated_url = validate_loopback_only_url(local_url)
        except SSRFBlockedError as exc:
            raise ToolError(
                f"Rejected non-loopback target URL {local_url!r}: {exc} (INV-06)"
            ) from exc

        try:
            spec_str = (
                f"{provider.strip()}:{event_type.strip()}" if event_type.strip() else provider
            )
            parsed_prov, parsed_ev = parse_fixture_spec(spec_str)
            fixture = build_signed_fixture(
                parsed_prov,
                parsed_ev,
                secret=signing_secret,
            )
            results = await send_signed_fixture(
                fixture,
                target_url=validated_url,
                enforce_loopback_only=True,
                http_client=local_http_client,
            )
        except (HookSplitError, httpx.HTTPError, OSError) as exc:
            raise ToolError(scrub_secret_patterns(str(exc))) from exc
        res = results[0]
        summary: dict[str, Any] = {
            "provider": fixture.provider,
            "event_type": fixture.event_type,
            "local_url": res.target_url,
            "http_status": res.status_code,
            "duration_ms": res.duration_ms,
            "localhost_response_wrapped": wrap_untrusted_webhook_data(
                "localhost_response",
                res.response_body_preview,
            ),
        }
        if fixture.public_key_hex is not None:
            summary["discord_public_key_hex"] = fixture.public_key_hex
        return f"{UNTRUSTED_PAYLOAD_NOTICE}\n\n{json.dumps(summary, indent=2, ensure_ascii=False)}"

    return server


def run_mcp_stdio_from_sqlite(
    *,
    db_path: Path,
    configured_secret_key: str | None = None,
    sqlite_synchronous: str = "FULL",
) -> None:
    """Run HookSplit MCP server over stdio backed by a local SQLite WAL database."""
    if not db_path.is_file():
        raise HookSplitError(f"HookSplit SQLite database not found: {db_path}")

    sync_mode: Literal["FULL", "NORMAL"] = "NORMAL" if sqlite_synchronous == "NORMAL" else "FULL"
    box: SecretBox | None = None
    try:
        box = resolve_or_create_dev_secret_box(
            configured_key=configured_secret_key,
            db_path=db_path,
            is_loopback=True,
        )
    except CryptoError:
        box = None

    with SQLiteEngine(db_path, synchronous=sync_mode) as engine:
        source = LocalSQLiteMCPSource(engine, secret_box=box)
        server = create_mcp_server(source)
        server.run(transport="stdio")


def run_mcp_stdio_from_remote(
    *,
    server_url: str,
    bearer_token: str,
) -> None:
    """Run HookSplit MCP server over stdio backed by a remote HookSplit HTTP server."""
    if not bearer_token.strip():
        raise HookSplitError("Remote MCP mode requires a non-empty Bearer token")
    source = RemoteHTTPMCPSource(server_url=server_url, bearer_token=bearer_token)
    server = create_mcp_server(source)
    server.run(transport="stdio")
