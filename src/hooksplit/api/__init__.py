"""REST API package for HookSplit."""

from __future__ import annotations

from hooksplit.api.auth import AuthPrincipal, authenticate_bearer
from hooksplit.api.endpoints import handle_endpoint_item, handle_endpoints_collection
from hooksplit.api.errors import json_error, json_response
from hooksplit.api.events import (
    handle_endpoint_replay_dlq,
    handle_event_detail,
    handle_event_raw,
    handle_event_replay,
    handle_events_list,
)
from hooksplit.api.observability import (
    PROMETHEUS_CONTENT_TYPE,
    handle_healthz,
    handle_metrics,
    handle_readyz,
)
from hooksplit.api.tokens import handle_token_revoke, handle_tokens_collection

__all__ = [
    "PROMETHEUS_CONTENT_TYPE",
    "AuthPrincipal",
    "authenticate_bearer",
    "handle_endpoint_item",
    "handle_endpoint_replay_dlq",
    "handle_endpoints_collection",
    "handle_event_detail",
    "handle_event_raw",
    "handle_event_replay",
    "handle_events_list",
    "handle_healthz",
    "handle_metrics",
    "handle_readyz",
    "handle_token_revoke",
    "handle_tokens_collection",
    "json_error",
    "json_response",
]
