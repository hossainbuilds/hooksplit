"""Live outbound WebSocket local development tap package (INV-05, INV-12, T-20)."""

from hooksplit.tap.client import (
    LocalForwardResult,
    build_tap_local_headers,
    build_tap_ws_url,
    forward_tap_frame_to_local,
    run_tap_session,
)
from hooksplit.tap.filters import (
    TapFilterSpec,
    extract_json_dot_path,
    parse_cli_where_filters,
)
from hooksplit.tap.hub import (
    DEFAULT_MAX_TAP_CLIENTS,
    DEFAULT_TAP_QUEUE_SIZE,
    WS_CLOSE_AUTH_REQUIRED,
    WS_CLOSE_FORBIDDEN,
    WS_CLOSE_NOT_FOUND,
    WS_CLOSE_PROTOCOL_ERROR,
    WS_CLOSE_TOO_MANY_CLIENTS,
    TapEventEnvelope,
    TapHub,
    TapSubscriber,
    handle_tap_websocket,
)

__all__ = [
    "DEFAULT_MAX_TAP_CLIENTS",
    "DEFAULT_TAP_QUEUE_SIZE",
    "WS_CLOSE_AUTH_REQUIRED",
    "WS_CLOSE_FORBIDDEN",
    "WS_CLOSE_NOT_FOUND",
    "WS_CLOSE_PROTOCOL_ERROR",
    "WS_CLOSE_TOO_MANY_CLIENTS",
    "LocalForwardResult",
    "TapEventEnvelope",
    "TapFilterSpec",
    "TapHub",
    "TapSubscriber",
    "build_tap_local_headers",
    "build_tap_ws_url",
    "extract_json_dot_path",
    "forward_tap_frame_to_local",
    "handle_tap_websocket",
    "parse_cli_where_filters",
    "run_tap_session",
]
