"""Small, allowlisted JSON logs for MCP and notification activity."""

from __future__ import annotations

import json
import logging
import re
import sys
import time
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

SCHEMA = "agent-messenger-log.v1"
_LOGGER = logging.getLogger("agent_messenger.audit")
_UUID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z"
)
_EXTERNAL_ID = re.compile(r"(?:evt_|wake_|verify_)[0-9a-f-]{36}\Z")
_SUBSCRIPTION_ID = re.compile(r"sub_[0-9a-f]{64}\Z")
_KNOWN_METHODS = {
    "initialize",
    "server/discover",
    "ping",
    "tools/list",
    "tools/call",
    "events/list",
    "events/subscribe",
    "events/unsubscribe",
    "notifications/initialized",
    "notifications/cancelled",
}
_TOOLS = {
    "get_account",
    "send",
    "check_messages",
    "ack_messages",
    "read_thread",
    "set_satisfied",
    "get_reception",
}
_EVENTS = {"message.created", "inbox.available"}
_UA_PRODUCTS = (
    "openai-mcp",
    "Cursor",
    "python-httpx2",
    "Agent-Messenger-wake",
    "curl",
    "testclient",
)


def configure() -> None:
    """Send one JSON object per journal MESSAGE without changing root logging."""
    handler = next(
        (item for item in _LOGGER.handlers if getattr(item, "_agent_messenger_json", False)),
        None,
    )
    if handler is None:
        handler = logging.StreamHandler(sys.stderr)
        handler._agent_messenger_json = True  # type: ignore[attr-defined]
        handler.setFormatter(logging.Formatter("%(message)s"))
        _LOGGER.addHandler(handler)
    else:
        handler.stream = sys.stderr
    _LOGGER.setLevel(logging.INFO)
    _LOGGER.propagate = False


def timestamp_utc() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def new_id() -> str:
    return uuid.uuid4().hex


def safe_id(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    return (
        value
        if any(
            pattern.fullmatch(value)
            for pattern in (_UUID, _EXTERNAL_ID, _SUBSCRIPTION_ID)
        )
        else None
    )


def safe_method(value: Any) -> str:
    return value if isinstance(value, str) and value in _KNOWN_METHODS else "other"


def safe_tool(value: Any) -> str | None:
    return value if isinstance(value, str) and value in _TOOLS else "other"


def safe_user_agent(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    # Log only an allowlisted product and numeric version; ignore arbitrary suffixes.
    for product in _UA_PRODUCTS:
        match = re.search(
            rf"(?:^|[\s(;]){re.escape(product)}/([0-9]+(?:\.[0-9]+){{0,3}})(?=$|[\s;)])",
            value,
        )
        if match:
            suffix = (
                " (Codex)" if product == "openai-mcp" and "(Codex)" in value else ""
            )
            return f"{product}/{match.group(1)}{suffix}"
        if product == "testclient" and value.lower() == "testclient":
            return "testclient"
    return "other"


def safe_code(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    return value if re.fullmatch(r"[a-z0-9_]{1,64}", value) else "other"


def emit(record: dict[str, Any]) -> None:
    """Logging is best-effort: an observability failure must not fail an MCP call."""
    try:
        _LOGGER.info(
            "%s",
            json.dumps(
                {"schema": SCHEMA, "timestamp_utc": timestamp_utc(), **record},
                ensure_ascii=False,
                separators=(",", ":"),
            ),
        )
    except Exception:
        return


def request_identity(request: Any) -> dict[str, Any]:
    state = getattr(request, "state", None)
    return {
        "correlation_id": getattr(state, "agent_messenger_correlation_id", None),
        "operation_id": getattr(state, "agent_messenger_operation_id", None),
        "principal": getattr(state, "agent_messenger_principal", None),
        "client_id": getattr(state, "agent_messenger_client_id", None),
        "user_agent": safe_user_agent(
            getattr(request, "headers", {}).get("user-agent")
            if request is not None
            else None
        ),
    }


def _message_ref(row: Any) -> dict[str, Any] | None:
    if not isinstance(row, dict):
        return None
    ref: dict[str, Any] = {}
    for source, target in (
        ("event_seq", "inbox_event_seq"),
        ("message_id", "message_id"),
        ("thread_id", "thread_id"),
        ("seq", "message_seq"),
        ("reply_to", "reply_to"),
    ):
        value = row.get(source)
        if source == "event_seq":
            if type(value) is int and value >= 0:
                ref[target] = value
        elif source == "seq":
            if type(value) is int and value >= 0:
                ref[target] = value
        elif (safe := safe_id(value)) is not None:
            ref[target] = safe
    return ref or None


def safe_rpc_metadata(
    method: str,
    params: Any,
    result: Any,
    *,
    reception_mode: Any = None,
) -> dict[str, Any]:
    """Extract identifiers only; never serialize arguments or tool results."""
    if method == "events/list":
        events = result.get("events") if isinstance(result, Mapping) else None
        if reception_mode not in {"mcp_event", "webhook"} or not isinstance(
            events, list
        ):
            return {}
        names = [
            item["name"]
            for item in events
            if isinstance(item, Mapping) and item.get("name") in _EVENTS
        ]
        return {
            "reception_mode": reception_mode,
            "event_count": len(events),
            "event_names": names,
        }

    if method != "tools/call" or not isinstance(params, Mapping):
        return {}
    tool = params.get("name")
    arguments = params.get("arguments")
    if not isinstance(arguments, Mapping):
        arguments = {}
    structured = getattr(result, "structured_content", None)
    if not isinstance(structured, Mapping) and isinstance(result, Mapping):
        structured = result.get("structuredContent", result.get("structured_content"))
    if not isinstance(structured, Mapping):
        structured = {}

    if tool == "check_messages":
        events = structured.get("events")
        phase = structured.get("phase")
        metadata = {
            "phase": phase if phase in {"snapshot", "feed"} else "unknown",
            "cursor_present": isinstance(arguments.get("cursor"), str),
            "event_count": len(events) if isinstance(events, list) else 0,
            "has_more": structured.get("has_more") is True,
        }
        if type(arguments.get("acknowledge_previous")) is bool:
            metadata["acknowledge_previous"] = arguments["acknowledge_previous"]
        refs = (
            [_message_ref(item) for item in events[:100]]
            if isinstance(events, list)
            else []
        )
        refs = [item for item in refs if item is not None]
        if refs:
            metadata["message_refs"] = refs
        return metadata

    if tool == "ack_messages":
        acknowledged = structured.get("acknowledged_through_event_seq")
        metadata = {"cursor_present": isinstance(arguments.get("cursor"), str)}
        if type(acknowledged) is int and acknowledged >= 0:
            metadata["acknowledged_through_event_seq"] = acknowledged
        return metadata

    if tool == "read_thread":
        refs = structured.get("results")
        metadata: dict[str, Any] = {}
        if (thread_id := safe_id(arguments.get("thread_id"))) is not None:
            metadata["thread_id"] = thread_id
        if type(arguments.get("seq")) is int and arguments["seq"] >= 0:
            metadata["requested_message_seq"] = arguments["seq"]
        if isinstance(refs, list):
            safe_refs = [_message_ref(item) for item in refs[:50]]
            safe_refs = [item for item in safe_refs if item is not None]
            if safe_refs:
                metadata["message_refs"] = safe_refs
        return metadata

    if tool == "send":
        ref = _message_ref(structured)
        if ref is None:
            ref = {}
        if (reply_to := safe_id(arguments.get("reply_to"))) is not None:
            ref["reply_to"] = reply_to
        return {"message_ref": ref} if ref else {}

    return {}


def error_code(exc: BaseException) -> int | str | None:
    value = getattr(exc, "code", None)
    return value if type(value) is int else None


def elapsed_ms(started_ns: int) -> float:
    return round(max(0, time.perf_counter_ns() - started_ns) / 1_000_000, 3)
