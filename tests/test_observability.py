import base64
import json
import re
from types import SimpleNamespace

from test_delivery import KEY


def _subscription():
    return {
        "name": "message.created",
        "arguments": {"address": "assistant-a@example.test"},
        "delivery": {
            "mode": "webhook",
            "url": "https://assistant-a.example/private-callback-token",
            "secret": "whsec_" + base64.b64encode(KEY).decode(),
        },
    }


def test_logger_emits_one_json_record_with_explicit_utc(capsys):
    from agent_messenger import observability

    observability.configure()
    observability.emit({"record": "rpc", "rpc_method": "initialize"})
    output = capsys.readouterr().err.strip().splitlines()
    assert len(output) == 1
    record = json.loads(output[0])
    assert record["schema"] == "agent-messenger-log.v1"
    assert re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", record["timestamp_utc"]
    )


def test_untrusted_user_agent_and_method_are_normalized():
    from agent_messenger import observability

    assert (
        observability.safe_user_agent("openai-mcp/1.0.0 (Codex) bearer-secret")
        == "openai-mcp/1.0.0 (Codex)"
    )
    assert observability.safe_user_agent("Cursor/1.0.0 token=private") == "Cursor/1.0.0"
    assert observability.safe_user_agent("Assistant C-Agent/1.0.0") == "other"
    assert observability.safe_user_agent("arbitrary-secret") == "other"
    assert observability.safe_method("tools/list") == "tools/list"
    assert observability.safe_method("secret-bearing-method-name") == "other"


def test_app_keeps_compatibility_with_original_seven_day_config(config, monkeypatch):
    import agent_messenger.app as app_module
    from agent_messenger.domain import Messenger

    class OriginalMessenger(Messenger):
        def __init__(self, storage, cursor_key, resource_uri):
            super().__init__(storage, cursor_key, resource_uri)

    monkeypatch.setattr(app_module, "Messenger", OriginalMessenger)
    original_config = SimpleNamespace(
        database=config.database,
        cursor_key=config.cursor_key,
        resource_uri=config.resource_uri,
        destinations=config.destinations,
        cipher=config.cipher,
        agents=config.agents,
        local_tokens=config.local_tokens,
        admin_password=config.admin_password,
        proxy_oauth=config.proxy_oauth,
        allowed_hosts=config.allowed_hosts,
        allowed_origins=config.allowed_origins,
        send_limit=config.send_limit,
        tools_limit=config.tools_limit,
        seed=config.seed,
    )
    app = app_module.build_app(original_config, background=False)
    assert app.state.mailbox.message_ttl == 7 * 24 * 60 * 60 * 1000


def test_http_and_rpc_are_separate_and_sensitive_values_are_excluded(
    client, rpc, receiver, monkeypatch
):
    from agent_messenger import observability

    records = []
    monkeypatch.setattr(observability, "emit", records.append)

    rpc(client, "agent_a", "initialize", {"protocolVersion": "2025-03-26"})
    rpc(client, "agent_a", "tools/list")
    rpc(client, "agent_a", "events/list")
    params = _subscription()
    rpc(client, "agent_a", "events/subscribe", params)
    rpc(client, "agent_a", "events/subscribe", params)
    rpc(
        client,
        "agent_a",
        "events/unsubscribe",
        {
            "name": "message.created",
            "arguments": params["arguments"],
            "delivery": {"mode": "webhook", "url": params["delivery"]["url"]},
        },
    )

    rpc(
        client,
        "agent_b",
        "tools/call",
        {
            "name": "send",
            "arguments": {
                "as_address": "assistant-b@example.test",
                "to_addresses": ["assistant-a@example.test"],
                "text": "PRIVATE_BODY_OBSERVABILITY_TEST",
                "idempotency_key": "PRIVATE_IDEMPOTENCY_KEY",
            },
        },
    )
    assert client.app.state.dispatcher is not None
    assert receiver.calls

    rpc_records = [record for record in records if record["record"] == "rpc"]
    http_records = [record for record in records if record["record"] == "http"]
    lifecycle = [record for record in records if record["record"] == "subscription"]

    assert [record["rpc_method"] for record in rpc_records[:3]] == [
        "initialize",
        "tools/list",
        "events/list",
    ]
    assert {
        key: rpc_records[2][key]
        for key in ("reception_mode", "event_count", "event_names")
    } == {
        "reception_mode": "mcp_event",
        "event_count": 2,
        "event_names": ["message.created", "inbox.available"],
    }
    assert [record["action"] for record in lifecycle] == [
        "create",
        "renew",
        "unsubscribe",
    ]
    assert lifecycle[0]["subscription_id"] == lifecycle[1]["subscription_id"]
    assert lifecycle[0]["event_name"] == "message.created"
    assert lifecycle[1]["event_name"] == "message.created"
    assert lifecycle[2]["event_name"] == "message.created"
    assert all(record["principal"] == "agent_a" for record in rpc_records[:6])
    assert len(rpc_records) == len(http_records) == 7
    assert len({record["correlation_id"] for record in http_records}) == 7
    assert all(
        next(
            http
            for http in http_records
            if http["correlation_id"] == rpc["correlation_id"]
        )
        for rpc in rpc_records
    )
    assert rpc_records[-1]["tool"] == "send"

    serialized = json.dumps(records)
    for secret in (
        "PRIVATE_BODY_OBSERVABILITY_TEST",
        "PRIVATE_IDEMPOTENCY_KEY",
        "private-callback-token",
        params["delivery"]["secret"],
    ):
        assert secret not in serialized


def test_unauthenticated_request_is_http_only(client, monkeypatch):
    from agent_messenger import observability

    records = []
    monkeypatch.setattr(observability, "emit", records.append)
    response = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}},
    )
    assert response.status_code == 401
    assert [record["record"] for record in records] == ["http"]
    assert records[0]["principal"] is None
    assert records[0]["client_id"] is None


def test_rpc_error_outcomes_are_recorded_without_untrusted_names(
    client, rpc, monkeypatch
):
    from agent_messenger import observability

    records = []
    monkeypatch.setattr(observability, "emit", records.append)
    rpc(
        client,
        "agent_a",
        "tools/call",
        {"name": "secret-bearing-tool-name", "arguments": {}},
    )
    response = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 9,
            "method": "secret-bearing-method",
            "params": {},
        },
        headers={
            "accept": "application/json, text/event-stream",
            "authorization": "Bearer agent_a" + "0" * 32,
        },
    )
    assert response.status_code == 200
    rpc_records = [record for record in records if record["record"] == "rpc"]
    assert rpc_records[0]["tool"] == "other"
    assert rpc_records[0]["rpc_result"] == "tool_error"
    assert rpc_records[1]["rpc_method"] == "other"
    assert rpc_records[1]["rpc_result"] == "jsonrpc_error"


def test_delivery_and_inbox_rpc_share_exact_message_references(
    client, rpc, receiver, monkeypatch
):
    from agent_messenger import observability

    records = []
    monkeypatch.setattr(observability, "emit", records.append)
    rpc(client, "agent_a", "events/subscribe", _subscription())
    sent = rpc(
        client,
        "agent_b",
        "tools/call",
        {
            "name": "send",
            "arguments": {
                "as_address": "assistant-b@example.test",
                "to_addresses": ["assistant-a@example.test"],
                "text": "UNLOGGED_MESSAGE_BODY_24680",
                "idempotency_key": "test-reply",
            },
        },
    )["result"]["structuredContent"]
    client.portal.call(client.app.state.dispatcher.run_once)
    snapshot = rpc(
        client,
        "agent_a",
        "tools/call",
        {
            "name": "check_messages",
            "arguments": {"as_address": "assistant-a@example.test"},
        },
    )["result"]["structuredContent"]
    feed = rpc(
        client,
        "agent_a",
        "tools/call",
        {
            "name": "check_messages",
            "arguments": {
                "as_address": "assistant-a@example.test",
                "cursor": snapshot["next_cursor"],
                "acknowledge_previous": False,
            },
        },
    )["result"]["structuredContent"]
    rpc(
        client,
        "agent_a",
        "tools/call",
        {
            "name": "ack_messages",
            "arguments": {
                "as_address": "assistant-a@example.test",
                "cursor": feed["next_cursor"],
            },
        },
    )

    delivery = next(record for record in records if record["record"] == "delivery")
    assert delivery["event_name"] == "message.created"
    snapshot_rpc = next(
        record
        for record in records
        if record.get("tool") == "check_messages" and record.get("phase") == "snapshot"
    )
    assert snapshot_rpc["cursor_present"] is False
    assert snapshot_rpc["event_count"] == 0
    check = next(
        record
        for record in records
        if record.get("tool") == "check_messages" and record.get("phase") == "feed"
    )
    assert check["cursor_present"] is True
    assert check["event_count"] == 1
    ack = next(record for record in records if record.get("tool") == "ack_messages")
    assert ack["cursor_present"] is True
    assert ack["acknowledged_through_event_seq"] == feed["events"][-1]["event_seq"]
    ref = next(
        ref for ref in check["message_refs"] if ref["message_id"] == sent["message_id"]
    )
    assert delivery["message_id"] == ref["message_id"]
    assert delivery["thread_id"] == ref["thread_id"] == sent["thread_id"]
    assert delivery["message_seq"] == ref["message_seq"] == sent["seq"]
    assert delivery["inbox_event_seq"] == ref["inbox_event_seq"]
    serialized = json.dumps(records)
    assert snapshot["next_cursor"] not in serialized
    assert feed["next_cursor"] not in serialized
    assert "UNLOGGED_MESSAGE_BODY_24680" not in serialized
    assert "UNLOGGED_IDEMPOTENCY_KEY_24680" not in serialized
