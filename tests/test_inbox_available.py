import base64
from concurrent.futures import ThreadPoolExecutor

from conftest import ADMIN
from test_delivery import KEY
from test_events import run_once

from agent_messenger.app import build_app
from agent_messenger.domain import TTL
from agent_messenger.maintenance import prepare_legacy_rollback, prune
from agent_messenger.storage import Storage

ADDRESS = "assistant-a@example.test"


def subscription(url="https://assistant-a.example/inbox", **overrides):
    return {
        "name": "inbox.available",
        "arguments": {"address": ADDRESS},
        "delivery": {
            "mode": "webhook",
            "url": url,
            "secret": "whsec_" + base64.b64encode(KEY).decode(),
        },
        **overrides,
    }


def deposit(mailbox, key, text=None):
    return mailbox.send(
        "agent_b",
        "assistant-b@example.test",
        text or f"private-{key}",
        key,
        to_addresses=[ADDRESS],
    )


def inbox_wakes(storage):
    with storage.connection() as db:
        return [
            dict(row)
            for row in db.execute(
                """SELECT o.*,s.event_name,s.event_cursor,s.subscription_replays,
                          s.unacked_recoveries FROM outbox o JOIN outbox_event_state s
                          ON s.outbox_id=o.id WHERE s.event_name='inbox.available'
                          ORDER BY o.id"""
            )
        ]


def test_backlog_of_32_is_one_wake_and_explicit_ack(client, rpc, receiver):
    mailbox = client.app.state.mailbox
    for index in range(32):
        deposit(mailbox, f"backlog-{index}")
    result = rpc(client, "agent_a", "events/subscribe", subscription())["result"]
    rows = inbox_wakes(mailbox.storage)
    assert len(rows) == 1
    visible = client.get(
        "/admin/api/v1/deliveries?status=queued", auth=("admin", ADMIN)
    ).json()["results"]
    assert len(visible) == 32
    assert run_once(client)
    wake = [call[1] for call in receiver.calls if call[1].get("name") == "inbox.available"][-1]
    assert wake["data"]["address"] == ADDRESS
    assert wake["cursor"] == result["cursor"]
    page = mailbox.check_messages(
        "agent_a", ADDRESS, cursor=wake["cursor"], acknowledge_previous=False
    )
    assert len(page["events"]) == 32
    assert [event["message_id"] for event in page["events"]]
    ack = rpc(
        client,
        "agent_a",
        "tools/call",
        {"name": "ack_messages", "arguments": {"as_address": ADDRESS, "cursor": page["next_cursor"]}},
    )["result"]["structuredContent"]
    assert ack["acknowledged_through_event_seq"] == page["events"][-1]["event_seq"]
    assert mailbox.get_reception("agent_a", ADDRESS)["handled_through_event_seq"] == ack[
        "acknowledged_through_event_seq"
    ]


def test_multiple_simultaneous_messages_coalesce(client, rpc):
    mailbox = client.app.state.mailbox
    rpc(client, "agent_a", "events/subscribe", subscription())
    with ThreadPoolExecutor(max_workers=8) as workers:
        results = list(workers.map(lambda n: deposit(mailbox, f"parallel-{n}"), range(8)))
    assert len({result["message_id"] for result in results}) == 8
    assert len(inbox_wakes(mailbox.storage)) == 1
    assert inbox_wakes(mailbox.storage)[0]["state"] == "queued"


def test_same_cursor_double_consult_is_stable_and_ack_is_idempotent(client, rpc):
    mailbox = client.app.state.mailbox
    deposit(mailbox, "double-read")
    wake = rpc(client, "agent_a", "events/subscribe", subscription())["result"]
    first = mailbox.check_messages("agent_a", ADDRESS, cursor=wake["cursor"], acknowledge_previous=False)
    second = mailbox.check_messages("agent_a", ADDRESS, cursor=wake["cursor"], acknowledge_previous=False)
    assert first["events"] == second["events"]
    assert mailbox.get_reception("agent_a", ADDRESS)["handled_through_event_seq"] == 0
    one = mailbox.ack_messages("agent_a", ADDRESS, first["next_cursor"])
    two = mailbox.ack_messages("agent_a", ADDRESS, first["next_cursor"])
    assert one == two


def test_ack_racing_new_message_never_loses_followup_wake(client, rpc):
    mailbox = client.app.state.mailbox
    deposit(mailbox, "race-first")
    rpc(client, "agent_a", "events/subscribe", subscription())
    assert run_once(client)
    first_cursor = mailbox._event_cursor("agent_a", ADDRESS, 0, mailbox.clock(), 0)
    page = mailbox.check_messages("agent_a", ADDRESS, cursor=first_cursor, acknowledge_previous=False)
    with ThreadPoolExecutor(max_workers=2) as workers:
        ack = workers.submit(mailbox.ack_messages, "agent_a", ADDRESS, page["next_cursor"])
        sent = workers.submit(deposit, mailbox, "race-second")
        ack.result(timeout=5)
        sent.result(timeout=5)
    pending = [row for row in inbox_wakes(mailbox.storage) if row["event_id"] > page["events"][-1]["event_seq"]]
    assert len(pending) == 1
    assert pending[0]["state"] == "queued"


def test_renewal_and_recreation_replay_are_bounded(client, rpc, receiver):
    mailbox = client.app.state.mailbox
    deposit(mailbox, "replay")
    original = rpc(client, "agent_a", "events/subscribe", subscription())["result"]
    assert run_once(client)
    first_id = [call[0] for call in receiver.calls if call[1].get("name") == "inbox.available"][-1]
    renewed = rpc(client, "agent_a", "events/subscribe", subscription())["result"]
    assert renewed["id"] == original["id"]
    assert len(inbox_wakes(mailbox.storage)) == 1
    replacement = rpc(client, "agent_a", "events/subscribe", subscription("https://assistant-a.example/new"))["result"]
    assert replacement["id"] != original["id"]
    rows = inbox_wakes(mailbox.storage)
    assert len(rows) == 2
    assert rows[-1]["notification_id"] == first_id
    assert rows[-1]["subscription_replays"] == 1
    third = rpc(client, "agent_a", "events/subscribe", subscription("https://assistant-a.example/third"))["result"]
    assert third["id"] not in {original["id"], replacement["id"]}
    rows = inbox_wakes(mailbox.storage)
    assert rows[-1]["state"] == "attention"
    assert rows[-1]["error_code"] == "subscription_replay_limit"


def test_http_200_gets_one_bounded_unacked_recovery_then_stops(client, rpc, receiver):
    mailbox = client.app.state.mailbox
    now = [2_000_000]
    mailbox.clock = lambda: now[0]
    deposit(mailbox, "no-ack")
    rpc(client, "agent_a", "events/subscribe", subscription())
    assert run_once(client)
    original = [call[0] for call in receiver.calls if call[1].get("name") == "inbox.available"][-1]
    row = inbox_wakes(mailbox.storage)[-1]
    now[0] = row["due_at"] - 1
    assert not run_once(client)
    now[0] = row["due_at"] + 1
    assert run_once(client)
    retry = [call[0] for call in receiver.calls if call[1].get("name") == "inbox.available"][-1]
    assert retry != original
    assert inbox_wakes(mailbox.storage)[-1]["unacked_recoveries"] == 1
    next_due = inbox_wakes(mailbox.storage)[-1]["due_at"]
    now[0] = next_due + 1
    assert not run_once(client)
    assert len([call for call in receiver.calls if call[1].get("name") == "inbox.available"]) == 2


def test_repeated_http_502_exhausts_at_persistent_attempt_cap(client, rpc, receiver):
    from agent_messenger.events import MAX_DELIVERY_ATTEMPTS

    mailbox = client.app.state.mailbox
    now = [5_000_000]
    mailbox.clock = lambda: now[0]
    deposit(mailbox, "502s")
    deposit(mailbox, "502s-second")
    rpc(client, "agent_a", "events/subscribe", subscription())
    receiver.statuses = [502] * MAX_DELIVERY_ATTEMPTS
    for attempt in range(MAX_DELIVERY_ATTEMPTS):
        if attempt:
            now[0] = inbox_wakes(mailbox.storage)[-1]["due_at"] + 1
        assert run_once(client)
    row = inbox_wakes(mailbox.storage)[-1]
    assert row["attempts"] == MAX_DELIVERY_ATTEMPTS
    assert row["state"] == "attention"
    assert row["error_code"] == "retry_limit"
    visible = client.get(
        "/admin/api/v1/deliveries?status=attention", auth=("admin", ADMIN)
    ).json()["results"]
    assert len(visible) == 2 and all(row["error_code"] == "retry_limit" for row in visible)
    assert client.get("/admin/api/v1/summary", auth=("admin", ADMIN)).json()["delivery_errors"] == 1
    assert not run_once(client)


def test_retry_budget_survives_restart_renewal_and_recreation(config, receiver, rpc):
    from starlette.testclient import TestClient

    from agent_messenger.app import build_app
    from agent_messenger.events import MAX_DELIVERY_ATTEMPTS

    now = [6_000_000]
    app1 = build_app(config, receiver, background=False)
    with TestClient(app1, client=("127.0.0.1", 8), base_url="http://localhost") as before:
        before.app.state.mailbox.clock = lambda: now[0]
        deposit(before.app.state.mailbox, "persistent-budget")
        first = rpc(before, "agent_a", "events/subscribe", subscription())["result"]
        receiver.statuses = [502] * MAX_DELIVERY_ATTEMPTS
        for _ in range(3):
            assert run_once(before)
            with before.app.state.mailbox.storage.connection() as db:
                now[0] = db.execute(
                    "SELECT due_at FROM outbox WHERE destination_id=? ORDER BY id DESC LIMIT 1",
                    (first["id"],),
                ).fetchone()[0] + 1
        rpc(before, "agent_a", "events/subscribe", subscription())
        with before.app.state.mailbox.storage.connection() as db:
            row = db.execute(
                "SELECT attempts FROM outbox WHERE destination_id=? ORDER BY id DESC LIMIT 1",
                (first["id"],),
            ).fetchone()
        assert row["attempts"] == 3

    app2 = build_app(config, receiver, background=False)
    with TestClient(app2, client=("127.0.0.1", 9), base_url="http://localhost") as after:
        after.app.state.mailbox.clock = lambda: now[0]
        receiver.statuses = []
        replacement = rpc(
            after,
            "agent_a",
            "events/subscribe",
            subscription("https://assistant-a.example/recreated"),
        )["result"]
        row = inbox_wakes(after.app.state.mailbox.storage)[-1]
        assert replacement["id"] != first["id"]
        assert row["attempts"] == 3 and row["subscription_replays"] == 1
        receiver.statuses = [502] * (MAX_DELIVERY_ATTEMPTS - 3)
        for _ in range(MAX_DELIVERY_ATTEMPTS - 3):
            assert run_once(after)
            with after.app.state.mailbox.storage.connection() as db:
                now[0] = db.execute(
                    "SELECT due_at FROM outbox WHERE destination_id=? ORDER BY id DESC LIMIT 1",
                    (replacement["id"],),
                ).fetchone()[0] + 1
        row = inbox_wakes(after.app.state.mailbox.storage)[-1]
        assert row["attempts"] == MAX_DELIVERY_ATTEMPTS
        assert row["state"] == "attention" and row["error_code"] == "retry_limit"
        assert not run_once(after)


def test_service_restart_keeps_wake_and_single_recovery(config, receiver, rpc):
    now = [8_000_000]
    # Build through TestClient so startup migrations and lifespan are exercised.
    from starlette.testclient import TestClient

    app1 = build_app(config, receiver, background=False)
    with TestClient(app1, client=("127.0.0.1", 4), base_url="http://localhost") as client1:
        app1.state.mailbox.clock = lambda: now[0]
        deposit(app1.state.mailbox, "restart")
        rpc(client1, "agent_a", "events/subscribe", subscription())
        assert run_once(client1)
        first = inbox_wakes(app1.state.mailbox.storage)[-1]
    app2 = build_app(config, receiver, background=False)
    with TestClient(app2, client=("127.0.0.1", 4), base_url="http://localhost") as client2:
        app2.state.mailbox.clock = lambda: now[0]
        now[0] = first["due_at"] + 1
        assert run_once(client2)
        assert inbox_wakes(app2.state.mailbox.storage)[-1]["unacked_recoveries"] == 1
        final_due = inbox_wakes(app2.state.mailbox.storage)[-1]["due_at"]
        now[0] = final_due + 1
        assert not run_once(client2)


def test_expired_message_and_cursor_are_not_replayed(client, rpc):
    mailbox = client.app.state.mailbox
    now = [10_000_000]
    mailbox.clock = lambda: now[0]
    deposit(mailbox, "expire")
    wake = rpc(client, "agent_a", "events/subscribe", subscription())["result"]
    now[0] += TTL
    assert prune(mailbox.storage, now[0]) == 1
    assert inbox_wakes(mailbox.storage) == []
    from agent_messenger.domain import DomainError

    try:
        mailbox.check_messages("agent_a", ADDRESS, cursor=wake["cursor"], acknowledge_previous=False)
    except DomainError as error:
        assert error.data["code"] == "invalid_cursor"
    else:
        raise AssertionError("expired cursor accepted")


def test_existing_database_migration_and_code_rollback_preserve_messages(tmp_path):
    path = tmp_path / "old.sqlite3"
    old = Storage(path)
    old.initialize()
    with old.transaction() as db:
        db.execute("INSERT INTO agents VALUES ('agent_b','assistant-b@example.test','agent_b',1,'webhook')")
        db.execute("INSERT INTO agents VALUES ('agent_a','assistant-a@example.test','Assistant A',1,'mcp_event')")
        db.execute("INSERT INTO principals VALUES ('agent_b','agent_b',1)")
        db.execute("INSERT INTO principals VALUES ('agent_a','agent_a',1)")
        db.execute("INSERT INTO threads(id,created_at,expires_at,last_seq) VALUES ('t',1,9999999999999,1)")
        db.execute("INSERT INTO thread_participants(thread_id,agent_id) VALUES ('t','agent_b'),('t','agent_a')")
        db.execute("INSERT INTO messages VALUES ('m','t',1,'agent_b',NULL,'preserve me',1,9999999999999)")
        event_id = db.execute(
            "INSERT INTO inbox_events(recipient_agent_id,message_id,created_at,expires_at) VALUES ('agent_a','m',1,9999999999999)"
        ).lastrowid
        db.execute(
            "INSERT INTO event_subscriptions VALUES ('old-sub','agent_a','agent_a',x'01',x'02',1,9999999999999,1)"
        )
        db.execute(
            """INSERT INTO outbox(event_id,recipient_agent_id,destination_id,kind,notification_id,state,due_at)
               VALUES (?,'agent_a','old-sub','mcp_event','evt_old','queued',1)""",
            (event_id,),
        )
        db.execute("PRAGMA user_version=2")
    with old.connection() as db:
        db.execute("DROP TABLE event_subscription_types")
        db.execute("DROP TABLE outbox_event_state")
    old.initialize()
    with old.connection() as db:
        assert db.execute("SELECT user_version FROM pragma_user_version").fetchone()[0] == 2
        assert db.execute("SELECT body FROM messages WHERE id='m'").fetchone()[0] == "preserve me"
        assert db.execute(
            "SELECT event_name FROM event_subscription_types WHERE subscription_id='old-sub'"
        ).fetchone()[0] == "message.created"
        assert db.execute(
            "SELECT event_name FROM outbox_event_state WHERE outbox_id=(SELECT id FROM outbox WHERE notification_id='evt_old')"
        ).fetchone()[0] == "message.created"
    from agent_messenger.domain import Messenger

    mailbox = Messenger(old, b"cursor-key" * 4, "https://local.example/mcp")
    # Add an inbox subscription/wake to exercise the supported rollback preparation.
    with old.transaction() as db:
        now = 2
        db.execute("UPDATE event_subscriptions SET active=0 WHERE id='old-sub'")
        db.execute("UPDATE outbox SET state='attention',error_code='subscription_replaced' WHERE destination_id='old-sub'")
        db.execute("INSERT INTO event_subscriptions VALUES ('sub','agent_a','agent_a',x'01',x'02',1,9999999999999,1)")
        db.execute("INSERT INTO event_subscription_types VALUES ('sub','inbox.available')")
        mailbox._ensure_inbox_available(db,'agent_a','agent_a','assistant-a@example.test','sub',now)
    assert prepare_legacy_rollback(old) == 1
    with old.connection() as db:
        assert db.execute("SELECT active FROM event_subscriptions WHERE id='sub'").fetchone()[0] == 0
        assert db.execute("SELECT body FROM messages WHERE id='m'").fetchone()[0] == "preserve me"
        assert db.execute(
            """SELECT o.state FROM outbox o JOIN outbox_event_state s ON s.outbox_id=o.id
               WHERE s.event_name='inbox.available'"""
        ).fetchone()[0] == "attention"
        assert db.execute("SELECT user_version FROM pragma_user_version").fetchone()[0] == 2
