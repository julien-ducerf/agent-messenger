import asyncio
import base64

from test_delivery import KEY
from test_events import run_once


ADDRESS = "assistant-a@example.test"


def subscription(name, url="https://assistant-a.example/events"):
    return {
        "name": name,
        "arguments": {"address": ADDRESS},
        "delivery": {
            "mode": "webhook",
            "url": url,
            "secret": "whsec_" + base64.b64encode(KEY).decode(),
        },
    }


def deposit(mailbox, key):
    return mailbox.send(
        "agent_b",
        "assistant-b@example.test",
        f"message-{key}",
        key,
        to_addresses=[ADDRESS],
    )


def rows(mailbox):
    with mailbox.storage.connection() as db:
        return [
            dict(row)
            for row in db.execute(
                """SELECT o.*,s.event_name,s.subscription_replays,s.unacked_recoveries
                   FROM outbox o JOIN outbox_event_state s ON s.outbox_id=o.id
                   WHERE o.recipient_agent_id='agent_a' ORDER BY o.id"""
            )
        ]


def active_modes(mailbox):
    with mailbox.storage.connection() as db:
        return [
            row[0]
            for row in db.execute(
                """SELECT t.event_name FROM event_subscriptions s
                   JOIN event_subscription_types t ON t.subscription_id=s.id
                   WHERE s.agent_id='agent_a' AND s.active=1"""
            )
        ]


def test_switch_from_message_created_to_inbox_available_is_atomic_and_coalesces(
    client, rpc, receiver
):
    mailbox = client.app.state.mailbox
    first = deposit(mailbox, "already-handled")
    snapshot = mailbox.check_messages("agent_a", ADDRESS)
    feed = mailbox.check_messages(
        "agent_a", ADDRESS, cursor=snapshot["next_cursor"], acknowledge_previous=False
    )
    first_seq = feed["events"][0]["event_seq"]
    first_cursor = mailbox._event_cursor("agent_a", ADDRESS, first_seq, mailbox.clock(), 0)
    mailbox.ack_messages("agent_a", ADDRESS, first_cursor)
    assert mailbox.get_reception("agent_a", ADDRESS)["handled_through_event_seq"] == 1
    legacy = rpc(
        client, "agent_a", "events/subscribe", subscription("message.created")
    )["result"]
    message = deposit(mailbox, "legacy-to-inbox")

    v2 = rpc(
        client, "agent_a", "events/subscribe", subscription("inbox.available")
    )["result"]

    assert active_modes(mailbox) == ["inbox.available"]
    deliveries = [row for row in rows(mailbox) if row["event_id"] == 2]
    assert {(row["event_name"], row["state"], row["error_code"]) for row in deliveries} == {
        ("message.created", "attention", "subscription_replaced"),
        ("inbox.available", "queued", None),
    }
    assert mailbox.get_reception("agent_a", ADDRESS)["handled_through_event_seq"] == 1
    assert run_once(client)
    payloads = [payload for _, payload, _ in receiver.calls if payload.get("name")]
    assert [payload["name"] for payload in payloads] == ["inbox.available"]
    _, wake_position, _, _ = mailbox.cursors.decode(
        payloads[0]["cursor"], ["inbox", "agent_a", ADDRESS], mailbox.clock()
    )
    _, subscription_position, _, _ = mailbox.cursors.decode(
        v2["cursor"], ["inbox", "agent_a", ADDRESS], mailbox.clock()
    )
    assert wake_position == subscription_position == 1
    assert [event["message_id"] for event in mailbox.check_messages(
        "agent_a", ADDRESS, cursor=payloads[0]["cursor"], acknowledge_previous=False
    )["events"]] == [message["message_id"]]
    assert first["message_id"] != message["message_id"]
    assert legacy["id"] != v2["id"]


def test_switch_from_inbox_available_to_message_created_cancels_old_wake(
    client, rpc, receiver
):
    mailbox = client.app.state.mailbox
    v2 = rpc(
        client, "agent_a", "events/subscribe", subscription("inbox.available")
    )["result"]
    message = deposit(mailbox, "inbox-to-legacy")

    legacy = rpc(
        client, "agent_a", "events/subscribe", subscription("message.created")
    )["result"]

    assert active_modes(mailbox) == ["message.created"]
    old, current = rows(mailbox)
    assert (old["event_name"], old["state"], old["error_code"]) == (
        "inbox.available",
        "attention",
        "subscription_replaced",
    )
    assert (current["event_name"], current["state"]) == ("message.created", "queued")
    assert mailbox.get_reception("agent_a", ADDRESS)["handled_through_event_seq"] == 0
    assert run_once(client)
    payloads = [payload for _, payload, _ in receiver.calls if payload.get("name")]
    assert [payload["name"] for payload in payloads] == ["message.created"]
    assert payloads[0]["data"]["address"] == ADDRESS
    assert legacy["id"] != v2["id"]
    assert mailbox.check_messages(
        "agent_a", ADDRESS, cursor=mailbox._event_cursor(
            "agent_a", ADDRESS, 0, mailbox.clock(), 0
        ), acknowledge_previous=False
    )["events"][0]["message_id"] == message["message_id"]


def test_concurrent_subscriptions_leave_one_active_mode(client, receiver):
    events = client.app.state.events

    async def subscribe_concurrently():
        return await asyncio.gather(
            events.subscribe("agent_a", subscription("message.created")),
            events.subscribe("agent_a", subscription("inbox.available")),
        )

    client.portal.call(subscribe_concurrently)
    assert len(active_modes(client.app.state.mailbox)) == 1
    message = deposit(client.app.state.mailbox, "concurrent-modes")
    assert run_once(client)
    payloads = [payload for _, payload, _ in receiver.calls if payload.get("name")]
    assert len(payloads) == 1
    assert payloads[0]["name"] in {"message.created", "inbox.available"}
    assert payloads[0]["data"]["address"] == ADDRESS
    assert client.app.state.mailbox.check_messages(
        "agent_a", ADDRESS, cursor=client.app.state.mailbox._event_cursor(
            "agent_a", ADDRESS, 0, client.app.state.mailbox.clock(), 0
        ), acknowledge_previous=False
    )["events"][0]["message_id"] == message["message_id"]


def test_mode_transition_waits_for_inflight_delivery_then_quiets_old_mode(
    client, rpc, receiver
):
    mailbox = client.app.state.mailbox
    rpc(client, "agent_a", "events/subscribe", subscription("inbox.available"))
    deposit(mailbox, "inflight-mode-switch")
    started = asyncio.Event()
    release = asyncio.Event()
    original_transport = client.app.state.dispatcher.transport

    async def gated_transport(url, body, headers, *, verification=False):
        if not verification:
            started.set()
            await release.wait()
        return await original_transport(url, body, headers, verification=verification)

    client.app.state.dispatcher.transport = gated_transport

    async def deliver_and_switch():
        delivery = asyncio.create_task(
            client.app.state.dispatcher.dispatch_agent("agent_a")
        )
        await started.wait()
        change = asyncio.create_task(
            client.app.state.events.subscribe(
                "agent_a", subscription("message.created")
            )
        )
        await asyncio.sleep(0.01)
        assert not change.done()
        release.set()
        await delivery
        await change

    client.portal.call(deliver_and_switch)
    assert active_modes(mailbox) == ["message.created"]
    assert [row["state"] for row in rows(mailbox) if row["event_name"] == "inbox.available"] == [
        "attention"
    ]
    assert run_once(client)
    payloads = [payload for _, payload, _ in receiver.calls if payload.get("name")]
    assert [payload["name"] for payload in payloads] == [
        "inbox.available",
        "message.created",
    ]
    assert len({headers["X-MCP-Subscription-Id"] for _, _, headers in receiver.calls if "X-MCP-Subscription-Id" in headers}) == 2


def test_startup_migration_refuses_legacy_duplicates_without_mutating_them(
    config, receiver
):
    import sqlite3

    from agent_messenger.storage import Storage
    from agent_messenger.app import build_app
    from starlette.testclient import TestClient

    app = build_app(config, receiver, background=False)
    with TestClient(app, client=("127.0.0.1", 50000), base_url="http://localhost"):
        with app.state.mailbox.storage.transaction() as db:
            db.execute("DROP INDEX one_active_event_subscription_per_agent")
            older = db.execute(
                "SELECT id FROM event_subscriptions WHERE agent_id='agent_a'"
            ).fetchone()
            assert older is None
            db.execute(
                """INSERT INTO event_subscriptions
                   VALUES ('old-sub','agent_a','agent_a',x'00',x'00',0,1000,1)"""
            )
            db.execute(
                "INSERT INTO event_subscription_types VALUES ('old-sub','message.created')"
            )
            db.execute(
                """INSERT INTO event_subscriptions
                   VALUES ('new-sub','agent_a','agent_a',x'00',x'00',0,2000,1)"""
            )
            db.execute(
                "INSERT INTO event_subscription_types VALUES ('new-sub','inbox.available')"
            )
            event_id = db.execute(
                "SELECT id FROM inbox_events WHERE recipient_agent_id='agent_a' LIMIT 1"
            ).fetchone()
            if event_id is None:
                db.execute(
                    """INSERT INTO threads(id,subject,created_at,expires_at,last_seq)
                       VALUES ('thread-migration',NULL,1,9999999999999,1)"""
                )
                db.execute(
                    """INSERT INTO messages(id,thread_id,seq,sender_agent_id,body,created_at,expires_at)
                       VALUES ('message-migration','thread-migration',1,'agent_b','body',1,9999999999999)"""
                )
                db.execute(
                    """INSERT INTO inbox_events(recipient_agent_id,message_id,created_at,expires_at)
                       VALUES ('agent_a','message-migration',1,9999999999999)"""
                )
                event_id = db.execute("SELECT id FROM inbox_events WHERE message_id='message-migration'").fetchone()
            db.execute(
                """INSERT INTO outbox(event_id,recipient_agent_id,destination_id,kind,
                   notification_id,state,due_at) VALUES (?,'agent_a','old-sub','mcp_event',
                   'evt_00000000-0000-4000-8000-000000000001','queued',1)""",
                (event_id[0],),
            )
            outbox_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
            db.execute(
                "INSERT INTO outbox_event_state(outbox_id,event_name) VALUES (?,'message.created')",
                (outbox_id,),
            )

        try:
            Storage(config.database).initialize()
        except sqlite3.IntegrityError as error:
            assert "event_subscriptions.agent_id" in str(error)
        else:
            raise AssertionError("startup migration must refuse duplicate subscriptions")
        with app.state.mailbox.storage.connection() as db:
            active = db.execute(
                "SELECT id FROM event_subscriptions WHERE agent_id='agent_a' AND active=1 ORDER BY id"
            ).fetchall()
            old = db.execute("SELECT active FROM event_subscriptions WHERE id='old-sub'").fetchone()
            delivery = db.execute(
                "SELECT state,error_code FROM outbox WHERE destination_id='old-sub'"
            ).fetchone()
            assert [row[0] for row in active] == ["new-sub", "old-sub"]
            assert old[0] == 1
            assert tuple(delivery) == ("queued", None)
            assert db.execute("PRAGMA user_version").fetchone()[0] == 2
