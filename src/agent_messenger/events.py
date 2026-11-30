import hashlib
import hmac
import json
import secrets

from cryptography.fernet import InvalidToken

from .domain import DomainError, canonical, identifier, iso
from .webhooks import CallbackError, signed, validate_url, webhook_key

MESSAGE_CREATED = "message.created"
INBOX_AVAILABLE = "inbox.available"
EVENTS = {
    MESSAGE_CREATED: {
        "name": MESSAGE_CREATED,
        "description": "Un message a été déposé dans une boîte Agent Messenger autorisée.",
        "delivery": ["webhook"],
        "inputSchema": {
            "type": "object",
            "properties": {"address": {"type": "string"}},
            "required": ["address"],
            "additionalProperties": False,
        },
        "payloadSchema": {
            "type": "object",
            "properties": {
                "address": {"type": "string"},
                "thread_id": {"type": "string"},
                "message_seq": {"type": "integer"},
                "cursor": {"type": ["string", "null"]},
            },
            "required": ["address", "thread_id", "message_seq", "cursor"],
            "additionalProperties": False,
        },
    },
    INBOX_AVAILABLE: {
        "name": INBOX_AVAILABLE,
        "description": "La boîte autorisée contient un ou plusieurs messages à consulter.",
        "delivery": ["webhook"],
        "inputSchema": {
            "type": "object",
            "properties": {"address": {"type": "string"}},
            "required": ["address"],
            "additionalProperties": False,
        },
        "payloadSchema": {
            "type": "object",
            "properties": {
                "address": {"type": "string"},
                "cursor": {"type": ["string", "null"]},
            },
            "required": ["address", "cursor"],
            "additionalProperties": False,
        },
    },
}
DEFAULT_TTL = 86_400_000
VERIFICATION_CACHE = 600_000
MAX_DELIVERY_ATTEMPTS = 8
MAX_SUBSCRIPTION_REPLAYS = 1


class Events:
    def __init__(self, dispatcher):
        self.dispatcher = dispatcher
        self.mailbox = dispatcher.mailbox
        self.cipher = dispatcher.cipher

    def list(self, principal):
        result, _ = self.list_with_mode(principal)
        return result

    def list_with_mode(self, principal):
        with self.mailbox.storage.transaction(write=False) as db:
            actor = self.mailbox.actor(db, principal)
            result = {
                "events": list(EVENTS.values())
                if actor["mode"] == "mcp_event"
                else []
            }
            return result, actor["mode"]

    def request(self, principal, params):
        name = params.get("name")
        arguments = params.get("arguments")
        delivery = params.get("delivery")
        if (
            not isinstance(name, str)
            or name not in EVENTS
            or not isinstance(arguments, dict)
            or set(arguments) != {"address"}
            or not isinstance(arguments["address"], str)
            or not isinstance(delivery, dict)
            or delivery.get("mode") != "webhook"
        ):
            raise DomainError("invalid_arguments")
        address = arguments["address"]
        with self.mailbox.storage.transaction(write=False) as db:
            actor = self.mailbox.actor(db, principal, address)
            if actor["mode"] != "mcp_event":
                raise DomainError("forbidden")
            agent = actor["id"]
        url = delivery.get("url")
        validate_url(url)
        sub_id = "sub_" + hashlib.sha256(
            canonical([principal, url, name, arguments]).encode()
        ).hexdigest()
        if "id" in params and params["id"] != sub_id:
            raise DomainError("invalid_arguments")
        return name, address, agent, url, sub_id, delivery

    async def verify(self, url, sub_id, key, now):
        challenge = secrets.token_urlsafe(32)
        body, headers = signed(
            {"type": "verification", "challenge": challenge},
            identifier("verify_"),
            key,
            now,
            sub_id,
        )
        response = await self.dispatcher.transport(url, body, headers, verification=True)
        if not 200 <= response.status < 300:
            raise CallbackError("http_rejected")
        try:
            returned = json.loads(response.body)["challenge"]
            if isinstance(returned, str) and hmac.compare_digest(
                returned.encode(), challenge.encode()
            ):
                return
        except (KeyError, TypeError, ValueError):
            pass
        raise CallbackError("challenge_failed")

    def _cursor_status(self, principal, address, cursor, now):
        if cursor is None:
            return False
        try:
            phase, position, _baseline, floor_seen = self.mailbox.cursors.decode(
                cursor, ["inbox", principal, address], now
            )
        except DomainError:
            return True
        with self.mailbox.storage.transaction(write=False) as db:
            actor = self.mailbox.actor(db, principal, address)
            floor = self.mailbox.floor(db, actor["id"], now)
        return phase != "feed" or floor > max(floor_seen, position)

    def _enqueue_message_created(self, db, principal, agent, sub_id, now, mode_transition=False):
        handled = self.mailbox.position(db, principal)
        rows = db.execute(
            """SELECT id FROM inbox_events WHERE recipient_agent_id=? AND id>? AND expires_at>?
               ORDER BY id""",
            (agent, handled, now),
        ).fetchall()
        for event in rows:
            previous = None if mode_transition else db.execute(
                """SELECT o.id,o.notification_id,o.attempts,o.state,o.error_code,
                          s.subscription_replays
                   FROM outbox o JOIN outbox_event_state s ON s.outbox_id=o.id
                   WHERE o.event_id=? AND o.kind='mcp_event' AND s.event_name='message.created'
                     AND o.destination_id<>?
                   ORDER BY o.id DESC LIMIT 1""",
                (event["id"], agent),
            ).fetchone()
            if previous and previous["subscription_replays"] >= MAX_SUBSCRIPTION_REPLAYS:
                continue
            attempts = previous["attempts"] if previous else 0
            exhausted = attempts >= MAX_DELIVERY_ATTEMPTS
            state = "attention" if exhausted else "queued"
            error = "retry_limit" if exhausted else None
            notification_id = previous["notification_id"] if previous else identifier("evt_")
            replay_count = previous["subscription_replays"] + 1 if previous else 0
            row_id = db.execute(
                """INSERT OR IGNORE INTO outbox(event_id,recipient_agent_id,destination_id,
                   kind,notification_id,state,attempts,due_at,error_code)
                   VALUES (?,?,?,'mcp_event',?,?,?,?,?)""",
                (event["id"], agent, sub_id, notification_id, state, attempts, now, error),
            ).lastrowid
            if row_id:
                db.execute(
                    """INSERT INTO outbox_event_state(outbox_id,event_name,event_cursor,subscription_replays)
                       VALUES (?,'message.created',NULL,?)""",
                    (row_id, replay_count),
                )
            else:
                stale = db.execute(
                    """SELECT o.id,o.state,o.error_code FROM outbox o
                       WHERE o.event_id=? AND o.destination_id=? AND o.kind='mcp_event'""",
                    (event["id"], sub_id),
                ).fetchone()
                if stale and stale["state"] == "attention" and stale["error_code"] in {
                    "subscription_replaced",
                    "subscription_unavailable",
                }:
                    db.execute(
                        """UPDATE outbox SET notification_id=?,state='queued',attempts=0,
                           due_at=?,last_attempt_at=NULL,accepted_at=NULL,http_status=NULL,
                           error_code=NULL,notification_time=NULL WHERE id=?""",
                        (identifier("evt_"), now, stale["id"]),
                    )
                    db.execute(
                        """UPDATE outbox_event_state SET event_name='message.created',
                           event_cursor=NULL,subscription_replays=0,unacked_recoveries=0
                           WHERE outbox_id=?""",
                        (stale["id"],),
                    )

    def _enqueue_inbox_available(self, db, principal, address, agent, sub_id, now, mode_transition=False):
        handled = self.mailbox.position(db, principal)
        pending = db.execute(
            """SELECT id FROM inbox_events WHERE recipient_agent_id=? AND id>? AND expires_at>?
               ORDER BY id LIMIT 1""",
            (agent, handled, now),
        ).fetchone()
        if pending is None:
            return
        previous = None if mode_transition else db.execute(
            """SELECT o.notification_id,o.attempts,o.state,s.event_cursor,s.subscription_replays
               FROM outbox o JOIN outbox_event_state s ON s.outbox_id=o.id
               WHERE o.kind='mcp_event' AND o.recipient_agent_id=? AND s.event_name='inbox.available'
               ORDER BY o.id DESC LIMIT 1""",
            (agent,),
        ).fetchone()
        replay_count = min(previous["subscription_replays"] + 1, MAX_SUBSCRIPTION_REPLAYS) if previous else 0
        exhausted = previous and (
            previous["subscription_replays"] >= MAX_SUBSCRIPTION_REPLAYS
            or previous["attempts"] >= MAX_DELIVERY_ATTEMPTS
        )
        state = "attention" if exhausted else "queued"
        error = "subscription_replay_limit" if previous and previous["subscription_replays"] >= MAX_SUBSCRIPTION_REPLAYS else "retry_limit" if exhausted else None
        notification_id = previous["notification_id"] if previous else identifier("evt_")
        attempts = previous["attempts"] if previous else 0
        cursor = previous["event_cursor"] if previous and previous["event_cursor"] else self.mailbox._event_cursor(
            principal, address, handled, now, self.mailbox.floor(db, agent, now)
        )
        row_id = db.execute(
            """INSERT INTO outbox(event_id,recipient_agent_id,destination_id,kind,
               notification_id,state,attempts,due_at,error_code)
               VALUES (?,?,?,'mcp_event',?,?,?,?,?)""",
            (pending["id"], agent, sub_id, notification_id, state, attempts, now, error),
        ).lastrowid
        db.execute(
            """INSERT INTO outbox_event_state(outbox_id,event_name,event_cursor,subscription_replays)
               VALUES (?,'inbox.available',?,?)""",
            (row_id, cursor, replay_count),
        )

    async def subscribe(self, principal, params, audit=None):
        name, address, agent, url, sub_id, delivery = self.request(principal, params)
        duration = params.get("ttlMs")
        if duration is not None and (type(duration) is not int or duration < 1):
            raise DomainError("invalid_arguments")
        cursor = params.get("cursor")
        if cursor is not None and not isinstance(cursor, str):
            raise DomainError("invalid_arguments")
        try:
            key = webhook_key(delivery.get("secret"))
        except ValueError:
            raise DomainError("invalid_arguments") from None
        duration = min(DEFAULT_TTL, duration) if duration is not None else DEFAULT_TTL
        async with self.dispatcher.agent_locks[agent]:
            now = self.mailbox.clock()
            with self.mailbox.storage.transaction(write=False) as db:
                previous = db.execute(
                    "SELECT * FROM event_subscriptions WHERE id=?", (sub_id,)
                ).fetchone()
            action = (
                "renew" if previous and previous["active"] and previous["expires_at"] > now
                else "reactivate" if previous else "create"
            )
            verified = False
            verified_at = now
            if previous and previous["active"] and previous["expires_at"] > now:
                try:
                    verified = 0 <= now - previous["verified_at"] < VERIFICATION_CACHE and hmac.compare_digest(
                        self.cipher.decrypt(previous["encrypted_secret"]), key
                    )
                except InvalidToken:
                    pass
            if verified:
                verified_at = previous["verified_at"]
            else:
                await self.verify(url, sub_id, key, now)
                verified_at = self.mailbox.clock()
            expires = self.mailbox.clock() + duration
            truncated = self._cursor_status(principal, address, cursor, now) if name == INBOX_AVAILABLE else cursor is not None
            with self.mailbox.storage.transaction() as db:
                self.mailbox.actor(db, principal, address)
                active = db.execute(
                    """SELECT s.id,t.event_name FROM event_subscriptions s
                       LEFT JOIN event_subscription_types t ON t.subscription_id=s.id
                       WHERE s.agent_id=? AND s.active=1""",
                    (agent,),
                ).fetchall()
                active_names = {row["event_name"] or MESSAGE_CREATED for row in active}
                mode_transition = bool(active) and active_names != {name}
                replaced_ids = [row["id"] for row in active if row["id"] != sub_id]
                if replaced_ids:
                    placeholders = ",".join("?" for _ in replaced_ids)
                    replaced_names = sorted(
                        {
                            row["event_name"] or MESSAGE_CREATED
                            for row in active
                            if row["id"] in replaced_ids
                        }
                    )
                    db.execute(
                        f"UPDATE event_subscriptions SET active=0 WHERE id IN ({placeholders})",
                        replaced_ids,
                    )
                    superseded = db.execute(
                        f"""UPDATE outbox SET state='attention',error_code='subscription_replaced'
                            WHERE destination_id IN ({placeholders})
                              AND state IN ('queued','retrying','wake_accepted')""",
                        replaced_ids,
                    ).rowcount
                else:
                    replaced_names = []
                    superseded = 0
                db.execute(
                    """INSERT INTO event_subscriptions(id,principal_id,agent_id,encrypted_callback,
                       encrypted_secret,verified_at,expires_at,active) VALUES (?,?,?,?,?,?,?,1)
                       ON CONFLICT(id) DO UPDATE SET encrypted_callback=excluded.encrypted_callback,
                       encrypted_secret=excluded.encrypted_secret,verified_at=excluded.verified_at,
                       expires_at=excluded.expires_at,active=1""",
                    (sub_id, principal, agent, self.cipher.encrypt(url.encode()), self.cipher.encrypt(key), verified_at, expires),
                )
                db.execute(
                    """INSERT INTO event_subscription_types(subscription_id,event_name) VALUES (?,?)
                       ON CONFLICT(subscription_id) DO UPDATE SET event_name=excluded.event_name""",
                    (sub_id, name),
                )
                if action == "reactivate":
                    db.execute(
                        """UPDATE outbox SET state='queued',due_at=?,error_code=NULL
                           WHERE destination_id=? AND state='attention'
                             AND error_code='subscription_unavailable' AND attempts<?""",
                        (now, sub_id, MAX_DELIVERY_ATTEMPTS),
                    )
                if name == MESSAGE_CREATED:
                    self._enqueue_message_created(
                        db, principal, agent, sub_id, now, mode_transition
                    )
                else:
                    existing = db.execute(
                        """SELECT 1 FROM outbox o JOIN outbox_event_state s ON s.outbox_id=o.id
                           WHERE o.destination_id=? AND s.event_name='inbox.available' LIMIT 1""",
                        (sub_id,),
                    ).fetchone()
                    if existing:
                        self.mailbox._ensure_inbox_available(
                            db, principal, agent, address, sub_id, now, mode_transition
                        )
                    else:
                        self._enqueue_inbox_available(
                            db, principal, address, agent, sub_id, now, mode_transition
                        )
            if audit is not None:
                audit.update(
                    {
                        "action": action,
                        "event_name": name,
                        "subscription_id": sub_id,
                        "mode_transition": mode_transition,
                        "replaced_event_names": replaced_names,
                        "superseded_outbox_count": superseded,
                        "refresh_before_utc": iso(expires),
                    }
                )
        self.dispatcher.wake.set()
        response_cursor = None
        if name == INBOX_AVAILABLE:
            with self.mailbox.storage.transaction(write=False) as db:
                handled = self.mailbox.position(db, principal)
                response_cursor = self.mailbox._event_cursor(
                    principal, address, handled, now, self.mailbox.floor(db, agent, now)
                )
        return {
            "id": sub_id,
            "refreshBefore": iso(expires),
            "cursor": response_cursor,
            "truncated": truncated,
        }

    async def unsubscribe(self, principal, params, audit=None):
        _name, address, _agent, _url, sub_id, _delivery = self.request(principal, params)
        async with self.dispatcher.agent_locks[_agent]:
            with self.mailbox.storage.transaction() as db:
                self.mailbox.actor(db, principal, address)
                subscription = db.execute(
                    """SELECT coalesce(t.event_name, ?) AS event_name
                       FROM event_subscriptions s
                       LEFT JOIN event_subscription_types t ON t.subscription_id=s.id
                       WHERE s.id=? AND s.principal_id=?""",
                    (MESSAGE_CREATED, sub_id, principal),
                ).fetchone()
                event_name = subscription["event_name"] if subscription else _name
                removed = db.execute(
                    "DELETE FROM event_subscriptions WHERE id=? AND principal_id=?",
                    (sub_id, principal),
                ).rowcount > 0
                db.execute(
                    "UPDATE outbox SET state='attention',error_code='subscription_unavailable' WHERE destination_id=?",
                    (sub_id,),
                )
            if audit is not None:
                audit.update(
                    {
                        "action": "unsubscribe",
                        "event_name": event_name,
                        "subscription_id": sub_id,
                        "removed": removed,
                    }
                )
        self.dispatcher.wake.set()
        return {}
