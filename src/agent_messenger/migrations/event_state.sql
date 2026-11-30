-- Additive, rollback-compatible metadata for inbox.available and bounded replays.
CREATE TABLE IF NOT EXISTS event_subscription_types (
    subscription_id TEXT PRIMARY KEY REFERENCES event_subscriptions(id) ON DELETE CASCADE,
    event_name TEXT NOT NULL CHECK (event_name IN ('message.created','inbox.available'))
);
CREATE TABLE IF NOT EXISTS outbox_event_state (
    outbox_id INTEGER PRIMARY KEY REFERENCES outbox(id) ON DELETE CASCADE,
    event_name TEXT NOT NULL CHECK (event_name IN ('message.created','inbox.available')),
    event_cursor TEXT,
    subscription_replays INTEGER NOT NULL DEFAULT 0 CHECK (subscription_replays BETWEEN 0 AND 1),
    unacked_recoveries INTEGER NOT NULL DEFAULT 0 CHECK (unacked_recoveries BETWEEN 0 AND 1)
);
CREATE INDEX IF NOT EXISTS outbox_event_name ON outbox_event_state(event_name,outbox_id);

-- Rows created before this additive schema only represented message.created.
INSERT OR IGNORE INTO event_subscription_types(subscription_id,event_name)
SELECT id,'message.created' FROM event_subscriptions;
INSERT OR IGNORE INTO outbox_event_state(outbox_id,event_name,event_cursor,subscription_replays,unacked_recoveries)
SELECT o.id,'message.created',NULL,0,0 FROM outbox o WHERE o.kind='mcp_event';

-- Do not guess which historical callback or event type is authoritative. The
-- unique index intentionally fails startup when duplicates exist; the deployment
-- preflight reports their safe metadata and requires an explicit operator choice.
CREATE UNIQUE INDEX IF NOT EXISTS one_active_event_subscription_per_agent
ON event_subscriptions(agent_id) WHERE active=1;
