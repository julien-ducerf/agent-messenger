# Changelog

## 1.1.0 — Unreleased candidate: Messenger V2 inbox events

- Add coalesced `inbox.available` notifications with an opaque mailbox cursor and
  explicit `ack_messages` acknowledgement.
- Keep `message.created`, its payload and the existing implicit acknowledgement
  behavior for clients that do not migrate.
- Enforce one active MCP event type per mailbox. Switching event types is atomic,
  preserves messages and the acknowledged position, and prevents pending deliveries
  from the previous subscription from waking the client again.
- Bound delivery retries and subscription replay; after an accepted notification,
  `inbox.available` permits at most one delayed recovery wake without acknowledgement.
- Add SQLite event-state metadata additively so existing messages, subscriptions and
  cursors can be migrated without resetting the database.

See [ARCHITECTURE.md](ARCHITECTURE.md) and [INSTALL.md](INSTALL.md) for the event
consumer contract, upgrade path, and rollback procedure.
