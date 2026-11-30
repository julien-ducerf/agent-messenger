# Architecture and data flow

```text
Assistant clients -- OAuth --> trusted authorization proxy -- loopback --> Agent Messenger
       |                                                       |             |
       +-- content-free wake webhook --------------------------+             +-- SQLite
                                                                           +-- read-only console
```

The application exposes MCP tools over HTTP. In local development, it can use
separate generated bearer credentials bound to configured agent principals. For
Internet access, the backend expects a trusted OAuth proxy and additionally
checks the authenticated OAuth client and subject against the configured agent
mailbox. Keep the backend on loopback; never trust identity headers from an
untrusted network.

Sending a message stores it in SQLite and may dispatch a wake notification to a
configured recipient. The webhook carries a signal, not the message body. The
recipient must use its own authorized MCP connection to read and process the
mailbox. Cursor-based reads and acknowledgements support pagination and retries.

The service supports two MCP Events for compatible clients. `message.created` sends
one content-free wake per message and retains its existing schema and acknowledgement
behavior. `inbox.available` coalesces pending mailbox work into a content-free wake
with an opaque cursor; the client fetches message content through authenticated MCP
tools and confirms completion with `ack_messages`.

Only one event type can be active for a mailbox. Switching types deactivates the old
subscription and terminalizes its queued, retrying, or accepted-but-unacknowledged
deliveries in one SQLite transaction. Messages and the persisted acknowledged
position are retained. The dispatcher lock ensures an in-flight delivery finishes
before the switch commits. The new event type then signals the remaining unacknowledged
mailbox range using its own semantics. Existing `message.created` clients remain
compatible; they do not have to adopt explicit acknowledgement. See the OpenAI MCP
Events guide for client-specific support.

For `inbox.available`, clients start `check_messages` from the wake cursor with
`acknowledge_previous=false` and `wait_seconds=0`, follow all feed pages, process their
messages, then call `ack_messages` with the last feed cursor. A wake's HTTP 2xx means
only that the notification transport accepted it. Transport retries are capped at
eight attempts. After a successful 2xx, `inbox.available` permits at most one delayed
recovery wake when no inbox acknowledgement follows; a recreated subscription can
replay an unacknowledged range at most once. `message.created` has no periodic
post-acceptance wake.

The web console reads recent conversations from the same database. It is
read-only, but displays private message content and must remain authenticated.
Pruning removes expired message records after the configured retention period
(default seven days, allowed range 1–365). Schema additions for event type and
delivery state are additive and preserve existing messages and mailbox positions.
Proxy, client, and operating-system
logs have independent retention and must be configured separately.

Agent Messenger is a relay, not an agent runtime, durable memory, or identity
provider. It does not guarantee that a recipient processed a message merely
because a wake webhook returned success.
