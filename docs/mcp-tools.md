# MCP Tools

Complete catalog of the whandlr MCP tools. Tool names carry no prefix: the
server registers them exactly as listed here (a decision from 3 Dec 2026;
older guides that show a `whandlr_` prefix are outdated).

Transport: the daemon serves MCP over HTTP only, at
`POST http://127.0.0.1:9741/mcp` with an `Authorization: Bearer <token>`
header, under the server name `whandlr`. There is no stdio mode in 0.6.1.
Connection and agent setup details are in [agents.md](agents.md).

Classes:

- **read**: no state changes, no confirmation needed.
- **write**: light writes. They still respect the session write switch and
  the recipient allowlist.
- **confirmed**: destructive or high impact writes. They run only after an
  explicit human confirmation (MCP elicitation). Without confirmation the
  daemon refuses with `CONFIRMATION_REQUIRED`.

Almost every tool takes an `account_id` argument naming the session
account it acts on. The exceptions take no account at all:
`session_list`, the Daemon tools, and the Util tools.
Message content returned by read tools is untrusted third-party data and is
wrapped as such before it reaches a model.

## Pagination

The paginated list tools follow the shared pagination standard in
[pagination.md](pagination.md): chats, messages in a chat, message
search, contacts, groups, sessions, and catalog products take
`limit` and `cursor` arguments and return `next_cursor` (null on
the last page). Defaults are 50 for chats, messages, search, groups,
and catalog products, and 100 for contacts and sessions; the maximum
is 500, and an over-large limit is clamped, never an error. Ordering
is stable per surface: chats by last activity descending (JID
ascending on ties), messages in a chat by timestamp descending
(message id ascending on ties), search results by timestamp
descending (chat JID ascending, then message id ascending on ties),
contacts and groups by JID ascending, and sessions by session id
ascending.

Not every list tool is paginated. `message_list_unread` returns a
grouped summary and takes `limit` and `per_chat_limit` only, with
no cursor. `business_list_labels`, `business_list_quick_replies`,
and `newsletter_list` return their full lists without cursor
pagination. `contact_list_devices` returns the full devices array,
and `group_get_participants` returns the full participants list,
both without cursor pagination.

## Sensitivity levels

Every action also carries a sensitivity level:

- **L0 read**: no state changes.
- **L1 light write**: light writes, per-session opt-in.
- **L2 send**: sends and comparable writes, confirmation required.
- **L3 session sensitive**: a physical step on the phone. Pairing runs
  in the daemon: the REST pair route is admin-only and returns the
  pairing payload (the pairing code or the QR payload) to the admin
  caller in the start response only, with status and wait routes that
  never carry a payload. The local CLI wizard drives the same flow.
  MCP has no pairing tools: there is no `session_get_qr`,
  `session_get_pair_code`, `session_create`, or `session_start` MCP tool.
- **L4 destructive**: type-to-confirm in the CLI, or the highest-class
  elicitation with a second confirmation (double elicitation) in MCP.
  `session_logout` and `session_remove` are L4 destructive and ARE MCP
  tools, guarded by that double elicitation.

## REST confirmation and limits

The REST surface uses the `x-whandlr-confirm` header for confirmations:

- L4 REST calls must carry the exact target id in the header: the
  session id for `session_logout` and `session_remove`, and the chat
  JID for chat level L4 actions such as delete and clear. Any other
  value, including `true`, is refused.
- The value `true` is only valid for L2 sends, and for session start.
- Request bodies are limited to 1 MiB; larger requests are rejected.

## Session

| Tool | Description | Class |
|---|---|---|
| `session_list` | List sessions visible to the caller | read |
| `session_get_status` | Status of one session: state, own JID, unread count | read |
| `session_get_health` | Session health: adapter state plus stored message and chat counts | read |
| `session_stop` | Stop a session without logging it out; stored credentials are kept | write |
| `session_logout` | Log a session out (requires re-pairing) | confirmed |
| `session_remove` | Remove a session and its local data; with `retained_dir` set, delete a retained session directory left by an earlier removal | confirmed |

`session_logout` and `session_remove` are L4 destructive and run only
after the double elicitation described above, and only for admin or
local callers: a session-scoped token is refused for both, even for
its own session. The rest of the session
lifecycle (pairing, start, token management) is deliberately not
exposed as MCP tools. Use the CLI for those.

## Identity

| Tool | Description | Class |
|---|---|---|
| `identity_get_own_info` | The identity of the account this session is logged in as: own JID and profile fields, plus the configured owner and whether this account is that owner | read |

The identity result also carries `configured_owner` and
`own_is_configured_owner`. The configured owner is the account owner
the operator set in the `WHANDLR_OWNER_JID` environment variable
before starting the daemon, so an agent can tell whether a sender is
the owner. `configured_owner.status` is `configured` (with the owner
JID in `configured_owner.jid`), `not_configured` (the variable is
unset or blank), or `invalid` (the value is not a valid user JID; the
raw value is never echoed back). `own_is_configured_owner` says
whether the session account itself is the configured owner, and is
null when no owner is configured. The daemon never guesses an owner.
The same fields are on the REST identity route
(`GET /v1/sessions/{id}/identity`) and in the CLI
(`whandlr session identity <id>`).

## Daemon

| Tool | Description | Class |
|---|---|---|
| `daemon_get_status` | Daemon version, uptime, started time, and session count | read |
| `daemon_doctor` | Daemon health checks with per-check detail | read |

## Contact

| Tool | Description | Class |
|---|---|---|
| `contact_search` | Search known contacts by name or number | read |
| `contact_check_registered` | Check whether a phone number is registered on WhatsApp | read |
| `contact_get_info` | Contact info for one JID | read |
| `contact_get_about` | Contact about text, when set | read |
| `contact_get_profile_picture` | Contact profile picture reference, when available | read |
| `contact_list_devices` | Linked devices for a contact | read |
| `contact_get_business_info` | Business profile of a contact | read |

## Chat

| Tool | Description | Class |
|---|---|---|
| `chat_list` | List chats, optionally only unread or filtered by a query | read |
| `chat_get` | One chat summary by JID | read |
| `chat_archive` | Archive or unarchive a chat | write |
| `chat_pin` | Pin or unpin a chat | write |
| `chat_mute` | Mute or unmute a chat, optionally until a timestamp | write |
| `chat_lock` | Lock or unlock a chat | write |
| `chat_set_ephemeral` | Set the disappearing message duration for a chat | write |
| `chat_mark_unread` | Mark a chat as unread | write |
| `chat_clear` | Clear a chat history | confirmed |
| `chat_delete` | Delete a chat | confirmed |

## Message

| Tool | Description | Class |
|---|---|---|
| `message_list_in_chat` | List recent messages in one chat | read |
| `message_list_unread` | Unread messages grouped by chat | read |
| `message_search` | Full text search over stored messages | read |
| `message_get` | One stored message by chat and message id (the id an edit returned also works) | read |
| `message_download_media` | Download info for the media attached to a message | read |
| `message_wait_new` | Wait for the next new message, with a timeout (standby pattern) | read |
| `message_send_text` | Send a text message | confirmed |
| `message_send_media` | Send media (image, video, audio, document, sticker) | confirmed |
| `message_send_reply` | Send a reply quoting an earlier message | confirmed |
| `message_send_reaction` | React to a message with an emoji | write |
| `message_send_location` | Send a location pin | confirmed |
| `message_send_contact` | Send a contact card | confirmed |
| `message_send_sticker` | Send a sticker file | confirmed |
| `message_mark_read` | Mark messages in a chat as read | write |
| `message_edit` | Edit a message you sent; the stored copy is updated in place and keeps its original id | confirmed |
| `message_revoke` | Revoke (delete for everyone) a message you sent | confirmed |
| `message_forward` | Forward a message to another chat | confirmed |
| `message_pin` | Pin or unpin a message inside its chat | write |
| `message_star` | Star or unstar a message | write |

## Group

| Tool | Description | Class |
|---|---|---|
| `group_list` | List groups the session takes part in | read |
| `group_get_info` | Group metadata: subject, description, participants | read |
| `group_get_participants` | List group participants and admin flags; with `admins_only` set, only the admins | read |
| `group_get_invite_link` | Current group invite link | read |
| `group_create` | Create a group with initial participants | confirmed |
| `group_add_participants` | Add participants to a group | confirmed |
| `group_remove_participants` | Remove participants from a group | confirmed |
| `group_promote_participants` | Promote participants to admin | confirmed |
| `group_demote_participants` | Demote participants from admin | confirmed |
| `group_set_name` | Set the group subject (name) | write |
| `group_set_description` | Set the group description | write |
| `group_set_picture` | Set the group picture from a media file | confirmed |
| `group_revoke_invite_link` | Revoke the invite link and issue a new one | confirmed |
| `group_join` | Join a group from an invite link or code | confirmed |
| `group_leave` | Leave a group | confirmed |
| `group_set_announce` | Toggle announcement only mode (admins post) | confirmed |
| `group_set_locked` | Toggle whether only admins can edit group info | confirmed |

## Presence

| Tool | Description | Class |
|---|---|---|
| `presence_send_typing` | Send a typing (composing) indicator to a chat | write |
| `presence_record_voice` | Send a recording voice presence indicator to a chat | write |
| `presence_set` | Set your own availability (available or unavailable) | write |
| `presence_subscribe` | Subscribe to presence updates for a contact | write |

## Business

| Tool | Description | Class |
|---|---|---|
| `business_get_profile` | Business profile of a business JID | read |
| `business_list_catalog` | Product catalog of a business JID | read |
| `business_get_product` | One catalog product by product id | read |
| `business_update_profile` | Update your business profile (description, email, websites; the name cannot be changed) | confirmed |
| `business_list_quick_replies` | List quick replies | read |
| `business_save_quick_reply` | Create or update a quick reply | write |
| `business_delete_quick_reply` | Delete a quick reply | confirmed |
| `business_list_labels` | List chat labels | read |
| `business_save_label` | Create or update a label | write |
| `business_delete_label` | Delete a label | confirmed |
| `business_assign_label` | Assign or unassign a label on a chat | write |

## Status

| Tool | Description | Class |
|---|---|---|
| `status_post_text` | Post a text status | confirmed |
| `status_post_media` | Post a media status with an optional caption | confirmed |

## Newsletter

| Tool | Description | Class |
|---|---|---|
| `newsletter_list` | List newsletters | read |
| `newsletter_get_info` | Info for one newsletter | read |
| `newsletter_subscribe` | Subscribe to a newsletter | write |
| `newsletter_unsubscribe` | Unsubscribe from a newsletter | write |

## Util

These tools need no session argument.

| Tool | Description | Class |
|---|---|---|
| `util_get_weather` | Weather for a location name or for latitude and longitude | read |
| `util_get_datetime` | Current date and time, optionally in an IANA timezone | read |
| `util_calculate` | Evaluate an arithmetic expression | read |

## Realtime behavior

Agents do not need to poll. The daemon pushes events over the WebSocket
surface (`/v1/ws`) the moment they happen. Each push is a JSON object with
`type: "event"`; the event itself sits in `data`, and `data.kind` names it:
`message_new` for incoming messages, with other kinds covering receipts for
delivery and read state, and `pairing_success` when a pairing attempt links
a session (exactly once per link; plain reconnects do not emit it). The design target
is under 1 second from arrival to push on a local network. That figure is a
target, not a measured guarantee.

For agent runtimes without a persistent socket, `message_wait_new` is the
standby pattern: one call blocks until the next new message arrives or the
timeout expires, then the agent can summarize and ask the user what to do.
It never replies on its own.

## Security model

- Tokens: only a hash of each bearer token is stored; the raw token is
  shown once at creation. Authentication is header-only, through the
  `Authorization: Bearer <token>` header; tokens are never accepted in
  URLs or request bodies.
- Network: the daemon binds to loopback (`127.0.0.1`) by default.
  `GET /v1/health` is unauthenticated. `GET /docs` and
  `GET /v1/openapi.json` are public only from loopback peers; from
  non-loopback peers they require authentication like every other route.
- Files: the data directory is mode 0700 and the databases in it are
  mode 0600, so session credentials and messages are readable only by
  the owner.
- Audit log: retention is capped at the newest 10000 rows per session;
  older rows are pruned.
- MCP: the daemon caps the number of concurrent MCP sessions and
  refuses new MCP sessions once the cap is reached.

## Honest limits in 0.6.1

- The live adapter wires most operations in 0.6.1. Five operations are
  not available on the live path and return a clear upstream error
  instead: forwarding a message, downloading media, listing quick
  replies, and posting a text or media status. Business profile updates
  are partial: the profile name cannot be changed. Every other tool
  listed here works against a paired live session.
- Calls are NOT AVAILABLE: the upstream voice call feature is not enabled
  (it is a non-default upstream feature), so no call tools exist.
- Business orders are NOT AVAILABLE: upstream does not provide them.
- Status viewers are NOT AVAILABLE: upstream does not provide them.
