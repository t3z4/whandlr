# Changelog

## Unreleased

+ add daemon driven pairing: an admin token can start a pairing attempt over REST by phone number (returns the 8 digit pairing code) or by QR (returns the QR payload), with status and long poll wait routes; attempts expire after 120 seconds, a new attempt replaces the previous code, and starts are rate limited per session
+ change `whandlr session add` to drive the daemon pairing endpoints when the daemon is running, keeping the in-process wizard when it is stopped
+ fix missing message and chat lookups reporting SESSION_NOT_FOUND: they now return MESSAGE_NOT_FOUND and CHAT_NOT_FOUND, so a bad message or chat id is no longer indistinguishable from a bad session id
+ fix MCP state toggles reporting true for both directions: chat_archive, chat_pin, chat_mute, chat_lock, message_pin, message_star, and business_assign_label now report the state that was actually applied
+ fix doctor warning about a top-level session.db that the current layout never creates; only the per-session databases are checked

## 0.5.0

+ add multi-session daemon with one actor per WhatsApp session
+ add REST API for sessions, chats, messages, unread, search, and sending
+ add WebSocket event stream with per-session sequence numbers for ordering and gap detection (live only, no replay)
+ add MCP server with a tool catalog that grows to 86 tools by the end of this release (35 read, 29 write, 22 confirmed)
+ add human confirmation, allowlist, rate limits, idempotent sends, and an audit log for agent writes
+ add four agent Skills: check inbox, draft reply, daily summary, search messages
+ add WhatsApp Business companion reads: profile, catalog, and labels, plus quick reply save and delete
+ add util tools: weather, datetime, and calculator on MCP, REST, and CLI
+ add message_wait_new for realtime standby without polling
+ expand the MCP tool set and the REST API: contacts, chat actions, groups, presence, business writes, newsletters
+ rename MCP tools to names without the whandlr_ prefix
+ sensitivity levels L0 to L4 with interactive CLI pairing wizard
