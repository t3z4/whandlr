# Changelog

## Unreleased

+ remove a group from the group list after the account leaves it, without deleting its stored message history
+ stop listing a group after a group info fetch when the account is not a participant
+ record member groups addressed by LID by matching participants on their phone number form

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
