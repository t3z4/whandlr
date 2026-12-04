# Pagination

The paginated list surfaces in whandlr follow one pagination standard.
Where a surface is paginated, the standard is the same on REST, MCP, and
the CLI, so a client written against one surface pages the same way on
the others. Not every list surface is paginated: the exceptions are
named under Exceptions below. This pattern is the foundation for
composing larger workflows over the API: a caller can walk a complete,
stable listing with a small loop and build anything bigger on top of
it, without the daemon offering any composite shortcut.

## The standard

- Every paginated list surface takes a `limit` and a `cursor`.
- Every paginated response returns the page items plus `next_cursor`.
  `next_cursor` is null when there are no more pages.
- To get the next page, pass the previous page `next_cursor` back as
  `cursor`, unchanged. Cursors are opaque; do not build or parse them.
- Paging is cursor based only. There is no offset parameter anywhere.

On REST, paginated routes take `limit` and `cursor` as query parameters
and the page envelope sits inside the usual `data` field:

```json
{ "ok": true, "data": { "items": [ ], "next_cursor": "1700000000:62812...@s.whatsapp.net" } }
```

On MCP, paginated list tools take `limit` and `cursor` arguments and
return the items under their usual key (`chats`, `messages`, `groups`,
`contacts`, `sessions`) plus `next_cursor`. On the CLI, paginated list
commands take `--limit` and `--cursor` flags and print a
`next cursor: ...` line when another page exists.

## Exceptions

These list surfaces do not follow the standard above:

- Unread grouping (`message_list_unread`) is a grouped summary, not a
  paginated surface. It takes `limit` and `per_chat_limit` and returns
  no cursor. On the CLI, `messages unread` is limit only as well.
- Labels (`business_list_labels`), quick replies
  (`business_list_quick_replies`), and newsletters (`newsletter_list`)
  return their full lists without cursor pagination.
- Contact devices (`contact_list_devices`) returns the full devices
  array, and group participants (`group_get_participants`) returns the
  full participants list, both without cursor pagination.
- The audit list is limit only on REST and on the CLI: it takes a
  `limit` with no cursor, and on REST it returns a plain array.
- The business catalog differs per surface: it is paginated on MCP
  (`business_list_catalog`, default 50, maximum 500), returns the whole
  list on REST with no page query, and has no CLI command.

## Limits

One rule applies to every paginated surface, enforced once in
`whandlr-core` (`effective_limit`):

- A missing limit, a limit of 0, or a negative limit falls back to the
  surface default.
- A limit above the maximum is clamped to the maximum. It is never an
  error.
- The maximum is 500 for every paginated surface.

| Surface | Default limit | Maximum |
|---|---|---|
| Chats (`chat_list`, `GET /v1/sessions/{id}/chats`, `whandlr chats list`) | 50 | 500 |
| Messages in a chat (`message_list_in_chat`, `GET /v1/sessions/{id}/messages`, `whandlr messages list`) | 50 | 500 |
| Message search (`message_search`, `GET /v1/sessions/{id}/messages/search`, `whandlr messages search`) | 50 | 500 |
| Contacts (`contact_search`, `GET /v1/sessions/{id}/contacts`, `whandlr contacts list`) | 100 | 500 |
| Groups (`group_list`, `GET /v1/sessions/{id}/groups`, `whandlr groups list`) | 50 | 500 |
| Sessions (`session_list`, `GET /v1/sessions`, `whandlr session list`) | 100 | 500 |
| Catalog (`business_list_catalog`, MCP only) | 50 | 500 |
| Unread grouping (`message_list_unread`, `GET /v1/sessions/{id}/messages/unread`) | 50 (`limit`), 20 (`per_chat_limit`) | 500 |

The catalog row is MCP only: on REST the catalog returns the whole list
with no page query, and there is no CLI catalog command. The audit list
is not in this table because it is limit only on REST and on the CLI
(default 50, no cursor, plain array on REST).

## Ordering

Ordering is stable, so walking every page returns each item exactly
once, in this order:

| Surface | Order |
|---|---|
| Chats | Last activity descending, tie-break chat JID ascending. Chats with no activity sort last. |
| Messages in a chat | Timestamp descending, tie-break message id ascending. |
| Message search | Timestamp descending, tie-break chat JID ascending, then message id ascending. |
| Contacts | JID ascending. |
| Groups | JID ascending. |
| Sessions | Session id ascending. |

Contacts are the direct (non-group) chats a session knows, optionally
filtered by the search query. Groups are the group chats a session takes
part in.

Chat traversal is snapshot based. A chat's sort key (last activity)
changes whenever a new message arrives, so a plain keyset cursor could
skip a chat forever when activity lands between pages. The first page
of a chat listing therefore freezes the ordered list of matching chats,
and the cursor walks that frozen list: membership and order stay fixed
for the whole traversal, while the chat fields on each page are read
fresh. Chats created after the first page are not part of the
traversal, and a chat deleted mid traversal drops out of its page.
Snapshots expire after five minutes; an expired or unknown cursor
returns an empty page instead of restarting the listing. A page can
also be empty in the middle of a traversal, when every chat on it was
deleted after the snapshot was taken: an empty page is not the end of
the traversal. Keep following `next_cursor` until it comes back null.
The other
surfaces sort by immutable keys (message timestamps and ids, JIDs,
session ids), so their keyset cursors cannot skip or repeat items.

Message search is work-bounded: it examines at most 100,000
candidate matches per query, and at most 10,000 of them may pass the
query's filters. A query that exceeds either bound is refused with a
validation error instead of returning a partial answer; narrow it
with a chat, sender, or date range filter.

## Notes

- The message list cursor is the last message id of the previous page.
  The older `before` query parameter (REST) and `before_message_id`
  argument (MCP) remain as aliases for `cursor`.
- A cursor that matches nothing returns an empty page with a null
  `next_cursor`. A stale cursor never restarts a listing.
- Unread grouping (`message_list_unread`, `GET .../messages/unread`) is a
  grouped summary, not a paginated surface; it keeps its `limit` and
  `per_chat_limit` parameters and has no cursor. Its `limit` defaults to
  50 like the other surfaces, while `per_chat_limit` defaults to 20
  (`DEFAULT_PER_CHAT_LIMIT` in `whandlr-core`) on every surface.
