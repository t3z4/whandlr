# Auth model

This document describes how whandlr decides who may do what, as
implemented in the current code. It covers the caller classes, the
sensitivity levels, the trusted owner principal bound at pairing
time, and the audit log. It only describes behavior that exists;
planned work is marked as planned and is not part of the model yet.

## Caller classes

Every daemon call carries one of three caller classes:

| Caller | How it is obtained | Reach |
|---|---|---|
| `Local` | In-process only: the CLI running against its own data dir. It is never issued over the network. | All sessions, plus local-only operations |
| `Admin` | A bearer token whose stored caller is `admin` | All sessions, plus admin-only routes |
| `Session(id)` | A bearer token bound to one session id | Only its own session; other sessions answer as if they did not exist |

Tokens are stored only as SHA-256 hashes. The raw value is shown
once at creation.

## Sensitivity levels

Actions are classified L0 to L4:

- L0: reads.
- L1: light writes (reactions, pins, archive, typing, and similar).
- L2: sends and other confirmed writes.
- L3: session sensitive actions (pairing, session create, start,
  connect).
- L4: destructive actions (session logout and remove, chat delete
  and clear, message revoke, group leave and participant removal,
  and `owner_change`, the trusted owner change described below).

Write gates combine the caller class, the per-session
`writes_enabled` switch, the session allowlist of recipient chats,
per-session rate limits, and, for confirmed and destructive
actions, a confirmation: the local interactive step (`Local`
callers only), a double elicitation on MCP, or a typed exact value
on REST that must equal the target identifier. The legacy value
`true` never satisfies an L4 confirmation.

## The trusted owner principal

Pairing proves that this daemon controls a WhatsApp account. It
also binds a trusted owner principal to the session:

- When pairing completes, the daemon records `owner_jid` in the
  session metadata. The default owner is the paired account itself,
  stored in phone number (PN) form, with the account LID recorded
  alongside it in the `lid_pn_map` table and in the `owner_lid`
  metadata key.
- The binding is first-bind-wins. Reconnects and re-pairing never
  move an already bound owner on their own. A session paired before
  owner binding existed is bound from its stored account JID the
  next time the daemon starts or the session reconnects, unless that
  stored JID is LID-only with no phone number mapping; then it stays
  unbound until the human binds an owner with `session owner-set`, a
  later daemon start resolves that LID to a phone number, or a
  reconnect or link binds the live session account.
- The recorded LID follows the bound owner: when a bind whose PN
  equals the bound `owner_jid` presents a LID, `owner_lid` is set
  to the presented LID, filling a missing one or replacing a stale
  one, because the bind path is driven by the paired account
  itself, so the presented LID is the owner's current one. A bind
  from any other PN never touches `owner_lid`. LIDs derived from
  history instead of a live bind are adopted only when the recorded
  mapping is unambiguous (exactly one LID for the number): the
  daemon start backfill only fills a missing `owner_lid` and never
  overwrites one, and an owner change adopts no LID when several
  are recorded, so a retired LID can never come back as the
  owner's current one.
- Only a genuine LID is ever recorded as `owner_lid`. A value of
  any other JID kind presented in the LID slot (for example a
  phone number JID or a group JID) is ignored by the store and
  never persisted, neither as `owner_lid` nor in `lid_pn_map`,
  and owner matching accepts the LID form only when both the
  recorded value and the candidate are genuine LIDs, so a wrong
  kind value left in `owner_lid` by an older build can never
  match as owner.
- Binding and changing the owner write the owner number, the
  owner LID, and the LID/PN pairing in a single store
  transaction, so an interrupted write cannot leave a new owner
  number recorded next to a previous owner's LID.
- The pairing wizard states the trusted owner at its save step,
  before the operator types `yes`. In that statement, only the
  in-process wizard (daemon stopped) shows the full number. The
  statement from the wizard running through REST (daemon running)
  shows only the masked form. When the bound owner cannot be read
  back, the statement says so instead of naming an owner.
- Session views never disclose the bound owner in full on a token
  surface. Serialized session views (REST session responses and
  session health, and the MCP `session_list`, `session_get_status`,
  and `session_get_health` results) carry it as `owner_jid` masked
  the same way audit targets are masked, so a session scoped token
  holder cannot read the owner number in full, in particular after
  an owner change moved it to a different number than the paired
  account. `whandlr session owner <name>` follows the same rule
  while the daemon is running, because it reads through REST. Only
  with the daemon stopped does that command read the store directly,
  as a genuinely local view, and show the full owner number to the
  operator; even then its `--json` form masks `owner_lid`.
- The configured owner from `WHANDLR_OWNER_JID` still exists as a
  reporting surface on the identity endpoints. It is separate from
  the bound principal: the bound principal is recorded by pairing
  itself, not typed into the environment, and the identity surface
  keeps reporting the configured value exactly as before.

### Changing the trusted owner

A different trusted number (for example a second phone the owner
wants to treat as trusted) can only be set locally:

- The daemon gate accepts an owner change only from a `Local`
  caller, and only with an L4 confirmation. Token callers (admin
  and session) are refused, and the refusal is audited.
- `whandlr session owner-set <name> <number>` is the local path. It
  runs in an interactive terminal with the daemon stopped, shows
  the new number, and requires typing the number back exactly
  before it calls the daemon gate as `Local`. The target session
  is confirmed under the daemon lock before the audit key is
  created, so a mistyped name fails without creating one.
- An owner change replaces the recorded LID with the new owner's
  known LID, or clears it when none is known, so a previous owner's
  LID is never mistaken for the new owner's.

## Audit log

The audit log records successful writes and every denial, on every
surface. It also records, with the caller principal, the target,
and the result:

- `owner_bind`: a session's trusted owner was bound at pairing
  completion (target is the masked owner number, result `bound`).
  The bind and its audit row commit in one transaction, so a
  failed audit write leaves the owner unbound and the next link
  retries the bind instead of leaving a bound owner with no row.
- `owner_change`: a local owner change succeeded (result `done`;
  the success row records the old and the new owner, each masked,
  in `old -> new` form, so the masked transition is recorded in
  the log, though the owners cannot be identified from the log
  alone, or just the new owner masked when there was no bound
  owner or the new owner equals the bound owner), every
  refused non-local attempt (a denial row), and a local attempt
  cancelled at the typed confirmation prompt (a denial row in the
  same form as the success row: the bound owner and the attempted
  owner, each masked, in `old -> new` form, or just the attempted
  owner masked when no owner was bound, the attempted owner
  equals the bound owner, or the bound owner could not be read).
  A successful change and its audit row commit in one
  transaction, on both the daemon gate and the offline
  `session owner-set` path, so a failed audit write leaves the
  previous owner bound, reports an error, and a retry can still
  record the transition instead of leaving a changed owner with
  no row.
- `token_create`: a token mint succeeded on the daemon path or from
  the local CLI (`whandlr token create`). On both paths the token
  and its audit row commit in one transaction, so a failed audit
  write rolls the mint back, reports an error, and returns no raw
  token instead of leaving a usable credential with no row. The raw
  token and its hash never enter the log.
- `session_remove_retained_dir`: an explicit deletion of a
  retained session directory, left behind by a removal that kept
  the directory, was authorized (result `retained_dir_delete`).
  The row records the authorized attempt, not a completed
  deletion: it is written before the recursive removal, so a
  failed audit write leaves the directory in place instead of
  deleting retained credentials with no record, and a removal
  that then fails can leave the row behind while the directory
  still holds credentials. The row is keyed to a
  `retained-dir:<id>` pseudo session, with the removed id as its
  target, so a successor session reusing the id cannot purge
  the record when it is removed, scoped audit listings show it
  only to that id, and an older daemon rolled back onto the
  data directory does not disclose it to unrelated session
  tokens.
- `set_allowlist` and `set_writes_enabled`: a successful change to
  either policy switch (result `done`). The change and its audit
  row commit in one transaction, so a failed audit write rolls
  the change back and reports an error instead of leaving a
  policy switch changed with no row.

Successful reads are not recorded. Pairing payloads and phone
numbers used for code pairing are never written to the log.

## What is not implemented yet

Planned, and not part of the current model:

- An owner approval channel for dangerous operations by non-local
  callers. The design calls for a daemon-issued one-time challenge
  that the owner confirms from the owner number itself, by sending
  a WhatsApp message containing the challenge code to the paired
  account, watched for by the daemon, as a new confirmation source
  in the existing confirmation machinery. Until that lands, L3 and
  L4 actions and policy changes by token callers keep using the
  caller classes and confirmations described above, and owner
  changes stay local-only as described in this document.
- Token expiry, labels, and a token list. Tokens still live until
  they are revoked by presenting the raw value.
