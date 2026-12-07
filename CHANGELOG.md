# Changelog

## Unreleased

+ fix a stale ack clearing a fresh mark when a persist-only repair reused the sequence the ack already carried: the persist-only invalidation now keeps the sequence as a high-water mark instead of resetting it to 0, and the confirmed-edit, matching-caption, and divergent-copy steps all mark an unmarked row that carries the repair flag, so a merge re-marks the repaired content past every issued sequence and a stale ack for the old one cannot clear it
+ fix a stale ack clearing a merge's fresh mark when the pairing was learned after a plain delivery's persist: the publisher now clears against the chat the persist call itself resolved in its own transaction instead of looking the canonical chat up again afterwards, so a pairing learned in between cannot redirect the ack onto a row the persist never saw; edit deliveries still resolve the chat after their persist returns
+ fix a stale ack from a copy whose pairing was learned late clearing an earlier merge's fresh mark: the confirmed-edit, matching-caption, and divergent-copy steps now advance the mark sequence past every copy's sequence for the id, not only the winner's and the merging copy's, so an ack bound to a late-paired copy's mark cannot clear the merge's mark even when the content is byte-identical
+ fix a stale ack for the merging copy's mark clearing a divergent merge's fresh mark when another copy wins: the divergent-copy step now advances the mark sequence past the merging copy's sequence as well as the winning copy's, so an ack bound to the copy being merged cannot clear the merge's mark even when the content is byte-identical
+ fix a stale ack for an adopted copy's mark clearing a fresh repair mark a thread merge sets: the confirmed-edit, matching-caption, and divergent-copy steps now advance the mark sequence past the adopted copy's sequence, so an ack bound to the copy's mark cannot clear the merge's mark even when the content is byte-identical, while a merge that changes only provenance still leaves an in-flight ack valid
+ fix a persist-only media repair staying unpublished when a later provenance-only merge adopts an identical-media copy: the repair now sets a flag the sequence alone cannot carry, the merge steps mark an unmarked row that carries it, and the ack clears the flag with the mark, while an acknowledged legacy winner without the flag stays unmarked
+ fix clearing a published edit's publication mark failing when the edit edited another edit: the clear now resolves the previous edit's id to the stored message, so a redelivery does not republish the edit
+ fix a thread merge's fresh publication mark being erased by a chained edit's ack when the merge commits between the edit's snapshot and the ack: the clear is now bound to the mark instance the snapshot observed, so a stale ack leaves the merge's mark and a later redelivery still surfaces the merged state
+ fix a stale ack for a phone number row a thread merge deletes clearing the replacement LID row's fresh publication mark: the merge now advances the replacement row's mark sequence past the deleted row's before the delete, and a pending mark created before the upgrade migrates to sequence 1 instead of 0, so a sequence-0 ack bound to a fresh snapshot cannot erase it through an alias collision
+ fix a provenance-only thread merge invalidating the ack for an already-published mark: the matching-caption step now advances the mark sequence only when it changes the published kind or media, and sets a fresh mark on an unmarked row only when the row carries a repair, so an in-flight ack for the already-published content still clears the mark instead of republishing it on the next redelivery
+ fix a content-neutral edit adoption and a divergent merge that replaces nothing invalidating the ack for an already-published mark: the confirmed-edit and divergent-copy steps now set or advance the mark only when the adopted or winning content differs from the row's, when the row carries sequence 0 whether marked or not, or when the row carries an unmarked repair, and a zero-sequence pending mark is reconciled to sequence 1 on every open, so a rollback to a build without the sequence cannot leave a mark a fresh snapshot's ack can erase through an alias collision
+ fix a content-neutral merge creating a publication mark at sequence 0 that a reopen then rewrites: the confirmed-edit and divergent-copy steps now create a mark when they change published content, when the row carries an unmarked repair, or when the row carries sequence 0 even unmarked and unchanged, including an acknowledged legacy winner, and reconcile a zero-sequence mark to a nonzero sequence instead of leaving it at 0, so a pending mark never carries sequence 0 and an acknowledgement naming the mark's sequence stays valid across a reopen
+ fix an unpublished message the overflow fallback only persisted being lost when a thread merge adopts identical content: issuing a snapshot now marks the row for the ack that follows the send, so the mark tells a published row apart from one that was only persisted and the repair flag tells a repaired row apart from an acknowledged legacy winner that also carries sequence 0, and a merge adoption that changes no content still marks a row that never carried an announcement obligation, while an already-published row keeps its ack valid
+ fix a provenance-only merge re-marking an acknowledged legacy winner and a divergent merge missing a metadata update an overflow delivery made: the matching-caption step no longer marks on sequence 0 alone, since a sequence of 0 there means a published and acked winner the migration left unbackfilled, and a persist-only write that changes body, kind, or media now keeps the sequence as a high-water mark and sets the repair flag, so a later merge marks the changed content past the kept sequence, while an unchanged write preserves the sequence and leaves the flag alone
+ fix local-only commands failing before prompting when the API URL is HTTPS and no daemon certificate exists: the REST client is now built lazily on first use
+ fix the menu exiting 0 after a refused daemon stop: choosing not to leave the daemon running now reports the refusal with its retry guidance, and the menu exits with the stop error's code instead of presenting the stop as clean
+ fix a bound owner losing its audit row when the audit write failed: the bind and its owner_bind row now commit in one transaction, so a failed audit write leaves the owner unbound and the next link retries the bind
+ fix a message that a pre-upgrade thread merge left with the original body and a carried-over edit alias being treated as edited after the upgrade, which blocked a later delivery of the edited body: such a row's edit state is now unknown instead of edited, the carried alias no longer blocks a delivery of the edited body by itself (the ordering and replay checks still apply: an edit whose ordering key is below the stored watermark is still refused, and a redelivery whose body a merge recorded as discarded is still refused at the stored key: an id-less redelivery is checked against every discard record, while a redelivery through the carried alias is checked only against records backed by the discarded body's own key), while a message whose edit alias was recorded directly in a chat with no recorded pairing stays protected
+ fix a stale redelivery of an edited message replacing its kind, media, sender, direction and quoted target while its body was refused: a marked row now keeps all of those, and a redelivery can still correct its timestamp and fill a quoted target that was never stored
+ fix an edited media message keeping its pre-edit media in the store while the event published for the edit announced the edited media: an applied edit that describes media now stores the delivery's kind and media alongside the caption (a caption only edit keeps the stored media), and a later replay at the same ordering key keeps that kind and media with the edited caption; a thread merge keeps them too when the edited copy is the copy that stands, so the published event and the stored message agree; a pre-upgrade row whose media provenance is unknown is the exception in a merge: the merge keeps the phone number copy's media when it has any and otherwise fills the gap from the winning copy, a matching plain delivery can repair that media afterwards, and an accepted media edit establishes the provenance
+ fix thread merges discarding an edit when the same message existed in both the lid and phone number threads: an edit applied under the lid before the pairing was learned now survives the merge instead of the unedited phone number copy, a redelivery that changes a stored body counts as an edit for the merge, a stale redelivery no longer reverts a message already marked edited, an edit whose timestamp shows it was made earlier no longer overwrites a later edit when the two persist out of order, and an incoming edit carrying the protocol edit signal now lands on a message already marked edited instead of being dropped as a stale redelivery, except that a pre-upgrade phone number copy whose edit state is unknown keeps its body even when the lid copy was edited after the upgrade
+ fix the owner-set cancellation audit row being lost when the current owner could not be read
+ fix session owner-set starting the daemon before checking the session exists, which bound owners for other sessions and connected them when the session id was mistyped
+ fix `session owner-set` binding the digits of a LID or other JID as a phone number: an argument that is not a phone number is now refused before the confirmation prompt, and the refused attempt is audited as a denial when it names a number
+ fix offline `session owner` reporting an unregistered session as not bound yet: it now errors not-found instead
+ fix a contact's lid and phone number threads staying split forever when the pairing was first recorded by an owner bind or an owner change instead of by a message: the bind and the change now merge the lid thread into the phone number thread in the same transaction as the pairing insert
+ fix a cancelled `session owner-set` audit row recording only the proposed owner: it now records the bound owner and the proposed owner, each masked, in the same form as a successful owner change
+ fix the pairing wizard naming the newly paired account as the trusted owner when the session already had a different owner bound
+ fix a retired owner LID coming back after a restart: historical LID mappings no longer override the current owner LID
+ fix re-confirming the current owner clearing its stored LID when its history holds more than one LID: the stored LID is kept instead
+ fix owner changes applying partially if the process stopped mid-write: the owner number and its LID now change in one transaction
+ add trusted owner principal: pairing now binds the paired account itself as the session owner (phone number form, LID recorded alongside), the wizard states the trusted owner before the typed yes, and session status reports it as a masked owner_jid on REST and MCP (the full number is only shown by the local owner view with the daemon stopped)
+ add `whandlr session owner` to show the bound owner and `whandlr session owner-set` to change it: an L4, local-only change that token callers cannot make, with the change and every refusal audited
+ audit successful token mints, allowlist changes, and writes_enabled changes with the caller principal, target, and result (denials were already audited)
+ fix a non LID value presented as the owner LID being persisted and matching as owner: the store now records only a genuine LID as owner_lid, owner matching requires both sides of the LID form to be genuine LIDs, and the pairing wizard and identity fallbacks present only a phone number JID as the trusted owner number
+ fix session connect and the menu session list presenting a non phone number identity's digits as the session number: only a phone number JID yields a number there, other identities show as unknown

## 0.6.1

+ run CI workflows automatically on pushes and pull requests
+ fix session logout accepting a session-scoped token for its own session: logout now requires an admin or local caller, like session remove
+ require confirmation for group writes that change membership
+ mint a session-scoped MCP token in agentic setup, and record a visible audit row when an admin token is used over MCP
+ fix Cargo.lock so builds with --locked pass again
+ make check-deps.sh executable
+ emit a pairing_success websocket event exactly once when a pairing attempt links a session; plain reconnects of an already linked session do not emit it
+ add `whandlr update`: checks the latest GitHub release, downloads the Linux build for the current platform (x86_64 or aarch64), verifies it against the release SHA256SUMS, and replaces the running binary in place; already latest is a no-op, and any checksum mismatch, missing asset, or network error leaves the current binary untouched

## 0.6.0

+ add daemon driven pairing: an admin token can start a pairing attempt over REST by phone number (returns the 8 digit pairing code) or by QR (returns the QR payload), with status and long poll wait routes; attempts expire after 120 seconds, a new attempt replaces the previous code, and starts are rate limited per session
+ change `whandlr session add` to drive the daemon pairing endpoints when the daemon is running, keeping the in-process wizard when it is stopped
+ remove a group from the group list after the account leaves it, without deleting its stored message history
+ stop listing a group after a group info fetch when the account is not a participant
+ record member groups addressed by LID by matching participants on their phone number form
+ merge a contact's lid and phone number threads into the phone number thread once the pairing is learned: read state survives the merge, edit ids keep resolving, search by either sender form finds the messages, and removing a session forgets the pairing
+ fix the pairing wizard discarding a linked session when the save confirmation read a stray empty line or the input ended: it asks again for an exact `yes` (up to three answers), re-checks the session is online before saving, and its errors name what was read or last seen instead of a bare "session not confirmed"
+ fix missing message and chat lookups reporting SESSION_NOT_FOUND: they now return MESSAGE_NOT_FOUND and CHAT_NOT_FOUND, so a bad message or chat id is no longer indistinguishable from a bad session id
+ fix MCP state toggles reporting true for both directions: chat_archive, chat_pin, chat_mute, chat_lock, message_pin, message_star, and business_assign_label now report the state that was actually applied
+ fix doctor warning about a top-level session.db that the current layout never creates; only the per-session databases are checked
+ fix message edits not reaching the local store: an edited message now shows its edited body in history and search, and the edit id resolves to the message
+ fix websocket subscribers missing most event kinds: receipts, presence, and security events and the session's own text sends now reach subscribers
+ add configured owner on the identity surface: set WHANDLR_OWNER_JID before starting the daemon and identity_get_own_info, the REST identity route, and whandlr session identity report it as configured, not_configured, or invalid
+ add admins_only filter to group participants on REST, MCP, and a new whandlr groups participants CLI command
+ add load-context agent Skill: load own identity and configured owner, group participants and admins, and recent history before replying
+ add screenshots of the terminal interface to the README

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
