# Changelog

## Unreleased

+ fix a same-id retry still misattributing its target when a distinct edit wrote the literal row, a merge inferred the literal body, a recorded key is zero, a recorded distinct id equals the new target, or a media edit wrote the target's payload: the literal match now requires the row's writer to be a same-id write or unknown, excludes merge-inferred winners, and tells a recorded key of 0 apart from an unknown key with the keyed flag; a recorded distinct edit id survives normalization against a new target; the bypass requires the retry to carry the target's payload when it was written with the body; and a pending mark transfers across a merge only to a twin holding the same kind and media
+ fix a same-id retry still misattributing its target when the delivery key is zero, a fallback write stores its own address as a distinct writer, or a same-id edit at the same key wrote a different body to the target: a plain row no longer matches as a replay at any key, the fallback records no distinct writer for an edit id naming its own address or target, and the bypass requires the target to still hold the retry's body and media before collecting its announcement
+ fix a same-id edit retry collecting another row's announcement when a distinct edit or a later edit wrote that row through the same address, a plain row suppressing a first edit through its alias, and a captionless media edit stealing the caption writer's address: the retry now requires the target to record the delivery's own address, body key, and absent edit id before bypassing literal recovery, a plain row no longer matches as a replay, a captionless media edit preserves the caption's provenance, the delivery-only normalization runs before the literal check so a retry passed as its own id recovers the literal row, and the store probes for the new provenance columns at open
+ fix a same-id edit retry recovering the wrong row, missing its row, or staying silent when a merge raised the watermark, its address became an alias, or a merged survivor still owed its announcement: the literal match now compares the body's own key instead of the watermark, each row records the address of the delivery that last wrote its body so a retry through an alias collects only the announcement its own delivery earned, a retry whose literal row still holds the delivery is recognised before the stale guard can refuse it, and a stale retry whose body matches a pending survivor recovers that survivor instead of staying silent
+ fix a same-id edit retry recovering another row's pending content when its address later became an alias for that row: the recovery now checks the literal row the retry addresses first, and only when that row still holds the retry's body and key, so the retry publishes the literal row instead of the row the address now resolves to, and when the literal row already published the retry recovers nothing instead of clearing the other row's mark
+ fix a message wait taking the store lock for chats that cannot match through a pairing: two different non-linked-id chats now compare false without locking, so a wait examining a non-matching event never blocks on the store connection while a merge holds it
+ fix a linked id filtered message wait discarding an event whose chat exactly matches its filter: the waiter now judges both chats under one store view, so a pairing learned between two separate reads cannot split the match, and an exact match holds without consulting the pairing map at all
+ fix a linked id filtered message wait timing out after the pairing was learned: the waiter now compares canonical chat identities on each arrival, so a wait on the linked id matches an event published under the phone number chat, including a wait that started before the pairing was learned
+ fix a merge losing a pending edit announcement when both copies carry a confirmed edit to the same body: the pending mark now moves onto the surviving phone number row before the duplicate lid row is deleted, so an exact retry of the lid edit recovers the survivor instead of staying silent, while two clear copies stay clear
+ fix a recovered edit after a thread merge publishing under the old chat: the published event now names the canonical thread the row lives in, the same thread the acknowledgement uses, so a subscriber waiting on that thread matches the event instead of the update staying invisible until the history is reloaded
+ fix an exact edit retry staying silent when its address later became an alias for another row: the recovery now recognises the retry through the edit id's own alias, which names the literal row the delivery addresses, and recovers that row instead of the row the address now resolves to, while a redelivery whose alias names a different row than its address stays silent
+ fix a duplicate edit recovery publishing another row's pending content when the edit alias names a different row than the delivery targets: the recovery is granted only when the alias evidence identifies the same row, so the mismatched redelivery stays a silent duplicate
+ fix a published chained edit republishing on every redelivery: the edit snapshot now carries its canonical row id, resolved inside the apply transaction, and the actor acknowledges exactly that row, so the mark clears after the first publish and a further redelivery stays silent, while an ordinary message acknowledgement still names its own row
+ fix an edit redelivery staying silent when the edited row still owed its announcement: a merge-marked survivor now publishes on the edit redelivery, and a delivery-route edit marks its row until the actor publishes it, so an interruption between the store commit and the hub send surfaces the edit on redelivery instead of leaving subscribers on the pre-edit content; the mark clears after a successful publish, so a further redelivery stays silent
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
