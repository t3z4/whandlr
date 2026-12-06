//! SQLite persistence for whandlr: sessions, chats, messages with FTS5
//! search, bearer token hashes, idempotent operations, and the audit log.

#![cfg_attr(
    test,
    allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)
)]

use rusqlite::{params, Connection, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use whandlr_core::{
    now_unix, ChatKind, ChatSummary, Jid, JidKind, MediaMeta, MessageId, MessageKind,
    NormalizedMessage, OperationId, Page, SessionId,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub id: SessionId,
    pub own_jid: Option<Jid>,
    pub state: String,
    pub autostart: bool,
    pub writes_enabled: bool,
    pub created_unix: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UnreadGroup {
    pub chat: ChatSummary,
    pub messages: Vec<NormalizedMessage>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: i64,
    pub ts_unix: i64,
    pub caller: String,
    pub session: String,
    pub action: String,
    pub target: String,
    pub content_hash: String,
    pub decision: String,
    pub result: String,
    pub operation_id: Option<String>,
}

/// Outcome of `Store::bind_owner`: whether this call performed the
/// first bind or found an owner already bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerBindOutcome {
    NewlyBound,
    AlreadyBound,
}

/// Whether `Store::append_audit_with_previous_owner` could read
/// the previously bound owner inside its transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviousOwnerRead {
    /// The previous owner was read (or there was none); the row
    /// target follows the usual old -> new form.
    Read,
    /// The previous owner read failed; the row was still written
    /// with the proposed owner masked alone as its target.
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenRecord {
    pub caller: String,
    pub session: Option<SessionId>,
}

/// Outcome of an atomic operation claim. See `Store::claim_operation`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimOutcome {
    /// The caller won the claim; the operation is now recorded as
    /// in progress with the presented content hash bound to it.
    Claimed,
    /// The operation already completed; the payload is the stored
    /// result JSON (a serialized send receipt for send operations).
    AlreadySent(String),
    /// Another attempt with this operation id is currently in progress.
    InProgress,
    /// A previous attempt with this operation id failed cleanly, so a
    /// retry is safe. The row still holds the failed status; use
    /// `Store::reset_operation_in_progress` to retake it.
    Failed,
    /// A previous attempt ended with an uncertain result.
    Uncertain,
    /// The operation id was already used with a different payload:
    /// the stored content hash differs from the presented one.
    PayloadMismatch,
}

/// Outcome of a capped session registration. See
/// `Store::register_session_with_limit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegisterOutcome {
    /// A new session row was inserted by this call.
    Inserted,
    /// A session row with this id already existed; nothing was
    /// inserted, so the session cap does not apply.
    AlreadyExists,
    /// The id is new but the store already holds the maximum number
    /// of sessions; nothing was inserted.
    LimitReached,
}

/// The outcome of one edit application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditOutcome {
    /// The edit landed on the stored target (or is a redelivery
    /// of an edit that already landed).
    Applied,
    /// The target is stored but the edit is older than the last
    /// edit applied to it: nothing changed and the current body
    /// stands.
    Stale,
    /// The edit id is already recorded as an alias: this delivery
    /// is a redelivery of an edit that already landed, and
    /// nothing changed.
    Duplicate,
    /// The target is not stored.
    Missing,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("too broad: {0}")]
    TooBroad(String),
    #[error("invalid store path: {0}")]
    InvalidPath(String),
}

pub fn hash_token(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

const MIGRATION: &str = "
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    own_jid TEXT,
    state TEXT NOT NULL DEFAULT 'created',
    autostart INTEGER NOT NULL DEFAULT 0,
    writes_enabled INTEGER NOT NULL DEFAULT 0,
    created_unix INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS chats (
    session TEXT NOT NULL,
    jid TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'dm',
    name TEXT,
    last_ts INTEGER,
    last_preview TEXT,
    PRIMARY KEY (session, jid)
);
CREATE TABLE IF NOT EXISTS messages (
    session TEXT NOT NULL,
    chat_jid TEXT NOT NULL,
    id TEXT NOT NULL,
    sender_jid TEXT NOT NULL,
    ts INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'text',
    body TEXT,
    media_json TEXT,
    is_from_me INTEGER NOT NULL DEFAULT 0,
    quoted_id TEXT,
    read_flag INTEGER NOT NULL DEFAULT 0,
    edited INTEGER NOT NULL DEFAULT 0,
    edit_ts INTEGER NOT NULL DEFAULT 0,
    winner_rowid INTEGER NOT NULL DEFAULT 0,
    body_ts INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (session, chat_jid, id)
);
CREATE INDEX IF NOT EXISTS idx_messages_chat_ts
    ON messages (session, chat_jid, ts DESC);
CREATE INDEX IF NOT EXISTS idx_messages_unread
    ON messages (session, chat_jid, read_flag, is_from_me);
CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    session UNINDEXED,
    chat_jid UNINDEXED,
    msg_id UNINDEXED,
    body
);
CREATE TABLE IF NOT EXISTS message_aliases (
    session TEXT NOT NULL,
    chat_jid TEXT NOT NULL,
    alias_id TEXT NOT NULL,
    canonical_id TEXT NOT NULL,
    PRIMARY KEY (session, chat_jid, alias_id)
);
CREATE TABLE IF NOT EXISTS superseded_edits (
    session TEXT NOT NULL,
    chat_jid TEXT NOT NULL,
    msg_id TEXT NOT NULL,
    edit_ts INTEGER NOT NULL,
    body_hash TEXT NOT NULL,
    keyed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (session, chat_jid, msg_id, edit_ts, body_hash)
);
CREATE TABLE IF NOT EXISTS tokens (
    hash TEXT PRIMARY KEY,
    caller TEXT NOT NULL,
    session TEXT
);
CREATE TABLE IF NOT EXISTS operations (
    op_id TEXT NOT NULL,
    session TEXT NOT NULL,
    status TEXT NOT NULL,
    result_json TEXT NOT NULL,
    content_hash TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (op_id, session)
);
CREATE TABLE IF NOT EXISTS session_meta (
    session TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (session, key)
);
CREATE TABLE IF NOT EXISTS lid_pn_map (
    session TEXT NOT NULL,
    lid TEXT NOT NULL,
    pn TEXT NOT NULL,
    PRIMARY KEY (session, lid)
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_unix INTEGER NOT NULL,
    caller TEXT NOT NULL,
    session TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    decision TEXT NOT NULL,
    result TEXT NOT NULL,
    operation_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit (session, id DESC);
CREATE INDEX IF NOT EXISTS idx_operations_session ON operations (session);
";

/// Resolve a message id through the alias table (edit protocol ids
/// point at the canonical stored message). One hop is enough:
/// aliases are only ever recorded against canonical ids.
fn resolve_alias(
    conn: &Connection,
    session: &SessionId,
    chat: &Jid,
    id: &MessageId,
) -> Result<Option<MessageId>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT canonical_id FROM message_aliases \
         WHERE session = ?1 AND chat_jid = ?2 AND alias_id = ?3",
    )?;
    let mut rows = stmt.query_map(params![session.as_str(), chat.as_str(), id.0], |row| {
        row.get::<_, String>(0)
    })?;
    match rows.next() {
        Some(raw) => Ok(Some(MessageId(raw?))),
        None => Ok(None),
    }
}

fn kind_str(kind: MessageKind) -> &'static str {
    match kind {
        MessageKind::Text => "text",
        MessageKind::Image => "image",
        MessageKind::Video => "video",
        MessageKind::Audio => "audio",
        MessageKind::Document => "document",
        MessageKind::Sticker => "sticker",
        MessageKind::Reaction => "reaction",
        MessageKind::Other => "other",
    }
}

fn kind_parse(raw: &str) -> MessageKind {
    match raw {
        "image" => MessageKind::Image,
        "video" => MessageKind::Video,
        "audio" => MessageKind::Audio,
        "document" => MessageKind::Document,
        "sticker" => MessageKind::Sticker,
        "reaction" => MessageKind::Reaction,
        "other" => MessageKind::Other,
        _ => MessageKind::Text,
    }
}

fn chat_kind_str(kind: ChatKind) -> &'static str {
    match kind {
        ChatKind::Dm => "dm",
        ChatKind::Group => "group",
        ChatKind::Newsletter => "newsletter",
    }
}

fn chat_kind_parse(raw: &str, jid: &Jid) -> ChatKind {
    match raw {
        "group" => ChatKind::Group,
        "newsletter" => ChatKind::Newsletter,
        "dm" => ChatKind::Dm,
        _ => chat_kind_of(jid),
    }
}

fn chat_kind_of(jid: &Jid) -> ChatKind {
    match jid.kind() {
        JidKind::Group => ChatKind::Group,
        JidKind::Newsletter => ChatKind::Newsletter,
        _ => ChatKind::Dm,
    }
}

/// One (lid, pn) pair out of a JID and its alternate form, when one
/// side is a LID and the other is a phone number JID. Any other
/// combination teaches nothing.
fn lid_pn_pair(a: &Jid, b: &Jid) -> Option<(String, String)> {
    match (a.kind(), b.kind()) {
        (JidKind::Lid, JidKind::User) => Some((a.as_str().to_owned(), b.as_str().to_owned())),
        (JidKind::User, JidKind::Lid) => Some((b.as_str().to_owned(), a.as_str().to_owned())),
        _ => None,
    }
}

/// The LID and phone number pairings a message carries, as
/// (lid, pn) string pairs. A pairing may only join two forms of
/// the SAME party. The sender pair always qualifies. The chat
/// JID names the other party of a direct chat: paired with the
/// sender's alternate it describes the sender, but only on an
/// incoming message; paired with the recipient's alternate it
/// describes the recipient, but only on an outgoing one. Mixing
/// them (an outgoing message pairing the recipient's LID with
/// the account's own phone number, or an incoming one pairing
/// the sender's LID with it) would merge two different people's
/// threads, so each chat pairing is gated on the direction.
fn pairing_candidates(msg: &NormalizedMessage) -> Vec<(String, String)> {
    let mut candidates: Vec<(String, String)> = Vec::new();
    if let Some(alt) = &msg.sender_alt {
        if let Some(pair) = lid_pn_pair(&msg.sender_jid, alt) {
            candidates.push(pair);
        }
        if !msg.is_from_me {
            if let Some(pair) = lid_pn_pair(&msg.chat_jid, alt) {
                candidates.push(pair);
            }
        }
    }
    if let Some(alt) = &msg.recipient_alt {
        if msg.is_from_me {
            if let Some(pair) = lid_pn_pair(&msg.chat_jid, alt) {
                candidates.push(pair);
            }
        }
    }
    candidates
}

/// The canonical form of a direct chat JID given a connection: the
/// phone number form when this LID is a known alternate of one,
/// otherwise the JID unchanged.
fn canonical_chat_conn(conn: &Connection, session: &str, chat: &Jid) -> Jid {
    if chat.kind() != JidKind::Lid {
        return chat.clone();
    }
    let found: Option<String> = conn
        .query_row(
            "SELECT pn FROM lid_pn_map WHERE session = ?1 AND lid = ?2",
            params![session, chat.as_str()],
            |row| row.get(0),
        )
        .ok();
    match found.and_then(|raw| Jid::parse(&raw).ok()) {
        Some(pn) => pn,
        None => chat.clone(),
    }
}

/// Move every stored row of a LID thread into its phone number
/// thread: messages (rewriting the sender of direct messages the
/// contact sent under the LID), full text rows, edit id aliases,
/// and the chat row. Rows that already exist in the phone number
/// thread win, except the read state of a duplicated message id,
/// which is the union of both copies: a message read in either
/// thread must not come back as unread after the merge. A second
/// exception covers a duplicated id whose LID copy was edited
/// before the pairing was learned (its row carries the edited
/// marker, or an edit id alias points at it) while the phone
/// number copy was not: the edited LID body wins, because the
/// phone number copy is the pre-edit original and keeping it
/// would silently discard the edit. When both copies carry an
/// edit, the phone number copy wins as usual. When neither copy
/// carries an edit marker or an alias but the bodies diverge,
/// one copy was delivered already carrying edited text the other
/// never saw (a first insert has no earlier body to mark an edit
/// against), so the copy that was stored first wins by rule and
/// the survivor is marked as an inferred winner, which makes
/// the choice durable against later stale replays without
/// outranking a confirmed edit learned later. First stored is
/// judged over every copy of the id in this contact's threads
/// (the phone number thread, the lid thread being merged, and
/// lid threads already paired to the same number), so a contact
/// with two lid forms resolves the same whichever pairing is
/// learned first. Identical bodies keep the first
/// stored copy's row, so its arrival order survives the collapse
/// for the same reason. When the edited copy of a duplicate is
/// the thread's newest message, the surviving chat preview is
/// recomputed from it, so the preview cannot keep quoting the
/// pre-edit body the other chat's later timestamp would win with.
/// A phone number copy whose edit state is unknown (stored
/// before the edited marker existed and carrying no alias) is
/// not treated as unedited, so pre-upgrade pairs also keep the
/// phone number body. That includes a pair whose LID copy was
/// edited only after the upgrade: with the phone number copy's
/// history unknown, the phone number body still wins and that
/// later LID edit is discarded, the conservative pre-marker
/// behavior for legacy pairs. The caller owns the transaction, so the
/// mapping insert and the move commit together and a failure
/// midway cannot leave a half merged pair of threads behind.
/// Remove a confirmed legacy edit envelope row: a database
/// written before edits were recognised can hold the edit
/// envelope itself as a standalone row under the edit id, and
/// that row shadows the alias recorded for the edit (an id
/// lookup finds the row before the alias). The row is removed
/// only when the evidence is strong: it carries no body and no
/// media (an envelope has neither) and it still carries the
/// legacy unknown edit marker, so it predates edit recognition
/// and no edit aware path has touched it since. A row stored by
/// the current code, or carrying anything of its own, is an
/// ordinary message whose id merely collides and is kept.
fn delete_confirmed_envelope_row(
    tx: &Transaction,
    session: &str,
    chat: &str,
    edit_id: &str,
) -> Result<(), StoreError> {
    let removed = tx.execute(
        "DELETE FROM messages \
         WHERE session = ?1 AND chat_jid = ?2 AND id = ?3 \
           AND body IS NULL AND media_json IS NULL AND edited = -1",
        params![session, chat, edit_id],
    )?;
    if removed == 0 {
        // No envelope row was removed: the id belongs to an
        // ordinary message that was kept, and its search entry
        // and replay records are kept with it.
        return Ok(());
    }
    tx.execute(
        "DELETE FROM messages_fts \
         WHERE session = ?1 AND chat_jid = ?2 AND msg_id = ?3",
        params![session, chat, edit_id],
    )?;
    tx.execute(
        "DELETE FROM superseded_edits \
         WHERE session = ?1 AND chat_jid = ?2 AND msg_id = ?3",
        params![session, chat, edit_id],
    )?;
    Ok(())
}

fn merge_lid_thread(
    tx: &Transaction,
    session: &str,
    lid: &str,
    pn: &str,
) -> Result<(), StoreError> {
    // An alias whose edit genuinely landed on the LID copy is
    // proven for that message: the LID row the migration (or a
    // direct edit) marked edited (1) is the record that its
    // aliases' edits were adjudicated against this row, exactly
    // as a current code landing records its alias confirmed.
    // Confirm those aliases before anything below moves or
    // deletes the LID rows, so the move carries the confirmation
    // and neither the merge time marking below nor the reopen
    // marking pass can reclassify a direct LID alias as a
    // possibly carried one just because the surviving phone
    // number copy is unknown. An incomplete watermark is not
    // evidence against a direct alias: receipt recovery only
    // ever sees this account's own sends, so the row marker,
    // not the key, carries this provenance.
    tx.execute(
        "UPDATE message_aliases SET confirmed = 1 \
         WHERE session = ?1 AND chat_jid = ?2 AND confirmed = 0 \
           AND EXISTS (SELECT 1 FROM messages AS msg \
                       WHERE msg.session = ?1 AND msg.chat_jid = ?2 \
                         AND msg.id = message_aliases.canonical_id \
                         AND msg.edited = 1)",
        params![session, lid],
    )?;
    // The surviving row keeps the newest edit ordering key of
    // either copy, whichever body wins below: an edit that was
    // already superseded on one side before the merge must stay
    // refused after it, so the key is raised before any body
    // rule runs and no rule below may lower it. A body the
    // rules below discard at the surviving key is recorded as
    // superseded once the survivor is selected (after the
    // divergence rule), so an exact replay of the discarded edit
    // is recognised as a duplicate instead of winning under the
    // equal key rule.
    tx.execute(
        "UPDATE messages SET edit_ts = MAX(edit_ts, (\
             SELECT dup.edit_ts FROM messages AS dup \
             WHERE dup.session = ?1 AND dup.chat_jid = ?2 AND dup.id = messages.id)) \
         WHERE session = ?1 AND chat_jid = ?3 \
           AND EXISTS (SELECT 1 FROM messages AS dup \
                       WHERE dup.session = ?1 AND dup.chat_jid = ?2 \
                         AND dup.id = messages.id)",
        params![session, lid, pn],
    )?;

    // An edit marks its row (and usually leaves an alias row
    // pointing at the edited message), so a duplicated id whose
    // LID copy carries an edit marker and whose phone number copy
    // carries none is a message edited under the LID only: copy
    // its body, and the marker, over the phone number row before
    // the insert-or-ignore below would keep the original. The
    // marker is checked directly because an edit does not always
    // report an edit id, so the alias alone cannot prove a copy
    // was never edited. The marker follows the body so a later
    // merge of another form of this contact still sees the
    // surviving copy as edited. A phone number row carrying only
    // an inferred winner (marker 2, from the divergence rule
    // below) is displaced by a confirmed edit exactly like an
    // unedited row: inference never outranks a real edit. A row
    // with a confirmed edit of its own (marker 1) is not
    // displaced: the phone number copy keeps precedence when
    // both copies carry confirmed edits.
    tx.execute(
        "UPDATE messages SET body = (\
             SELECT dup.body FROM messages AS dup \
             WHERE dup.session = ?1 AND dup.chat_jid = ?2 AND dup.id = messages.id), \
             body_ts = (\
             SELECT dup.body_ts FROM messages AS dup \
             WHERE dup.session = ?1 AND dup.chat_jid = ?2 AND dup.id = messages.id), \
             edit_ts = MAX(edit_ts, (\
             SELECT dup.edit_ts FROM messages AS dup \
             WHERE dup.session = ?1 AND dup.chat_jid = ?2 AND dup.id = messages.id)), \
             edited = 1, winner_rowid = 0 \
         WHERE session = ?1 AND chat_jid = ?3 \
           AND EXISTS (SELECT 1 FROM messages AS dup \
                       WHERE dup.session = ?1 AND dup.chat_jid = ?2 \
                         AND dup.id = messages.id \
                         AND (dup.edited = 1 OR EXISTS (\
                              SELECT 1 FROM message_aliases AS a \
                              WHERE a.session = ?1 AND a.chat_jid = ?2 \
                                AND a.canonical_id = dup.id))) \
           AND messages.edited IN (0, 2) \
           AND NOT EXISTS (SELECT 1 FROM message_aliases AS a \
                           WHERE a.session = ?1 AND a.chat_jid = ?3 \
                             AND a.canonical_id = messages.id)",
        params![session, lid, pn],
    )?;
    // An inferred winner whose body also arrived in this lid
    // thread in an earlier stored copy: the provenance follows
    // the earliest copy carrying the winning body, even though
    // that copy is identical and the divergence rule below does
    // not fire for it. Without this, a later merge would compare
    // the next divergent copy against the phone number copy's
    // younger arrival and could displace a body that was in fact
    // stored first. The copy must be an eligible candidate for
    // the divergence rule itself (unmarked, no unknown legacy
    // state), so a legacy copy cannot move the provenance
    // either.
    tx.execute(
        "UPDATE messages SET winner_rowid = (\
             SELECT MIN(dup.rowid) FROM messages AS dup \
             WHERE dup.session = ?1 AND dup.chat_jid = ?2 \
               AND dup.id = messages.id AND dup.body IS messages.body \
               AND dup.edited = 0) \
         WHERE session = ?1 AND chat_jid = ?3 \
           AND messages.edited = 2 AND messages.winner_rowid > 0 \
           AND EXISTS (SELECT 1 FROM messages AS dup \
                       WHERE dup.session = ?1 AND dup.chat_jid = ?2 \
                         AND dup.id = messages.id \
                         AND dup.body IS messages.body \
                         AND dup.edited = 0 \
                         AND dup.rowid < messages.winner_rowid)",
        params![session, lid, pn],
    )?;
    // Diverged unmarked duplicates: neither copy carries an edit
    // marker or an alias, yet the bodies differ, so one copy was
    // first delivered already carrying text the other never saw.
    // The only durable trace of which copy that was is the
    // delivery order itself, kept in the row id: the copy stored
    // first is the one that arrived carrying its text first, and
    // the later copy is a redelivery of the other form. The
    // deterministic rule is that the first stored copy wins,
    // whichever thread holds it. The comparison is over every
    // stored copy of the id in this contact's threads: the phone
    // number thread, the lid thread being merged, and any lid
    // thread already paired to this phone number. A contact can
    // have two lid forms, and choosing the winner from only the
    // pair at hand would let the order pairings are learned in
    // defeat the first stored copy in the third thread, while a
    // copy in an unrelated contact's thread is a different
    // conversation and never a candidate. The survivor is marked
    // as an inferred winner (edited = 2), a weaker marker than a
    // confirmed edit: it protects the body against stale replays
    // exactly like a confirmed edit, but a later merge can still
    // displace it, either with the globally first stored copy
    // once another pairing is learned (this rule reruns, and the
    // survivor competes with the arrival order recorded in
    // winner_rowid, since its source row is deleted by the
    // merge) or with a confirmed edit (the rule above). Legacy
    // rows whose edit state is unknown (edited = -1) are
    // excluded as candidates: they keep the conservative phone
    // number wins behavior above.
    tx.execute(
        "UPDATE messages SET body = (\
             SELECT cand.body FROM messages AS cand \
             WHERE cand.session = ?1 AND cand.id = messages.id \
               AND (cand.edited = 0 \
                    OR (cand.edited = 2 AND cand.chat_jid = ?3)) \
               AND (cand.chat_jid = ?3 OR cand.chat_jid = ?2 \
                    OR cand.chat_jid IN (SELECT lid FROM lid_pn_map \
                                         WHERE session = ?1 AND pn = ?3)) \
               AND NOT EXISTS (SELECT 1 FROM message_aliases AS a \
                               WHERE a.session = ?1 \
                                 AND a.chat_jid = cand.chat_jid \
                                 AND a.canonical_id = cand.id) \
             ORDER BY CASE WHEN cand.edited = 2 AND cand.winner_rowid > 0 \
                           THEN cand.winner_rowid ELSE cand.rowid END ASC \
             LIMIT 1), \
             body_ts = (\
             SELECT cand.body_ts FROM messages AS cand \
             WHERE cand.session = ?1 AND cand.id = messages.id \
               AND (cand.edited = 0 \
                    OR (cand.edited = 2 AND cand.chat_jid = ?3)) \
               AND (cand.chat_jid = ?3 OR cand.chat_jid = ?2 \
                    OR cand.chat_jid IN (SELECT lid FROM lid_pn_map \
                                         WHERE session = ?1 AND pn = ?3)) \
               AND NOT EXISTS (SELECT 1 FROM message_aliases AS a \
                               WHERE a.session = ?1 \
                                 AND a.chat_jid = cand.chat_jid \
                                 AND a.canonical_id = cand.id) \
             ORDER BY CASE WHEN cand.edited = 2 AND cand.winner_rowid > 0 \
                           THEN cand.winner_rowid ELSE cand.rowid END ASC \
             LIMIT 1), \
             winner_rowid = (\
             SELECT CASE WHEN cand.edited = 2 AND cand.winner_rowid > 0 \
                         THEN cand.winner_rowid ELSE cand.rowid END \
             FROM messages AS cand \
             WHERE cand.session = ?1 AND cand.id = messages.id \
               AND (cand.edited = 0 \
                    OR (cand.edited = 2 AND cand.chat_jid = ?3)) \
               AND (cand.chat_jid = ?3 OR cand.chat_jid = ?2 \
                    OR cand.chat_jid IN (SELECT lid FROM lid_pn_map \
                                         WHERE session = ?1 AND pn = ?3)) \
               AND NOT EXISTS (SELECT 1 FROM message_aliases AS a \
                               WHERE a.session = ?1 \
                                 AND a.chat_jid = cand.chat_jid \
                                 AND a.canonical_id = cand.id) \
             ORDER BY CASE WHEN cand.edited = 2 AND cand.winner_rowid > 0 \
                           THEN cand.winner_rowid ELSE cand.rowid END ASC \
             LIMIT 1), \
             edited = 2 \
         WHERE session = ?1 AND chat_jid = ?3 \
           AND messages.edited IN (0, 2) \
           AND EXISTS (SELECT 1 FROM messages AS dup \
                       WHERE dup.session = ?1 AND dup.chat_jid = ?2 \
                         AND dup.id = messages.id \
                         AND dup.edited = 0 \
                         AND dup.body IS NOT messages.body \
                         AND NOT EXISTS (SELECT 1 FROM message_aliases AS a \
                                         WHERE a.session = ?1 AND a.chat_jid = ?2 \
                                           AND a.canonical_id = dup.id)) \
           AND NOT EXISTS (SELECT 1 FROM message_aliases AS a \
                           WHERE a.session = ?1 AND a.chat_jid = ?3 \
                             AND a.canonical_id = messages.id)",
        params![session, lid, pn],
    )?;
    // The survivor is now selected for every duplicated id:
    // record each lid body this merge discarded at the surviving
    // key, so an exact replay of a discarded edit is recognised
    // later. A merge can discard several bodies at one key (one
    // per lid form), so the records live in their own table, one
    // row per body, holding the body's hash rather than the body
    // itself: the check only needs equality, and a discarded
    // text should not outlive the history it lost to. Bodies the
    // merge itself selected are survivors, not discards, and are
    // never recorded. A record backed by the discarded body's
    // own key (its body_ts) is keyed: sound evidence against
    // any replay of that body at that key. A discarded body
    // with no key of its own is recorded as unkeyed at the
    // surviving watermark: receipt recovery can raise a
    // watermark above a body that was never keyed, so an
    // unkeyed record cannot be trusted against a carried
    // alias, whose correction the merge never adjudicated,
    // and the carried paths ignore unkeyed records. The
    // id-less exact replay path consults every record, as
    // the merge base did: an id-less delivery of the
    // discarded body at the stored key is an exact replay of
    // the edit that lost this merge, not a fresh correction.
    {
        let mut stmt = tx.prepare(
            "SELECT kept.id, dup.body_ts, dup.body, 1 \
             FROM messages AS dup \
             JOIN messages AS kept \
               ON kept.session = dup.session AND kept.chat_jid = ?3 \
              AND kept.id = dup.id \
             WHERE dup.session = ?1 AND dup.chat_jid = ?2 \
               AND dup.body_ts > 0 \
               AND dup.body_ts = kept.edit_ts \
               AND dup.body IS NOT NULL \
               AND dup.body IS NOT kept.body \
             UNION ALL \
             SELECT kept.id, dup.edit_ts, dup.body, 0 \
             FROM messages AS dup \
             JOIN messages AS kept \
               ON kept.session = dup.session AND kept.chat_jid = ?3 \
              AND kept.id = dup.id \
             WHERE dup.session = ?1 AND dup.chat_jid = ?2 \
               AND dup.body_ts = 0 \
               AND dup.edit_ts > 0 \
               AND dup.edit_ts = kept.edit_ts \
               AND dup.body IS NOT NULL \
               AND dup.body IS NOT kept.body",
        )?;
        let rows = stmt.query_map(params![session, lid, pn], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut discards: Vec<(String, i64, String, i64)> = Vec::new();
        for row in rows {
            discards.push(row?);
        }
        drop(stmt);
        for (id, edit_ts, body, keyed) in discards {
            // Two merges can discard the same body at the same
            // key with different classifications (one copy
            // keyed, one not): the record keeps the greater
            // classification, regardless of merge order.
            tx.execute(
                "INSERT INTO superseded_edits \
                 (session, chat_jid, msg_id, edit_ts, body_hash, keyed) \
                 VALUES (?1, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT (session, chat_jid, msg_id, edit_ts, body_hash) \
                 DO UPDATE SET keyed = MAX(keyed, excluded.keyed)",
                params![session, lid, pn, id, edit_ts, hash_token(&body), keyed],
            )?;
        }
    }
    // Rebuild the search rows of every duplicated id from the
    // surviving phone number body, whichever copy won: the kept
    // text is then searchable exactly as stored, even if one
    // copy's search row had drifted from its body.
    tx.execute(
        "DELETE FROM messages_fts WHERE session = ?1 AND chat_jid IN (?2, ?3) \
         AND msg_id IN (SELECT id FROM messages \
                        WHERE session = ?1 AND chat_jid = ?2) \
         AND msg_id IN (SELECT id FROM messages \
                        WHERE session = ?1 AND chat_jid = ?3)",
        params![session, lid, pn],
    )?;
    tx.execute(
        "INSERT INTO messages_fts (session, chat_jid, msg_id, body) \
         SELECT session, ?3, id, body FROM messages \
         WHERE session = ?1 AND chat_jid = ?3 \
           AND body IS NOT NULL AND body <> '' \
           AND id IN (SELECT id FROM messages \
                      WHERE session = ?1 AND chat_jid = ?2)",
        params![session, lid, pn],
    )?;
    tx.execute(
        "UPDATE messages SET read_flag = MAX(read_flag, (\
             SELECT dup.read_flag FROM messages AS dup \
             WHERE dup.session = ?1 AND dup.chat_jid = ?2 AND dup.id = messages.id)) \
         WHERE session = ?1 AND chat_jid = ?3 \
           AND EXISTS (SELECT 1 FROM messages AS dup \
                       WHERE dup.session = ?1 AND dup.chat_jid = ?2 \
                         AND dup.id = messages.id)",
        params![session, lid, pn],
    )?;
    tx.execute(
        "UPDATE messages SET sender_jid = ?3 \
         WHERE session = ?1 AND chat_jid = ?2 AND sender_jid = ?2",
        params![session, lid, pn],
    )?;
    // Identical unedited duplicates whose LID copy was stored
    // first: drop the phone number copy instead of the LID one, so
    // the move below carries the LID row into the phone number
    // thread in place, keeping its row id. Deleting the LID copy
    // and keeping the younger phone number row would cost the
    // survivor its arrival order, and a later merge of another
    // form of this contact could then take a later divergent copy
    // over the first stored body. The copies are identical, so
    // nothing but the read state (unioned first, as for every
    // duplicate) and the arrival order depends on which row
    // survives, and the pair stays unmarked. Edited copies are
    // excluded: the copy step above already moved an edited LID
    // body onto the phone number row, whose own timestamp and
    // read state are the ones that must survive.
    tx.execute(
        "UPDATE messages SET read_flag = MAX(read_flag, (\
             SELECT dup.read_flag FROM messages AS dup \
             WHERE dup.session = ?1 AND dup.chat_jid = ?3 AND dup.id = messages.id)) \
         WHERE session = ?1 AND chat_jid = ?2 \
           AND EXISTS (SELECT 1 FROM messages AS dup \
                       WHERE dup.session = ?1 AND dup.chat_jid = ?3 \
                         AND dup.id = messages.id \
                         AND dup.rowid > messages.rowid \
                         AND dup.body IS messages.body \
                         AND dup.edited = 0 \
                         AND messages.edited = 0)",
        params![session, lid, pn],
    )?;
    tx.execute(
        "DELETE FROM messages \
         WHERE session = ?1 AND chat_jid = ?3 \
           AND EXISTS (SELECT 1 FROM messages AS dup \
                       WHERE dup.session = ?1 AND dup.chat_jid = ?2 \
                         AND dup.id = messages.id \
                         AND dup.rowid < messages.rowid \
                         AND dup.body IS messages.body \
                         AND dup.edited = 0 \
                         AND messages.edited = 0)",
        params![session, lid, pn],
    )?;
    // Move the rows that have no phone number duplicate in place,
    // by rewriting their chat, instead of copying them below: a
    // copy would be assigned a fresh row id and lose the arrival
    // order the divergence rule above compares, so a later merge
    // could take a later stored copy over the first stored one.
    tx.execute(
        "UPDATE messages SET chat_jid = ?3 \
         WHERE session = ?1 AND chat_jid = ?2 \
           AND id NOT IN (SELECT id FROM messages \
                          WHERE session = ?1 AND chat_jid = ?3)",
        params![session, lid, pn],
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO messages \
         (session, chat_jid, id, sender_jid, ts, kind, body, media_json, \
          is_from_me, quoted_id, read_flag, edited, edit_ts, winner_rowid, body_ts) \
         SELECT session, ?3, id, sender_jid, ts, kind, body, media_json, \
          is_from_me, quoted_id, read_flag, edited, edit_ts, winner_rowid, body_ts \
         FROM messages WHERE session = ?1 AND chat_jid = ?2",
        params![session, lid, pn],
    )?;
    tx.execute(
        "DELETE FROM messages WHERE session = ?1 AND chat_jid = ?2",
        params![session, lid],
    )?;
    tx.execute(
        "DELETE FROM messages_fts WHERE session = ?1 AND chat_jid = ?2 \
         AND msg_id IN (SELECT msg_id FROM messages_fts \
                        WHERE session = ?1 AND chat_jid = ?3)",
        params![session, lid, pn],
    )?;
    tx.execute(
        "UPDATE messages_fts SET chat_jid = ?3 \
         WHERE session = ?1 AND chat_jid = ?2",
        params![session, lid, pn],
    )?;
    // Edit id aliases are keyed by chat, and get_message resolves
    // them under the canonical chat only, so the rows must follow
    // the thread or edit ids stop resolving after the merge. The
    // adjudication flags follow the alias: an alias this code
    // already decided about (a landed edit, a stale refusal)
    // stays decided after the move.
    tx.execute(
        "INSERT OR IGNORE INTO message_aliases \
         (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
         SELECT session, ?3, alias_id, canonical_id, unproven, confirmed \
         FROM message_aliases WHERE session = ?1 AND chat_jid = ?2",
        params![session, lid, pn],
    )?;
    // When both chats hold the same alias id for the same
    // target, the move below keeps the phone number row and
    // drops the LID row: a confirmation recorded on the LID
    // side (a landed edit, a stale refusal) must survive that
    // collision, so merge it into the surviving row first.
    // Any other state of the surviving alias is preserved.
    tx.execute(
        "UPDATE message_aliases SET confirmed = 1 \
         WHERE session = ?1 AND chat_jid = ?3 AND confirmed = 0 \
           AND EXISTS (SELECT 1 FROM message_aliases AS l \
                       WHERE l.session = ?1 AND l.chat_jid = ?2 \
                         AND l.alias_id = message_aliases.alias_id \
                         AND l.canonical_id = message_aliases.canonical_id \
                         AND l.confirmed = 1)",
        params![session, lid, pn],
    )?;
    tx.execute(
        "DELETE FROM message_aliases WHERE session = ?1 AND chat_jid = ?2",
        params![session, lid],
    )?;
    // Apply the reopen marking rule at merge commit as well:
    // every unconfirmed alias now sitting in the phone number
    // chat whose row is still unknown (-1) is a possibly carried
    // alias, and its correction eligibility must be the same
    // while this store stays open as after a reopen, whose later
    // open pass marks exactly this shape. Aliases confirmed
    // above (direct LID aliases proven on their own row) or by
    // an earlier landing or stale refusal are exempt, as they
    // are at open: confirmation records an adjudication of that
    // exact alias, while the mark only records that an alias is
    // unclassified.
    tx.execute(
        "UPDATE message_aliases SET unproven = 1 \
         WHERE session = ?1 AND chat_jid = ?3 AND confirmed = 0 \
           AND EXISTS (SELECT 1 FROM messages AS msg \
                       WHERE msg.session = ?1 AND msg.chat_jid = ?3 \
                         AND msg.id = message_aliases.canonical_id \
                         AND msg.edited = -1)",
        params![session, lid, pn],
    )?;
    tx.execute(
        "INSERT INTO chats (session, jid, kind, name, last_ts, last_preview) \
         SELECT session, ?3, kind, name, last_ts, last_preview \
         FROM chats WHERE session = ?1 AND jid = ?2 \
         ON CONFLICT (session, jid) DO UPDATE SET \
          name = COALESCE(chats.name, excluded.name), \
          last_ts = CASE WHEN COALESCE(chats.last_ts, -1) <= COALESCE(excluded.last_ts, -1) \
                         THEN excluded.last_ts ELSE chats.last_ts END, \
          last_preview = CASE WHEN COALESCE(chats.last_ts, -1) <= COALESCE(excluded.last_ts, -1) \
                         THEN excluded.last_preview ELSE chats.last_preview END",
        params![session, lid, pn],
    )?;
    tx.execute(
        "DELETE FROM chats WHERE session = ?1 AND jid = ?2",
        params![session, lid],
    )?;
    // The chat row merge above picks a side by last_ts, but the
    // surviving messages are the only reliable source for the
    // merged row: the in-place collapse of an identical duplicate
    // deletes the phone number copy and keeps the LID row at its
    // earlier timestamp, so the deleted copy's timestamp and
    // preview would otherwise outlive it, and an edited duplicate
    // leaves the preview quoting the pre-edit body. Recompute the
    // row from the newest surviving message, the same source
    // apply_edit refreshes from.
    tx.execute(
        "UPDATE chats SET last_ts = (\
             SELECT ts FROM messages \
             WHERE session = ?1 AND chat_jid = ?3 \
             ORDER BY ts DESC, rowid DESC LIMIT 1), \
             last_preview = (\
             SELECT SUBSTR(body, 1, 120) FROM messages \
             WHERE session = ?1 AND chat_jid = ?3 \
             ORDER BY ts DESC, rowid DESC LIMIT 1) \
         WHERE session = ?1 AND jid = ?3 \
           AND EXISTS (SELECT 1 FROM messages \
                       WHERE session = ?1 AND chat_jid = ?3)",
        params![session, lid, pn],
    )?;
    // Superseded records belong to the key they were discarded
    // at: once a surviving row's watermark has advanced past a
    // record's key, the record is dropped, so a body discarded
    // at an old key cannot refuse a fresh edit at the new one.
    tx.execute(
        "DELETE FROM superseded_edits \
         WHERE session = ?1 AND chat_jid = ?3 \
           AND EXISTS (SELECT 1 FROM messages \
                       WHERE messages.session = superseded_edits.session \
                         AND messages.chat_jid = superseded_edits.chat_jid \
                         AND messages.id = superseded_edits.msg_id \
                         AND messages.edit_ts > superseded_edits.edit_ts)",
        params![session, lid, pn],
    )?;
    Ok(())
}

fn parse_jid(raw: Option<String>) -> Option<Jid> {
    raw.and_then(|value| Jid::parse(&value).ok())
}

fn parse_session(raw: Option<String>) -> Option<SessionId> {
    raw.and_then(|value| SessionId::new(&value).ok())
}

fn row_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRecord> {
    let id_raw: String = row.get(0)?;
    let own_raw: Option<String> = row.get(1)?;
    Ok(SessionRecord {
        id: SessionId::new(&id_raw).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        })?,
        own_jid: parse_jid(own_raw),
        state: row.get(2)?,
        autostart: row.get::<_, i64>(3)? != 0,
        writes_enabled: row.get::<_, i64>(4)? != 0,
        created_unix: row.get(5)?,
    })
}

fn row_message(row: &rusqlite::Row<'_>) -> rusqlite::Result<NormalizedMessage> {
    let chat_raw: String = row.get(0)?;
    let sender_raw: String = row.get(1)?;
    let kind_raw: String = row.get(3)?;
    let media_raw: Option<String> = row.get(5)?;
    let media = match media_raw {
        Some(text) => serde_json::from_str::<MediaMeta>(&text).ok(),
        None => None,
    };
    let quoted_raw: Option<String> = row.get(7)?;
    Ok(NormalizedMessage {
        id: MessageId(row.get(2)?),
        chat_jid: Jid::parse(&chat_raw).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        })?,
        sender_jid: Jid::parse(&sender_raw).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
        })?,
        timestamp_unix: row.get(4)?,
        kind: kind_parse(&kind_raw),
        body: row.get(6)?,
        media,
        is_from_me: row.get::<_, i64>(8)? != 0,
        quoted_id: quoted_raw.map(MessageId),
        sender_alt: None,
        recipient_alt: None,
        edit_of: None,
        edit_timestamp_ms: None,
    })
}

const MESSAGE_COLUMNS: &str =
    "chat_jid, sender_jid, id, kind, ts, media_json, body, quoted_id, is_from_me";

fn row_chat(row: &rusqlite::Row<'_>) -> rusqlite::Result<ChatSummary> {
    let jid_raw: String = row.get(0)?;
    let kind_raw: String = row.get(1)?;
    let jid = Jid::parse(&jid_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let unread: i64 = row.get(5)?;
    Ok(ChatSummary {
        kind: chat_kind_parse(&kind_raw, &jid),
        jid,
        name: row.get(2)?,
        unread_count: u32::try_from(unread).unwrap_or(0),
        last_message_at: row.get(3)?,
        last_preview: row.get(4)?,
    })
}

const MESSAGE_COLUMNS_PREFIXED: &str = "m.chat_jid, m.sender_jid, m.id, m.kind, \
    m.ts, m.media_json, m.body, m.quoted_id, m.is_from_me";

const CHAT_COLUMNS: &str = "c.jid, c.kind, c.name, c.last_ts, c.last_preview, \
    (SELECT COUNT(*) FROM messages m WHERE m.session = c.session \
     AND m.chat_jid = c.jid AND m.read_flag = 0 AND m.is_from_me = 0)";

/// Retention cap for the operations table, mirroring the audit log:
/// only the newest rows per session are kept.
pub const OPERATIONS_RETENTION: i64 = 10_000;

/// Upper bound on how many messages one full text search may match
/// after its filters apply. Searches matching more are refused and
/// the caller narrows them with a chat, sender, or date range filter.
pub const SEARCH_EVAL_CAP: i64 = 10_000;

/// Upper bound on how many candidate keys one full text search may
/// examine before the filters apply. Without it, a selective filter
/// over a term with millions of matches would enumerate the term's
/// whole match list (and hold the store lock) to find a handful of
/// rows. A search whose candidate list exceeds this is refused, the
/// same as one that matches too much.
pub const SEARCH_EXAMINE_LIMIT: i64 = 100_000;

const SEARCH_EVAL_CAP_USIZE: usize = 10_000;
const SEARCH_EXAMINE_LIMIT_USIZE: usize = 100_000;
const SEARCH_PROBE_CHUNK: usize = 500;

/// Delete a session's operations rows beyond the newest `cap`, keeping
/// other sessions untouched. Rows are ordered by rowid, which grows
/// with insertion order for this table.
fn prune_operations(conn: &Connection, session: &str, cap: i64) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM operations WHERE session = ?1 AND rowid NOT IN \
         (SELECT rowid FROM operations WHERE session = ?1 ORDER BY rowid DESC LIMIT ?2)",
        params![session, cap],
    )?;
    Ok(())
}

/// How long a chat traversal snapshot stays servable. Five minutes
/// is far longer than any interactive scroll or programmatic walk
/// needs, and short enough that the frozen JID lists stay cheap.
const CHAT_SNAPSHOT_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// Upper bound on live chat traversal snapshots per store.
const MAX_CHAT_SNAPSHOTS: usize = 128;

/// One frozen chat traversal: the ordered matching chat JIDs at the
/// moment the traversal started, bound to the session that created
/// it. See `Store::list_chats_page`.
struct ChatSnapshot {
    created: std::time::Instant,
    session: SessionId,
    jids: Vec<String>,
}

/// Parse a chat traversal cursor of the form `snap:<id>:<offset>`.
/// Anything else (including the pre-snapshot `"<ts>:<jid>"` format)
/// is not a chat cursor and yields an empty page upstream.
fn parse_chat_cursor(raw: &str) -> Option<(String, usize)> {
    let rest = raw.strip_prefix("snap:")?;
    let (id, offset) = rest.rsplit_once(':')?;
    if id.is_empty() {
        return None;
    }
    offset.parse::<usize>().ok().map(|o| (id.to_owned(), o))
}

pub struct Store {
    conn: Mutex<Connection>,
    /// Anchor handle the Linux open path bound the database inode
    /// with (see `open_database`); held for the store's lifetime so
    /// the fd path SQLite resolved stays valid. Always `None` off
    /// Linux and for in-memory stores.
    db_anchor: Option<std::fs::File>,
    chat_snapshots: Mutex<std::collections::HashMap<String, ChatSnapshot>>,
    snapshot_counter: std::sync::atomic::AtomicU64,
}

fn symlink_refusal(path: &Path) -> StoreError {
    StoreError::InvalidPath(format!(
        "database path {} is a symlink; refusing to open it",
        path.display()
    ))
}

fn hardlink_refusal(path: &Path) -> StoreError {
    StoreError::InvalidPath(format!(
        "database path {} has more than one hard link; refusing to open it",
        path.display()
    ))
}

/// Opens the SQLite connection behind `Store::open`, refusing to
/// let a symlink at the database path redirect the store onto the
/// link target, and refusing a database file with more than one
/// hard link (the store must be the only name for its inode).
/// Returns the connection plus, on Linux, the anchor
/// handle the connection was bound through.
///
/// Linux: two layers. First the file is opened directly with
/// O_NOFOLLOW, which binds a handle (the anchor) to the verified
/// inode: a symlink planted or raced into place fails that open
/// with ELOOP instead of being followed, and a missing file is
/// created through the same handle. SQLite then opens
/// /proc/self/fd/<fd>. That open alone is not trusted: the VFS can
/// resolve the fd name to a path, and a swap of the database path
/// landing in the window between the anchor open and the SQLite
/// open can steer the connection onto the swap target. So, second,
/// before the connection is returned (and before `Store::init`
/// writes anything), the identity of the file the connection
/// actually landed on is verified against the anchor inode via
/// `PRAGMA database_list`; a mismatch is refused. Once the
/// connection is verified bound to the anchor inode, a later swap
/// of the database path cannot redirect it: every write goes
/// through the connection's own file handle, and the -wal and -shm
/// sidecars stay next to the verified database file. The anchor is
/// kept for the store's lifetime so the fd name stays valid.
#[cfg(target_os = "linux")]
fn open_database(path: &Path) -> Result<(Connection, Option<std::fs::File>), StoreError> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(symlink_refusal(path));
        }
        if meta.is_file() && meta.nlink() > 1 {
            return Err(hardlink_refusal(path));
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true);
    options.mode(0o600);
    options.custom_flags(libc::O_NOFOLLOW);
    let file = options.open(path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            symlink_refusal(path)
        } else {
            StoreError::InvalidPath(format!(
                "opening the database file {} failed: {e}",
                path.display()
            ))
        }
    })?;
    match file.metadata() {
        Ok(meta) if meta.is_file() && meta.nlink() == 1 => {}
        Ok(meta) if meta.is_file() => {
            return Err(hardlink_refusal(path));
        }
        _ => {
            return Err(StoreError::InvalidPath(format!(
                "database path {} is not a regular file; refusing to open it",
                path.display()
            )));
        }
    }
    let fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let conn = Connection::open(&fd_path)?;
    // Post-open identity check, before init can write: ask the
    // connection which file its main database is bound to. This is
    // a read-only pragma; on a zero byte file it writes nothing.
    let anchor_meta = file.metadata().map_err(|e| {
        StoreError::InvalidPath(format!(
            "stat of the database file {} failed: {e}",
            path.display()
        ))
    })?;
    let anchor_id = (anchor_meta.dev(), anchor_meta.ino());
    let reported: Option<String> = {
        let mut stmt = conn.prepare("PRAGMA database_list")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(2)?))
        })?;
        let mut main_file = None;
        for row in rows {
            let (seq, file_name) = row?;
            if seq == 0 {
                main_file = Some(file_name);
            }
        }
        main_file
    };
    let refusal = || {
        StoreError::InvalidPath(format!(
            "database path {} resolved to a different file while it was being opened; refusing to use it",
            path.display()
        ))
    };
    match reported.as_deref() {
        // The connection reports the fd name itself: in this
        // process that name always denotes the anchor inode, so
        // the binding is verified by construction.
        Some(reported_file) if reported_file == fd_path => {}
        Some(reported_file) if !reported_file.is_empty() => {
            let landed = std::fs::metadata(reported_file)
                .map(|meta| (meta.dev(), meta.ino()))
                .ok();
            if landed != Some(anchor_id) {
                drop(conn);
                return Err(refusal());
            }
        }
        _ => {
            drop(conn);
            return Err(refusal());
        }
    }
    Ok((conn, Some(file)))
}

/// Non-Linux fallback for `open_database`: the symlink refusal plus
/// an inode comparison around the SQLite open (stat before and
/// after, refuse when dev+inode changed). This is weaker than the
/// Linux path by construction: a swap landing between the second
/// stat and SQLite's first write is still possible there, which is
/// why the fd-bound open above is used wherever it exists.
#[cfg(not(target_os = "linux"))]
fn open_database(path: &Path) -> Result<(Connection, Option<std::fs::File>), StoreError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(symlink_refusal(path));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.is_file() && meta.nlink() > 1 {
                return Err(hardlink_refusal(path));
            }
        }
    }
    #[cfg(unix)]
    let before = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path)
            .ok()
            .map(|meta| (meta.dev(), meta.ino()))
    };
    let conn = Connection::open(path)?;
    #[cfg(unix)]
    if let Some(want) = before {
        use std::os::unix::fs::MetadataExt;
        let after = std::fs::metadata(path)
            .ok()
            .map(|meta| (meta.dev(), meta.ino()));
        if after != Some(want) {
            return Err(StoreError::InvalidPath(format!(
                "database path {} changed while it was being opened; refusing to use it",
                path.display()
            )));
        }
    }
    Ok((conn, None))
}

impl Store {
    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")?;
        conn.execute_batch(MIGRATION)?;
        // Migration for databases created before the content_hash column
        // existed: the ALTER fails with a duplicate column error on
        // current databases, which is expected and ignored.
        let _ = conn.execute(
            "ALTER TABLE operations ADD COLUMN content_hash TEXT NOT NULL DEFAULT ''",
            [],
        );
        // Same for the edit ordering column on messages, which
        // databases created before it existed do not have yet. The
        // default 0 means no timestamped edit has been recorded for
        // the row, so any timestamped edit applies over it.
        let _ = conn.execute(
            "ALTER TABLE messages ADD COLUMN edit_ts INTEGER NOT NULL DEFAULT 0",
            [],
        );
        // Same for the inferred merge winner provenance column:
        // the default 0 means the row is not an inferred winner.
        let _ = conn.execute(
            "ALTER TABLE messages ADD COLUMN winner_rowid INTEGER NOT NULL DEFAULT 0",
            [],
        );
        // Same for the stored body's own ordering key: the
        // watermark (edit_ts) is the newest edit key known for
        // the message, but a body written without a key (a
        // keyless edit, a plain changed body delivery) is not
        // ordered by it. body_ts records the key of the edit
        // that produced the current body, or 0 when that body
        // has no known key; legacy rows default to 0, which is
        // the conservative reading for a body whose key was
        // never recorded.
        let _ = conn.execute(
            "ALTER TABLE messages ADD COLUMN body_ts INTEGER NOT NULL DEFAULT 0",
            [],
        );
        // The keyed flag on superseded_edits, which databases
        // created before it existed do not have yet: records
        // written before the flag existed carry only the
        // surviving watermark, not the discarded body's own
        // key, so they default to unkeyed. The id-less replay
        // path consults every record either way; the default
        // only decides that the carried paths, which require
        // a keyed record, ignore legacy discards.
        let _ = conn.execute(
            "ALTER TABLE superseded_edits ADD COLUMN keyed INTEGER NOT NULL DEFAULT 0",
            [],
        );

        // Same for the edited marker on messages, which databases
        // created before it existed do not have yet. When the
        // column is genuinely new, every stored row predates the
        // marker, so its edit state is unknown rather than
        // unedited: mark those rows -1, then restore 1 for the
        // rows an edit id alias proves were edited. One alias
        // shape does not prove its row: an alias sitting in a
        // chat that is the phone number side of a recorded
        // pairing may have been carried there by a pre-upgrade
        // merge, and that merge kept the phone number body while
        // discarding the edited lid body it moved the alias away
        // from, so the alias can name an edit the surviving body
        // never received. Such a row stays -1: unknown is the
        // honest state for it, and a later delivery carrying the
        // edited body can still land on it, as a plain delivery
        // or as an edit envelope naming the carried alias:
        // apply_edit treats an alias on an unknown row as
        // unproven for the same reason this migration does. An
        // alias in any other
        // chat could only have been recorded by an edit applied
        // directly to that row (a carried alias requires a
        // pairing, and the pairing record is what excludes the
        // row), so those rows are restored to 1 as before. A
        // merge treats an unknown phone number copy as not safely
        // replaceable, so pre-upgrade duplicates keep the phone
        // number body exactly as they did before the marker
        // existed, while edits recorded after the upgrade carry
        // the marker and are preserved. The column and both
        // markings commit in one transaction, so an interrupted
        // upgrade leaves the column absent and the next open
        // retries the whole migration instead of keeping unmarked
        // legacy rows.
        let migration = conn.unchecked_transaction()?;
        // When the ALTER fails the column already exists, and this
        // migration committed with it, so there is nothing to redo.
        if migration
            .execute(
                "ALTER TABLE messages ADD COLUMN edited INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .is_ok()
        {
            migration.execute("UPDATE messages SET edited = -1", [])?;
            migration.execute(
                "UPDATE messages SET edited = 1 WHERE EXISTS (\
                     SELECT 1 FROM message_aliases AS a \
                     WHERE a.session = messages.session \
                       AND a.chat_jid = messages.chat_jid \
                       AND a.canonical_id = messages.id) \
                   AND NOT EXISTS (\
                     SELECT 1 FROM lid_pn_map AS m \
                     WHERE m.session = messages.session \
                       AND m.pn = messages.chat_jid)",
                [],
            )?;
        }
        migration.commit()?;
        // The ALTERs above ignore their results (a failure
        // usually means the column is already present), but an
        // open must not succeed with a column the rest of the
        // store writes to actually missing, for example when a
        // busy error, not a duplicate column, made the ALTER
        // fail: probe both columns the migrations just owned,
        // so a missing one fails this open instead of every
        // later write.
        let _ = conn.prepare("SELECT edited, body_ts FROM messages LIMIT 0")?;
        let _ = conn.prepare("SELECT keyed FROM superseded_edits LIMIT 0")?;
        // Mark the aliases a merge may have carried: an alias in
        // a chat that is the phone number side of a recorded
        // pairing is the only shape whose provenance is in
        // doubt, because a pre-upgrade merge moves aliases from
        // the lid thread onto the phone number survivor whether
        // or not the survivor's body received the edit. The
        // marking is what apply_edit and the fallback consult
        // (an unproven alias), so direct aliases in chats with
        // no pairing stay proven however incomplete the receipt
        // recovery below is for their row: recovery only ever
        // sees the edits this account sent, so a legacy row's
        // watermark can sit below edits that genuinely landed
        // on it, and a watermark alone cannot demote a direct
        // alias. When the column is genuinely new, every paired
        // alias in the database predates the mark, so all of
        // them are marked: that is what lets a database the
        // paired-aware migration already ran on (its paired
        // rows at -1, or corrected to 1 by a delivery that
        // landed under the older code) be marked when this
        // version first opens it. On later opens the pass only
        // marks aliases whose row is still unknown (-1): once
        // an edit lands through a marked alias, the applying
        // path clears that alias's mark in the same transaction
        // (the edit is proven from then on), and re-marking it
        // here would let a redelivery of the applied correction
        // fall through again and revert a later edit. Aliases
        // recorded by current code start unmarked: the paths
        // that record them adjudicated their edit against the
        // row in the same transaction. The pairing lookup by
        // phone number gets its own index first: the table's
        // primary key is (session, lid), which cannot serve a
        // lookup by pn.
        // The column creation and the initial marking commit in
        // one transaction, like the edited migration above: an
        // interrupted upgrade must roll both back, so the next
        // open retries the initial classification instead of
        // taking the narrower later-open pass on a database
        // whose paired aliases were never marked. The second
        // column records a confirmation (an edit that landed
        // through a marked alias, or whose body a delivery
        // matched): the later-open pass never re-marks a
        // confirmed alias, even while its row is still unknown.
        let alias_migration = conn.unchecked_transaction()?;
        let column_is_new = alias_migration
            .execute(
                "ALTER TABLE message_aliases ADD COLUMN unproven INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .is_ok();
        let _ = alias_migration.execute(
            "ALTER TABLE message_aliases ADD COLUMN confirmed INTEGER NOT NULL DEFAULT 0",
            [],
        );
        alias_migration.execute(
            "CREATE INDEX IF NOT EXISTS idx_lid_pn_map_session_pn \
             ON lid_pn_map (session, pn)",
            [],
        )?;
        if column_is_new {
            alias_migration.execute(
                "UPDATE message_aliases SET unproven = 1 \
                 WHERE EXISTS (SELECT 1 FROM lid_pn_map AS m \
                               WHERE m.session = message_aliases.session \
                                 AND m.pn = message_aliases.chat_jid)",
                [],
            )?;
        } else {
            alias_migration.execute(
                "UPDATE message_aliases SET unproven = 1 \
                 WHERE message_aliases.confirmed = 0 \
                   AND EXISTS (SELECT 1 FROM lid_pn_map AS m \
                               WHERE m.session = message_aliases.session \
                                 AND m.pn = message_aliases.chat_jid) \
                   AND EXISTS (SELECT 1 FROM messages AS msg \
                               WHERE msg.session = message_aliases.session \
                                 AND msg.chat_jid = message_aliases.chat_jid \
                                 AND msg.id = message_aliases.canonical_id \
                                 AND msg.edited = -1)",
                [],
            )?;
        }
        alias_migration.commit()?;
        // Recover the ordering key of a pre-upgrade edit from its
        // saved send receipt, when a receipt matches the edit's
        // alias unambiguously (same edit id, same chat): the
        // backfill above proves such a row was edited but leaves
        // its key at 0, so without this an inbound edit made
        // earlier than the pre-upgrade edit would pass the
        // ordering guard and revert it. A receipt with a
        // millisecond key contributes it directly; a
        // second-precision receipt is ordered at the start of its
        // second, the same rule the session applies to keyless
        // receipts. Legacy edits with no matching receipt keep
        // key 0: their time cannot be recovered, and the
        // conservative unknown-state merge behavior remains their
        // policy. The pass is idempotent and runs on every open;
        // once a key is recovered it is never lowered.
        //
        // The key is a watermark of the newest edit known for a
        // message, not a claim about which body survived, so it
        // is recovered for rows the migration left unknown (-1)
        // as well as for proven rows (1): an unknown row whose
        // edit time is known must still refuse an older edit.
        // The receipt never promotes an unknown row back to
        // edited (1), though: a receipt plus an alias proves a
        // send happened, not that its body landed on this row,
        // because the stale branch of apply_edit records an alias
        // for an edit it refused to apply, and a merge can carry
        // an alias onto a body that never received the edit.
        {
            let mut alias_stmt = conn
                .prepare("SELECT session, chat_jid, alias_id, canonical_id FROM message_aliases")?;
            let aliases = alias_stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;
            let mut alias_rows: Vec<(String, String, String, String)> = Vec::new();
            for alias in aliases {
                alias_rows.push(alias?);
            }
            drop(alias_stmt);
            if !alias_rows.is_empty() {
                let mut receipt_stmt =
                    conn.prepare("SELECT session, result_json FROM operations")?;
                let receipts = receipt_stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?;
                // (session, canonical chat, edit id) -> best key:
                // several receipts can name one edit id (a retried
                // send), and the latest key is the edit's ordering
                // time. The receipt chat is canonicalized within
                // its session first: a send made under a lid thread
                // names the lid, while the alias lives under the
                // phone number chat after the merge, and a receipt
                // from another conversation must never match by
                // message id alone.
                let mut keys: std::collections::HashMap<(String, String, String), i64> =
                    std::collections::HashMap::new();
                for receipt in receipts {
                    let (op_session, raw) = receipt?;
                    let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
                        continue;
                    };
                    let (Some(message_id), Some(chat_jid), Some(timestamp_unix)) = (
                        value.get("message_id").and_then(|v| v.as_str()),
                        value.get("chat_jid").and_then(|v| v.as_str()),
                        value.get("timestamp_unix").and_then(|v| v.as_i64()),
                    ) else {
                        continue;
                    };
                    let Ok(parsed_chat) = Jid::parse(chat_jid) else {
                        continue;
                    };
                    let canonical_chat = canonical_chat_conn(&conn, &op_session, &parsed_chat)
                        .as_str()
                        .to_owned();
                    let key = value
                        .get("edit_timestamp_ms")
                        .and_then(|v| v.as_i64())
                        .unwrap_or_else(|| timestamp_unix.saturating_mul(1000));
                    let entry = keys
                        .entry((op_session, canonical_chat, message_id.to_owned()))
                        .or_insert(key);
                    if key > *entry {
                        *entry = key;
                    }
                }
                drop(receipt_stmt);
                for (session, chat_jid, alias_id, canonical_id) in &alias_rows {
                    let Some(key) =
                        keys.get(&(session.clone(), chat_jid.clone(), alias_id.clone()))
                    else {
                        continue;
                    };
                    conn.execute(
                        "UPDATE messages SET edit_ts = MAX(edit_ts, ?4) \
                         WHERE session = ?1 AND chat_jid = ?2 AND id = ?3 \
                           AND edited IN (1, -1)",
                        params![session, chat_jid, canonical_id, key],
                    )?;
                }
            }
        }
        Ok(Self {
            conn: Mutex::new(conn),
            db_anchor: None,
            chat_snapshots: Mutex::new(std::collections::HashMap::new()),
            snapshot_counter: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// The canonical form of a direct chat JID: the phone number
    /// form when this LID is a known alternate of one, otherwise the
    /// JID unchanged. Non-LID JIDs are returned as they are.
    fn canonical_chat(&self, session: &SessionId, chat: &Jid) -> Jid {
        if chat.kind() != JidKind::Lid {
            return chat.clone();
        }
        let conn = self.lock();
        canonical_chat_conn(&conn, session.as_str(), chat)
    }

    /// Every stored sender form that can denote the same contact as
    /// `sender`: the JID itself, its canonical form, and every LID
    /// that maps to that canonical form. Direct messages store the
    /// sender under the canonical (phone number) form once the
    /// pairing is known, while group senders keep the form they
    /// arrived in, so a sender filter given in either form must
    /// consider both.
    fn sender_match_forms(
        &self,
        session: &SessionId,
        sender: &Jid,
    ) -> Result<Vec<String>, StoreError> {
        let canonical = self.canonical_chat(session, sender);
        let mut forms: Vec<String> = vec![sender.as_str().to_owned()];
        if canonical.as_str() != sender.as_str() {
            forms.push(canonical.as_str().to_owned());
        }
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT lid FROM lid_pn_map WHERE session = ?1 AND pn = ?2")?;
        let rows = stmt.query_map(params![session.as_str(), canonical.as_str()], |row| {
            row.get::<_, String>(0)
        })?;
        for row in rows {
            let lid = row?;
            if !forms.contains(&lid) {
                forms.push(lid);
            }
        }
        Ok(forms)
    }

    /// Record the LID and phone number pairings a delivery
    /// carries, merging stored threads for each pairing learned
    /// for the first time. This is the same learn step
    /// `upsert_message` performs; an edit delivery needs it before
    /// its target is resolved, because resolving the target in the
    /// LID thread before the pairing is learned drops the edit
    /// when the stored copy lives in the phone number thread.
    pub fn learn_message_pairings(
        &self,
        session: &SessionId,
        msg: &NormalizedMessage,
    ) -> Result<(), StoreError> {
        let conn = self.lock();
        self.learn_lid_pn_pairs(&conn, session, msg)
    }

    /// Record the LID and phone number pairings a message carries,
    /// and merge the stored LID thread into the phone number thread
    /// for each pairing learned for the first time.
    fn learn_lid_pn_pairs(
        &self,
        conn: &Connection,
        session: &SessionId,
        msg: &NormalizedMessage,
    ) -> Result<(), StoreError> {
        for (lid, pn) in pairing_candidates(msg) {
            // The mapping insert and the thread merge commit in one
            // transaction: a failed merge must not leave a mapping
            // that sends reads to a thread the history never joined.
            let tx = conn.unchecked_transaction()?;
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO lid_pn_map (session, lid, pn) VALUES (?1, ?2, ?3)",
                params![session.as_str(), lid, pn],
            )?;
            if inserted > 0 {
                merge_lid_thread(&tx, session.as_str(), &lid, &pn)?;
            }
            tx.commit()?;
        }
        Ok(())
    }

    /// The staged form of `learn_lid_pn_pairs`: the same inserts
    /// and merges, performed inside the caller's transaction
    /// instead of one transaction per pairing, so the caller can
    /// judge the delivery on the alias state the merges actually
    /// produce and roll the whole thing back when it refuses the
    /// delivery. The outcome is identical by construction: it is
    /// the same code path that would persist the pairings.
    fn learn_lid_pn_pairs_staged(
        &self,
        tx: &Transaction,
        session: &SessionId,
        msg: &NormalizedMessage,
    ) -> Result<(), StoreError> {
        for (lid, pn) in pairing_candidates(msg) {
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO lid_pn_map (session, lid, pn) VALUES (?1, ?2, ?3)",
                params![session.as_str(), lid, pn],
            )?;
            if inserted > 0 {
                merge_lid_thread(tx, session.as_str(), &lid, &pn)?;
            }
        }
        Ok(())
    }

    fn lock_snapshots(&self) -> MutexGuard<'_, std::collections::HashMap<String, ChatSnapshot>> {
        self.chat_snapshots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let (conn, anchor) = open_database(path)?;
        let mut store = Self::init(conn)?;
        store.db_anchor = anchor;
        // The database holds credentials and message history: restrict it
        // to the owner. Best effort, matching the daemon data dir handling;
        // a failure here must not make an otherwise usable store unusable.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = path.as_os_str().to_owned();
                sidecar.push(suffix);
                let _ = std::fs::set_permissions(
                    std::path::PathBuf::from(sidecar),
                    std::fs::Permissions::from_mode(0o600),
                );
            }
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
        }
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::init(Connection::open_in_memory()?)
    }

    pub fn register_session(
        &self,
        id: &SessionId,
        autostart: bool,
    ) -> Result<SessionRecord, StoreError> {
        {
            let conn = self.lock();
            conn.execute(
                "INSERT OR IGNORE INTO sessions \
                 (id, own_jid, state, autostart, writes_enabled, created_unix) \
                 VALUES (?1, NULL, 'created', ?2, 0, ?3)",
                params![id.as_str(), i64::from(autostart), now_unix()],
            )?;
        }
        match self.session(id)? {
            Some(record) => Ok(record),
            None => Err(StoreError::NotFound(id.to_string())),
        }
    }

    /// Strict registration: insert the session row only when the id is
    /// absent, reporting whether this call inserted it. The plain
    /// INSERT runs under the store lock in this single call, so two
    /// racing callers cannot both observe the id as absent and both
    /// succeed: the primary key constraint rejects the second insert,
    /// which is mapped to `Ok(false)` instead of an error.
    pub fn register_session_strict(
        &self,
        id: &SessionId,
        autostart: bool,
    ) -> Result<bool, StoreError> {
        let conn = self.lock();
        match conn.execute(
            "INSERT INTO sessions \
             (id, own_jid, state, autostart, writes_enabled, created_unix) \
             VALUES (?1, NULL, 'created', ?2, 0, ?3)",
            params![id.as_str(), i64::from(autostart), now_unix()],
        ) {
            Ok(_) => Ok(true),
            Err(rusqlite::Error::SqliteFailure(failure, _))
                if failure.code == rusqlite::ffi::ErrorCode::ConstraintViolation =>
            {
                Ok(false)
            }
            Err(err) => Err(StoreError::from(err)),
        }
    }

    /// Register a session under a cap on the total number of
    /// sessions. The existence check, the count check, and the insert
    /// all run under one store lock acquisition, so two racing
    /// registrations of different new ids cannot both pass the count
    /// check and land past the cap. An id that already exists reports
    /// `RegisterOutcome::AlreadyExists` without touching the cap: no
    /// new row is inserted for it, at any count.
    pub fn register_session_with_limit(
        &self,
        id: &SessionId,
        autostart: bool,
        max_sessions: usize,
    ) -> Result<RegisterOutcome, StoreError> {
        let conn = self.lock();
        let exists = {
            let mut stmt = conn.prepare("SELECT COUNT(*) FROM sessions WHERE id = ?1")?;
            let mut rows = stmt.query(params![id.as_str()])?;
            match rows.next()? {
                Some(row) => row.get::<_, i64>(0)? > 0,
                None => false,
            }
        };
        if exists {
            return Ok(RegisterOutcome::AlreadyExists);
        }
        let count = {
            let mut stmt = conn.prepare("SELECT COUNT(*) FROM sessions")?;
            let mut rows = stmt.query([])?;
            match rows.next()? {
                Some(row) => row.get::<_, i64>(0)?,
                None => 0,
            }
        };
        if usize::try_from(count).unwrap_or(usize::MAX) >= max_sessions {
            return Ok(RegisterOutcome::LimitReached);
        }
        conn.execute(
            "INSERT INTO sessions \
             (id, own_jid, state, autostart, writes_enabled, created_unix) \
             VALUES (?1, NULL, 'created', ?2, 0, ?3)",
            params![id.as_str(), i64::from(autostart), now_unix()],
        )?;
        Ok(RegisterOutcome::Inserted)
    }

    pub fn session(&self, id: &SessionId) -> Result<Option<SessionRecord>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, own_jid, state, autostart, writes_enabled, created_unix \
             FROM sessions WHERE id = ?1",
        )?;
        let mut rows = stmt.query_map(params![id.as_str()], row_session)?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    pub fn list_sessions(&self) -> Result<Vec<SessionRecord>, StoreError> {
        Ok(self.list_sessions_page(usize::MAX, None)?.items)
    }

    /// Sessions are ordered by session id ascending. The cursor is the
    /// session id of the last record of the previous page.
    pub fn list_sessions_page(
        &self,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Page<SessionRecord>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, own_jid, state, autostart, writes_enabled, created_unix \
             FROM sessions WHERE (?1 IS NULL OR id > ?1) ORDER BY id ASC LIMIT ?2",
        )?;
        let fetch = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let rows = stmt.query_map(params![cursor, fetch], row_session)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        let next_cursor = if out.len() > limit {
            out.truncate(limit);
            out.last().map(|record| record.id.as_str().to_owned())
        } else {
            None
        };
        Ok(Page {
            items: out,
            next_cursor,
        })
    }

    pub fn set_session_state(
        &self,
        id: &SessionId,
        state: &str,
        own_jid: Option<&Jid>,
    ) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE sessions SET state = ?2, \
             own_jid = COALESCE(?3, own_jid) WHERE id = ?1",
            params![id.as_str(), state, own_jid.map(|j| j.as_str())],
        )?;
        Ok(())
    }

    pub fn set_writes_enabled(&self, id: &SessionId, enabled: bool) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE sessions SET writes_enabled = ?2 WHERE id = ?1",
            params![id.as_str(), i64::from(enabled)],
        )?;
        Ok(())
    }

    pub fn remove_session(&self, id: &SessionId) -> Result<(), StoreError> {
        let conn = self.lock();
        // One transaction for the whole removal: a failure midway
        // must not leave part of the session's history deleted and
        // part retained.
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM messages_fts WHERE session = ?1",
            params![id.as_str()],
        )?;
        tx.execute(
            "DELETE FROM messages WHERE session = ?1",
            params![id.as_str()],
        )?;
        tx.execute("DELETE FROM chats WHERE session = ?1", params![id.as_str()])?;
        tx.execute(
            "DELETE FROM message_aliases WHERE session = ?1",
            params![id.as_str()],
        )?;
        tx.execute(
            "DELETE FROM superseded_edits WHERE session = ?1",
            params![id.as_str()],
        )?;
        tx.execute(
            "DELETE FROM lid_pn_map WHERE session = ?1",
            params![id.as_str()],
        )?;
        tx.execute(
            "DELETE FROM tokens WHERE session = ?1",
            params![id.as_str()],
        )?;
        tx.execute(
            "DELETE FROM operations WHERE session = ?1",
            params![id.as_str()],
        )?;
        tx.execute("DELETE FROM audit WHERE session = ?1", params![id.as_str()])?;
        tx.execute(
            "DELETE FROM session_meta WHERE session = ?1",
            params![id.as_str()],
        )?;
        tx.execute("DELETE FROM sessions WHERE id = ?1", params![id.as_str()])?;
        tx.commit()?;
        Ok(())
    }

    pub fn set_chat_name(
        &self,
        session: &SessionId,
        chat: &Jid,
        name: &str,
    ) -> Result<(), StoreError> {
        let resolved = self.canonical_chat(session, chat);
        let chat = &resolved;
        let conn = self.lock();
        conn.execute(
            "INSERT INTO chats (session, jid, kind, name, last_ts, last_preview) \
             VALUES (?1, ?2, ?3, ?4, NULL, NULL) \
             ON CONFLICT (session, jid) DO UPDATE SET name = excluded.name",
            params![
                session.as_str(),
                chat.as_str(),
                chat_kind_str(chat_kind_of(chat)),
                name
            ],
        )?;
        Ok(())
    }

    /// Record a chat the session is known to take part in, without
    /// touching an existing row: group membership is learned from
    /// joins, creates, and info fetches long before (or without)
    /// any message being stored in the chat.
    pub fn ensure_chat(&self, session: &SessionId, chat: &Jid) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO chats (session, jid, kind, name, last_ts, last_preview) \
             VALUES (?1, ?2, ?3, NULL, NULL, NULL) \
             ON CONFLICT (session, jid) DO NOTHING",
            params![
                session.as_str(),
                chat.as_str(),
                chat_kind_str(chat_kind_of(chat)),
            ],
        )?;
        Ok(())
    }

    /// Store or update one delivered message. Returns whether
    /// the delivered body is the body now stored: false exactly
    /// when a marked edit protected a different stored body
    /// against this delivery, so the caller can tell a stored
    /// delivery apart from a rejected replay.
    pub fn upsert_message(
        &self,
        session: &SessionId,
        msg: &NormalizedMessage,
    ) -> Result<bool, StoreError> {
        let media_json = match &msg.media {
            Some(media) => Some(serde_json::to_string(media)?),
            None => None,
        };
        let read_flag: i64 = i64::from(msg.is_from_me);
        let conn = self.lock();
        self.learn_lid_pn_pairs(&conn, session, msg)?;
        let chat_jid = canonical_chat_conn(&conn, session.as_str(), &msg.chat_jid);
        // The stored timestamp of an existing row, read before
        // the upsert rewrites it: a delivery that corrects the
        // timestamp (the original of a message first stored by an
        // edit fallback at the edit's time) invalidates the chat
        // row the usual rise only update maintains.
        let prior_ts: Option<i64> = conn
            .query_row(
                "SELECT ts FROM messages \
                 WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
                params![session.as_str(), chat_jid.as_str(), msg.id.0],
                |row| row.get(0),
            )
            .ok();
        let sender_jid = if chat_kind_of(&msg.chat_jid) == ChatKind::Dm {
            canonical_chat_conn(&conn, session.as_str(), &msg.sender_jid)
        } else {
            msg.sender_jid.clone()
        };
        // Body rule for a conflicting redelivery: deliveries that
        // carry an edit signal are routed to apply_edit by the
        // session actor and never reach this upsert, so an upsert
        // can never supersede a row that is already marked edited:
        // a different incoming body for such a row is a stale
        // redelivery of the pre-edit original and the marked body
        // stands. The marker has two strengths: 1 is a confirmed
        // edit, 2 is a merge inferred winner (see merge_lid_thread);
        // both protect the body here, and a replay never promotes
        // an inferred winner to a confirmed edit. A genuine second edit arrives through apply_edit,
        // which does supersede it. For a row that is not
        // marked edited, a changed incoming body still updates the
        // row in place, and the change marks the row edited, so a
        // body delivered by upsert counts as an edit when a later
        // thread merge or replay decides which copy survives. One
        // exception: filling a body that was stored empty (a media
        // caption arriving on a redelivery of a message first
        // stored without one) is enrichment, not an edit, and does
        // not mark the row, so it cannot outrank a confirmed edit
        // in a later merge.
        // The protection covers the whole row, not only the body:
        // kind, media, sender, direction and quoted target are
        // fixed when a message is sent, so a redelivery whose body
        // is refused for a marked row must not replace them either,
        // or the stored record mixes the marked version's body
        // with the stale version's metadata. Two fields still
        // update on a marked row: ts, because a redelivery can
        // correct it (the original arriving after an edit fallback
        // stored the row at the edit time, with the chat row
        // recomputed below), and read_flag, which only ever rises.
        // A stored quoted target is never replaced on a marked
        // row, but a missing one is filled: a fallback row stored
        // from a protocol edit envelope carries no quoted target
        // (the envelope extraction reads none), so the original's
        // arrival restores it, the same enrichment as filling a
        // body that was stored empty.
        conn.execute(
            "INSERT INTO messages \
             (session, chat_jid, id, sender_jid, ts, kind, body, media_json, \
              is_from_me, quoted_id, read_flag) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
             ON CONFLICT (session, chat_jid, id) DO UPDATE SET \
              sender_jid = CASE WHEN messages.edited IN (1, 2) \
                                  THEN messages.sender_jid \
                                  ELSE excluded.sender_jid END, \
              ts = excluded.ts, \
              kind = CASE WHEN messages.edited IN (1, 2) THEN messages.kind \
                          ELSE excluded.kind END, \
              body = CASE WHEN messages.edited IN (1, 2) THEN messages.body \
                          ELSE excluded.body END, \
              body_ts = CASE WHEN messages.edited IN (1, 2) THEN messages.body_ts \
                             WHEN excluded.body IS NOT messages.body THEN 0 \
                             ELSE messages.body_ts END, \
              media_json = CASE WHEN messages.edited IN (1, 2) \
                                  THEN messages.media_json \
                                  ELSE excluded.media_json END, \
              is_from_me = CASE WHEN messages.edited IN (1, 2) \
                                  THEN messages.is_from_me \
                                  ELSE excluded.is_from_me END, \
              quoted_id = CASE WHEN messages.edited IN (1, 2) \
                                  THEN COALESCE(messages.quoted_id, excluded.quoted_id) \
                                  ELSE excluded.quoted_id END, \
              edited = CASE WHEN messages.edited IN (1, 2) THEN messages.edited \
                            WHEN messages.body IS NOT NULL \
                             AND excluded.body IS NOT messages.body THEN 1 \
                            ELSE messages.edited END, \
              read_flag = MAX(messages.read_flag, excluded.read_flag)",
            params![
                session.as_str(),
                chat_jid.as_str(),
                msg.id.0,
                sender_jid.as_str(),
                msg.timestamp_unix,
                kind_str(msg.kind),
                msg.body,
                media_json,
                i64::from(msg.is_from_me),
                msg.quoted_id.as_ref().map(|q| q.0.as_str()),
                read_flag,
            ],
        )?;
        // The stored body is the surviving one: it differs from the
        // delivered body exactly when the rule above protected a
        // marked edit, and the chat preview and the search row must
        // follow the survivor, not the stale delivery. The column is
        // nullable, so it is read as an option: a stored NULL is a
        // real survivor (no body), not a lookup failure, and it must
        // not fall back to the delivered body.
        let surviving_body: Option<String> = conn.query_row(
            "SELECT body FROM messages \
             WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
            params![session.as_str(), chat_jid.as_str(), msg.id.0],
            |row| row.get(0),
        )?;
        let preview: Option<String> = surviving_body
            .as_ref()
            .map(|body| body.chars().take(120).collect());
        conn.execute(
            "INSERT INTO chats (session, jid, kind, name, last_ts, last_preview) \
             VALUES (?1, ?2, ?3, NULL, ?4, ?5) \
             ON CONFLICT (session, jid) DO UPDATE SET \
              kind = excluded.kind, \
              last_ts = CASE WHEN COALESCE(chats.last_ts, -1) <= excluded.last_ts \
                            THEN excluded.last_ts ELSE chats.last_ts END, \
              last_preview = CASE WHEN COALESCE(chats.last_ts, -1) <= excluded.last_ts \
                            THEN excluded.last_preview ELSE chats.last_preview END",
            params![
                session.as_str(),
                chat_jid.as_str(),
                chat_kind_str(chat_kind_of(&chat_jid)),
                msg.timestamp_unix,
                preview,
            ],
        )?;
        conn.execute(
            "DELETE FROM messages_fts WHERE session = ?1 AND chat_jid = ?2 AND msg_id = ?3",
            params![session.as_str(), chat_jid.as_str(), msg.id.0],
        )?;
        if let Some(body) = &surviving_body {
            if !body.is_empty() {
                conn.execute(
                    "INSERT INTO messages_fts (session, chat_jid, msg_id, body) \
                     VALUES (?1, ?2, ?3, ?4)",
                    params![session.as_str(), chat_jid.as_str(), msg.id.0, body],
                )?;
            }
        }
        // A corrected timestamp can move this row out of the
        // newest position the chat update above maintained by
        // rising only: recompute the chat row from the newest
        // stored message, the same source apply_edit uses.
        if let Some(prior) = prior_ts {
            if prior != msg.timestamp_unix {
                let newest: Option<(Option<String>, i64)> = conn
                    .query_row(
                        "SELECT body, ts FROM messages \
                         WHERE session = ?1 AND chat_jid = ?2 \
                         ORDER BY ts DESC, rowid DESC LIMIT 1",
                        params![session.as_str(), chat_jid.as_str()],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .ok();
                if let Some((body, ts)) = newest {
                    let newest_preview: Option<String> =
                        body.as_ref().map(|text| text.chars().take(120).collect());
                    conn.execute(
                        "UPDATE chats SET last_ts = ?3, last_preview = ?4 \
                         WHERE session = ?1 AND jid = ?2",
                        params![session.as_str(), chat_jid.as_str(), ts, newest_preview],
                    )?;
                }
            }
        }
        Ok(surviving_body == msg.body)
    }

    /// Store a message that arrived as an edit whose target was
    /// never stored (the fallback for an edit that precedes its
    /// original, as history sync presents it), recording it as an
    /// edit in the same transaction: the row is inserted, marked
    /// edited, and the edit id alias is recorded atomically, so a
    /// stop midway cannot leave an unmarked row carrying the
    /// edited body for a later original delivery to overwrite and
    /// claim as the protected edit. The insert otherwise follows
    /// the same rules as `upsert_message`. Returns whether this
    /// edit's body is the body now stored: false when the edit
    /// was refused as stale or is a redelivery of an edit that
    /// already landed, so the caller can tell a stored edit apart
    /// from a refused one.
    pub fn upsert_edited_message(
        &self,
        session: &SessionId,
        msg: &NormalizedMessage,
        edit_id: Option<&MessageId>,
    ) -> Result<bool, StoreError> {
        let media_json = match &msg.media {
            Some(media) => Some(serde_json::to_string(media)?),
            None => None,
        };
        let read_flag: i64 = i64::from(msg.is_from_me);
        let conn = self.lock();
        // A bodyless delivery addressed through an unproven,
        // unconfirmed alias is refused outright (the same guard
        // runs again inside the transaction below), and the
        // refusal must come before pairing discovery: learning
        // a pairing from a refused delivery would commit a
        // merge the delivery was never entitled to cause. The
        // pre-check looks in the chat the delivery addresses
        // and in both chats of every pairing the delivery
        // itself would teach, which is where a carried alias
        // lives when the delivery is addressed to the LID
        // form, and it also refuses the alias the merge would
        // mark only once the pairing commits; the
        // in-transaction guard still covers anything left
        // over.
        if msg.body.is_none() {
            // The pairings this delivery would teach, derived
            // with the same direction gating pairing discovery
            // uses: the sender pair always, the chat pair with
            // the sender alt on incoming deliveries, the chat
            // pair with the recipient alt on outgoing ones.
            let mut taught_pairs: Vec<(String, String)> = Vec::new();
            if let Some(alt) = &msg.sender_alt {
                if let Some(pair) = lid_pn_pair(&msg.sender_jid, alt) {
                    taught_pairs.push(pair);
                }
                if !msg.is_from_me {
                    if let Some(pair) = lid_pn_pair(&msg.chat_jid, alt) {
                        taught_pairs.push(pair);
                    }
                }
            }
            if let Some(alt) = &msg.recipient_alt {
                if msg.is_from_me {
                    if let Some(pair) = lid_pn_pair(&msg.chat_jid, alt) {
                        taught_pairs.push(pair);
                    }
                }
            }
            // The refusal probes are scoped to the chats this
            // delivery's own alias decision can touch: the
            // pairings involving the addressed chat, plus any
            // pairing whose phone number side is the addressed
            // conversation's canonical chat (a second LID form
            // of the same contact, taught through the sender
            // of a delivery in the first form's chat). Every
            // other pairing that can carry this delivery's
            // alias involves the addressed chat (the chat pair,
            // and in a direct chat the sender pair, where the
            // sender is the chat's other party). A pairing the
            // delivery teaches for a different conversation,
            // such as a group sender's own direct chat or the
            // account's own pairing on an outgoing delivery,
            // is still learned below, but an alias recorded
            // there must not refuse this delivery.
            let canonical_addressed = canonical_chat_conn(&conn, session.as_str(), &msg.chat_jid);
            // The phone number sides of the addressed
            // conversation itself: pairings involving the
            // addressed chat, and the canonical chat when it
            // is a phone number. A delivery can teach a
            // second LID form of the same contact through its
            // sender; that pairing shares this phone number
            // side even though it does not involve the
            // addressed JID.
            let mut addressed_pns: Vec<&str> = taught_pairs
                .iter()
                .filter(|(lid, pn)| lid == msg.chat_jid.as_str() || pn == msg.chat_jid.as_str())
                .map(|(_, pn)| pn.as_str())
                .collect();
            if canonical_addressed.kind() == JidKind::User {
                addressed_pns.push(canonical_addressed.as_str());
            }
            let probe_pairs: Vec<(String, String)> = taught_pairs
                .iter()
                .filter(|(lid, pn)| {
                    lid == msg.chat_jid.as_str()
                        || pn == msg.chat_jid.as_str()
                        || addressed_pns.contains(&pn.as_str())
                })
                .cloned()
                .collect();
            let mut probe_chats: Vec<String> = vec![canonical_addressed.as_str().to_owned()];
            for (lid, pn) in &probe_pairs {
                probe_chats.push(lid.clone());
                probe_chats.push(pn.clone());
            }
            // Both ids the delivery can be refused for: the
            // address it arrives under and the distinct edit id
            // it names, which the in-transaction alias gate
            // adjudicates the same way.
            let mut candidate_ids: Vec<&str> = vec![msg.id.0.as_str()];
            if let Some(edit_id) = edit_id {
                if edit_id.0 != msg.id.0 {
                    candidate_ids.push(edit_id.0.as_str());
                }
            }
            for candidate_id in candidate_ids {
                for probe_chat in &probe_chats {
                    let addressed: Option<(String, i64, i64)> = match conn.query_row(
                        "SELECT canonical_id, unproven, confirmed FROM message_aliases \
                         WHERE session = ?1 AND chat_jid = ?2 AND alias_id = ?3",
                        params![session.as_str(), probe_chat, candidate_id],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    ) {
                        Ok(found) => Some(found),
                        Err(rusqlite::Error::QueryReturnedNoRows) => None,
                        Err(err) => return Err(err.into()),
                    };
                    if let Some((canonical_id, unproven, confirmed)) = addressed {
                        if canonical_id != candidate_id && unproven != 0 && confirmed == 0 {
                            // The address alias is judged on
                            // the state the merge produces: when
                            // a pairing this delivery teaches
                            // holds the same alias on its LID
                            // side, the merge confirms it there
                            // before moving it, either because
                            // it is already confirmed or because
                            // its LID row is proven edited, and
                            // the collision resolves the phone
                            // number alias to confirmed, so the
                            // in-transaction guard accepts the
                            // delivery and it is not refused
                            // here. A distinct edit id is
                            // judged separately, on its own
                            // flags, in its own pass below.
                            let mut merge_confirms = false;
                            if candidate_id == msg.id.0.as_str() {
                                for (lid, _) in &probe_pairs {
                                    let lid_flags: Option<i64> = conn
                                        .query_row(
                                            "SELECT confirmed FROM message_aliases \
                                             WHERE session = ?1 AND chat_jid = ?2 \
                                               AND alias_id = ?3 AND canonical_id = ?4",
                                            params![
                                                session.as_str(),
                                                lid,
                                                candidate_id,
                                                canonical_id
                                            ],
                                            |row| row.get(0),
                                        )
                                        .ok();
                                    let lid_edited: Option<i64> = conn
                                        .query_row(
                                            "SELECT edited FROM messages \
                                             WHERE session = ?1 AND chat_jid = ?2 \
                                               AND id = ?3",
                                            params![session.as_str(), lid, canonical_id],
                                            |row| row.get(0),
                                        )
                                        .ok();
                                    if lid_flags == Some(1)
                                        || (lid_flags.is_some() && lid_edited == Some(1))
                                    {
                                        merge_confirms = true;
                                        break;
                                    }
                                }
                            }
                            if !merge_confirms {
                                return Ok(false);
                            }
                        }
                    }
                }
                // An alias that still sits unmarked in the LID
                // chat of a pairing this delivery would teach
                // is refused too when its target row is unknown
                // on the phone number side: the merge would
                // move it onto that row and mark it unproven in
                // the same commit, so the in-transaction guard
                // would refuse it, but only after the pairing
                // and merge had committed.
                for (lid, pn) in &probe_pairs {
                    let in_lid_chat: Option<(String, i64)> = match conn.query_row(
                        "SELECT canonical_id, confirmed FROM message_aliases \
                         WHERE session = ?1 AND chat_jid = ?2 AND alias_id = ?3",
                        params![session.as_str(), lid, candidate_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    ) {
                        Ok(found) => Some(found),
                        Err(rusqlite::Error::QueryReturnedNoRows) => None,
                        Err(err) => return Err(err.into()),
                    };
                    if let Some((canonical_id, confirmed)) = in_lid_chat {
                        if canonical_id != candidate_id && confirmed == 0 {
                            let target_edited: Option<i64> = conn
                                .query_row(
                                    "SELECT edited FROM messages \
                                     WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
                                    params![session.as_str(), pn, canonical_id],
                                    |row| row.get(0),
                                )
                                .ok();
                            // The merge confirms the aliases
                            // of a LID row it proved edited
                            // before moving them, so an alias
                            // whose own LID row is edited does
                            // not stay unproven through the
                            // merge and is not refused.
                            let lid_edited: Option<i64> = conn
                                .query_row(
                                    "SELECT edited FROM messages \
                                     WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
                                    params![session.as_str(), lid, canonical_id],
                                    |row| row.get(0),
                                )
                                .ok();
                            if target_edited == Some(-1) && lid_edited != Some(1) {
                                return Ok(false);
                            }
                        }
                    }
                }
            }
        }
        self.learn_lid_pn_pairs(&conn, session, msg)?;
        let chat_jid = canonical_chat_conn(&conn, session.as_str(), &msg.chat_jid);
        let sender_jid = if chat_kind_of(&msg.chat_jid) == ChatKind::Dm {
            canonical_chat_conn(&conn, session.as_str(), &msg.sender_jid)
        } else {
            msg.sender_jid.clone()
        };
        let tx = conn.unchecked_transaction()?;
        // Recheck the edit ordering guard inside this transaction:
        // the caller's target miss and this write are separate
        // store operations, so another writer may have landed this
        // same edit, or a different edit of the same target, in
        // between. An edit id that is already recorded is a
        // redelivery and must no-op here too, not just in
        // apply_edit. A target row that now exists was created by
        // a different edit: this edit is fresh (its id is not
        // recorded), so its body applies to that row exactly as
        // apply_edit would have applied it, instead of keeping
        // the other edit's body while recording this edit's alias
        // as if it had landed.
        // The target is resolved again inside this transaction:
        // the caller's miss and this write are separate store
        // operations, so the edit this delivery's target names
        // may have landed through the fallback in between and
        // recorded the target as an alias of the row it inserted.
        // Writing to the canonical row keeps one row per message
        // instead of inserting a second row under the edit id.
        let canonical_target: Option<String> = tx
            .query_row(
                "SELECT canonical_id FROM message_aliases \
                 WHERE session = ?1 AND chat_jid = ?2 AND alias_id = ?3",
                params![session.as_str(), chat_jid.as_str(), msg.id.0],
                |row| row.get(0),
            )
            .ok();
        let target_id: &str = match &canonical_target {
            Some(canonical) if canonical != &msg.id.0 => canonical.as_str(),
            _ => msg.id.0.as_str(),
        };
        // A bodyless delivery that only reaches its target
        // through an unproven alias stores no body, so it must
        // not mark the target row or advance its watermark
        // either: the carried alias bodyless guard below only
        // runs for a distinct edit id, so a delivery addressed
        // under the alias id itself (or with no edit id) would
        // otherwise mark an unknown row edited without writing
        // anything. Refuse it before any row or alias write. A
        // readable delivery through the same alias, including
        // an empty body, keeps the normal ordering checks.
        if msg.body.is_none() {
            if let Some(canonical) = &canonical_target {
                if canonical != &msg.id.0 {
                    let alias_flags: Option<(i64, i64)> = tx
                        .query_row(
                            "SELECT unproven, confirmed FROM message_aliases \
                             WHERE session = ?1 AND chat_jid = ?2 AND alias_id = ?3",
                            params![session.as_str(), chat_jid.as_str(), msg.id.0],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .ok();
                    if let Some((alias_unproven, alias_confirmed)) = alias_flags {
                        if alias_unproven != 0 && alias_confirmed == 0 {
                            return Ok(false);
                        }
                    }
                }
            }
        }
        // The alias check follows the same ruling as apply_edit:
        // an alias recorded against this target proves the edit
        // landed, except an alias marked unproven at open (one
        // sitting in a chat a recorded pairing names as its
        // phone number side, where a pre-upgrade merge may have
        // carried it onto a body that never received the edit)
        // where the target row itself shows the edit is not the
        // one stored: the row is still unknown (-1), or the
        // delivery's ordering key beats the stored body's own
        // key (the key of the edit that produced the body now
        // stored; a body written without a key has none, so no
        // key beats it, and the watermark, which can describe
        // an earlier edit the body never came from, is not
        // compared here). That alias is demoted and the
        // delivery is decided by the target row checks below
        // instead. The check is scoped to this chat, so an
        // alias with the same id in another conversation never
        // matches here.
        let mut carried_alias = false;
        if let Some(edit_id) = edit_id {
            if edit_id.0 != msg.id.0 {
                let already: Option<(String, i64, i64)> = tx
                    .query_row(
                        "SELECT canonical_id, unproven, confirmed FROM message_aliases \
                         WHERE session = ?1 AND chat_jid = ?2 AND alias_id = ?3",
                        params![session.as_str(), chat_jid.as_str(), edit_id.0],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .ok();
                if let Some((alias_target, alias_unproven, alias_confirmed)) = already {
                    let row_state: Option<(i64, i64)> = tx
                        .query_row(
                            "SELECT edited, body_ts FROM messages \
                             WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
                            params![session.as_str(), chat_jid.as_str(), target_id],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .ok();
                    let unproven = alias_unproven != 0
                        && alias_confirmed == 0
                        && alias_target == target_id
                        && match row_state {
                            Some((edited, body_key)) => {
                                edited == -1 || (body_key > 0 && msg.edit_order_key() > body_key)
                            }
                            None => false,
                        };
                    if !unproven {
                        return Ok(false);
                    }
                    carried_alias = true;
                }
            }
        }
        let target_exists: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM messages \
             WHERE session = ?1 AND chat_jid = ?2 AND id = ?3)",
            params![session.as_str(), chat_jid.as_str(), target_id],
            |row| row.get::<_, i64>(0),
        )? != 0;
        // Edit ordering guard, the same rule apply_edit_at enforces:
        // the fallback message carries its edit ordering key, and
        // an edit older than the last edit applied to this target
        // must not revert it. The stale edit's alias is still
        // recorded below, so its redelivery no-ops on the alias
        // check instead of being re-evaluated.
        let order_key = msg.edit_order_key();
        let mut exact_replay = false;
        let mut stored_edit_ts = 0_i64;
        let stale_edit = if target_exists {
            let stored_row: (i64, Option<String>) = tx.query_row(
                "SELECT edit_ts, body FROM messages \
                 WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
                params![session.as_str(), chat_jid.as_str(), target_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            let (stored_ts, stored_body) = stored_row;
            stored_edit_ts = stored_ts;
            // A bodyless delivery through a carried alias
            // stores no body, so it must not mark or confirm
            // the row either: the unknown row stays unknown.
            // This check comes before the body comparison
            // below, where a bodyless stored row would
            // otherwise compare equal (None == None).
            if carried_alias && msg.body.is_none() {
                return Ok(false);
            }
            // The unproven carried alias falls through to here:
            // a delivery whose body already equals the stored
            // body changed nothing, so it reports not stored
            // like the normal path's duplicate outcome. Its key
            // still advances the watermark, as in the normal
            // path: the stored body is this edit's body, and an
            // unmoved watermark would let an older edit of the
            // same row pass the guard later.
            if carried_alias && stored_body == msg.body {
                if order_key > stored_edit_ts {
                    tx.execute(
                        "UPDATE messages SET edit_ts = ?4 \
                         WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
                        params![session.as_str(), chat_jid.as_str(), target_id, order_key],
                    )?;
                }
                // The stored body is this edit's body, so the
                // alias is proven now, as on the apply path.
                if let Some(edit_id) = edit_id {
                    tx.execute(
                        "UPDATE message_aliases SET unproven = 0, confirmed = 1 \
                         WHERE session = ?1 AND chat_jid = ?2 AND alias_id = ?3",
                        params![session.as_str(), chat_jid.as_str(), edit_id.0],
                    )?;
                }
                tx.commit()?;
                return Ok(false);
            }
            // A carried alias whose body a merge recorded as
            // superseded at the stored key was already
            // adjudicated against this row: report not stored,
            // like the normal path. The record names no edit
            // id, so the refusal does not confirm the alias
            // that presented it. Only a keyed record counts
            // here: an unkeyed record may claim a key the
            // discarded body never had.
            if carried_alias
                && order_key == stored_edit_ts
                && stored_body != msg.body
                && tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM superseded_edits \
                     WHERE session = ?1 AND chat_jid = ?2 AND msg_id = ?3 \
                       AND edit_ts = ?4 AND body_hash = ?5 AND keyed = 1)",
                    params![
                        session.as_str(),
                        chat_jid.as_str(),
                        target_id,
                        order_key,
                        hash_token(msg.body.as_deref().unwrap_or_default())
                    ],
                    |row| row.get::<_, i64>(0),
                )? != 0
            {
                tx.commit()?;
                return Ok(false);
            }
            // The same exact replay rules the normal edit path
            // applies: a delivery with no distinct edit id whose
            // key and body match what is already stored (or a body
            // a merge superseded at that key) changed nothing, so
            // it reports not stored instead of being presented as
            // a new change.
            let no_distinct_id = edit_id.is_none_or(|edit| edit.0 == target_id);
            exact_replay = no_distinct_id
                && order_key == stored_edit_ts
                && (msg.body == stored_body
                    || (msg.body.is_some()
                        && stored_body != msg.body
                        && tx.query_row(
                            "SELECT EXISTS (SELECT 1 FROM superseded_edits \
                             WHERE session = ?1 AND chat_jid = ?2 AND msg_id = ?3 \
                               AND edit_ts = ?4 AND body_hash = ?5)",
                            params![
                                session.as_str(),
                                chat_jid.as_str(),
                                target_id,
                                order_key,
                                hash_token(msg.body.as_deref().unwrap_or_default())
                            ],
                            |row| row.get::<_, i64>(0),
                        )? != 0));
            order_key < stored_edit_ts
        } else {
            false
        };
        if exact_replay {
            return Ok(false);
        }
        if target_exists {
            if stale_edit {
                // No body or marker change: the newer edit stands.
            } else if let Some(body) = &msg.body {
                tx.execute(
                    "UPDATE messages SET body = ?4, edited = 1, \
                     edit_ts = MAX(edit_ts, ?5), body_ts = ?5 \
                     WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
                    params![
                        session.as_str(),
                        chat_jid.as_str(),
                        target_id,
                        body,
                        order_key
                    ],
                )?;
            } else {
                tx.execute(
                    "UPDATE messages SET edited = 1, \
                     edit_ts = MAX(edit_ts, ?4) \
                     WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
                    params![session.as_str(), chat_jid.as_str(), target_id, order_key],
                )?;
            }
        } else {
            tx.execute(
                "INSERT INTO messages \
                 (session, chat_jid, id, sender_jid, ts, kind, body, media_json, \
                  is_from_me, quoted_id, read_flag, edited, edit_ts, body_ts) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, ?12, ?12)",
                params![
                    session.as_str(),
                    chat_jid.as_str(),
                    target_id,
                    sender_jid.as_str(),
                    msg.timestamp_unix,
                    kind_str(msg.kind),
                    msg.body,
                    media_json,
                    i64::from(msg.is_from_me),
                    msg.quoted_id.as_ref().map(|q| q.0.as_str()),
                    read_flag,
                    order_key,
                ],
            )?;
        }
        // The watermark advanced: superseded records from older
        // keys are dropped, as in the normal edit path.
        if target_exists && order_key > stored_edit_ts {
            tx.execute(
                "DELETE FROM superseded_edits \
                 WHERE session = ?1 AND chat_jid = ?2 AND msg_id = ?3 \
                   AND edit_ts < ?4",
                params![session.as_str(), chat_jid.as_str(), target_id, order_key],
            )?;
        }
        if let Some(edit_id) = edit_id {
            if edit_id.0 != msg.id.0 {
                tx.execute(
                    "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                     VALUES (?1, ?2, ?3, ?4) \
                     ON CONFLICT (session, chat_jid, alias_id) \
                     DO UPDATE SET canonical_id = excluded.canonical_id",
                    params![session.as_str(), chat_jid.as_str(), edit_id.0, target_id],
                )?;
                // The alias recorded here can be shadowed by a
                // legacy envelope row under the same id: reconcile
                // it on this path too.
                delete_confirmed_envelope_row(
                    &tx,
                    session.as_str(),
                    chat_jid.as_str(),
                    &edit_id.0,
                )?;
            }
        }
        // Every distinct alias recorded or resolved here was
        // just adjudicated by this code: its edit landed, or
        // the ordering guard refused it as stale. Confirm it,
        // as in apply_edit, so the reopen marking pass never
        // reclassifies a decision this code made. A same id
        // delivery adjudicates no alias: the insert above is
        // skipped for it, so its refusal must not confirm a
        // pre-existing alias it never recorded, which would
        // block a later legitimate correction through that
        // alias.
        if let Some(edit_id) = edit_id.filter(|edit| edit.0 != msg.id.0) {
            tx.execute(
                "UPDATE message_aliases SET unproven = 0, confirmed = 1 \
                 WHERE session = ?1 AND chat_jid = ?2 AND alias_id = ?3",
                params![session.as_str(), chat_jid.as_str(), edit_id.0],
            )?;
        }
        let surviving_body: Option<String> = tx.query_row(
            "SELECT body FROM messages \
             WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
            params![session.as_str(), chat_jid.as_str(), target_id],
            |row| row.get(0),
        )?;
        let preview: Option<String> = surviving_body
            .as_ref()
            .map(|body| body.chars().take(120).collect());
        if target_exists {
            // The row kept its original timestamp, so refresh the
            // chat row from the newest stored message, the same
            // source apply_edit uses, instead of the delivery time,
            // with the same preview rule: timestamp descending,
            // arrival order (rowid) breaking exact ties.
            let newest: Option<(Option<String>, i64)> = tx
                .query_row(
                    "SELECT body, ts FROM messages \
                     WHERE session = ?1 AND chat_jid = ?2 \
                     ORDER BY ts DESC, rowid DESC LIMIT 1",
                    params![session.as_str(), chat_jid.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .ok();
            if let Some((body, ts)) = newest {
                let newest_preview: Option<String> =
                    body.as_ref().map(|text| text.chars().take(120).collect());
                tx.execute(
                    "UPDATE chats SET last_ts = ?3, last_preview = ?4 \
                     WHERE session = ?1 AND jid = ?2",
                    params![session.as_str(), chat_jid.as_str(), ts, newest_preview],
                )?;
            }
        } else {
            tx.execute(
                "INSERT INTO chats (session, jid, kind, name, last_ts, last_preview) \
                 VALUES (?1, ?2, ?3, NULL, ?4, ?5) \
                 ON CONFLICT (session, jid) DO UPDATE SET \
                  kind = excluded.kind, \
                  last_ts = CASE WHEN COALESCE(chats.last_ts, -1) <= excluded.last_ts \
                                THEN excluded.last_ts ELSE chats.last_ts END, \
                  last_preview = CASE WHEN COALESCE(chats.last_ts, -1) <= excluded.last_ts \
                                THEN excluded.last_preview ELSE chats.last_preview END",
                params![
                    session.as_str(),
                    chat_jid.as_str(),
                    chat_kind_str(chat_kind_of(&chat_jid)),
                    msg.timestamp_unix,
                    preview,
                ],
            )?;
        }
        tx.execute(
            "DELETE FROM messages_fts WHERE session = ?1 AND chat_jid = ?2 AND msg_id = ?3",
            params![session.as_str(), chat_jid.as_str(), target_id],
        )?;
        if let Some(body) = &surviving_body {
            if !body.is_empty() {
                tx.execute(
                    "INSERT INTO messages_fts (session, chat_jid, msg_id, body) \
                     VALUES (?1, ?2, ?3, ?4)",
                    params![session.as_str(), chat_jid.as_str(), target_id, body],
                )?;
            }
        }
        tx.commit()?;
        Ok(!stale_edit)
    }

    /// Apply a successful edit to a stored message. The body is
    /// replaced in place, the row is marked as edited, and the
    /// search index follows; the chat preview is recomputed when
    /// the edited message is the newest one in its chat. The message keeps its original id: that is
    /// the id WhatsApp clients keep showing for an edited message.
    /// `edit_id` (the id of the edit protocol message the send
    /// returned, when the adapter reports one) is recorded as an
    /// alias, so `get_message` with the edit id resolves to the same
    /// stored message under its canonical id. An edit addressed at
    /// an alias resolves through it, so repeated edits land on the
    /// one stored row. Returns false when the message is not stored.
    pub fn apply_edit(
        &self,
        session: &SessionId,
        chat: &Jid,
        original_id: &MessageId,
        new_body: &str,
        edit_id: Option<&MessageId>,
    ) -> Result<bool, StoreError> {
        self.apply_edit_at(session, chat, original_id, new_body, edit_id, None)
    }

    /// `apply_edit` with the edit's own ordering key, in
    /// milliseconds: the protocol edit timestamp when the envelope
    /// carries one, else the delivery's stanza timestamp scaled to
    /// milliseconds (see `NormalizedMessage::edit_order_key`).
    /// Every readable inbound edit form is normalized with such a
    /// key (protocol MESSAGE_EDIT envelopes, secret encrypted
    /// envelopes, and the stanza MessageEdit form alike), so all
    /// of them are ordered by it, including the same id form,
    /// whose delivery timestamp is the only ordering signal it
    /// has. The key of the last applied edit is stored on the
    /// target row (`edit_ts`), and an edit whose key is older than
    /// the stored one is refused as stale (the target is stored
    /// and the current body stands), whichever persistence path
    /// commits first. An equal key applies: a
    /// redelivery of the same edit is then a plain idempotent
    /// reapply, and two distinct edits stamped at the same
    /// millisecond cannot be told apart by any key the delivery
    /// carries. A caller with no timestamp at all passes `None`:
    /// it applies unconditionally and does not move the stored
    /// key. The daemon's own edit path is not such a caller: it
    /// passes its send receipt time, scaled to milliseconds.
    #[allow(clippy::too_many_arguments)]
    fn apply_edit_inner(
        &self,
        session: &SessionId,
        chat: &Jid,
        original_id: &MessageId,
        new_body: &str,
        edit_id: Option<&MessageId>,
        edit_ts: Option<i64>,
    ) -> Result<EditOutcome, StoreError> {
        let resolved = self.canonical_chat(session, chat);
        let chat = &resolved;
        let conn = self.lock();
        let canonical = resolve_alias(&conn, session, chat, original_id)?;
        let target = canonical.as_ref().unwrap_or(original_id);
        // The alias decision below reads inside the transaction
        // that applies the edit, so a second handle cannot
        // change the alias or the row between the decision and
        // the write it governs.
        let tx = conn.unchecked_transaction()?;
        // Edit ordering guard: an edit id is recorded as an alias
        // when its edit is applied, so an edit delivery whose id
        // already resolves as an alias is a redelivery of an edit
        // that already landed. Applying it again would revert the
        // body to that older edit when a newer edit has since
        // landed, so it is an idempotent no-op: the current body
        // stands whether or not a newer edit followed it.
        //
        // One alias shape does not prove the edit landed on
        // this row: an alias marked unproven at open (see
        // `init`), which is every alias sitting in a chat a
        // recorded pairing names as its phone number side. A
        // pre-upgrade merge may have carried such an alias onto
        // a survivor whose body never received the edit, and
        // receipt recovery cannot clear it: recovery only sees
        // edits this account sent, so a row's watermark can sit
        // below edits that genuinely landed on it, which is why
        // the mark, not the watermark, carries the provenance.
        // An unproven alias is demoted only where the row
        // itself shows the edit is not the one stored: the row
        // is still unknown (-1), or the delivery's key beats
        // the stored body's own key (a second carried alias
        // whose correction arrives after the first one marked
        // the row and keyed its body; a body written without
        // a key, by a keyless edit or a plain delivery, has
        // no key to beat, and the watermark is not compared
        // here because it can describe an earlier edit the
        // stored body never came from).
        // The delivery then falls
        // through to the normal decision path below instead of
        // short-circuiting: a body that already matches is a
        // genuine no-op duplicate (its key still advances the
        // watermark, since the stored body is that edit's
        // body), a different body applies subject to the
        // ordering guard, and applying marks the row edited.
        // Every other alias keeps the short-circuit: an
        // unmarked alias was recorded by a path that
        // adjudicated its edit against this row (a direct edit,
        // or a stale refusal, whose key the watermark already
        // covers), and an alias pointing at a different row
        // than the target says nothing about this row either
        // way.
        let mut carried_alias = false;
        if let Some(edit_id) = edit_id {
            if edit_id != original_id {
                let already: Option<(String, i64, i64)> = tx
                    .query_row(
                        "SELECT canonical_id, unproven, confirmed FROM message_aliases \
                         WHERE session = ?1 AND chat_jid = ?2 AND alias_id = ?3",
                        params![session.as_str(), chat.as_str(), edit_id.0],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .ok();
                if let Some((alias_target, alias_unproven, alias_confirmed)) = already {
                    let row_state: Option<(i64, i64)> = tx
                        .query_row(
                            "SELECT edited, body_ts FROM messages \
                             WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
                            params![session.as_str(), chat.as_str(), target.0],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .ok();
                    let unproven = alias_unproven != 0
                        && alias_confirmed == 0
                        && alias_target == target.0
                        && match row_state {
                            Some((edited, body_key)) => {
                                edited == -1
                                    || (body_key > 0 && edit_ts.is_some_and(|key| key > body_key))
                            }
                            None => false,
                        };
                    if !unproven {
                        return Ok(EditOutcome::Duplicate);
                    }
                    carried_alias = true;
                }
            }
        }
        // The body, search row, alias and chat preview changes
        // commit in the transaction opened above: a failure
        // midway must not leave an alias recorded for an edit
        // whose other effects never landed, because the ordering
        // guard above would then treat a redelivery of that edit
        // as already applied and skip the rest permanently.
        // Edit ordering guard, checked inside the same transaction
        // that applies the edit: an edit older than the last edit
        // applied to this target must not revert it, even when it
        // is a first time edit id that no alias records yet (two
        // distinct edits of one target can persist in either order
        // through the actor route and the overflow sink).
        let stored_row: Option<(i64, Option<String>)> = tx
            .query_row(
                "SELECT edit_ts, body FROM messages \
                 WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
                params![session.as_str(), chat.as_str(), target.0],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .ok();
        let Some((stored_edit_ts, stored_body)) = stored_row else {
            return Ok(EditOutcome::Missing);
        };
        // The unproven carried alias falls through to here: a
        // delivery whose body already equals the stored body is
        // a genuine no-op, reported as a duplicate, while a
        // different body continues to the ordering guard and the
        // apply path below. The duplicate still advances the
        // watermark to its key: the stored body is this edit's
        // body, so its key is real ordering evidence, and
        // leaving the watermark behind would let an older edit
        // of the same row pass the guard below it later. The
        // marker does not move: matching a body does not prove
        // which delivery put it there.
        if carried_alias && stored_body.as_deref() == Some(new_body) {
            if let Some(key) = edit_ts {
                if key > stored_edit_ts {
                    tx.execute(
                        "UPDATE messages SET edit_ts = ?4 \
                         WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
                        params![session.as_str(), chat.as_str(), target.0, key],
                    )?;
                }
            }
            // The stored body is this edit's body, so the alias
            // is proven now, as on the apply path below.
            if let Some(edit_id) = edit_id {
                tx.execute(
                    "UPDATE message_aliases SET unproven = 0, confirmed = 1 \
                     WHERE session = ?1 AND chat_jid = ?2 AND alias_id = ?3",
                    params![session.as_str(), chat.as_str(), edit_id.0],
                )?;
            }
            tx.commit()?;
            return Ok(EditOutcome::Duplicate);
        }
        // A same id delivery (it carries no distinct edit id)
        // whose key and body both match what is already stored is
        // an exact replay of the edit that produced the current
        // state: a no-op, reported as a duplicate so the caller
        // does not present it as a new change. A different body
        // at an equal key still applies under the equal key rule.
        if edit_id.is_none() {
            if let Some(edit_ts) = edit_ts {
                if edit_ts == stored_edit_ts && stored_body.as_deref() == Some(new_body) {
                    return Ok(EditOutcome::Duplicate);
                }
            }
        }
        // The same refusal reaches a carried alias whose body a
        // merge recorded as superseded at the stored key: the
        // merge already adjudicated that edit against this row,
        // so its redelivery through the alias it moved here is a
        // duplicate. The record names no edit id, only the
        // message, key and discarded body, so the refusal does
        // not confirm the alias that presented it: a different
        // alias can present the same body at the same key for a
        // separate edit, and confirming it would overclaim the
        // same way confirming an unrelated alias at merge time
        // would. A legacy correction with no matching discard
        // record still falls through and applies. Only a
        // keyed record counts here: an unkeyed record may
        // claim a key the discarded body never had.
        if carried_alias {
            if let Some(edit_ts) = edit_ts {
                if edit_ts == stored_edit_ts && stored_body.as_deref() != Some(new_body) {
                    let superseded: bool = tx.query_row(
                        "SELECT EXISTS (SELECT 1 FROM superseded_edits \
                         WHERE session = ?1 AND chat_jid = ?2 AND msg_id = ?3 \
                           AND edit_ts = ?4 AND body_hash = ?5 AND keyed = 1)",
                        params![
                            session.as_str(),
                            chat.as_str(),
                            target.0,
                            edit_ts,
                            hash_token(new_body)
                        ],
                        |row| row.get::<_, i64>(0),
                    )? != 0;
                    if superseded {
                        tx.commit()?;
                        return Ok(EditOutcome::Duplicate);
                    }
                }
            }
        }
        // A delivery with no distinct edit id at exactly the
        // stored key whose body a merge recorded as superseded at
        // that key is an exact replay of an edit that lost a
        // merge: a duplicate, not an equal key win. A delivery
        // with a distinct edit id is never refused on body alone:
        // its id is either already recorded (the alias check
        // above) or it is a fresh edit that happens to restore a
        // discarded body, and it applies.
        if edit_id.is_none() {
            if let Some(edit_ts) = edit_ts {
                if edit_ts == stored_edit_ts && stored_body.as_deref() != Some(new_body) {
                    let superseded: bool = tx.query_row(
                        "SELECT EXISTS (SELECT 1 FROM superseded_edits \
                         WHERE session = ?1 AND chat_jid = ?2 AND msg_id = ?3 \
                           AND edit_ts = ?4 AND body_hash = ?5)",
                        params![
                            session.as_str(),
                            chat.as_str(),
                            target.0,
                            edit_ts,
                            hash_token(new_body)
                        ],
                        |row| row.get::<_, i64>(0),
                    )? != 0;
                    if superseded {
                        return Ok(EditOutcome::Duplicate);
                    }
                }
            }
        }
        if let Some(edit_ts) = edit_ts {
            if edit_ts < stored_edit_ts {
                // The body stands, but the edit was genuinely made
                // and its id was handed out by the send that made
                // it: record the alias before returning, so the id
                // still resolves to its target instead of reporting
                // not found for a successful edit. An edit id that
                // equals the incoming address was only used to
                // resolve the target (the address itself resolved
                // through that alias), so it adjudicates no alias
                // and nothing is recorded or confirmed for it.
                if let Some(edit_id) = edit_id {
                    if edit_id != target && edit_id != original_id {
                        tx.execute(
                            "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                             VALUES (?1, ?2, ?3, ?4) \
                             ON CONFLICT (session, chat_jid, alias_id) \
                             DO UPDATE SET canonical_id = excluded.canonical_id",
                            params![session.as_str(), chat.as_str(), edit_id.0, target.0],
                        )?;
                        // The refusal adjudicates the alias:
                        // mark it confirmed so the reopen
                        // marking pass never reclassifies a
                        // refusal this code made as an
                        // unclassified legacy alias.
                        tx.execute(
                            "UPDATE message_aliases SET unproven = 0, confirmed = 1 \
                             WHERE session = ?1 AND chat_jid = ?2 AND alias_id = ?3",
                            params![session.as_str(), chat.as_str(), edit_id.0],
                        )?;
                    }
                    if edit_id != target {
                        // The alias for this edit, recorded or
                        // pre-existing, can be shadowed by a
                        // legacy envelope row under the same id:
                        // reconcile it on this path too. The
                        // cleanup is not part of the
                        // adjudication above, so it also runs
                        // for an address-only edit id.
                        delete_confirmed_envelope_row(
                            &tx,
                            session.as_str(),
                            chat.as_str(),
                            &edit_id.0,
                        )?;
                    }
                }
                tx.commit()?;
                return Ok(EditOutcome::Stale);
            }
        }
        let applied_edit_ts = match edit_ts {
            Some(edit_ts) => edit_ts.max(stored_edit_ts),
            None => stored_edit_ts,
        };
        let changed = tx.execute(
            "UPDATE messages SET body = ?4, edited = 1, edit_ts = ?5, body_ts = ?6 \
             WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
            params![
                session.as_str(),
                chat.as_str(),
                target.0,
                new_body,
                applied_edit_ts,
                edit_ts.unwrap_or(0)
            ],
        )?;
        if changed == 0 {
            return Ok(EditOutcome::Missing);
        }
        // The watermark advanced: superseded records from older
        // keys no longer describe this row and are dropped, so a
        // body discarded at an old key cannot refuse a fresh edit
        // at the new one. Records at the current key stay.
        if applied_edit_ts > stored_edit_ts {
            tx.execute(
                "DELETE FROM superseded_edits \
                 WHERE session = ?1 AND chat_jid = ?2 AND msg_id = ?3 \
                   AND edit_ts < ?4",
                params![session.as_str(), chat.as_str(), target.0, applied_edit_ts],
            )?;
        }
        tx.execute(
            "DELETE FROM messages_fts WHERE session = ?1 AND chat_jid = ?2 AND msg_id = ?3",
            params![session.as_str(), chat.as_str(), target.0],
        )?;
        if !new_body.is_empty() {
            tx.execute(
                "INSERT INTO messages_fts (session, chat_jid, msg_id, body) \
                 VALUES (?1, ?2, ?3, ?4)",
                params![session.as_str(), chat.as_str(), target.0, new_body],
            )?;
        }
        if let Some(edit_id) = edit_id {
            if edit_id != target && edit_id != original_id {
                // The edit just landed, so its alias is
                // adjudicated in this same transaction: record
                // it confirmed, so no later classification (the
                // reopen marking pass, a merge move) can treat
                // it as an unclassified legacy alias. An edit id
                // equal to the incoming address adjudicates no
                // alias: the address only resolved the target.
                tx.execute(
                    "INSERT INTO message_aliases \
                     (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                     VALUES (?1, ?2, ?3, ?4, 0, 1) \
                     ON CONFLICT (session, chat_jid, alias_id) \
                     DO UPDATE SET canonical_id = excluded.canonical_id, \
                                   unproven = 0, confirmed = 1",
                    params![session.as_str(), chat.as_str(), edit_id.0, target.0],
                )?;
            }
            if edit_id != target {
                // The alias for this edit, recorded or
                // pre-existing, can be shadowed by a legacy
                // envelope row under the same id: reconcile it
                // in this transaction (see
                // delete_confirmed_envelope_row). The cleanup
                // is not part of the adjudication above, so it
                // also runs for an address-only edit id.
                delete_confirmed_envelope_row(&tx, session.as_str(), chat.as_str(), &edit_id.0)?;
            }
        }
        // Refresh the chat row from the newest stored message, the
        // same source upsert_message maintains, so a preview that
        // quoted the pre-edit body cannot survive the edit. The
        // preview rule everywhere is timestamp descending with
        // arrival order (rowid) breaking exact ties, the rule the
        // merge recompute uses: rowid order is the order messages
        // actually arrived in, while id order is arbitrary.
        let newest: Option<(Option<String>, i64)> = tx
            .query_row(
                "SELECT body, ts FROM messages \
                 WHERE session = ?1 AND chat_jid = ?2 \
                 ORDER BY ts DESC, rowid DESC LIMIT 1",
                params![session.as_str(), chat.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .ok();
        if let Some((body, ts)) = newest {
            let preview: Option<String> =
                body.as_ref().map(|text| text.chars().take(120).collect());
            tx.execute(
                "UPDATE chats SET last_ts = ?3, last_preview = ?4 \
                 WHERE session = ?1 AND jid = ?2",
                params![session.as_str(), chat.as_str(), ts, preview],
            )?;
        }
        tx.commit()?;
        Ok(EditOutcome::Applied)
    }

    /// `apply_edit_inner` as a boolean: true when the target is
    /// stored (the edit applied, or was refused as stale and the
    /// current body stands), false when it is not stored.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_edit_at(
        &self,
        session: &SessionId,
        chat: &Jid,
        original_id: &MessageId,
        new_body: &str,
        edit_id: Option<&MessageId>,
        edit_ts: Option<i64>,
    ) -> Result<bool, StoreError> {
        Ok(
            self.apply_edit_inner(session, chat, original_id, new_body, edit_id, edit_ts)?
                != EditOutcome::Missing,
        )
    }

    /// `apply_edit_inner` with its full outcome, for callers that
    /// must tell a refused edit apart from an applied one.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_edit_detailed(
        &self,
        session: &SessionId,
        chat: &Jid,
        original_id: &MessageId,
        new_body: &str,
        edit_id: Option<&MessageId>,
        edit_ts: Option<i64>,
    ) -> Result<EditOutcome, StoreError> {
        self.apply_edit_inner(session, chat, original_id, new_body, edit_id, edit_ts)
    }

    pub fn list_chats(
        &self,
        session: &SessionId,
        limit: usize,
        only_unread: bool,
        query: Option<&str>,
    ) -> Result<Vec<ChatSummary>, StoreError> {
        Ok(self
            .list_chats_page(session, limit, only_unread, query, None)?
            .items)
    }

    /// Chats are ordered by last activity descending (chats with no
    /// activity sort last), with chat JID ascending as the tie-break.
    ///
    /// Pagination uses a traversal snapshot, not a bare keyset
    /// cursor: the sort key (`last_ts`) is mutable, because a new
    /// message raises it, so a keyset cursor over it can skip a chat
    /// forever when activity lands between pages (the chat jumps
    /// ahead of the cursor and is never visited). The first call of a
    /// traversal therefore freezes the ordered list of matching chat
    /// JIDs in a snapshot held by the store, and the returned cursor
    /// names the snapshot and the next offset into it. Later pages
    /// serve chat rows for the frozen JIDs in the frozen order; field
    /// values are read fresh, but membership and order cannot change
    /// mid traversal. Chats created after the snapshot are not part
    /// of the traversal, and chats deleted mid traversal simply drop
    /// out of their page. Snapshots expire after five minutes and are
    /// capped in count; an unknown or expired cursor yields an empty
    /// page, the same stale-cursor contract as the other surfaces: a
    /// stale cursor never restarts the listing. The filters
    /// (`only_unread`, `query`) are part of the snapshot: they are
    /// taken from the first call and ignored on cursor calls. A
    /// snapshot is bound to the session that created it: presenting
    /// its cursor for a different session yields an empty page.
    pub fn list_chats_page(
        &self,
        session: &SessionId,
        limit: usize,
        only_unread: bool,
        query: Option<&str>,
        cursor: Option<&str>,
    ) -> Result<Page<ChatSummary>, StoreError> {
        if limit == 0 {
            return Ok(Page {
                items: Vec::new(),
                next_cursor: None,
            });
        }
        let (snapshot_id, offset) = match cursor {
            Some(raw) => match parse_chat_cursor(raw) {
                Some(parsed) => parsed,
                None => {
                    return Ok(Page {
                        items: Vec::new(),
                        next_cursor: None,
                    })
                }
            },
            None => (self.snapshot_chats(session, only_unread, query)?, 0),
        };
        let (total, page_jids): (usize, Vec<String>) = {
            let snapshots = self.lock_snapshots();
            match snapshots.get(&snapshot_id) {
                Some(snapshot)
                    if snapshot.session == *session
                        && snapshot.created.elapsed() <= CHAT_SNAPSHOT_TTL =>
                {
                    (
                        snapshot.jids.len(),
                        snapshot
                            .jids
                            .iter()
                            .skip(offset)
                            .take(limit)
                            .cloned()
                            .collect(),
                    )
                }
                _ => {
                    return Ok(Page {
                        items: Vec::new(),
                        next_cursor: None,
                    })
                }
            }
        };
        if page_jids.is_empty() {
            return Ok(Page {
                items: Vec::new(),
                next_cursor: None,
            });
        }
        let placeholders = page_jids.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
        let sql = format!(
            "SELECT {CHAT_COLUMNS} FROM chats c \
             WHERE c.session = ? AND c.jid IN ({placeholders})"
        );
        let mut values: Vec<rusqlite::types::Value> =
            vec![rusqlite::types::Value::Text(session.as_str().to_owned())];
        values.extend(
            page_jids
                .iter()
                .map(|jid| rusqlite::types::Value::Text(jid.clone())),
        );
        let conn = self.lock();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), row_chat)?;
        let mut by_jid: std::collections::HashMap<String, ChatSummary> =
            std::collections::HashMap::new();
        for row in rows {
            let chat = row?;
            by_jid.insert(chat.jid.as_str().to_owned(), chat);
        }
        drop(stmt);
        drop(conn);
        let items: Vec<ChatSummary> = page_jids
            .iter()
            .filter_map(|jid| by_jid.remove(jid))
            .collect();
        let next_cursor = if offset + limit < total {
            Some(format!("snap:{snapshot_id}:{}", offset + limit))
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    /// Freeze the ordered JID list for one chat traversal and return
    /// its snapshot id. Expired snapshots are swept and the total
    /// count is capped, evicting the oldest first.
    fn snapshot_chats(
        &self,
        session: &SessionId,
        only_unread: bool,
        query: Option<&str>,
    ) -> Result<String, StoreError> {
        // Escape LIKE wildcards in the caller query so a literal
        // percent, underscore, or backslash in a chat name or JID
        // matches literally.
        let like: Option<String> = query.map(|q| {
            let escaped = q
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            format!("%{escaped}%")
        });
        let jids: Vec<String> = {
            let conn = self.lock();
            let mut stmt = conn.prepare(
                "SELECT c.jid FROM chats c WHERE c.session = ?1 \
                 AND (?2 = 0 OR (SELECT COUNT(*) FROM messages m \
                      WHERE m.session = c.session AND m.chat_jid = c.jid \
                      AND m.read_flag = 0 AND m.is_from_me = 0) > 0) \
                 AND (?3 IS NULL OR c.name LIKE ?3 ESCAPE '\\' \
                      OR c.jid LIKE ?3 ESCAPE '\\') \
                 ORDER BY COALESCE(c.last_ts, -1) DESC, c.jid ASC",
            )?;
            let rows = stmt.query_map(
                params![session.as_str(), i64::from(only_unread), like],
                |row| row.get::<_, String>(0),
            )?;
            let mut collected = Vec::new();
            for row in rows {
                collected.push(row?);
            }
            collected
        };
        let counter = self
            .snapshot_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let id = format!("{counter:x}-{nanos:x}");
        let mut snapshots = self.lock_snapshots();
        snapshots.retain(|_, snap| snap.created.elapsed() <= CHAT_SNAPSHOT_TTL);
        while snapshots.len() >= MAX_CHAT_SNAPSHOTS {
            let oldest = snapshots
                .iter()
                .min_by_key(|(_, snap)| snap.created)
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    snapshots.remove(&key);
                }
                None => break,
            }
        }
        snapshots.insert(
            id.clone(),
            ChatSnapshot {
                created: std::time::Instant::now(),
                session: session.clone(),
                jids,
            },
        );
        Ok(id)
    }

    /// Chats ordered by JID ascending, optionally restricted to group
    /// chats only (`groups = Some(true)`), non-group chats only
    /// (`Some(false)`), or all chats (`None`), with the same escaped
    /// name/JID query filter as `list_chats_page`. The work per call is
    /// bounded by the page size: filtering, ordering, and the cursor
    /// predicate all run in SQL. The cursor is the last JID of the
    /// previous page; a cursor that matches no chat in the filtered
    /// set yields an empty page, so a stale cursor never restarts the
    /// listing.
    pub fn list_chats_by_jid_page(
        &self,
        session: &SessionId,
        groups: Option<bool>,
        query: Option<&str>,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Page<ChatSummary>, StoreError> {
        let like: Option<String> = query.map(|q| {
            let escaped = q
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            format!("%{escaped}%")
        });
        let groups_flag: Option<i64> = groups.map(i64::from);
        if let Some(cursor_jid) = cursor {
            let conn = self.lock();
            let mut stmt = conn.prepare(
                "SELECT COUNT(*) FROM chats c \
                 WHERE c.session = ?1 \
                 AND (?2 IS NULL OR (c.kind = 'group') = ?2) \
                 AND (?3 IS NULL OR c.name LIKE ?3 ESCAPE '\\' OR c.jid LIKE ?3 ESCAPE '\\') \
                 AND c.jid = ?4",
            )?;
            let mut rows = stmt.query(params![
                session.as_str(),
                groups_flag,
                like.as_deref(),
                cursor_jid,
            ])?;
            let found = match rows.next()? {
                Some(row) => row.get::<_, i64>(0)? > 0,
                None => false,
            };
            if !found {
                return Ok(Page {
                    items: Vec::new(),
                    next_cursor: None,
                });
            }
        }
        let sql = format!(
            "SELECT {CHAT_COLUMNS} FROM chats c WHERE c.session = ?1 \
             AND (?2 IS NULL OR (c.kind = 'group') = ?2) \
             AND (?3 IS NULL OR c.name LIKE ?3 ESCAPE '\\' OR c.jid LIKE ?3 ESCAPE '\\') \
             AND (?4 IS NULL OR c.jid > ?4) \
             ORDER BY c.jid ASC LIMIT ?5"
        );
        let conn = self.lock();
        let mut stmt = conn.prepare(&sql)?;
        let fetch = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let rows = stmt.query_map(
            params![session.as_str(), groups_flag, like, cursor, fetch,],
            row_chat,
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        let next_cursor = if out.len() > limit {
            out.truncate(limit);
            out.last().map(|chat| chat.jid.as_str().to_owned())
        } else {
            None
        };
        Ok(Page {
            items: out,
            next_cursor,
        })
    }

    pub fn list_messages(
        &self,
        session: &SessionId,
        chat: &Jid,
        limit: usize,
        before_id: Option<&str>,
    ) -> Result<Vec<NormalizedMessage>, StoreError> {
        Ok(self
            .list_messages_page(session, chat, limit, before_id)?
            .items)
    }

    /// Messages are ordered by timestamp descending, with message id
    /// ascending as the tie-break. The cursor is the message id of the
    /// last message of the previous page. Resolution first tries the
    /// cursor as an exact message id in this chat, so ids containing
    /// ":" or shaped like "<digits>:<rest>" page correctly. Only when
    /// no row carries that exact id does the "<ts>:<id>" split form
    /// apply, and then only when a row with that (ts, id) exists in
    /// the chat; otherwise the cursor is unresolvable and the page is
    /// empty.
    pub fn list_messages_page(
        &self,
        session: &SessionId,
        chat: &Jid,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Page<NormalizedMessage>, StoreError> {
        let resolved = self.canonical_chat(session, chat);
        let chat = &resolved;
        let lookup_ts = |raw_id: &str| -> Result<Option<i64>, StoreError> {
            let conn = self.lock();
            let mut stmt = conn.prepare(
                "SELECT ts FROM messages WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
            )?;
            let mut rows = stmt.query(params![session.as_str(), chat.as_str(), raw_id])?;
            match rows.next()? {
                Some(row) => Ok(Some(row.get(0)?)),
                None => Ok(None),
            }
        };
        let (cursor_ts, cursor_id): (Option<i64>, Option<String>) = match cursor {
            Some(raw) => match lookup_ts(raw)? {
                Some(ts) => (Some(ts), Some(raw.to_owned())),
                None => match raw.split_once(':') {
                    Some((ts_raw, id)) => match ts_raw.parse::<i64>() {
                        Ok(ts) => match lookup_ts(id)? {
                            Some(stored_ts) if stored_ts == ts => (Some(ts), Some(id.to_owned())),
                            _ => (None, Some(raw.to_owned())),
                        },
                        Err(_) => (None, Some(raw.to_owned())),
                    },
                    None => (None, Some(raw.to_owned())),
                },
            },
            None => (None, None),
        };
        if cursor.is_some() && cursor_ts.is_none() {
            return Ok(Page {
                items: Vec::new(),
                next_cursor: None,
            });
        }
        let sql = format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages \
             WHERE session = ?1 AND chat_jid = ?2 \
             AND (?3 IS NULL OR ts < ?3 OR (ts = ?3 AND id > ?4)) \
             ORDER BY ts DESC, id ASC LIMIT ?5"
        );
        let conn = self.lock();
        let mut stmt = conn.prepare(&sql)?;
        let fetch = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let rows = stmt.query_map(
            params![session.as_str(), chat.as_str(), cursor_ts, cursor_id, fetch,],
            row_message,
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        let next_cursor = if out.len() > limit {
            out.truncate(limit);
            out.last().map(|message| message.id.0.clone())
        } else {
            None
        };
        Ok(Page {
            items: out,
            next_cursor,
        })
    }

    pub fn unread(
        &self,
        session: &SessionId,
        limit: usize,
        per_chat: usize,
    ) -> Result<Vec<UnreadGroup>, StoreError> {
        let chats = self.list_chats(session, limit, true, None)?;
        let conn = self.lock();
        let mut groups = Vec::new();
        for chat in chats {
            let mut stmt = conn.prepare(&format!(
                "SELECT {MESSAGE_COLUMNS} FROM messages \
                 WHERE session = ?1 AND chat_jid = ?2 AND read_flag = 0 AND is_from_me = 0 \
                 ORDER BY ts DESC, id DESC LIMIT ?3"
            ))?;
            let rows = stmt.query_map(
                params![
                    session.as_str(),
                    chat.jid.as_str(),
                    i64::try_from(per_chat).unwrap_or(i64::MAX),
                ],
                row_message,
            )?;
            let mut messages = Vec::new();
            for row in rows {
                messages.push(row?);
            }
            if !messages.is_empty() {
                groups.push(UnreadGroup { chat, messages });
            }
        }
        Ok(groups)
    }

    pub fn unread_count(&self, session: &SessionId) -> Result<u32, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT COUNT(*) FROM messages \
             WHERE session = ?1 AND read_flag = 0 AND is_from_me = 0",
        )?;
        let mut rows = stmt.query(params![session.as_str()])?;
        match rows.next()? {
            Some(row) => {
                let count: i64 = row.get(0)?;
                Ok(u32::try_from(count).unwrap_or(0))
            }
            None => Ok(0),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn search(
        &self,
        session: &SessionId,
        query: &str,
        chat: Option<&Jid>,
        sender: Option<&Jid>,
        after: Option<i64>,
        before: Option<i64>,
        limit: usize,
    ) -> Result<Vec<NormalizedMessage>, StoreError> {
        Ok(self
            .search_page(session, query, chat, sender, after, before, limit, None)?
            .items)
    }

    /// Search results are ordered by timestamp descending, chat JID
    /// ascending, then message id ascending. Message ids are only unique
    /// within a chat, so the keyset must include the chat: the cursor
    /// encodes the full sort key of the last result of the previous page
    /// as "<ts>|<chat_jid>|<id>". The "|" delimiter is safe because JIDs
    /// never contain "|" (or a newline), while they routinely contain
    /// ":" and "@", which ruled out the delimiters used elsewhere.
    /// Cursor resolution is scoped to the exact (session, chat_jid, id)
    /// row; a malformed or unresolvable cursor yields an empty page.
    #[allow(clippy::too_many_arguments)]
    pub fn search_page(
        &self,
        session: &SessionId,
        query: &str,
        chat: Option<&Jid>,
        sender: Option<&Jid>,
        after: Option<i64>,
        before: Option<i64>,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Page<NormalizedMessage>, StoreError> {
        let resolved_chat = chat.map(|jid| self.canonical_chat(session, jid));
        let chat = resolved_chat.as_ref();
        let sender_forms: Vec<String> = match sender {
            Some(jid) => self.sender_match_forms(session, jid)?,
            None => Vec::new(),
        };
        let fts_query: String = query
            .split_whitespace()
            .map(|word| format!("\"{}\"", word.replace('"', "\"\"")))
            .collect::<Vec<String>>()
            .join(" ");
        if fts_query.is_empty() {
            return Ok(Page {
                items: Vec::new(),
                next_cursor: None,
            });
        }
        // Resolve the cursor against the exact (session, chat_jid, id)
        // row it points at. The encoded timestamp must match the stored
        // row, otherwise the cursor is stale and pages to an empty page.
        let cursor_key: Option<(i64, String, String)> = match cursor {
            Some(raw) => {
                let mut parts = raw.splitn(3, '|');
                let parsed = match (parts.next(), parts.next(), parts.next()) {
                    (Some(ts), Some(chat_jid), Some(id))
                        if !chat_jid.is_empty() && !id.is_empty() =>
                    {
                        ts.parse::<i64>()
                            .ok()
                            .map(|ts| (ts, chat_jid.to_owned(), id.to_owned()))
                    }
                    _ => None,
                };
                match parsed {
                    Some((ts, chat_jid, id)) => {
                        let conn = self.lock();
                        let mut stmt = conn.prepare(
                            "SELECT ts FROM messages \
                             WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
                        )?;
                        let mut rows = stmt.query(params![session.as_str(), chat_jid, id])?;
                        match rows.next()? {
                            Some(row) if row.get::<_, i64>(0)? == ts => Some((ts, chat_jid, id)),
                            _ => None,
                        }
                    }
                    None => None,
                }
            }
            None => None,
        };
        if cursor.is_some() && cursor_key.is_none() {
            return Ok(Page {
                items: Vec::new(),
                next_cursor: None,
            });
        }
        let (cursor_ts, cursor_chat, cursor_id): (Option<i64>, Option<String>, Option<String>) =
            match cursor_key {
                Some((ts, chat_jid, id)) => (Some(ts), Some(chat_jid), Some(id)),
                None => (None, None, None),
            };
        // Evaluate the search in one bounded pass. First collect the
        // candidate keys from the FTS index alone, capped at
        // SEARCH_EXAMINE_LIMIT + 1 keys: enumerating docids fetches no
        // message rows, and the cap stops even that enumeration, so a
        // term with millions of matches cannot keep the store busy.
        // Then probe the messages table in chunks of candidate keys
        // (primary key lookups), applying the chat, sender, date, and
        // cursor filters per chunk, and keep the rows that pass. At
        // most SEARCH_EVAL_CAP rows may pass; more than that, or a
        // candidate list that hit the examine cap, refuses the search
        // instead of returning a partial answer.
        let candidates: Vec<(String, String)> = {
            let conn = self.lock();
            let mut stmt = conn.prepare(
                "SELECT f.chat_jid, f.msg_id FROM messages_fts f \
                 WHERE messages_fts MATCH ?1 AND f.session = ?2 \
                 ORDER BY f.rowid ASC LIMIT ?3",
            )?;
            let rows = stmt.query_map(
                params![&fts_query, session.as_str(), SEARCH_EXAMINE_LIMIT + 1],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )?;
            let mut keys = Vec::new();
            for row in rows {
                keys.push(row?);
            }
            keys
        };
        if candidates.len() > SEARCH_EXAMINE_LIMIT_USIZE {
            return Err(StoreError::TooBroad(format!(
                "search has more than the {SEARCH_EXAMINE_LIMIT} candidate evaluation limit; \
                 narrow it with a chat, sender, or date range filter"
            )));
        }
        let mut matched: Vec<NormalizedMessage> = Vec::new();
        for chunk in candidates.chunks(SEARCH_PROBE_CHUNK) {
            let pairs = chunk.len();
            let sender_slots = sender_forms.len().max(1);
            let mut values: Vec<rusqlite::types::Value> =
                Vec::with_capacity(1 + 2 * pairs + 6 + sender_slots);
            values.push(rusqlite::types::Value::Text(session.as_str().to_owned()));
            for (chat_jid, msg_id) in chunk {
                values.push(rusqlite::types::Value::Text(chat_jid.clone()));
                values.push(rusqlite::types::Value::Text(msg_id.clone()));
            }
            let text_or_null = |value: Option<&str>| match value {
                Some(text) => rusqlite::types::Value::Text(text.to_owned()),
                None => rusqlite::types::Value::Null,
            };
            let int_or_null = |value: Option<i64>| match value {
                Some(num) => rusqlite::types::Value::Integer(num),
                None => rusqlite::types::Value::Null,
            };
            values.push(text_or_null(chat.map(|j| j.as_str())));
            if sender_forms.is_empty() {
                values.push(rusqlite::types::Value::Null);
            } else {
                for form in &sender_forms {
                    values.push(rusqlite::types::Value::Text(form.clone()));
                }
            }
            values.push(int_or_null(after));
            values.push(int_or_null(before));
            values.push(int_or_null(cursor_ts));
            values.push(text_or_null(cursor_chat.as_deref()));
            values.push(text_or_null(cursor_id.as_deref()));
            let mut placeholders = String::new();
            for i in 0..pairs {
                if i > 0 {
                    placeholders.push_str(", ");
                }
                placeholders.push_str(&format!("(?{}, ?{})", 2 + 2 * i, 3 + 2 * i));
            }
            let f = 2 + 2 * pairs;
            let sender_first = f + 1;
            let sender_placeholders = (0..sender_slots)
                .map(|slot| format!("?{}", sender_first + slot))
                .collect::<Vec<String>>()
                .join(", ");
            let after_idx = sender_first + sender_slots;
            let before_idx = after_idx + 1;
            let cursor_ts_idx = before_idx + 1;
            let cursor_chat_idx = cursor_ts_idx + 1;
            let cursor_id_idx = cursor_chat_idx + 1;
            let sql = format!(
                "SELECT {MESSAGE_COLUMNS_PREFIXED} FROM messages m \
                 WHERE m.session = ?1 \
                 AND (m.chat_jid, m.id) IN (VALUES {placeholders}) \
                 AND (?{f} IS NULL OR m.chat_jid = ?{f}) \
                 AND (?{sender_first} IS NULL OR m.sender_jid IN ({sender_placeholders})) \
                 AND (?{after_idx} IS NULL OR m.ts >= ?{after_idx}) \
                 AND (?{before_idx} IS NULL OR m.ts <= ?{before_idx}) \
                 AND (?{cursor_ts_idx} IS NULL OR m.ts < ?{cursor_ts_idx} \
                      OR (m.ts = ?{cursor_ts_idx} AND m.chat_jid > ?{cursor_chat_idx}) \
                      OR (m.ts = ?{cursor_ts_idx} AND m.chat_jid = ?{cursor_chat_idx} \
                          AND m.id > ?{cursor_id_idx}))"
            );
            let conn = self.lock();
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), row_message)?;
            for row in rows {
                matched.push(row?);
                if matched.len() > SEARCH_EVAL_CAP_USIZE {
                    return Err(StoreError::TooBroad(format!(
                        "search matches more than the {SEARCH_EVAL_CAP} message evaluation limit; \
                         narrow it with a chat, sender, or date range filter"
                    )));
                }
            }
        }
        matched.sort_by(|a, b| {
            b.timestamp_unix
                .cmp(&a.timestamp_unix)
                .then_with(|| a.chat_jid.as_str().cmp(b.chat_jid.as_str()))
                .then_with(|| a.id.0.cmp(&b.id.0))
        });
        let next_cursor = if matched.len() > limit {
            matched.truncate(limit);
            matched.last().map(|message| {
                format!(
                    "{}|{}|{}",
                    message.timestamp_unix,
                    message.chat_jid.as_str(),
                    message.id.0
                )
            })
        } else {
            None
        };
        Ok(Page {
            items: matched,
            next_cursor,
        })
    }

    pub fn mark_read(
        &self,
        session: &SessionId,
        chat: &Jid,
        ids: &[MessageId],
    ) -> Result<Vec<MessageId>, StoreError> {
        let resolved = self.canonical_chat(session, chat);
        let chat = &resolved;
        let conn = self.lock();
        let marked: Vec<MessageId> = if ids.is_empty() {
            let mut stmt = conn.prepare(
                "SELECT id FROM messages WHERE session = ?1 AND chat_jid = ?2 \
                 AND read_flag = 0 AND is_from_me = 0 ORDER BY ts ASC, id ASC",
            )?;
            let rows = stmt.query_map(params![session.as_str(), chat.as_str()], |row| {
                let raw: String = row.get(0)?;
                Ok(MessageId(raw))
            })?;
            let mut found = Vec::new();
            for row in rows {
                found.push(row?);
            }
            found
        } else {
            let placeholders: Vec<&str> = ids.iter().map(|_| "?").collect();
            let sql = format!(
                "SELECT id FROM messages WHERE session = ? AND chat_jid = ? \
                 AND read_flag = 0 AND is_from_me = 0 AND id IN ({}) \
                 ORDER BY ts ASC, id ASC",
                placeholders.join(", ")
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut values: Vec<rusqlite::types::Value> = vec![
                rusqlite::types::Value::Text(session.as_str().to_owned()),
                rusqlite::types::Value::Text(chat.as_str().to_owned()),
            ];
            for id in ids {
                values.push(id.0.clone().into());
            }
            let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), |row| {
                let raw: String = row.get(0)?;
                Ok(MessageId(raw))
            })?;
            let mut found = Vec::new();
            for row in rows {
                found.push(row?);
            }
            found
        };
        for id in &marked {
            conn.execute(
                "UPDATE messages SET read_flag = 1 \
                 WHERE session = ?1 AND chat_jid = ?2 AND id = ?3",
                params![session.as_str(), chat.as_str(), id.0],
            )?;
        }
        Ok(marked)
    }

    /// Ids that mark_read with an empty id list would mark: unread
    /// incoming messages of the chat, oldest first. Read only; mark_read
    /// performs the update.
    pub fn mark_read_preview(
        &self,
        session: &SessionId,
        chat: &Jid,
    ) -> Result<Vec<MessageId>, StoreError> {
        let resolved = self.canonical_chat(session, chat);
        let chat = &resolved;
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id FROM messages WHERE session = ?1 AND chat_jid = ?2 \
             AND read_flag = 0 AND is_from_me = 0 ORDER BY ts ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![session.as_str(), chat.as_str()], |row| {
            let raw: String = row.get(0)?;
            Ok(MessageId(raw))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_message(
        &self,
        session: &SessionId,
        chat: &Jid,
        id: &MessageId,
    ) -> Result<Option<NormalizedMessage>, StoreError> {
        let resolved = self.canonical_chat(session, chat);
        let chat = &resolved;
        let sql = format!(
            "SELECT {MESSAGE_COLUMNS} FROM messages \
             WHERE session = ?1 AND chat_jid = ?2 AND id = ?3"
        );
        let conn = self.lock();
        let found = {
            let mut stmt = conn.prepare(&sql)?;
            let mut rows =
                stmt.query_map(params![session.as_str(), chat.as_str(), id.0], row_message)?;
            match rows.next() {
                Some(row) => Some(row?),
                None => None,
            }
        };
        if found.is_some() {
            return Ok(found);
        }
        // Edit protocol ids are aliases of the stored message: the
        // id an edit call returned fetches the message it edited,
        // under the canonical (original) id.
        let canonical = resolve_alias(&conn, session, chat, id)?;
        match canonical {
            Some(canonical) if &canonical != id => {
                let mut stmt = conn.prepare(&sql)?;
                let mut rows = stmt.query_map(
                    params![session.as_str(), chat.as_str(), canonical.0],
                    row_message,
                )?;
                match rows.next() {
                    Some(row) => Ok(Some(row?)),
                    None => Ok(None),
                }
            }
            _ => Ok(None),
        }
    }

    pub fn mark_chat_unread(&self, session: &SessionId, chat: &Jid) -> Result<usize, StoreError> {
        let resolved = self.canonical_chat(session, chat);
        let chat = &resolved;
        let conn = self.lock();
        let changed = conn.execute(
            "UPDATE messages SET read_flag = 0 \
             WHERE session = ?1 AND chat_jid = ?2 AND is_from_me = 0 \
             AND id = (SELECT id FROM messages \
                       WHERE session = ?1 AND chat_jid = ?2 AND is_from_me = 0 \
                       ORDER BY ts DESC, id DESC LIMIT 1)",
            params![session.as_str(), chat.as_str()],
        )?;
        Ok(changed)
    }

    pub fn delete_chat(&self, session: &SessionId, chat: &Jid) -> Result<(), StoreError> {
        let resolved = self.canonical_chat(session, chat);
        let chat = &resolved;
        let conn = self.lock();
        conn.execute(
            "DELETE FROM messages_fts WHERE session = ?1 AND chat_jid = ?2",
            params![session.as_str(), chat.as_str()],
        )?;
        conn.execute(
            "DELETE FROM message_aliases WHERE session = ?1 AND chat_jid = ?2",
            params![session.as_str(), chat.as_str()],
        )?;
        conn.execute(
            "DELETE FROM superseded_edits WHERE session = ?1 AND chat_jid = ?2",
            params![session.as_str(), chat.as_str()],
        )?;
        conn.execute(
            "DELETE FROM messages WHERE session = ?1 AND chat_jid = ?2",
            params![session.as_str(), chat.as_str()],
        )?;
        conn.execute(
            "DELETE FROM chats WHERE session = ?1 AND jid = ?2",
            params![session.as_str(), chat.as_str()],
        )?;
        Ok(())
    }

    /// Remove only the chat listing row for (session, chat), leaving
    /// the stored messages and their full text index untouched. This
    /// is the unlisting used when membership in a group ends: leaving
    /// a group must not erase its message history the way
    /// `delete_chat` does.
    pub fn remove_chat_listing(&self, session: &SessionId, chat: &Jid) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM chats WHERE session = ?1 AND jid = ?2",
            params![session.as_str(), chat.as_str()],
        )?;
        Ok(())
    }

    pub fn clear_chat(&self, session: &SessionId, chat: &Jid) -> Result<usize, StoreError> {
        let resolved = self.canonical_chat(session, chat);
        let chat = &resolved;
        let conn = self.lock();
        conn.execute(
            "DELETE FROM messages_fts WHERE session = ?1 AND chat_jid = ?2",
            params![session.as_str(), chat.as_str()],
        )?;
        conn.execute(
            "DELETE FROM message_aliases WHERE session = ?1 AND chat_jid = ?2",
            params![session.as_str(), chat.as_str()],
        )?;
        conn.execute(
            "DELETE FROM superseded_edits WHERE session = ?1 AND chat_jid = ?2",
            params![session.as_str(), chat.as_str()],
        )?;
        let changed = conn.execute(
            "DELETE FROM messages WHERE session = ?1 AND chat_jid = ?2",
            params![session.as_str(), chat.as_str()],
        )?;
        Ok(changed)
    }

    pub fn count_messages(&self, session: &SessionId) -> Result<usize, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT COUNT(*) FROM messages WHERE session = ?1")?;
        let mut rows = stmt.query(params![session.as_str()])?;
        match rows.next()? {
            Some(row) => {
                let count: i64 = row.get(0)?;
                Ok(usize::try_from(count).unwrap_or(0))
            }
            None => Ok(0),
        }
    }

    pub fn count_chats(&self, session: &SessionId) -> Result<usize, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT COUNT(*) FROM chats WHERE session = ?1")?;
        let mut rows = stmt.query(params![session.as_str()])?;
        match rows.next()? {
            Some(row) => {
                let count: i64 = row.get(0)?;
                Ok(usize::try_from(count).unwrap_or(0))
            }
            None => Ok(0),
        }
    }

    pub fn save_token(
        &self,
        hash_hex: &str,
        caller: &str,
        session: Option<&SessionId>,
    ) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO tokens (hash, caller, session) VALUES (?1, ?2, ?3) \
             ON CONFLICT (hash) DO UPDATE SET caller = excluded.caller, \
             session = excluded.session",
            params![hash_hex, caller, session.map(|s| s.as_str())],
        )?;
        Ok(())
    }

    pub fn find_token(&self, hash_hex: &str) -> Result<Option<TokenRecord>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT caller, session FROM tokens WHERE hash = ?1")?;
        let mut rows = stmt.query_map(params![hash_hex], |row| {
            let caller: String = row.get(0)?;
            let session_raw: Option<String> = row.get(1)?;
            Ok(TokenRecord {
                caller,
                session: parse_session(session_raw),
            })
        })?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    pub fn delete_token(&self, hash_hex: &str) -> Result<bool, StoreError> {
        let conn = self.lock();
        let deleted = conn.execute("DELETE FROM tokens WHERE hash = ?1", params![hash_hex])?;
        Ok(deleted > 0)
    }

    pub fn save_operation(
        &self,
        op: &OperationId,
        session: &SessionId,
        status: &str,
        result_json: &str,
    ) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO operations (op_id, session, status, result_json) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (op_id, session) DO UPDATE SET status = excluded.status, \
             result_json = excluded.result_json",
            params![op.0, session.as_str(), status, result_json],
        )?;
        prune_operations(&conn, session.as_str(), OPERATIONS_RETENTION)?;
        Ok(())
    }

    pub fn operation(
        &self,
        op: &OperationId,
        session: &SessionId,
    ) -> Result<Option<(String, String)>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT status, result_json FROM operations WHERE op_id = ?1 AND session = ?2",
        )?;
        let mut rows = stmt.query_map(params![op.0, session.as_str()], |row| {
            let status: String = row.get(0)?;
            let result_json: String = row.get(1)?;
            Ok((status, result_json))
        })?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    /// Like `operation`, but also returns the content hash bound to the
    /// operation when it was claimed (empty for rows written before
    /// payload binding existed).
    pub fn operation_with_hash(
        &self,
        op: &OperationId,
        session: &SessionId,
    ) -> Result<Option<(String, String, String)>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT status, result_json, content_hash FROM operations \
             WHERE op_id = ?1 AND session = ?2",
        )?;
        let mut rows = stmt.query_map(params![op.0, session.as_str()], |row| {
            let status: String = row.get(0)?;
            let result_json: String = row.get(1)?;
            let content_hash: String = row.get(2)?;
            Ok((status, result_json, content_hash))
        })?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    /// Atomically claim an operation id for a session. The insert and
    /// the read of any pre-existing row happen under one lock hold, so
    /// two racing callers cannot both win: the first inserts the row as
    /// in progress with `content_hash` bound to it, and every later
    /// caller observes the stored row. A later caller presenting a
    /// different `content_hash` for the same operation id gets
    /// `ClaimOutcome::PayloadMismatch`, even when the operation already
    /// completed, so an operation id can never be replayed against a
    /// different payload.
    pub fn claim_operation(
        &self,
        op: &OperationId,
        session: &SessionId,
        content_hash: &str,
    ) -> Result<ClaimOutcome, StoreError> {
        let conn = self.lock();
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO operations \
             (op_id, session, status, result_json, content_hash) \
             VALUES (?1, ?2, 'in_progress', '{}', ?3)",
            params![op.0, session.as_str(), content_hash],
        )?;
        if inserted == 1 {
            prune_operations(&conn, session.as_str(), OPERATIONS_RETENTION)?;
            return Ok(ClaimOutcome::Claimed);
        }
        let mut stmt = conn.prepare(
            "SELECT status, result_json, content_hash FROM operations \
             WHERE op_id = ?1 AND session = ?2",
        )?;
        let mut rows = stmt.query_map(params![op.0, session.as_str()], |row| {
            let status: String = row.get(0)?;
            let result_json: String = row.get(1)?;
            let stored_hash: String = row.get(2)?;
            Ok((status, result_json, stored_hash))
        })?;
        let (status, result_json, stored_hash) = match rows.next() {
            Some(row) => row?,
            None => return Ok(ClaimOutcome::Claimed),
        };
        // Rows written before payload binding existed carry an empty
        // hash. Only a failed row may bind to the presented hash: its
        // retake path is the one case where no payload was ever
        // delivered, so binding cannot bless a replay of a send whose
        // payload is unknown. A sent row with an empty hash cannot be
        // verified against the presented payload, so it is uncertain;
        // in progress and uncertain rows keep their own outcomes.
        if stored_hash.is_empty() {
            return Ok(match status.as_str() {
                "failed" => {
                    conn.execute(
                        "UPDATE operations SET content_hash = ?3 \
                         WHERE op_id = ?1 AND session = ?2",
                        params![op.0, session.as_str(), content_hash],
                    )?;
                    ClaimOutcome::Failed
                }
                "in_progress" => ClaimOutcome::InProgress,
                _ => ClaimOutcome::Uncertain,
            });
        }
        if stored_hash != content_hash {
            return Ok(ClaimOutcome::PayloadMismatch);
        }
        Ok(match status.as_str() {
            "sent" | "done" => ClaimOutcome::AlreadySent(result_json),
            "in_progress" => ClaimOutcome::InProgress,
            "uncertain" => ClaimOutcome::Uncertain,
            _ => ClaimOutcome::Failed,
        })
    }

    /// Retake an operation whose previous attempt failed cleanly: flip
    /// its row back to in progress. Returns false when the row is not in
    /// the failed state (another caller retook it first).
    pub fn reset_operation_in_progress(
        &self,
        op: &OperationId,
        session: &SessionId,
    ) -> Result<bool, StoreError> {
        let conn = self.lock();
        let changed = conn.execute(
            "UPDATE operations SET status = 'in_progress', result_json = '{}' \
             WHERE op_id = ?1 AND session = ?2 AND status = 'failed'",
            params![op.0, session.as_str()],
        )?;
        Ok(changed == 1)
    }

    /// Mark every operation still recorded as in progress as uncertain.
    /// Called at daemon start: a row left in progress by a previous
    /// process means the send may or may not have been delivered.
    /// Returns how many rows were swept.
    pub fn sweep_in_progress_to_uncertain(&self) -> Result<usize, StoreError> {
        let conn = self.lock();
        let changed = conn.execute(
            "UPDATE operations SET status = 'uncertain' WHERE status = 'in_progress'",
            [],
        )?;
        Ok(changed)
    }

    pub fn get_meta(&self, session: &SessionId, key: &str) -> Result<Option<String>, StoreError> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT value FROM session_meta WHERE session = ?1 AND key = ?2")?;
        let mut rows = stmt.query_map(params![session.as_str(), key], |row| {
            let value: String = row.get(0)?;
            Ok(value)
        })?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    pub fn set_meta(&self, session: &SessionId, key: &str, value: &str) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO session_meta (session, key, value) VALUES (?1, ?2, ?3) \
             ON CONFLICT (session, key) DO UPDATE SET value = excluded.value",
            params![session.as_str(), key, value],
        )?;
        Ok(())
    }

    pub fn delete_meta(&self, session: &SessionId, key: &str) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM session_meta WHERE session = ?1 AND key = ?2",
            params![session.as_str(), key],
        )?;
        Ok(())
    }

    /// The phone number (PN) form recorded for a LID in this session,
    /// from the D4 `lid_pn_map` table.
    pub fn pn_for_lid(&self, session: &SessionId, lid: &Jid) -> Result<Option<Jid>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT pn FROM lid_pn_map WHERE session = ?1 AND lid = ?2")?;
        let mut rows = stmt.query_map(params![session.as_str(), lid.as_str()], |row| {
            row.get::<_, String>(0)
        })?;
        match rows.next() {
            Some(raw) => Ok(Jid::parse(&raw?).ok()),
            None => Ok(None),
        }
    }

    /// The LID recorded for a phone number (PN) JID in this session,
    /// from the D4 `lid_pn_map` table.
    pub fn lid_for_pn(&self, session: &SessionId, pn: &Jid) -> Result<Option<Jid>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT lid FROM lid_pn_map WHERE session = ?1 AND pn = ?2")?;
        let mut rows = stmt.query_map(params![session.as_str(), pn.as_str()], |row| {
            row.get::<_, String>(0)
        })?;
        match rows.next() {
            Some(raw) => Ok(Jid::parse(&raw?).ok()),
            None => Ok(None),
        }
    }

    /// The LID recorded for a phone number (PN) JID in this session,
    /// but only when the mapping is unambiguous: exactly one distinct
    /// LID in the D4 `lid_pn_map` table for that PN. After a LID
    /// rotation the map keeps both the retired and the current LID,
    /// and `lid_for_pn` returns whichever sorts first, so callers
    /// that derive trust from history (owner binding, owner changes)
    /// must use this variant and treat `None` as "no LID can be
    /// derived"; the current LID can only come from a live bind.
    pub fn lid_for_pn_unambiguous(
        &self,
        session: &SessionId,
        pn: &Jid,
    ) -> Result<Option<Jid>, StoreError> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT DISTINCT lid FROM lid_pn_map WHERE session = ?1 AND pn = ?2")?;
        let rows = stmt.query_map(params![session.as_str(), pn.as_str()], |row| {
            row.get::<_, String>(0)
        })?;
        let mut lids: Vec<Jid> = Vec::new();
        for raw in rows {
            if let Ok(jid) = Jid::parse(&raw?) {
                if !lids.contains(&jid) {
                    lids.push(jid);
                }
            }
        }
        match lids.len() {
            1 => Ok(lids.pop()),
            _ => Ok(None),
        }
    }

    /// Record a LID and phone number pairing in the D4 `lid_pn_map`
    /// table, without merging any message threads. This bare record
    /// is for callers that only need the mapping itself; the paths
    /// that learn a pairing for the first time (message ingestion,
    /// owner binding, and owner changes) merge the stored LID
    /// thread into the PN thread in their own transaction.
    pub fn record_lid_pn_pair(
        &self,
        session: &SessionId,
        lid: &Jid,
        pn: &Jid,
    ) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute(
            "INSERT OR IGNORE INTO lid_pn_map (session, lid, pn) VALUES (?1, ?2, ?3)",
            params![session.as_str(), lid.as_str(), pn.as_str()],
        )?;
        Ok(())
    }

    /// The trusted owner principal bound to this session, in phone
    /// number (PN) form, from the `owner_jid` session meta key.
    pub fn owner_jid(&self, session: &SessionId) -> Result<Option<Jid>, StoreError> {
        match self.get_meta(session, "owner_jid")? {
            Some(raw) => Ok(Jid::parse(&raw).ok()),
            None => Ok(None),
        }
    }

    /// The LID form of the trusted owner principal, recorded
    /// alongside `owner_jid` when the paired account has one.
    pub fn owner_lid(&self, session: &SessionId) -> Result<Option<Jid>, StoreError> {
        match self.get_meta(session, "owner_lid")? {
            Some(raw) => Ok(Jid::parse(&raw).ok()),
            None => Ok(None),
        }
    }

    /// Bind the trusted owner principal at pairing time. The first
    /// bind wins: when an owner is already bound, a bind whose PN is
    /// the bound owner itself sets `owner_lid` to the presented LID
    /// (filling a missing one or replacing a stale one, because the
    /// bind path is driven by the paired account itself, so the
    /// presented LID is the owner's current one), and records the
    /// LID/PN pairing; it never replaces the bound owner and never
    /// touches `owner_lid` for a different PN (changing the owner
    /// is a separate, gated operation, see `set_owner`). The check
    /// and the write run under one store lock, so two concurrent
    /// completions cannot both report a fresh bind.
    pub fn bind_owner(
        &self,
        session: &SessionId,
        pn: &Jid,
        lid: Option<&Jid>,
    ) -> Result<OwnerBindOutcome, StoreError> {
        self.bind_owner_inner(session, pn, lid, false)
    }

    /// Bind the trusted owner principal from stored history, as the
    /// daemon start backfill does for sessions paired before owner
    /// binding existed. Unlike `bind_owner`, whose presented LID
    /// comes from the live paired account and is therefore the
    /// owner's current one, a backfill LID is derived from history
    /// and may be stale: this variant only fills `owner_lid` when it
    /// is currently unset and never overwrites an existing one, so a
    /// restart can never resurrect a retired LID as the owner's. The
    /// live link path (`bind_owner`) remains the only rotation
    /// authority.
    pub fn backfill_owner(
        &self,
        session: &SessionId,
        pn: &Jid,
        lid: Option<&Jid>,
    ) -> Result<OwnerBindOutcome, StoreError> {
        self.bind_owner_inner(session, pn, lid, true)
    }

    fn bind_owner_inner(
        &self,
        session: &SessionId,
        pn: &Jid,
        lid: Option<&Jid>,
        fill_only: bool,
    ) -> Result<OwnerBindOutcome, StoreError> {
        // Only a genuine LID may be recorded as the owner LID. A
        // wrong kind value in the lid slot (a phone number JID, a
        // group JID, anything else) is ignored rather than
        // persisted: rejecting the whole call would also drop the
        // phone number bind that the pairing link flow depends on,
        // while persisting the value would let that JID match as
        // owner through the LID half of the principal.
        let lid = lid.filter(|lid| lid.kind() == JidKind::Lid);
        let conn = self.lock();
        // Every write of the bind runs in one transaction: a failure
        // partway must not leave the owner number, the owner LID, and
        // the LID/PN pairing disagreeing with each other.
        let tx = conn.unchecked_transaction()?;
        if let Some(lid) = lid {
            // A pairing this bind records for the first time is
            // learned here, so the stored LID thread merges into
            // the PN thread in this same transaction, exactly as
            // when a message teaches the pairing: without the
            // merge the insert would suppress it forever, because
            // later learning inserts nothing for a known pair.
            // This runs on every outcome path, including an
            // already bound session, because the insert does too:
            // the pair joins two forms of the presented account
            // itself, so its threads are one contact's threads
            // regardless of which owner is bound.
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO lid_pn_map (session, lid, pn) VALUES (?1, ?2, ?3)",
                params![session.as_str(), lid.as_str(), pn.as_str()],
            )?;
            if inserted > 0 {
                merge_lid_thread(&tx, session.as_str(), lid.as_str(), pn.as_str())?;
            }
        }
        let existing = {
            let mut stmt =
                tx.prepare("SELECT value FROM session_meta WHERE session = ?1 AND key = ?2")?;
            let mut rows = stmt.query_map(params![session.as_str(), "owner_jid"], |row| {
                row.get::<_, String>(0)
            })?;
            match rows.next() {
                Some(raw) => Some(raw?),
                None => None,
            }
        };
        let outcome = if let Some(existing_pn) = existing {
            // Set the LID only when this bind is for the bound owner
            // itself: fill a missing one, or replace a stale one when
            // the owner presents a new LID. A bind carrying a
            // different PN (for example the paired account after a
            // local owner change moved the principal elsewhere) must
            // not refill the cleared LID, or the previous owner would
            // match again through the LID half of the principal.
            if existing_pn == pn.as_str() {
                if let Some(lid) = lid {
                    if fill_only {
                        // Fill only: a history derived LID may be a
                        // retired one, so it must never replace the
                        // LID the live bind path last recorded.
                        tx.execute(
                            "INSERT OR IGNORE INTO session_meta (session, key, value) \
                             VALUES (?1, 'owner_lid', ?2)",
                            params![session.as_str(), lid.as_str()],
                        )?;
                    } else {
                        tx.execute(
                            "INSERT INTO session_meta (session, key, value) \
                             VALUES (?1, 'owner_lid', ?2) \
                             ON CONFLICT (session, key) DO UPDATE SET value = excluded.value",
                            params![session.as_str(), lid.as_str()],
                        )?;
                    }
                }
            }
            OwnerBindOutcome::AlreadyBound
        } else {
            tx.execute(
                "INSERT INTO session_meta (session, key, value) VALUES (?1, 'owner_jid', ?2)",
                params![session.as_str(), pn.as_str()],
            )?;
            if let Some(lid) = lid {
                tx.execute(
                    "INSERT INTO session_meta (session, key, value) VALUES (?1, 'owner_lid', ?2) \
                     ON CONFLICT (session, key) DO UPDATE SET value = excluded.value",
                    params![session.as_str(), lid.as_str()],
                )?;
            }
            OwnerBindOutcome::NewlyBound
        };
        tx.commit()?;
        Ok(outcome)
    }

    /// Replace the trusted owner principal. This is the write behind
    /// the daemon's local-only L4 owner change gate; the store itself
    /// performs no caller check. A `None` LID clears any recorded
    /// owner LID, so a stale LID from the previous owner can never be
    /// mistaken for the new owner's.
    pub fn set_owner(
        &self,
        session: &SessionId,
        pn: &Jid,
        lid: Option<&Jid>,
    ) -> Result<(), StoreError> {
        // As in `bind_owner`, only a genuine LID may be recorded as
        // the owner LID; a wrong kind value is treated as no LID,
        // which clears any stale owner LID instead of persisting a
        // value that could match as owner.
        let lid = lid.filter(|lid| lid.kind() == JidKind::Lid);
        let conn = self.lock();
        // Every write of the owner change runs in one transaction:
        // a failure partway must not leave the new owner number
        // persisted next to the previous owner's LID.
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO session_meta (session, key, value) VALUES (?1, 'owner_jid', ?2) \
             ON CONFLICT (session, key) DO UPDATE SET value = excluded.value",
            params![session.as_str(), pn.as_str()],
        )?;
        match lid {
            Some(lid) => {
                // As in bind_owner_inner, a pairing this change
                // records for the first time is learned here, so
                // the stored LID thread merges into the PN thread
                // in this same transaction. The pairing insert and
                // the merge run before the owner_lid write, so a
                // failure there rolls the merge back with the rest
                // of the change.
                let inserted = tx.execute(
                    "INSERT OR IGNORE INTO lid_pn_map (session, lid, pn) VALUES (?1, ?2, ?3)",
                    params![session.as_str(), lid.as_str(), pn.as_str()],
                )?;
                if inserted > 0 {
                    merge_lid_thread(&tx, session.as_str(), lid.as_str(), pn.as_str())?;
                }
                tx.execute(
                    "INSERT INTO session_meta (session, key, value) VALUES (?1, 'owner_lid', ?2) \
                     ON CONFLICT (session, key) DO UPDATE SET value = excluded.value",
                    params![session.as_str(), lid.as_str()],
                )?;
            }
            None => {
                tx.execute(
                    "DELETE FROM session_meta WHERE session = ?1 AND key = 'owner_lid'",
                    params![session.as_str()],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Last event sequence number persisted for a session, zero when the
    /// session never published an event.
    pub fn last_seq(&self, session: &SessionId) -> Result<u64, StoreError> {
        match self.get_meta(session, "last_seq")? {
            Some(raw) => Ok(raw.parse::<u64>().unwrap_or(0)),
            None => Ok(0),
        }
    }

    pub fn set_last_seq(&self, session: &SessionId, seq: u64) -> Result<(), StoreError> {
        self.set_meta(session, "last_seq", &seq.to_string())
    }

    pub fn append_audit(&self, entry: &AuditEntry) -> Result<(), StoreError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO audit \
             (ts_unix, caller, session, action, target, content_hash, decision, result, operation_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                entry.ts_unix,
                entry.caller,
                entry.session,
                entry.action,
                entry.target,
                entry.content_hash,
                entry.decision,
                entry.result,
                entry.operation_id,
            ],
        )?;
        // Retention: keep only the newest 10000 audit rows per session.
        conn.execute(
            "DELETE FROM audit WHERE session = ?1 AND id NOT IN \
             (SELECT id FROM audit WHERE session = ?1 ORDER BY id DESC LIMIT 10000)",
            params![entry.session],
        )?;
        Ok(())
    }

    /// Append an audit row whose target names the session's
    /// currently bound owner and a proposed new owner, each masked
    /// (`old -> new`), or just the proposed owner masked when no
    /// different owner is bound. The previous owner read and the
    /// append run in one transaction under one store lock, so a
    /// concurrent owner change cannot commit between them and leave
    /// the row naming a stale previous owner. The entry's target
    /// field is ignored; every other field is stored as given.
    ///
    /// If the previous owner read fails (for example a store whose
    /// session_meta read is broken while its audit table is intact),
    /// the row is still appended with the proposed owner masked
    /// alone, and the outcome reports `PreviousOwnerRead::Failed`
    /// so the caller can log the failure; the append only fails
    /// when the audit write itself fails.
    pub fn append_audit_with_previous_owner(
        &self,
        entry: &AuditEntry,
        session: &SessionId,
        new_owner: &Jid,
    ) -> Result<PreviousOwnerRead, StoreError> {
        let mut conn = self.lock();
        // An immediate transaction takes the write lock up front:
        // a deferred transaction's read snapshot could go stale
        // when a separate connection commits first, and the audit
        // insert would then fail instead of naming that commit's
        // owner. With the write lock held from the start, no other
        // connection can commit between the read and the insert.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous: Result<Option<String>, StoreError> = (|| {
            let mut stmt =
                tx.prepare("SELECT value FROM session_meta WHERE session = ?1 AND key = ?2")?;
            let mut rows = stmt.query_map(params![session.as_str(), "owner_jid"], |row| {
                row.get::<_, String>(0)
            })?;
            match rows.next() {
                Some(raw) => Ok(Some(raw?)),
                None => Ok(None),
            }
        })();
        let (target, read) = match previous {
            Ok(raw) => {
                let previous = raw.and_then(|value| Jid::parse(&value).ok());
                let target = match &previous {
                    Some(old) if *old != *new_owner => {
                        format!("{} -> {}", old.masked(), new_owner.masked())
                    }
                    _ => new_owner.masked(),
                };
                (target, PreviousOwnerRead::Read)
            }
            Err(_) => (new_owner.masked(), PreviousOwnerRead::Failed),
        };
        tx.execute(
            "INSERT INTO audit \
             (ts_unix, caller, session, action, target, content_hash, decision, result, operation_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                entry.ts_unix,
                entry.caller,
                entry.session,
                entry.action,
                target,
                entry.content_hash,
                entry.decision,
                entry.result,
                entry.operation_id,
            ],
        )?;
        tx.commit()?;
        // Retention runs after the commit, exactly as in
        // `append_audit`: a prune failure must not roll back a
        // denial row that was already inserted, it only surfaces
        // as an error next to the durable row.
        conn.execute(
            "DELETE FROM audit WHERE session = ?1 AND id NOT IN \
             (SELECT id FROM audit WHERE session = ?1 ORDER BY id DESC LIMIT 10000)",
            params![entry.session],
        )?;
        Ok(read)
    }

    /// List audit rows, newest first. A scoped listing returns the
    /// rows for that session plus the daemon-level rows (stored
    /// with an empty session, for events that are not about one
    /// session, such as the admin token over MCP warning): without
    /// them a per-session listing, which is the only audit surface
    /// the REST API and the CLI expose, could never show those
    /// rows. An unscoped listing returns every row.
    pub fn list_audit(
        &self,
        session: Option<&SessionId>,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, ts_unix, caller, session, action, target, content_hash, \
             decision, result, operation_id FROM audit \
             WHERE (?1 IS NULL OR session = ?1 OR session = '') ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(
            params![
                session.map(|s| s.as_str()),
                i64::try_from(limit).unwrap_or(i64::MAX),
            ],
            |row| {
                Ok(AuditEntry {
                    id: row.get(0)?,
                    ts_unix: row.get(1)?,
                    caller: row.get(2)?,
                    session: row.get(3)?,
                    action: row.get(4)?,
                    target: row.get(5)?,
                    content_hash: row.get(6)?,
                    decision: row.get(7)?,
                    result: row.get(8)?,
                    operation_id: row.get(9)?,
                })
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use whandlr_core::MediaMeta;

    fn msg(
        id: &str,
        chat: &Jid,
        sender: &Jid,
        ts: i64,
        body: Option<&str>,
        from_me: bool,
    ) -> NormalizedMessage {
        NormalizedMessage {
            id: MessageId(id.to_owned()),
            chat_jid: chat.clone(),
            sender_jid: sender.clone(),
            timestamp_unix: ts,
            kind: MessageKind::Text,
            body: body.map(|text| text.to_owned()),
            media: None,
            is_from_me: from_me,
            quoted_id: None,
            sender_alt: None,
            recipient_alt: None,
            edit_of: None,
            edit_timestamp_ms: None,
        }
    }

    fn fixtures() -> Option<(Store, SessionId, Jid, Jid)> {
        let store = Store::open_in_memory().ok()?;
        let session = SessionId::new("alpha").ok()?;
        let chat = Jid::parse("120207012345678901@g.us").ok()?;
        let sender = Jid::parse("6281234567890@s.whatsapp.net").ok()?;
        if store.register_session(&session, false).is_err() {
            return None;
        }
        Some((store, session, chat, sender))
    }

    #[test]
    fn store_migration_and_sessions() {
        let opened = Store::open_in_memory();
        assert!(opened.is_ok());
        if let Ok(store) = opened {
            let first = SessionId::new("alpha");
            let second = SessionId::new("beta");
            assert!(first.is_ok() && second.is_ok());
            if let (Ok(first), Ok(second)) = (first, second) {
                let created = store.register_session(&first, true);
                assert!(created.is_ok());
                if let Ok(record) = created {
                    assert_eq!(record.state, "created");
                    assert!(record.autostart);
                    assert!(!record.writes_enabled);
                    assert!(record.own_jid.is_none());
                }
                assert!(store.register_session(&second, false).is_ok());
                let again = store.register_session(&first, false);
                if let Ok(record) = again {
                    assert!(record.autostart, "insert or ignore keeps first row");
                }
                if let Ok(list) = store.list_sessions() {
                    assert_eq!(list.len(), 2);
                } else {
                    unreachable!("list_sessions failed");
                }
                let me = Jid::parse("628999888777@s.whatsapp.net");
                assert!(me.is_ok());
                if let Ok(me) = me {
                    assert!(store.set_session_state(&first, "online", Some(&me)).is_ok());
                    assert!(store.set_writes_enabled(&first, true).is_ok());
                    if let Ok(Some(record)) = store.session(&first) {
                        assert_eq!(record.state, "online");
                        assert!(record.writes_enabled);
                        assert_eq!(record.own_jid, Some(me));
                    } else {
                        unreachable!("session missing after update");
                    }
                }
            }
        }
    }

    #[test]
    fn store_register_session_strict_reports_insert_only_once() {
        let opened = Store::open_in_memory();
        assert!(opened.is_ok());
        if let Ok(store) = opened {
            let id = SessionId::new("alpha");
            assert!(id.is_ok());
            if let Ok(id) = id {
                let first = store.register_session_strict(&id, false);
                assert!(matches!(first, Ok(true)), "{first:?}");
                let second = store.register_session_strict(&id, true);
                assert!(matches!(second, Ok(false)), "{second:?}");
                // The losing insert must not overwrite the first row.
                if let Ok(Some(record)) = store.session(&id) {
                    assert!(!record.autostart);
                } else {
                    unreachable!("session missing after strict register");
                }
                if let Ok(list) = store.list_sessions() {
                    assert_eq!(list.len(), 1);
                } else {
                    unreachable!("list_sessions failed");
                }
            }
        }
    }

    #[test]
    fn store_register_session_with_limit_checks_cap_under_the_insert_lock() {
        let opened = Store::open_in_memory();
        assert!(opened.is_ok());
        if let Ok(store) = opened {
            let alpha = SessionId::new("alpha");
            let beta = SessionId::new("beta");
            assert!(alpha.is_ok() && beta.is_ok());
            if let (Ok(alpha), Ok(beta)) = (alpha, beta) {
                // Cap of one: the first new id inserts, a second new
                // id is refused, and the existing id still reports
                // AlreadyExists instead of the limit, because no new
                // row would be inserted for it.
                let first = store.register_session_with_limit(&alpha, false, 1);
                assert!(matches!(first, Ok(RegisterOutcome::Inserted)), "{first:?}");
                let second = store.register_session_with_limit(&beta, false, 1);
                assert!(
                    matches!(second, Ok(RegisterOutcome::LimitReached)),
                    "{second:?}"
                );
                let again = store.register_session_with_limit(&alpha, true, 1);
                assert!(
                    matches!(again, Ok(RegisterOutcome::AlreadyExists)),
                    "{again:?}"
                );
                if let Ok(list) = store.list_sessions() {
                    assert_eq!(list.len(), 1);
                } else {
                    unreachable!("list_sessions failed");
                }
            }
        }
    }

    #[test]
    fn store_upsert_unread_grouping_and_mark_read() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let m1 = msg("m1", &chat, &sender, 100, Some("first hello"), false);
            let m2 = msg("m2", &chat, &sender, 200, Some("second hello"), false);
            let mut m3 = msg("m3", &chat, &sender, 300, Some("my reply"), true);
            m3.media = Some(MediaMeta {
                kind: MessageKind::Image,
                mime: Some("image/jpeg".to_owned()),
                size_bytes: Some(42),
                file_name: Some("photo.jpg".to_owned()),
            });
            m3.kind = MessageKind::Image;
            assert!(store.upsert_message(&session, &m1).is_ok());
            assert!(store.upsert_message(&session, &m2).is_ok());
            assert!(store.upsert_message(&session, &m3).is_ok());
            assert!(
                store.upsert_message(&session, &m1).is_ok(),
                "upsert is idempotent"
            );
            if let Ok(count) = store.unread_count(&session) {
                assert_eq!(count, 2, "own messages are never unread");
            } else {
                unreachable!("unread_count failed");
            }
            if let Ok(groups) = store.unread(&session, 10, 10) {
                assert_eq!(groups.len(), 1);
                if let Some(group) = groups.first() {
                    assert_eq!(group.chat.jid, chat);
                    assert_eq!(group.chat.unread_count, 2);
                    assert_eq!(group.messages.len(), 2);
                }
            } else {
                unreachable!("unread failed");
            }
            if let Ok(chats) = store.list_chats(&session, 10, false, None) {
                assert_eq!(chats.len(), 1);
                if let Some(summary) = chats.first() {
                    assert_eq!(summary.kind, ChatKind::Group);
                    assert_eq!(summary.last_message_at, Some(300));
                    assert_eq!(summary.last_preview.as_deref(), Some("my reply"));
                }
            } else {
                unreachable!("list_chats failed");
            }
            if let Ok(messages) = store.list_messages(&session, &chat, 10, None) {
                assert_eq!(messages.len(), 3);
                if let Some(newest) = messages.first() {
                    assert_eq!(newest.id.0, "m3");
                    assert!(newest.media.is_some(), "media json round trips");
                }
            } else {
                unreachable!("list_messages failed");
            }
            if let Ok(older) = store.list_messages(&session, &chat, 10, Some("m3")) {
                assert_eq!(older.len(), 2, "before_id pages to older messages");
            } else {
                unreachable!("list_messages before_id failed");
            }
            let one = store.mark_read(&session, &chat, &[MessageId("m1".to_owned())]);
            if let Ok(marked) = one {
                assert_eq!(marked.len(), 1);
            } else {
                unreachable!("mark_read failed");
            }
            if let Ok(count) = store.unread_count(&session) {
                assert_eq!(count, 1);
            }
            let rest = store.mark_read(&session, &chat, &[]);
            if let Ok(marked) = rest {
                assert_eq!(marked.len(), 1, "empty ids marks the rest");
            } else {
                unreachable!("mark_read all failed");
            }
            if let Ok(count) = store.unread_count(&session) {
                assert_eq!(count, 0);
            }
            if let Ok(chats) = store.list_chats(&session, 10, true, None) {
                assert!(chats.is_empty(), "only_unread hides read chats");
            }
        }
    }

    #[test]
    fn store_search_fts_finds_word() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let hit = msg(
                "s1",
                &chat,
                &sender,
                100,
                Some("hello pumpkin world"),
                false,
            );
            let miss = msg(
                "s2",
                &chat,
                &sender,
                200,
                Some("totally different topic"),
                false,
            );
            assert!(store.upsert_message(&session, &hit).is_ok());
            assert!(store.upsert_message(&session, &miss).is_ok());
            let found = store.search(&session, "pumpkin", None, None, None, None, 10);
            if let Ok(results) = found {
                assert_eq!(results.len(), 1);
                if let Some(found_msg) = results.first() {
                    assert_eq!(found_msg.id.0, "s1");
                }
            } else {
                unreachable!("search failed");
            }
            let filtered = store.search(
                &session,
                "pumpkin",
                Some(&chat),
                Some(&sender),
                Some(50),
                Some(150),
                10,
            );
            if let Ok(results) = filtered {
                assert_eq!(results.len(), 1);
            } else {
                unreachable!("filtered search failed");
            }
            let wrong_sender = Jid::parse("628111222333@s.whatsapp.net");
            assert!(wrong_sender.is_ok());
            if let Ok(other) = wrong_sender {
                let none_found =
                    store.search(&session, "pumpkin", None, Some(&other), None, None, 10);
                if let Ok(results) = none_found {
                    assert!(results.is_empty());
                } else {
                    unreachable!("sender filtered search failed");
                }
            }
            let hostile = store.search(&session, "pumpkin\" DROP", None, None, None, None, 10);
            if let Ok(results) = hostile {
                assert!(
                    results.is_empty(),
                    "quotes in query stay data, never syntax"
                );
            } else {
                unreachable!("quoted query search failed");
            }
        }
    }

    #[test]
    fn store_pagination_chats_order_tiebreak_and_exactly_once() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, _chat, sender)) = ready {
            // Five chats: two share the newest timestamp (tie-break is
            // JID ascending), the rest are older.
            let seeds: [(&str, i64); 5] = [
                ("6281111111111@s.whatsapp.net", 300),
                ("6281000000000@s.whatsapp.net", 300),
                ("6281222222222@s.whatsapp.net", 200),
                ("6281333333333@s.whatsapp.net", 100),
                ("6281444444444@s.whatsapp.net", 50),
            ];
            for (index, (raw, ts)) in seeds.iter().enumerate() {
                let chat_jid = Jid::parse(raw);
                assert!(chat_jid.is_ok());
                if let Ok(chat_jid) = chat_jid {
                    let m = msg(
                        &format!("p{index}"),
                        &chat_jid,
                        &sender,
                        *ts,
                        Some("paging hello"),
                        false,
                    );
                    assert!(store.upsert_message(&session, &m).is_ok());
                }
            }
            let mut seen: Vec<String> = Vec::new();
            let mut cursor: Option<String> = None;
            loop {
                let page = store.list_chats_page(&session, 2, false, None, cursor.as_deref());
                let page = match page {
                    Ok(page) => page,
                    Err(_) => unreachable!("list_chats_page failed"),
                };
                assert!(page.items.len() <= 2);
                for chat in &page.items {
                    seen.push(chat.jid.as_str().to_owned());
                }
                match page.next_cursor {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
            assert_eq!(
                seen,
                vec![
                    "6281000000000@s.whatsapp.net",
                    "6281111111111@s.whatsapp.net",
                    "6281222222222@s.whatsapp.net",
                    "6281333333333@s.whatsapp.net",
                    "6281444444444@s.whatsapp.net",
                ],
                "descending last activity, JID ascending on ties, every chat exactly once"
            );
        }
    }

    #[test]
    fn store_chats_pagination_survives_activity_between_pages() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, _chat, sender)) = ready {
            let seeds: [(&str, i64); 3] = [
                ("628111111111@s.whatsapp.net", 300),
                ("628122222222@s.whatsapp.net", 200),
                ("628133333333@s.whatsapp.net", 100),
            ];
            for (index, (raw, ts)) in seeds.iter().enumerate() {
                let chat_jid = Jid::parse(raw);
                assert!(chat_jid.is_ok());
                if let Ok(chat_jid) = chat_jid {
                    let m = msg(
                        &format!("s{index}"),
                        &chat_jid,
                        &sender,
                        *ts,
                        Some("seed"),
                        false,
                    );
                    assert!(store.upsert_message(&session, &m).is_ok());
                }
            }
            let mut visited: Vec<String> = Vec::new();
            let mut cursor: Option<String> = None;
            let mut bumped = false;
            loop {
                let page = store.list_chats_page(&session, 1, false, None, cursor.as_deref());
                let page = match page {
                    Ok(page) => page,
                    Err(_) => unreachable!("list_chats_page failed"),
                };
                assert!(page.items.len() <= 1);
                for chat in &page.items {
                    visited.push(chat.jid.as_str().to_owned());
                }
                if !bumped {
                    bumped = true;
                    // Activity lands on the middle chat between
                    // pages: its last_ts jumps above the first chat.
                    // With a keyset cursor over the mutable sort key
                    // this chat would never appear on any later page;
                    // the snapshot traversal must still visit it
                    // exactly once, in the frozen order.
                    let middle = Jid::parse("628122222222@s.whatsapp.net");
                    assert!(middle.is_ok());
                    if let Ok(middle) = middle {
                        let bump = msg("bump", &middle, &sender, 400, Some("new"), false);
                        assert!(store.upsert_message(&session, &bump).is_ok());
                    }
                }
                match page.next_cursor {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
            assert_eq!(
                visited,
                vec![
                    "628111111111@s.whatsapp.net",
                    "628122222222@s.whatsapp.net",
                    "628133333333@s.whatsapp.net",
                ],
                "every chat exactly once, in the frozen order, despite mid-traversal activity"
            );
        }
    }

    #[test]
    fn store_chats_snapshot_cursor_is_bound_to_its_session() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let m1 = msg("bind1", &chat, &sender, 100, Some("hi"), false);
            assert!(store.upsert_message(&session, &m1).is_ok());
            let other_chat = Jid::parse("628199999999@s.whatsapp.net");
            assert!(other_chat.is_ok());
            if let Ok(other_chat) = other_chat {
                let m2 = msg("bind2", &other_chat, &sender, 90, Some("hi"), false);
                assert!(store.upsert_message(&session, &m2).is_ok());
            }
            let page1 = store.list_chats_page(&session, 1, false, None, None);
            let page1 = match page1 {
                Ok(page) => page,
                Err(_) => unreachable!("list_chats_page failed"),
            };
            assert_eq!(page1.items.len(), 1);
            let cursor = match page1.next_cursor {
                Some(cursor) => cursor,
                None => unreachable!("two chats at limit 1 must yield a cursor"),
            };
            // The same cursor presented for a different session must
            // not serve the snapshot: empty page, no cursor.
            let other = SessionId::new("beta");
            assert!(other.is_ok());
            if let Ok(other) = other {
                assert!(store.register_session(&other, false).is_ok());
                let foreign = store.list_chats_page(&other, 1, false, None, Some(&cursor));
                if let Ok(foreign) = foreign {
                    assert!(foreign.items.is_empty(), "foreign session gets no page");
                    assert_eq!(foreign.next_cursor, None);
                } else {
                    unreachable!("foreign cursor must not error");
                }
            }
            // And the owning session can still finish its traversal.
            let page2 = store.list_chats_page(&session, 1, false, None, Some(&cursor));
            if let Ok(page2) = page2 {
                assert_eq!(page2.items.len(), 1);
                assert_eq!(page2.next_cursor, None);
            } else {
                unreachable!("owner cursor must keep working");
            }
        }
    }

    #[test]
    fn store_pagination_messages_and_search_exactly_once() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            for n in 0..7 {
                let m = msg(
                    &format!("pg{n}"),
                    &chat,
                    &sender,
                    100 + i64::from(n % 3),
                    Some("paging needle"),
                    false,
                );
                assert!(store.upsert_message(&session, &m).is_ok());
            }
            let mut seen: Vec<String> = Vec::new();
            let mut cursor: Option<String> = None;
            loop {
                let page = store.list_messages_page(&session, &chat, 3, cursor.as_deref());
                let page = match page {
                    Ok(page) => page,
                    Err(_) => unreachable!("list_messages_page failed"),
                };
                for message in &page.items {
                    seen.push(message.id.0.clone());
                }
                match page.next_cursor {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
            // ts groups: 102 -> pg2, pg5; 101 -> pg1, pg4; 100 -> pg0, pg3, pg6
            // with id ascending inside each timestamp.
            assert_eq!(seen, vec!["pg2", "pg5", "pg1", "pg4", "pg0", "pg3", "pg6"]);
            let mut found: Vec<String> = Vec::new();
            let mut cursor: Option<String> = None;
            loop {
                let page = store.search_page(
                    &session,
                    "needle",
                    None,
                    None,
                    None,
                    None,
                    3,
                    cursor.as_deref(),
                );
                let page = match page {
                    Ok(page) => page,
                    Err(_) => unreachable!("search_page failed"),
                };
                for message in &page.items {
                    found.push(message.id.0.clone());
                }
                match page.next_cursor {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
            assert_eq!(found, seen, "search pages in the same order as messages");
        }
    }

    #[test]
    fn store_messages_cursor_exact_id_with_colon_and_forged_ts_form() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            // Order: ts desc, id asc. Inside the ts 300 group the
            // colon shaped id sorts before "a-first" (digits precede
            // letters), so its successors are a-first, older, oldest.
            for (id, ts) in [
                ("newest", 400),
                ("a-first", 300),
                ("1700000000:ABC", 300),
                ("older", 200),
                ("oldest", 100),
            ] {
                let m = msg(id, &chat, &sender, ts, Some("cursor"), false);
                assert!(store.upsert_message(&session, &m).is_ok());
            }
            let page = store.list_messages_page(&session, &chat, 10, Some("1700000000:ABC"));
            if let Ok(page) = page {
                let ids: Vec<&str> = page.items.iter().map(|m| m.id.0.as_str()).collect();
                assert_eq!(
                    ids,
                    vec!["a-first", "older", "oldest"],
                    "exact id cursor successors"
                );
            } else {
                unreachable!("list_messages_page failed");
            }
            // A ts-form cursor whose (ts, id) pair matches no row in
            // this chat pages empty instead of guessing a position.
            for forged in ["300:no-such-id", "999:a-first", "1700000000:ABC"] {
                // Note: the last one is an exact id and is covered
                // above; only forged ts forms are checked here.
                if forged == "1700000000:ABC" {
                    continue;
                }
                let page = store.list_messages_page(&session, &chat, 10, Some(forged));
                if let Ok(page) = page {
                    assert!(page.items.is_empty(), "forged cursor {forged}");
                    assert_eq!(page.next_cursor, None);
                } else {
                    unreachable!("list_messages_page failed");
                }
            }
            // A valid ts form still pages when its row exists.
            let page = store.list_messages_page(&session, &chat, 10, Some("300:a-first"));
            if let Ok(page) = page {
                let ids: Vec<&str> = page.items.iter().map(|m| m.id.0.as_str()).collect();
                assert_eq!(ids, vec!["older", "oldest"]);
            } else {
                unreachable!("list_messages_page failed");
            }
        }
    }

    #[test]
    fn store_pagination_sessions_by_id() {
        let opened = Store::open_in_memory();
        assert!(opened.is_ok());
        if let Ok(store) = opened {
            for raw in ["gamma", "alpha", "beta"] {
                let id = SessionId::new(raw);
                assert!(id.is_ok());
                if let Ok(id) = id {
                    assert!(store.register_session(&id, false).is_ok());
                }
            }
            let first = store.list_sessions_page(2, None);
            if let Ok(page) = first {
                let ids: Vec<String> = page
                    .items
                    .iter()
                    .map(|r| r.id.as_str().to_owned())
                    .collect();
                assert_eq!(ids, vec!["alpha", "beta"]);
                assert_eq!(page.next_cursor.as_deref(), Some("beta"));
                let second = store.list_sessions_page(2, page.next_cursor.as_deref());
                if let Ok(page) = second {
                    assert_eq!(page.items.len(), 1);
                    assert_eq!(page.next_cursor, None);
                } else {
                    unreachable!("second sessions page failed");
                }
            } else {
                unreachable!("list_sessions_page failed");
            }
        }
    }

    #[test]
    fn store_token_save_find_delete() {
        let opened = Store::open_in_memory();
        assert!(opened.is_ok());
        if let Ok(store) = opened {
            let session = SessionId::new("alpha");
            assert!(session.is_ok());
            if let Ok(session) = session {
                assert!(store.register_session(&session, false).is_ok());
                let admin_hash = hash_token("admin-secret");
                let session_hash = hash_token("session-secret");
                assert_eq!(admin_hash.len(), 64);
                assert_ne!(admin_hash, session_hash);
                assert_eq!(admin_hash, hash_token("admin-secret"), "hash is stable");
                assert!(store.save_token(&admin_hash, "admin", None).is_ok());
                assert!(store
                    .save_token(&session_hash, "session", Some(&session))
                    .is_ok());
                if let Ok(Some(record)) = store.find_token(&admin_hash) {
                    assert_eq!(record.caller, "admin");
                    assert!(record.session.is_none());
                } else {
                    unreachable!("admin token missing");
                }
                if let Ok(Some(record)) = store.find_token(&session_hash) {
                    assert_eq!(record.caller, "session");
                    assert_eq!(record.session, Some(session.clone()));
                } else {
                    unreachable!("session token missing");
                }
                assert_eq!(store.delete_token(&admin_hash).ok(), Some(true));
                if let Ok(found) = store.find_token(&admin_hash) {
                    assert!(found.is_none());
                } else {
                    unreachable!("find after delete failed");
                }
                // Deleting again matches no row and must say so.
                assert_eq!(store.delete_token(&admin_hash).ok(), Some(false));
                assert_eq!(
                    store.delete_token(&hash_token("never-existed")).ok(),
                    Some(false)
                );
            }
        }
    }

    #[test]
    fn store_operation_replay() {
        let opened = Store::open_in_memory();
        assert!(opened.is_ok());
        if let Ok(store) = opened {
            let session = SessionId::new("alpha");
            assert!(session.is_ok());
            if let Ok(session) = session {
                assert!(store.register_session(&session, false).is_ok());
                let op = OperationId::new_random();
                let missing = store.operation(&op, &session);
                if let Ok(found) = missing {
                    assert!(found.is_none());
                } else {
                    unreachable!("operation lookup failed");
                }
                let saved = store.save_operation(&op, &session, "done", "{\"message_id\":\"m1\"}");
                assert!(saved.is_ok());
                if let Ok(Some((status, result_json))) = store.operation(&op, &session) {
                    assert_eq!(status, "done");
                    assert_eq!(result_json, "{\"message_id\":\"m1\"}");
                } else {
                    unreachable!("operation not replayable");
                }
                let other = SessionId::new("beta");
                assert!(other.is_ok());
                if let Ok(other) = other {
                    if let Ok(found) = store.operation(&op, &other) {
                        assert!(found.is_none(), "operations are scoped per session");
                    }
                }
            }
        }
    }

    #[test]
    fn store_audit_append_list() {
        let opened = Store::open_in_memory();
        assert!(opened.is_ok());
        if let Ok(store) = opened {
            let entry = |action: &str, session: &str| AuditEntry {
                id: 0,
                ts_unix: 1_700_000_000,
                caller: "admin".to_owned(),
                session: session.to_owned(),
                action: action.to_owned(),
                target: "6281234567890@s.whatsapp.net".to_owned(),
                content_hash: hash_token(action),
                decision: "allow".to_owned(),
                result: "ok".to_owned(),
                operation_id: None,
            };
            assert!(store.append_audit(&entry("send_text", "alpha")).is_ok());
            assert!(store.append_audit(&entry("mark_read", "alpha")).is_ok());
            assert!(store.append_audit(&entry("send_text", "beta")).is_ok());
            if let Ok(all) = store.list_audit(None, 10) {
                assert_eq!(all.len(), 3);
                if let Some(newest) = all.first() {
                    assert_eq!(newest.session, "beta", "newest first");
                    assert!(newest.id > 0);
                }
            } else {
                unreachable!("list_audit failed");
            }
            let alpha = SessionId::new("alpha");
            assert!(alpha.is_ok());
            if let Ok(alpha) = alpha {
                if let Ok(scoped) = store.list_audit(Some(&alpha), 10) {
                    assert_eq!(scoped.len(), 2);
                } else {
                    unreachable!("scoped list_audit failed");
                }
                if let Ok(limited) = store.list_audit(Some(&alpha), 1) {
                    assert_eq!(limited.len(), 1);
                } else {
                    unreachable!("limited list_audit failed");
                }
            }
        }
    }

    #[test]
    fn store_remove_session_cleans_messages() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let m1 = msg("r1", &chat, &sender, 100, Some("to be removed"), false);
            assert!(store.upsert_message(&session, &m1).is_ok());
            let token_hash = hash_token("doomed-token");
            assert!(store
                .save_token(&token_hash, "session", Some(&session))
                .is_ok());
            let op = OperationId::new_random();
            assert!(store.save_operation(&op, &session, "done", "{}").is_ok());
            if let Ok(count) = store.unread_count(&session) {
                assert_eq!(count, 1);
            }
            assert!(store.remove_session(&session).is_ok());
            if let Ok(found) = store.session(&session) {
                assert!(found.is_none());
            } else {
                unreachable!("session lookup after remove failed");
            }
            if let Ok(messages) = store.list_messages(&session, &chat, 10, None) {
                assert!(messages.is_empty(), "messages removed with session");
            } else {
                unreachable!("list_messages after remove failed");
            }
            if let Ok(chats) = store.list_chats(&session, 10, false, None) {
                assert!(chats.is_empty(), "chats removed with session");
            }
            if let Ok(found) = store.find_token(&token_hash) {
                assert!(found.is_none(), "tokens removed with session");
            }
            if let Ok(found) = store.operation(&op, &session) {
                assert!(found.is_none(), "operations removed with session");
            }
            if let Ok(results) = store.search(&session, "removed", None, None, None, None, 10) {
                assert!(results.is_empty(), "fts rows removed with session");
            }
        }
    }

    #[test]
    fn store_chat_name_and_query_filter() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let m1 = msg("n1", &chat, &sender, 100, Some("hi"), false);
            assert!(store.upsert_message(&session, &m1).is_ok());
            assert!(store
                .set_chat_name(&session, &chat, "Keluarga Besar")
                .is_ok());
            if let Ok(chats) = store.list_chats(&session, 10, false, Some("Keluarga")) {
                assert_eq!(chats.len(), 1);
                if let Some(summary) = chats.first() {
                    assert_eq!(summary.name.as_deref(), Some("Keluarga Besar"));
                }
            } else {
                unreachable!("query list_chats failed");
            }
            if let Ok(chats) = store.list_chats(&session, 10, false, Some("no-match")) {
                assert!(chats.is_empty());
            }
        }
    }

    #[test]
    fn store_exp_get_message() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let m1 = msg("e1", &chat, &sender, 100, Some("find me"), false);
            assert!(store.upsert_message(&session, &m1).is_ok());
            let found = store.get_message(&session, &chat, &MessageId("e1".to_owned()));
            if let Ok(Some(found_msg)) = found {
                assert_eq!(found_msg.id.0, "e1");
                assert_eq!(found_msg.body.as_deref(), Some("find me"));
            } else {
                unreachable!("get_message did not return the message");
            }
            let missing = store.get_message(&session, &chat, &MessageId("nope".to_owned()));
            if let Ok(found_msg) = missing {
                assert!(found_msg.is_none());
            } else {
                unreachable!("get_message missing failed");
            }
        }
    }

    #[test]
    fn store_apply_edit_updates_body_alias_search_and_preview() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let m1 = msg("e1", &chat, &sender, 100, Some("original wording"), false);
            let m2 = msg("e2", &chat, &sender, 200, Some("draft agenda"), false);
            assert!(store.upsert_message(&session, &m1).is_ok());
            assert!(store.upsert_message(&session, &m2).is_ok());
            // Editing an unknown message reports false and changes nothing.
            let missing = store.apply_edit(
                &session,
                &chat,
                &MessageId("nope".to_owned()),
                "nobody",
                None,
            );
            assert!(matches!(missing, Ok(false)));
            // Edit the newest message: body, alias, and preview move.
            let edit_id = MessageId("EDIT-1".to_owned());
            let applied = store.apply_edit(
                &session,
                &chat,
                &MessageId("e2".to_owned()),
                "final agenda",
                Some(&edit_id),
            );
            assert!(matches!(applied, Ok(true)));
            let by_original = store.get_message(&session, &chat, &MessageId("e2".to_owned()));
            if let Ok(Some(found)) = by_original {
                assert_eq!(found.body.as_deref(), Some("final agenda"));
            } else {
                unreachable!("edited message missing under its original id");
            }
            let by_alias = store.get_message(&session, &chat, &edit_id);
            if let Ok(Some(found)) = by_alias {
                assert_eq!(found.id.0, "e2");
                assert_eq!(found.body.as_deref(), Some("final agenda"));
            } else {
                unreachable!("edited message missing under the edit id");
            }
            let chats = store.list_chats(&session, 10, false, None);
            if let Ok(chats) = chats {
                assert_eq!(chats.len(), 1);
                assert_eq!(chats[0].last_preview.as_deref(), Some("final agenda"));
            } else {
                unreachable!("list_chats failed");
            }
            // Search follows the new body only.
            let hits = store.search(&session, "final", None, None, None, None, 10);
            assert!(matches!(&hits, Ok(results) if results.len() == 1));
            let stale = store.search(&session, "draft", None, None, None, None, 10);
            if let Ok(results) = stale {
                assert!(results.iter().all(|hit| hit.id.0 != "e2"));
            }
            // A second edit addressed at the first edit id lands on
            // the same stored row.
            let applied = store.apply_edit(&session, &chat, &edit_id, "final agenda v2", None);
            assert!(matches!(applied, Ok(true)));
            let after = store.get_message(&session, &chat, &MessageId("e2".to_owned()));
            if let Ok(Some(found)) = after {
                assert_eq!(found.body.as_deref(), Some("final agenda v2"));
            } else {
                unreachable!("message missing after the second edit");
            }
        }
    }

    #[test]
    fn store_exp_mark_chat_unread() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let m1 = msg("u1", &chat, &sender, 100, Some("older"), false);
            let m2 = msg("u2", &chat, &sender, 200, Some("newer"), false);
            assert!(store.upsert_message(&session, &m1).is_ok());
            assert!(store.upsert_message(&session, &m2).is_ok());
            assert!(store.mark_read(&session, &chat, &[]).is_ok());
            if let Ok(count) = store.unread_count(&session) {
                assert_eq!(count, 0);
            }
            let changed = store.mark_chat_unread(&session, &chat);
            if let Ok(n) = changed {
                assert_eq!(n, 1);
            } else {
                unreachable!("mark_chat_unread failed");
            }
            if let Ok(count) = store.unread_count(&session) {
                assert_eq!(count, 1, "only the newest incoming message is unread again");
            }
            if let Ok(groups) = store.unread(&session, 10, 10) {
                assert_eq!(groups.len(), 1);
                if let Some(group) = groups.first() {
                    assert_eq!(group.messages.len(), 1);
                    if let Some(m) = group.messages.first() {
                        assert_eq!(m.id.0, "u2");
                    }
                }
            } else {
                unreachable!("unread after mark_chat_unread failed");
            }
        }
    }

    #[test]
    fn store_exp_delete_chat() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let m1 = msg("d1", &chat, &sender, 100, Some("delete pumpkin"), false);
            assert!(store.upsert_message(&session, &m1).is_ok());
            assert!(store.delete_chat(&session, &chat).is_ok());
            if let Ok(messages) = store.list_messages(&session, &chat, 10, None) {
                assert!(messages.is_empty());
            } else {
                unreachable!("list_messages after delete_chat failed");
            }
            if let Ok(chats) = store.list_chats(&session, 10, false, None) {
                assert!(chats.is_empty(), "chat row removed");
            }
            if let Ok(results) = store.search(&session, "pumpkin", None, None, None, None, 10) {
                assert!(results.is_empty(), "fts rows removed with chat");
            }
        }
    }

    #[test]
    fn store_exp_remove_chat_listing_keeps_messages() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let m1 = msg("r1", &chat, &sender, 100, Some("listing pumpkin"), false);
            assert!(store.upsert_message(&session, &m1).is_ok());
            assert!(store.remove_chat_listing(&session, &chat).is_ok());
            if let Ok(chats) = store.list_chats(&session, 10, false, None) {
                assert!(chats.is_empty(), "chat row removed");
            } else {
                unreachable!("list_chats after remove_chat_listing failed");
            }
            if let Ok(messages) = store.list_messages(&session, &chat, 10, None) {
                assert_eq!(messages.len(), 1, "messages survive unlisting");
            } else {
                unreachable!("list_messages after remove_chat_listing failed");
            }
            if let Ok(results) = store.search(&session, "pumpkin", None, None, None, None, 10) {
                assert_eq!(results.len(), 1, "fts rows survive unlisting");
            } else {
                unreachable!("search after remove_chat_listing failed");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn store_open_restricts_database_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("whandlr-store-perms-{}", std::process::id()));
        let db = dir.join("whandlr.db");
        let opened = Store::open(&db);
        assert!(opened.is_ok());
        if let Ok(metadata) = std::fs::metadata(&db) {
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        } else {
            unreachable!("database file missing after open");
        }
        if let Ok(metadata) = std::fs::metadata(&dir) {
            assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        } else {
            unreachable!("database dir missing after open");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn store_open_refuses_a_symlinked_database() {
        let dir = std::env::temp_dir().join(format!("whandlr-store-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let victim = dir.join("victim.db");
        assert!(std::os::unix::fs::symlink(&victim, dir.join("whandlr.db")).is_ok());
        let opened = Store::open(&dir.join("whandlr.db"));
        assert!(
            opened.is_err(),
            "opening the store through a symlink must fail"
        );
        assert!(
            !victim.exists(),
            "the link target must not be initialized as a database"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn store_open_refuses_a_hardlinked_database() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("whandlr-store-hardlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let victim = dir.join("victim.db");
        assert!(std::fs::write(&victim, b"").is_ok());
        assert!(std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).is_ok());
        assert!(std::fs::hard_link(&victim, dir.join("whandlr.db")).is_ok());
        let opened = Store::open(&dir.join("whandlr.db"));
        assert!(
            opened.is_err(),
            "opening the store through a hardlink must fail"
        );
        assert_eq!(
            std::fs::read(&victim).unwrap_or_default(),
            b"",
            "the hardlink target must not be initialized as a database"
        );
        if let Ok(metadata) = std::fs::metadata(&victim) {
            assert_eq!(metadata.permissions().mode() & 0o777, 0o644);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_claim_operation_race_semantics_and_payload_binding() {
        let opened = Store::open_in_memory();
        assert!(opened.is_ok());
        if let Ok(store) = opened {
            let session = SessionId::new("alpha");
            assert!(session.is_ok());
            if let Ok(session) = session {
                assert!(store.register_session(&session, false).is_ok());
                let op = OperationId::new_random();
                let first = store.claim_operation(&op, &session, "hash-a");
                assert_eq!(first.ok(), Some(ClaimOutcome::Claimed));
                // A second claim while the first is in flight observes
                // the in progress row instead of winning a second claim.
                let second = store.claim_operation(&op, &session, "hash-a");
                assert_eq!(second.ok(), Some(ClaimOutcome::InProgress));
                // The same operation id with a different payload is a
                // mismatch, never a replay.
                let mismatch = store.claim_operation(&op, &session, "hash-b");
                assert_eq!(mismatch.ok(), Some(ClaimOutcome::PayloadMismatch));
                // After completion the stored payload replays.
                assert!(store
                    .save_operation(&op, &session, "sent", "{\"status\":\"sent\"}")
                    .is_ok());
                let replay = store.claim_operation(&op, &session, "hash-a");
                assert_eq!(
                    replay.ok(),
                    Some(ClaimOutcome::AlreadySent(
                        "{\"status\":\"sent\"}".to_owned()
                    ))
                );
                let mismatch_after_sent = store.claim_operation(&op, &session, "hash-b");
                assert_eq!(
                    mismatch_after_sent.ok(),
                    Some(ClaimOutcome::PayloadMismatch)
                );
                // A cleanly failed operation reports Failed and can be
                // retaken exactly once.
                let failed_op = OperationId::new_random();
                assert_eq!(
                    store.claim_operation(&failed_op, &session, "hash-a").ok(),
                    Some(ClaimOutcome::Claimed)
                );
                assert!(store
                    .save_operation(&failed_op, &session, "failed", "{}")
                    .is_ok());
                assert_eq!(
                    store.claim_operation(&failed_op, &session, "hash-a").ok(),
                    Some(ClaimOutcome::Failed)
                );
                assert_eq!(
                    store.reset_operation_in_progress(&failed_op, &session).ok(),
                    Some(true)
                );
                assert_eq!(
                    store.claim_operation(&failed_op, &session, "hash-a").ok(),
                    Some(ClaimOutcome::InProgress)
                );
                // Only failed rows can be retaken: a sent row and a
                // done row stay exactly as they are.
                assert_eq!(
                    store.reset_operation_in_progress(&op, &session).ok(),
                    Some(false)
                );
                let done_op = OperationId::new_random();
                assert!(store
                    .save_operation(&done_op, &session, "done", "{}")
                    .is_ok());
                assert_eq!(
                    store.reset_operation_in_progress(&done_op, &session).ok(),
                    Some(false)
                );
            }
        }
    }

    #[test]
    fn store_operations_prune_keeps_newest_and_other_sessions() {
        let ready = Store::open_in_memory();
        assert!(ready.is_ok());
        if let Ok(store) = ready {
            let alpha = SessionId::new("alpha")
                .ok()
                .unwrap_or_else(|| unreachable!("valid session id"));
            let beta = SessionId::new("beta")
                .ok()
                .unwrap_or_else(|| unreachable!("valid session id"));
            assert!(store.register_session(&alpha, false).is_ok());
            assert!(store.register_session(&beta, false).is_ok());
            let mut alpha_ops = Vec::new();
            for _ in 0..12 {
                let op = OperationId::new_random();
                assert!(store.save_operation(&op, &alpha, "sent", "{}").is_ok());
                alpha_ops.push(op);
            }
            let beta_op = OperationId::new_random();
            assert!(store.save_operation(&beta_op, &beta, "sent", "{}").is_ok());
            {
                let conn = store.lock();
                assert!(prune_operations(&conn, alpha.as_str(), 5).is_ok());
            }
            // The five newest alpha rows survive, in insertion order
            // the last five; every older row is gone.
            for (index, op) in alpha_ops.iter().enumerate() {
                let row = store.operation(op, &alpha);
                if index >= 7 {
                    assert!(row.ok().flatten().is_some(), "newest row {index} kept");
                } else {
                    assert!(row.ok().flatten().is_none(), "old row {index} pruned");
                }
            }
            assert!(store.operation(&beta_op, &beta).ok().flatten().is_some());
            assert_eq!(OPERATIONS_RETENTION, 10_000);
        }
    }

    #[test]
    fn store_claim_operation_legacy_empty_hash_binds_only_when_failed() {
        let ready = Store::open_in_memory();
        assert!(ready.is_ok());
        if let Ok(store) = ready {
            let session = SessionId::new("alpha")
                .ok()
                .unwrap_or_else(|| unreachable!("valid session id"));
            assert!(store.register_session(&session, false).is_ok());
            // Legacy rows are written with save_operation, which leaves
            // content_hash at its empty default.
            for (status, want) in [
                ("failed", ClaimOutcome::Failed),
                ("sent", ClaimOutcome::Uncertain),
                ("done", ClaimOutcome::Uncertain),
                ("in_progress", ClaimOutcome::InProgress),
                ("uncertain", ClaimOutcome::Uncertain),
            ] {
                let op = OperationId::new_random();
                assert!(store.save_operation(&op, &session, status, "{}").is_ok());
                let got = store.claim_operation(&op, &session, "hash-new");
                assert_eq!(got.ok(), Some(want), "legacy status {status}");
                let row = store.operation_with_hash(&op, &session);
                if status == "failed" {
                    // Only the failed retake path binds the hash.
                    assert_eq!(
                        row.ok().flatten().map(|(_, _, hash)| hash),
                        Some("hash-new".to_owned())
                    );
                } else {
                    assert_eq!(
                        row.ok().flatten().map(|(_, _, hash)| hash),
                        Some(String::new()),
                        "legacy status {status} must not bind"
                    );
                }
            }
        }
    }

    #[test]
    fn store_sweep_marks_stale_in_progress_uncertain() {
        let opened = Store::open_in_memory();
        assert!(opened.is_ok());
        if let Ok(store) = opened {
            let session = SessionId::new("alpha");
            assert!(session.is_ok());
            if let Ok(session) = session {
                assert!(store.register_session(&session, false).is_ok());
                let stale = OperationId::new_random();
                let done = OperationId::new_random();
                assert_eq!(
                    store.claim_operation(&stale, &session, "hash-a").ok(),
                    Some(ClaimOutcome::Claimed)
                );
                assert!(store.save_operation(&done, &session, "sent", "{}").is_ok());
                assert_eq!(store.sweep_in_progress_to_uncertain().ok(), Some(1));
                assert_eq!(
                    store.claim_operation(&stale, &session, "hash-a").ok(),
                    Some(ClaimOutcome::Uncertain)
                );
                assert_eq!(store.sweep_in_progress_to_uncertain().ok(), Some(0));
            }
        }
    }

    #[test]
    fn store_chats_by_jid_page_filters_orders_and_paginates() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let dm = Jid::parse("628111222333@s.whatsapp.net");
            let news = Jid::parse("120207011111111111@newsletter");
            let group2 = Jid::parse("120207099999999999@g.us");
            assert!(dm.is_ok() && news.is_ok() && group2.is_ok());
            let (Ok(dm), Ok(news), Ok(group2)) = (dm, news, group2) else {
                return;
            };
            for (i, target) in [&chat, &dm, &news, &group2].iter().enumerate() {
                let seed = msg(
                    &format!("seed-{i}"),
                    target,
                    &sender,
                    100 + i as i64,
                    Some("seed"),
                    false,
                );
                assert!(store.upsert_message(&session, &seed).is_ok());
            }
            // Groups only, one per page, JID ascending.
            let page1 = store.list_chats_by_jid_page(&session, Some(true), None, 1, None);
            assert!(page1.is_ok());
            let Ok(page1) = page1 else { return };
            assert_eq!(page1.items.len(), 1);
            assert_eq!(
                page1.items.first().map(|c| c.jid.as_str()),
                Some(chat.as_str())
            );
            assert!(page1.next_cursor.is_some());
            let page2 = store.list_chats_by_jid_page(
                &session,
                Some(true),
                None,
                1,
                page1.next_cursor.as_deref(),
            );
            assert!(page2.is_ok());
            let Ok(page2) = page2 else { return };
            assert_eq!(page2.items.len(), 1);
            assert_eq!(
                page2.items.first().map(|c| c.jid.as_str()),
                Some(group2.as_str())
            );
            assert!(page2.next_cursor.is_none());
            // Non-groups: the newsletter and the dm chat, JID ascending.
            let contacts = store.list_chats_by_jid_page(&session, Some(false), None, 10, None);
            assert!(contacts.is_ok());
            if let Ok(contacts) = contacts {
                let jids: Vec<&str> = contacts.items.iter().map(|c| c.jid.as_str()).collect();
                assert_eq!(jids, [news.as_str(), dm.as_str()]);
            }
            // The query filter applies inside the filtered set.
            let found =
                store.list_chats_by_jid_page(&session, Some(false), Some("628111"), 10, None);
            assert!(found.is_ok());
            if let Ok(found) = found {
                assert_eq!(found.items.len(), 1);
                assert_eq!(
                    found.items.first().map(|c| c.jid.as_str()),
                    Some(dm.as_str())
                );
            }
            // An unknown cursor yields an empty page, never a restart.
            let stale = store.list_chats_by_jid_page(
                &session,
                Some(true),
                None,
                10,
                Some("120207055555555555@g.us"),
            );
            assert!(stale.is_ok());
            if let Ok(stale) = stale {
                assert!(stale.items.is_empty());
                assert!(stale.next_cursor.is_none());
            }
        }
    }

    #[test]
    fn store_search_refuses_queries_over_the_evaluation_cap() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let other_chat = Jid::parse("120207099999999999@g.us");
            assert!(other_chat.is_ok());
            let Ok(other_chat) = other_chat else { return };
            // One chat holds SEARCH_EVAL_CAP + 1 matches, another holds 3.
            for i in 0..=SEARCH_EVAL_CAP {
                let bulk = msg(
                    &format!("bulk-{i}"),
                    &chat,
                    &sender,
                    1_000 + i,
                    Some("lorem ipsum dolor"),
                    false,
                );
                assert!(store.upsert_message(&session, &bulk).is_ok());
            }
            for i in 0..3 {
                let few = msg(
                    &format!("few-{i}"),
                    &other_chat,
                    &sender,
                    5_000 + i,
                    Some("lorem ipsum dolor"),
                    false,
                );
                assert!(store.upsert_message(&session, &few).is_ok());
            }
            // The broad query exceeds the evaluation cap and is refused.
            let broad = store.search_page(&session, "lorem", None, None, None, None, 10, None);
            assert!(matches!(broad, Err(StoreError::TooBroad(_))));
            if let Err(StoreError::TooBroad(message)) = &broad {
                assert!(message.contains("evaluation limit"), "message: {message}");
            }
            // The same term narrowed to the small chat evaluates fine.
            let page = store.search_page(
                &session,
                "lorem",
                Some(&other_chat),
                None,
                None,
                None,
                10,
                None,
            );
            assert!(page.is_ok());
            if let Ok(page) = page {
                assert_eq!(page.items.len(), 3);
            }
        }
    }

    #[test]
    fn store_search_refuses_when_candidates_exceed_the_examine_limit() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            // Seed SEARCH_EXAMINE_LIMIT + 1 messages carrying the term,
            // almost all from the fixture sender, directly over SQL:
            // upserting one by one would take minutes.
            let seeded = {
                let mut conn = store.lock();
                let tx = conn.transaction();
                assert!(tx.is_ok());
                let Ok(tx) = tx else { return };
                let bulk = tx.execute_batch(&format!(
                    "INSERT INTO chats (session, jid, kind, name, last_ts, last_preview) \
                     VALUES ('alpha', '{}', 'group', NULL, 0, NULL)",
                    chat.as_str()
                ));
                assert!(bulk.is_ok());
                let insert_msg = tx.prepare(
                    "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                     body, media_json, is_from_me, quoted_id, read_flag) \
                     VALUES ('alpha', ?1, ?2, ?3, ?4, 'text', 'lorem ipsum', NULL, 0, NULL, 0)",
                );
                let insert_fts = tx.prepare(
                    "INSERT INTO messages_fts (session, chat_jid, msg_id, body) \
                     VALUES ('alpha', ?1, ?2, 'lorem ipsum')",
                );
                assert!(insert_msg.is_ok() && insert_fts.is_ok());
                let (Ok(mut insert_msg), Ok(mut insert_fts)) = (insert_msg, insert_fts) else {
                    return;
                };
                let mut ok = true;
                for i in 0..=SEARCH_EXAMINE_LIMIT {
                    let id = format!("x-{i}");
                    let one =
                        insert_msg
                            .execute(params![chat.as_str(), id, sender.as_str(), 10_000 + i,]);
                    let two = insert_fts.execute(params![chat.as_str(), id]);
                    if one.is_err() || two.is_err() {
                        ok = false;
                        break;
                    }
                }
                drop(insert_msg);
                drop(insert_fts);
                ok && tx.commit().is_ok()
            };
            assert!(seeded);
            // Even filtered down to a sender with no messages at all,
            // the candidate list itself is over the examine limit.
            let other_sender = Jid::parse("628999888777@s.whatsapp.net");
            assert!(other_sender.is_ok());
            let Ok(other_sender) = other_sender else {
                return;
            };
            let refused = store.search_page(
                &session,
                "lorem",
                None,
                Some(&other_sender),
                None,
                None,
                10,
                None,
            );
            assert!(matches!(refused, Err(StoreError::TooBroad(_))));
            if let Err(StoreError::TooBroad(message)) = &refused {
                assert!(message.contains("candidate"), "message: {message}");
            }
        }
    }

    #[test]
    fn store_search_zero_token_queries_return_empty_page() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let m1 = msg("z1", &chat, &sender, 100, Some("hello world"), false);
            assert!(store.upsert_message(&session, &m1).is_ok());
            for query in ["!!!", "*"] {
                let page = store.search_page(&session, query, None, None, None, None, 10, None);
                match page {
                    Ok(page) => {
                        assert!(page.items.is_empty(), "query {query} must be empty");
                        assert_eq!(page.next_cursor, None);
                    }
                    Err(err) => unreachable!("query {query} must not error: {err}"),
                }
            }
        }
    }

    #[test]
    fn store_chats_bad_cursor_returns_empty_page() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let m1 = msg("b1", &chat, &sender, 100, Some("hi"), false);
            assert!(store.upsert_message(&session, &m1).is_ok());
            for bad in [
                "garbage",
                "abc:120207012345678901@g.us",
                "100:",
                "100:999@s.whatsapp.net",
            ] {
                let page = store.list_chats_page(&session, 10, false, None, Some(bad));
                if let Ok(page) = page {
                    assert!(page.items.is_empty(), "cursor {bad} must page empty");
                    assert_eq!(page.next_cursor, None);
                } else {
                    unreachable!("bad cursor must not error");
                }
            }
        }
    }

    #[test]
    fn store_chats_query_escapes_like_wildcards() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let m1 = msg("w1", &chat, &sender, 100, Some("hi"), false);
            assert!(store.upsert_message(&session, &m1).is_ok());
            assert!(store.set_chat_name(&session, &chat, "100%_real").is_ok());
            // A literal percent in the query matches the literal name.
            if let Ok(chats) = store.list_chats(&session, 10, false, Some("100%")) {
                assert_eq!(chats.len(), 1);
            } else {
                unreachable!("percent query failed");
            }
            // An underscore in the query must not act as a wildcard:
            // "100_real" would match "100%_real" only via a wildcard.
            if let Ok(chats) = store.list_chats(&session, 10, false, Some("100_real")) {
                assert!(chats.is_empty(), "underscore must be escaped: {chats:?}");
            } else {
                unreachable!("underscore query failed");
            }
        }
    }

    #[test]
    fn store_search_pagination_across_chats_sharing_id_and_ts() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let other_chat = Jid::parse("6281999999999@s.whatsapp.net");
            assert!(other_chat.is_ok());
            if let Ok(other_chat) = other_chat {
                // Both chats hold a message with the same id and the
                // same timestamp; the keyset must still page each once.
                let a = msg("dup", &chat, &sender, 500, Some("shared needle"), false);
                let b = msg(
                    "dup",
                    &other_chat,
                    &sender,
                    500,
                    Some("shared needle"),
                    false,
                );
                let c = msg("solo", &chat, &sender, 400, Some("shared needle"), false);
                assert!(store.upsert_message(&session, &a).is_ok());
                assert!(store.upsert_message(&session, &b).is_ok());
                assert!(store.upsert_message(&session, &c).is_ok());
                let mut seen: Vec<(String, String)> = Vec::new();
                let mut cursor: Option<String> = None;
                loop {
                    let page = store.search_page(
                        &session,
                        "needle",
                        None,
                        None,
                        None,
                        None,
                        1,
                        cursor.as_deref(),
                    );
                    let page = match page {
                        Ok(page) => page,
                        Err(_) => unreachable!("search_page failed"),
                    };
                    for message in &page.items {
                        seen.push((message.chat_jid.as_str().to_owned(), message.id.0.clone()));
                    }
                    match page.next_cursor {
                        Some(next) => cursor = Some(next),
                        None => break,
                    }
                }
                assert_eq!(
                    seen,
                    vec![
                        ("120207012345678901@g.us".to_owned(), "dup".to_owned()),
                        ("6281999999999@s.whatsapp.net".to_owned(), "dup".to_owned()),
                        ("120207012345678901@g.us".to_owned(), "solo".to_owned()),
                    ],
                    "chat JID ascending breaks the ts and id tie, every hit exactly once"
                );
                // A cursor pointing at one chat must not resolve through
                // the same id in another chat.
                let forged = "500|6281999999999@s.whatsapp.net|dup";
                let page = store.search_page(
                    &session,
                    "needle",
                    None,
                    None,
                    None,
                    None,
                    10,
                    Some("999|120207012345678901@g.us|dup"),
                );
                if let Ok(page) = page {
                    assert!(page.items.is_empty(), "ts mismatch is unresolvable");
                }
                let page =
                    store.search_page(&session, "needle", None, None, None, None, 10, Some(forged));
                if let Ok(page) = page {
                    assert_eq!(page.items.len(), 1);
                    if let Some(first) = page.items.first() {
                        assert_eq!(first.id.0, "solo");
                    }
                }
            }
        }
    }

    #[test]
    fn store_remove_session_deletes_audit_and_meta() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, _chat, _sender)) = ready {
            let entry = AuditEntry {
                id: 0,
                ts_unix: 1_700_000_000,
                caller: "admin".to_owned(),
                session: session.as_str().to_owned(),
                action: "send_text".to_owned(),
                target: "6281234567890@s.whatsapp.net".to_owned(),
                content_hash: hash_token("send_text"),
                decision: "allow".to_owned(),
                result: "ok".to_owned(),
                operation_id: None,
            };
            assert!(store.append_audit(&entry).is_ok());
            assert!(store.set_last_seq(&session, 41).is_ok());
            assert_eq!(store.last_seq(&session).ok(), Some(41));
            assert!(store.remove_session(&session).is_ok());
            if let Ok(rows) = store.list_audit(Some(&session), 10) {
                assert!(rows.is_empty(), "audit rows removed with session");
            } else {
                unreachable!("list_audit after remove failed");
            }
            assert_eq!(store.last_seq(&session).ok(), Some(0));
        }
    }

    #[test]
    fn store_exp_count_and_clear_chat() {
        let ready = fixtures();
        assert!(ready.is_some());
        if let Some((store, session, chat, sender)) = ready {
            let m1 = msg("c1", &chat, &sender, 100, Some("one"), false);
            let m2 = msg("c2", &chat, &sender, 200, Some("two"), false);
            assert!(store.upsert_message(&session, &m1).is_ok());
            assert!(store.upsert_message(&session, &m2).is_ok());
            if let Ok(n) = store.count_messages(&session) {
                assert_eq!(n, 2);
            } else {
                unreachable!("count_messages failed");
            }
            if let Ok(n) = store.count_chats(&session) {
                assert_eq!(n, 1);
            } else {
                unreachable!("count_chats failed");
            }
            let cleared = store.clear_chat(&session, &chat);
            if let Ok(n) = cleared {
                assert_eq!(n, 2);
            } else {
                unreachable!("clear_chat failed");
            }
            if let Ok(n) = store.count_messages(&session) {
                assert_eq!(n, 0);
            }
            if let Ok(n) = store.count_chats(&session) {
                assert_eq!(n, 1, "clear_chat keeps the chat row");
            }
        }
    }

    #[test]
    fn store_open_file_roundtrip_keeps_wal_sidecars_next_to_the_db() {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-roundtrip-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("roundtrip");
        assert!(session.is_ok());
        if let Ok(session) = session {
            let opened = Store::open(&db);
            assert!(opened.is_ok());
            if let Ok(store) = opened {
                assert!(store.register_session(&session, false).is_ok());
                assert!(
                    dir.join("whandlr.db-wal").exists(),
                    "the WAL sidecar must live next to the database file"
                );
                if let Ok(entries) = std::fs::read_dir(&dir) {
                    let names: Vec<String> = entries
                        .filter_map(|entry| entry.ok())
                        .map(|entry| entry.file_name().to_string_lossy().into_owned())
                        .collect();
                    assert!(
                        names.iter().all(|name| name.starts_with("whandlr.db")),
                        "unexpected files next to the database: {names:?}"
                    );
                } else {
                    unreachable!("reading the store dir failed");
                }
            }
            let reopened = Store::open(&db);
            assert!(reopened.is_ok());
            if let Ok(store) = reopened {
                assert!(matches!(store.session(&session), Ok(Some(_))));
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn store_open_race_with_a_symlink_swapper_never_initializes_the_victim() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let root =
            std::path::PathBuf::from(format!("/tmp/whandlr-store-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // A deep parent path widens the check-then-open window the
        // same way a cold daemon start does in the field: opening
        // the store walks every parent component between the two.
        let mut dir = root.clone();
        let depth = 80;
        for _ in 0..depth {
            dir.push("d");
        }
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let victim = dir.join("victim.db");
        // The victim starts as an empty file: SQLite treats a zero
        // byte file as an empty database and initializes it in
        // place, which is exactly the escape being raced here.
        assert!(std::fs::write(&victim, b"").is_ok());
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        // The link is present most of each cycle, with a brief
        // absent blip: an open that starts inside the blip is the
        // one the old check-then-open shape lost to the swap.
        let blip = std::time::Duration::from_micros(30);
        let hold = std::time::Duration::from_micros(600);
        let swapper = {
            let stop = std::sync::Arc::clone(&stop);
            let db = db.clone();
            let victim = victim.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = std::fs::remove_file(&db);
                    let start = std::time::Instant::now();
                    while start.elapsed() < blip {
                        std::hint::spin_loop();
                    }
                    let _ = std::os::unix::fs::symlink(&victim, &db);
                    let start = std::time::Instant::now();
                    while start.elapsed() < hold {
                        std::hint::spin_loop();
                    }
                }
            })
        };
        for _ in 0..300 {
            if let Ok(store) = Store::open(&db) {
                drop(store);
            }
        }
        stop.store(true, Ordering::Relaxed);
        let _ = swapper.join();
        assert_eq!(
            std::fs::metadata(&victim).map(|meta| meta.len()).ok(),
            Some(0),
            "the swap race initialized the symlink target as the store"
        );
        assert!(
            !dir.join("victim.db-wal").exists() && !dir.join("victim.db-shm").exists(),
            "the swap race planted store sidecars next to the victim"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lid_and_pn_forms_of_one_contact_merge_into_the_pn_thread() {
        let Some((store, session, _group, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        let me = Jid::parse("6285822421144@s.whatsapp.net").unwrap();

        // Stored as the pre-fix build left it: incoming under the LID
        // thread, outgoing under the phone number thread.
        store
            .upsert_message(
                &session,
                &msg("in1", &lid, &lid, 100, Some("hello one"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("out1", &pn, &me, 200, Some("reply text"), true),
            )
            .unwrap();

        // The next incoming message carries the alternate form, which
        // is how the store learns the two JIDs are one contact.
        let mut second = msg("in2", &lid, &lid, 300, Some("hello two"), false);
        second.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &second).unwrap();

        let chats = store.list_chats(&session, 50, false, None).unwrap();
        let dm_chats: Vec<&Jid> = chats
            .iter()
            .map(|chat| &chat.jid)
            .filter(|jid| **jid == pn || **jid == lid)
            .collect();
        assert_eq!(
            dm_chats,
            vec![&pn],
            "split threads must merge into the pn thread"
        );

        let history = store.list_messages(&session, &pn, 50, None).unwrap();
        let ids: Vec<&str> = history.iter().map(|item| item.id.0.as_str()).collect();
        assert_eq!(
            ids,
            vec!["in2", "out1", "in1"],
            "merged history under the pn thread"
        );

        let via_lid = store.list_messages(&session, &lid, 50, None).unwrap();
        assert_eq!(
            via_lid.len(),
            3,
            "a lid argument must resolve to the pn thread"
        );

        let found = store
            .search(&session, "hello", None, None, None, None, 50)
            .unwrap();
        assert_eq!(
            found.len(),
            2,
            "search must see both merged incoming messages"
        );
        assert!(
            found.iter().all(|item| item.chat_jid == pn),
            "search results must carry the pn chat jid"
        );

        let fetched = store
            .get_message(&session, &lid, &MessageId("in1".to_owned()))
            .unwrap();
        assert!(
            fetched.is_some(),
            "get_message must resolve a lid chat argument"
        );

        let marked = store.mark_read(&session, &lid, &[]).unwrap();
        assert_eq!(
            marked.len(),
            2,
            "mark_read via the lid must clear both incoming"
        );
        let unread = store.unread_count(&session).unwrap();
        assert_eq!(unread, 0);
    }

    #[test]
    fn outgoing_message_never_pairs_the_recipient_lid_with_the_own_number() {
        let Some((store, session, _group, _sender)) = fixtures() else {
            return;
        };
        let contact_pn = Jid::parse("15550100001@s.whatsapp.net").unwrap();
        let contact_lid = Jid::parse("98765432109876@lid").unwrap();
        let own_pn = Jid::parse("15550100099@s.whatsapp.net").unwrap();
        let own_lid = Jid::parse("98765432109999@lid").unwrap();

        // The contact wrote under their LID thread.
        store
            .upsert_message(
                &session,
                &msg("in1", &contact_lid, &contact_lid, 100, Some("hi"), false),
            )
            .unwrap();
        // An outgoing reply in that thread, sent under the account's
        // LID form: sender_alt is then the account's own phone
        // number. Pairing the chat (the contact's LID) with it would
        // merge the contact's thread into the account's own number
        // thread.
        let mut out = msg("out1", &contact_lid, &own_lid, 200, Some("reply"), true);
        out.sender_alt = Some(own_pn.clone());
        store.upsert_message(&session, &out).unwrap();

        let lid_history = store
            .list_messages(&session, &contact_lid, 50, None)
            .unwrap();
        assert_eq!(
            lid_history.len(),
            2,
            "the contact thread keeps both messages"
        );
        let own_history = store.list_messages(&session, &own_pn, 50, None).unwrap();
        assert!(
            own_history.is_empty(),
            "no message may land in the account's own thread"
        );
        let pn_history = store
            .list_messages(&session, &contact_pn, 50, None)
            .unwrap();
        assert!(
            pn_history.is_empty(),
            "the contact's number thread stays separate too"
        );
    }

    #[test]
    fn incoming_message_never_pairs_the_sender_lid_with_the_own_number() {
        let Some((store, session, _group, _sender)) = fixtures() else {
            return;
        };
        let contact_lid = Jid::parse("98765432109876@lid").unwrap();
        let own_pn = Jid::parse("15550100099@s.whatsapp.net").unwrap();

        // An incoming message in the contact's LID thread whose
        // recipient_alt names the account's own number: pairing the
        // chat (the sender's LID) with it would merge the sender's
        // thread into the account's own number thread.
        let mut incoming = msg("in1", &contact_lid, &contact_lid, 100, Some("hi"), false);
        incoming.recipient_alt = Some(own_pn.clone());
        store.upsert_message(&session, &incoming).unwrap();

        let lid_history = store
            .list_messages(&session, &contact_lid, 50, None)
            .unwrap();
        assert_eq!(lid_history.len(), 1, "the sender thread keeps its message");
        let own_history = store.list_messages(&session, &own_pn, 50, None).unwrap();
        assert!(
            own_history.is_empty(),
            "no message may land in the account's own thread"
        );
    }

    #[test]
    fn outgoing_message_recipient_alt_also_merges_the_threads() {
        let Some((store, session, _group, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        let me = Jid::parse("6285822421144@s.whatsapp.net").unwrap();

        store
            .upsert_message(
                &session,
                &msg("in1", &lid, &lid, 100, Some("hello one"), false),
            )
            .unwrap();
        // An outgoing message addressed to the LID whose recipient_alt
        // names the phone number teaches the same mapping.
        let mut sent = msg("out1", &lid, &me, 200, Some("reply text"), true);
        sent.recipient_alt = Some(pn.clone());
        store.upsert_message(&session, &sent).unwrap();

        let history = store.list_messages(&session, &pn, 50, None).unwrap();
        let ids: Vec<&str> = history.iter().map(|item| item.id.0.as_str()).collect();
        assert_eq!(
            ids,
            vec!["out1", "in1"],
            "both messages must land in the pn thread"
        );
        assert!(
            history.iter().all(|item| item.chat_jid == pn),
            "the outgoing message itself must be stored under the pn thread"
        );
    }

    #[test]
    fn merge_keeps_the_read_state_of_a_duplicated_message_id() {
        let Some((store, session, _group, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        // The same message id stored in both threads, as a pre-merge
        // build left it. The user reads the conversation in the lid
        // thread, where incoming messages land.
        store
            .upsert_message(
                &session,
                &msg("dup1", &lid, &lid, 100, Some("hello dup"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("dup1", &pn, &pn, 100, Some("hello dup"), false),
            )
            .unwrap();
        let marked = store.mark_read(&session, &lid, &[]).unwrap();
        assert_eq!(marked.len(), 1);
        assert_eq!(
            store.unread_count(&session).unwrap(),
            1,
            "the pn copy of dup1 is still unread before the merge"
        );

        let mut trigger = msg("in2", &lid, &lid, 300, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();

        let history = store.list_messages(&session, &pn, 50, None).unwrap();
        assert_eq!(
            history.len(),
            2,
            "the duplicated id must collapse to one copy: {history:?}"
        );
        assert_eq!(
            store.unread_count(&session).unwrap(),
            1,
            "only the trigger message is unread; dup1 was already read in the lid thread"
        );
    }

    #[test]
    fn bind_owner_persists_pn_and_lid_and_records_the_pairing() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        assert_eq!(store.owner_jid(&session).unwrap(), None);
        let outcome = store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        assert_eq!(outcome, OwnerBindOutcome::NewlyBound);
        assert_eq!(store.owner_jid(&session).unwrap(), Some(pn.clone()));
        assert_eq!(store.owner_lid(&session).unwrap(), Some(lid.clone()));
        // The LID/PN pairing lands in the D4 map, readable both ways.
        assert_eq!(store.pn_for_lid(&session, &lid).unwrap(), Some(pn.clone()));
        assert_eq!(store.lid_for_pn(&session, &pn).unwrap(), Some(lid.clone()));
    }

    #[test]
    fn bind_owner_first_bind_wins_and_only_fills_a_missing_lid() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let other = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        assert_eq!(
            store.bind_owner(&session, &pn, None).unwrap(),
            OwnerBindOutcome::NewlyBound
        );
        assert_eq!(store.owner_lid(&session).unwrap(), None);
        // A second completion for a different PN never replaces the
        // bound owner and must not fill its LID either: that LID
        // belongs to the other account, not to the bound owner.
        assert_eq!(
            store.bind_owner(&session, &other, Some(&lid)).unwrap(),
            OwnerBindOutcome::AlreadyBound
        );
        assert_eq!(store.owner_jid(&session).unwrap(), Some(pn.clone()));
        assert_eq!(store.owner_lid(&session).unwrap(), None);
        // A second completion for the bound owner itself does fill
        // the LID recorded alongside the original bind.
        assert_eq!(
            store.bind_owner(&session, &pn, Some(&lid)).unwrap(),
            OwnerBindOutcome::AlreadyBound
        );
        assert_eq!(store.owner_jid(&session).unwrap(), Some(pn));
        assert_eq!(store.owner_lid(&session).unwrap(), Some(lid));
    }

    #[test]
    fn bind_owner_same_pn_rebind_rotates_the_lid() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let other = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid1 = Jid::parse("27170734866654@lid").unwrap();
        let lid2 = Jid::parse("19998887776655@lid").unwrap();

        assert_eq!(
            store.bind_owner(&session, &pn, Some(&lid1)).unwrap(),
            OwnerBindOutcome::NewlyBound
        );
        assert_eq!(store.owner_lid(&session).unwrap(), Some(lid1.clone()));
        // The bound owner presenting a new LID rotates the recorded
        // LID: the bind path is driven by the paired account itself,
        // so the presented LID is the owner's current one.
        assert_eq!(
            store.bind_owner(&session, &pn, Some(&lid2)).unwrap(),
            OwnerBindOutcome::AlreadyBound
        );
        assert_eq!(store.owner_jid(&session).unwrap(), Some(pn.clone()));
        assert_eq!(store.owner_lid(&session).unwrap(), Some(lid2.clone()));
        // A bind from any other PN never touches owner_lid.
        assert_eq!(
            store.bind_owner(&session, &other, Some(&lid1)).unwrap(),
            OwnerBindOutcome::AlreadyBound
        );
        assert_eq!(store.owner_jid(&session).unwrap(), Some(pn));
        assert_eq!(store.owner_lid(&session).unwrap(), Some(lid2));
    }

    #[test]
    fn lid_for_pn_unambiguous_requires_exactly_one_distinct_lid() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid1 = Jid::parse("11112222333344@lid").unwrap();
        let lid2 = Jid::parse("29998887776655@lid").unwrap();

        assert_eq!(store.lid_for_pn_unambiguous(&session, &pn).unwrap(), None);
        store.record_lid_pn_pair(&session, &lid1, &pn).unwrap();
        assert_eq!(
            store.lid_for_pn_unambiguous(&session, &pn).unwrap(),
            Some(lid1.clone())
        );
        // After a rotation the map holds both LIDs and the mapping
        // is ambiguous: no LID may be derived from it.
        store.record_lid_pn_pair(&session, &lid2, &pn).unwrap();
        assert_eq!(store.lid_for_pn_unambiguous(&session, &pn).unwrap(), None);
    }

    #[test]
    fn backfill_owner_fills_a_missing_lid_but_never_overwrites_one() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let other = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid1 = Jid::parse("11112222333344@lid").unwrap();
        let lid2 = Jid::parse("29998887776655@lid").unwrap();

        // An unbound session is bound by the backfill, LID included.
        assert_eq!(
            store.backfill_owner(&session, &pn, Some(&lid1)).unwrap(),
            OwnerBindOutcome::NewlyBound
        );
        assert_eq!(store.owner_jid(&session).unwrap(), Some(pn.clone()));
        assert_eq!(store.owner_lid(&session).unwrap(), Some(lid1.clone()));
        // The live bind path rotates the LID to the current one.
        store.bind_owner(&session, &pn, Some(&lid2)).unwrap();
        assert_eq!(store.owner_lid(&session).unwrap(), Some(lid2.clone()));
        // A backfill presenting the retired LID must not resurrect
        // it over the current one.
        assert_eq!(
            store.backfill_owner(&session, &pn, Some(&lid1)).unwrap(),
            OwnerBindOutcome::AlreadyBound
        );
        assert_eq!(store.owner_lid(&session).unwrap(), Some(lid2.clone()));
        // A backfill for a different PN never touches the owner.
        store.backfill_owner(&session, &other, Some(&lid1)).unwrap();
        assert_eq!(store.owner_jid(&session).unwrap(), Some(pn.clone()));
        assert_eq!(store.owner_lid(&session).unwrap(), Some(lid2));
    }

    #[test]
    fn backfill_owner_fills_a_bound_owners_missing_lid() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        store.bind_owner(&session, &pn, None).unwrap();
        assert_eq!(store.owner_lid(&session).unwrap(), None);
        assert_eq!(
            store.backfill_owner(&session, &pn, Some(&lid)).unwrap(),
            OwnerBindOutcome::AlreadyBound
        );
        assert_eq!(store.owner_lid(&session).unwrap(), Some(lid));
    }

    #[test]
    fn set_owner_replaces_the_principal_and_clears_a_stale_lid() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        let next = Jid::parse("6285196519731@s.whatsapp.net").unwrap();

        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        store.set_owner(&session, &next, None).unwrap();
        assert_eq!(store.owner_jid(&session).unwrap(), Some(next.clone()));
        assert_eq!(
            store.owner_lid(&session).unwrap(),
            None,
            "the previous owner's lid must not survive an owner change"
        );
        // Binding again after an explicit change still does not move
        // the principal back to the paired account on its own.
        assert_eq!(
            store.bind_owner(&session, &pn, None).unwrap(),
            OwnerBindOutcome::AlreadyBound
        );
        assert_eq!(store.owner_jid(&session).unwrap(), Some(next));
    }

    #[test]
    fn bind_owner_after_owner_change_does_not_refill_previous_owner_lid() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        let next = Jid::parse("6285196519731@s.whatsapp.net").unwrap();

        // Pair owner A with its LID, then the local L4 owner change
        // moves the principal to B and clears the LID.
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        store.set_owner(&session, &next, None).unwrap();
        assert_eq!(store.owner_lid(&session).unwrap(), None);
        // A reconnect or restart now calls bind_owner again with the
        // paired account A and A's LID. That call must not refill
        // owner_lid: the LID half of the owner change would silently
        // be undone and A would match as owner again.
        assert_eq!(
            store.bind_owner(&session, &pn, Some(&lid)).unwrap(),
            OwnerBindOutcome::AlreadyBound
        );
        assert_eq!(store.owner_jid(&session).unwrap(), Some(next));
        assert_eq!(
            store.owner_lid(&session).unwrap(),
            None,
            "a bind from the previous owner must not refill owner_lid"
        );
    }

    #[test]
    fn bind_owner_with_a_pn_form_lid_does_not_persist_it() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let attacker = Jid::parse("6289998887776@s.whatsapp.net").unwrap();

        let outcome = store.bind_owner(&session, &pn, Some(&attacker)).unwrap();
        assert_eq!(outcome, OwnerBindOutcome::NewlyBound);
        assert_eq!(store.owner_jid(&session).unwrap(), Some(pn.clone()));
        assert_eq!(
            store.owner_lid(&session).unwrap(),
            None,
            "a phone number JID must never be persisted as owner_lid"
        );
        assert_eq!(store.pn_for_lid(&session, &attacker).unwrap(), None);
        assert_eq!(store.lid_for_pn(&session, &pn).unwrap(), None);
    }

    #[test]
    fn bind_owner_with_a_group_form_lid_does_not_persist_it() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let group = Jid::parse("120207012345678901@g.us").unwrap();

        let outcome = store.bind_owner(&session, &pn, Some(&group)).unwrap();
        assert_eq!(outcome, OwnerBindOutcome::NewlyBound);
        assert_eq!(store.owner_jid(&session).unwrap(), Some(pn.clone()));
        assert_eq!(
            store.owner_lid(&session).unwrap(),
            None,
            "a group JID must never be persisted as owner_lid"
        );
        assert_eq!(store.pn_for_lid(&session, &group).unwrap(), None);
        assert_eq!(store.lid_for_pn(&session, &pn).unwrap(), None);
    }

    #[test]
    fn bind_owner_rotation_with_a_wrong_kind_lid_keeps_the_genuine_lid() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        let attacker = Jid::parse("6289998887776@s.whatsapp.net").unwrap();

        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        assert_eq!(
            store.bind_owner(&session, &pn, Some(&attacker)).unwrap(),
            OwnerBindOutcome::AlreadyBound
        );
        assert_eq!(
            store.owner_lid(&session).unwrap(),
            Some(lid),
            "a wrong kind lid must not rotate away the genuine owner lid"
        );
    }

    #[test]
    fn set_owner_with_a_wrong_kind_lid_does_not_persist_it() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let attacker = Jid::parse("6289998887776@s.whatsapp.net").unwrap();
        let group = Jid::parse("120207012345678901@g.us").unwrap();

        store.set_owner(&session, &pn, Some(&attacker)).unwrap();
        assert_eq!(store.owner_jid(&session).unwrap(), Some(pn.clone()));
        assert_eq!(
            store.owner_lid(&session).unwrap(),
            None,
            "set_owner must never persist a phone number JID as owner_lid"
        );
        assert_eq!(store.pn_for_lid(&session, &attacker).unwrap(), None);

        store.set_owner(&session, &pn, Some(&group)).unwrap();
        assert_eq!(
            store.owner_lid(&session).unwrap(),
            None,
            "set_owner must never persist a group JID as owner_lid"
        );
        assert_eq!(store.pn_for_lid(&session, &group).unwrap(), None);
    }

    fn cancelled_owner_change_entry(session: &SessionId) -> AuditEntry {
        AuditEntry {
            id: 0,
            ts_unix: 1,
            caller: "local".to_owned(),
            session: session.as_str().to_owned(),
            action: "owner_change".to_owned(),
            target: String::new(),
            content_hash: String::new(),
            decision: "deny".to_owned(),
            result: "CONFIRMATION_REQUIRED".to_owned(),
            operation_id: None,
        }
    }

    #[test]
    fn append_audit_with_previous_owner_names_the_bound_owner() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let old = Jid::parse("15550100001@s.whatsapp.net").unwrap();
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").unwrap();
        let entry = cancelled_owner_change_entry(&session);
        // No owner bound: the target is the proposed owner alone.
        let read = store
            .append_audit_with_previous_owner(&entry, &session, &new_owner)
            .unwrap();
        assert_eq!(read, PreviousOwnerRead::Read);
        store.set_owner(&session, &old, None).unwrap();
        let read = store
            .append_audit_with_previous_owner(&entry, &session, &new_owner)
            .unwrap();
        assert_eq!(read, PreviousOwnerRead::Read);
        // Same owner proposed: the target is the proposed owner alone.
        let read = store
            .append_audit_with_previous_owner(&entry, &session, &old)
            .unwrap();
        assert_eq!(read, PreviousOwnerRead::Read);
        let rows = store.list_audit(Some(&session), 100).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2].target, new_owner.masked());
        assert_eq!(
            rows[1].target,
            format!("{} -> {}", old.masked(), new_owner.masked())
        );
        assert_eq!(rows[0].target, old.masked());
        for row in &rows {
            assert_eq!(row.caller, "local");
            assert_eq!(row.action, "owner_change");
            assert_eq!(row.decision, "deny");
            assert_eq!(row.result, "CONFIRMATION_REQUIRED");
            assert!(!row.target.contains("15550100001"));
            assert!(!row.target.contains("15550100009"));
        }
    }

    #[test]
    fn append_audit_with_previous_owner_reads_at_append_time() {
        // A caller that read the owner earlier holds a stale value
        // once a concurrent owner change commits. The transactional
        // append must name the owner bound when it runs, not the
        // stale one, because its read happens inside the append.
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let first = Jid::parse("15550100001@s.whatsapp.net").unwrap();
        let second = Jid::parse("15550100002@s.whatsapp.net").unwrap();
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").unwrap();
        store.set_owner(&session, &first, None).unwrap();
        let stale = store.owner_jid(&session).unwrap();
        assert_eq!(stale, Some(first.clone()));
        store.set_owner(&session, &second, None).unwrap();
        let entry = cancelled_owner_change_entry(&session);
        store
            .append_audit_with_previous_owner(&entry, &session, &new_owner)
            .unwrap();
        let rows = store.list_audit(Some(&session), 100).unwrap();
        let row = rows.first().unwrap();
        assert_eq!(
            row.target,
            format!("{} -> {}", second.masked(), new_owner.masked()),
            "the row must name the owner bound at append time, not a stale earlier read"
        );
    }

    #[test]
    fn append_audit_with_previous_owner_falls_back_when_the_read_fails() {
        // A schema-broken session_meta table (its value column is
        // gone) makes the previous owner read fail while the audit
        // table stays intact: the row must still be appended, with
        // the proposed owner masked alone, and the outcome must
        // report the failed read.
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").unwrap();
        {
            let conn = store.lock();
            conn.execute_batch(
                "DROP TABLE session_meta; \
                 CREATE TABLE session_meta ( \
                     session TEXT NOT NULL, \
                     key TEXT NOT NULL, \
                     valux TEXT NOT NULL, \
                     PRIMARY KEY (session, key) \
                 );",
            )
            .unwrap();
        }
        assert!(store.owner_jid(&session).is_err());
        let entry = cancelled_owner_change_entry(&session);
        let read = store
            .append_audit_with_previous_owner(&entry, &session, &new_owner)
            .unwrap();
        assert_eq!(read, PreviousOwnerRead::Failed);
        let rows = store.list_audit(Some(&session), 100).unwrap();
        let row = rows.first().unwrap();
        assert_eq!(row.target, new_owner.masked());
        assert_eq!(row.caller, "local");
        assert_eq!(row.decision, "deny");
        assert_eq!(row.result, "CONFIRMATION_REQUIRED");
    }

    #[test]
    fn append_audit_with_previous_owner_keeps_the_row_when_retention_fails() {
        // Retention pruning runs after the insert commits, as in
        // append_audit: a prune failure surfaces as an error but
        // must not erase the denial row that was just written.
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let old = Jid::parse("15550100001@s.whatsapp.net").unwrap();
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").unwrap();
        store.set_owner(&session, &old, None).unwrap();
        {
            let conn = store.lock();
            // Seed one row past the retention cap so the prune
            // after the append really has a row to delete, and
            // abort any audit delete.
            conn.execute(
                "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 10001) \
                 INSERT INTO audit (ts_unix, caller, session, action, target, content_hash, decision, result, operation_id) \
                 SELECT 1, 'local', ?1, 'seed', 'seed', '', 'deny', 'seed', NULL FROM cnt",
                params![session.as_str()],
            )
            .unwrap();
            conn.execute_batch(
                "CREATE TRIGGER fail_audit_delete \
                 BEFORE DELETE ON audit \
                 BEGIN SELECT RAISE(ABORT, 'injected audit delete failure'); END",
            )
            .unwrap();
        }
        let entry = cancelled_owner_change_entry(&session);
        let result = store.append_audit_with_previous_owner(&entry, &session, &new_owner);
        assert!(result.is_err(), "the injected prune failure must surface");
        let rows = store.list_audit(Some(&session), 1).unwrap();
        let row = rows.first().unwrap();
        assert_eq!(
            row.target,
            format!("{} -> {}", old.masked(), new_owner.masked()),
            "the denial row must survive a retention prune failure"
        );
    }

    /// Install a trigger that aborts any write of the `owner_lid`
    /// session meta row, so a test can fail an owner write in the
    /// middle of its statement sequence deterministically.
    fn fail_owner_lid_writes(store: &Store) {
        let conn = store.lock();
        conn.execute_batch(
            "CREATE TRIGGER fail_owner_lid_write \
             BEFORE INSERT ON session_meta WHEN NEW.key = 'owner_lid' \
             BEGIN SELECT RAISE(ABORT, 'injected owner_lid failure'); END",
        )
        .unwrap();
    }

    #[test]
    fn set_owner_is_atomic_when_a_later_write_fails() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        let next = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let next_lid = Jid::parse("19998887776655@lid").unwrap();

        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        fail_owner_lid_writes(&store);
        // The owner_jid upsert runs before the owner_lid write that
        // the trigger aborts. Without one transaction for the whole
        // change, the new owner number stays persisted next to the
        // previous owner's genuine LID, and the previous owner would
        // still match through the LID half of the principal.
        let result = store.set_owner(&session, &next, Some(&next_lid));
        assert!(result.is_err(), "the injected failure must surface");
        assert_eq!(
            store.owner_jid(&session).unwrap(),
            Some(pn),
            "a failed owner change must not persist the new owner number"
        );
        assert_eq!(
            store.owner_lid(&session).unwrap(),
            Some(lid),
            "a failed owner change must keep the previous owner LID state"
        );
        assert_eq!(store.pn_for_lid(&session, &next_lid).unwrap(), None);
    }

    #[test]
    fn bind_owner_is_atomic_when_a_later_write_fails() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        fail_owner_lid_writes(&store);
        // The pairing insert and the owner_jid insert both run before
        // the owner_lid write that the trigger aborts. Without one
        // transaction, the session is left bound to the owner number
        // with no owner LID and a pairing the bind never completed.
        let result = store.bind_owner(&session, &pn, Some(&lid));
        assert!(result.is_err(), "the injected failure must surface");
        assert_eq!(
            store.owner_jid(&session).unwrap(),
            None,
            "a failed bind must not persist the owner number"
        );
        assert_eq!(store.owner_lid(&session).unwrap(), None);
        assert_eq!(
            store.pn_for_lid(&session, &lid).unwrap(),
            None,
            "a failed bind must not persist the LID pairing"
        );
        assert_eq!(store.lid_for_pn(&session, &pn).unwrap(), None);
    }

    #[test]
    fn bind_owner_rotation_is_atomic_when_a_later_write_fails() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        let next_lid = Jid::parse("19998887776655@lid").unwrap();

        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        fail_owner_lid_writes(&store);
        // The rotation records the new pairing before the owner_lid
        // write the trigger aborts. Without one transaction, the new
        // pairing stays persisted while owner_lid still names the
        // previous LID.
        let result = store.bind_owner(&session, &pn, Some(&next_lid));
        assert!(result.is_err(), "the injected failure must surface");
        assert_eq!(store.owner_jid(&session).unwrap(), Some(pn));
        assert_eq!(
            store.owner_lid(&session).unwrap(),
            Some(lid),
            "a failed rotation must keep the previous owner LID"
        );
        assert_eq!(
            store.pn_for_lid(&session, &next_lid).unwrap(),
            None,
            "a failed rotation must not persist the new LID pairing"
        );
    }

    /// Seed a split history for one pair: an incoming message under
    /// the LID thread and an outgoing one under the PN thread, with
    /// no pairing learned yet, as ingestion stored it before the
    /// pair was ever recorded.
    fn seed_split_lid_history(store: &Store, session: &SessionId, lid: &Jid, pn: &Jid) {
        let me = Jid::parse("6285822421144@s.whatsapp.net").unwrap();
        store
            .upsert_message(
                session,
                &msg("in1", lid, lid, 100, Some("hello one"), false),
            )
            .unwrap();
        store
            .upsert_message(
                session,
                &msg("out1", pn, &me, 200, Some("reply text"), true),
            )
            .unwrap();
    }

    fn assert_threads_merged(store: &Store, session: &SessionId, lid: &Jid, pn: &Jid) {
        let history = store.list_messages(session, pn, 50, None).unwrap();
        let ids: Vec<&str> = history.iter().map(|item| item.id.0.as_str()).collect();
        assert_eq!(
            ids,
            vec!["out1", "in1"],
            "the pn thread must hold the merged history"
        );
        assert!(
            history.iter().all(|item| item.chat_jid == *pn),
            "merged messages must carry the pn chat jid"
        );
        let chats = store.list_chats(session, 50, false, None).unwrap();
        let dm_chats: Vec<&Jid> = chats
            .iter()
            .map(|chat| &chat.jid)
            .filter(|jid| **jid == *pn || **jid == *lid)
            .collect();
        assert_eq!(dm_chats, vec![pn], "only the pn chat may remain");
    }

    fn assert_threads_split(store: &Store, session: &SessionId, lid: &Jid, pn: &Jid) {
        let pn_history = store.list_messages(session, pn, 50, None).unwrap();
        let pn_ids: Vec<&str> = pn_history.iter().map(|item| item.id.0.as_str()).collect();
        assert_eq!(pn_ids, vec!["out1"], "the pn thread keeps only its own");
        let lid_history = store.list_messages(session, lid, 50, None).unwrap();
        let lid_ids: Vec<&str> = lid_history.iter().map(|item| item.id.0.as_str()).collect();
        assert_eq!(lid_ids, vec!["in1"], "the lid thread keeps its message");
    }

    #[test]
    fn bind_owner_merges_lid_thread_into_pn_thread_on_first_bind() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_split_lid_history(&store, &session, &lid, &pn);
        assert_threads_split(&store, &session, &lid, &pn);

        let outcome = store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        assert_eq!(outcome, OwnerBindOutcome::NewlyBound);
        assert_threads_merged(&store, &session, &lid, &pn);
    }

    #[test]
    fn set_owner_merges_lid_thread_into_pn_thread() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_split_lid_history(&store, &session, &lid, &pn);
        assert_threads_split(&store, &session, &lid, &pn);

        store.set_owner(&session, &pn, Some(&lid)).unwrap();
        assert_eq!(store.owner_jid(&session).unwrap(), Some(pn.clone()));
        assert_threads_merged(&store, &session, &lid, &pn);
    }

    #[test]
    fn bind_owner_already_bound_same_pn_fresh_pair_merges_lid_thread() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        // First bind without a LID records no pairing, so a later
        // bind for the bound owner itself inserts the pair fresh on
        // the AlreadyBound path and must merge there too.
        assert_eq!(
            store.bind_owner(&session, &pn, None).unwrap(),
            OwnerBindOutcome::NewlyBound
        );
        seed_split_lid_history(&store, &session, &lid, &pn);
        assert_eq!(
            store.bind_owner(&session, &pn, Some(&lid)).unwrap(),
            OwnerBindOutcome::AlreadyBound
        );
        assert_eq!(store.owner_lid(&session).unwrap(), Some(lid.clone()));
        assert_threads_merged(&store, &session, &lid, &pn);
    }

    #[test]
    fn bind_owner_already_bound_other_pn_fresh_pair_merges_that_pair() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let owner = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let other = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        // The pairing insert in bind_owner_inner runs before the
        // already bound check, so a bind for a different PN also
        // inserts its pair fresh. That pair joins two forms of the
        // presented account itself, so merging its threads is the
        // same correct merge learn_lid_pn_pairs would do, even
        // though owner_jid and owner_lid stay untouched.
        store.bind_owner(&session, &owner, None).unwrap();
        seed_split_lid_history(&store, &session, &lid, &other);
        assert_eq!(
            store.bind_owner(&session, &other, Some(&lid)).unwrap(),
            OwnerBindOutcome::AlreadyBound
        );
        assert_eq!(store.owner_jid(&session).unwrap(), Some(owner));
        assert_eq!(store.owner_lid(&session).unwrap(), None);
        assert_threads_merged(&store, &session, &lid, &other);
    }

    #[test]
    fn bind_owner_after_pair_learned_by_a_message_keeps_the_merged_state() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_split_lid_history(&store, &session, &lid, &pn);

        // A message carrying the alternate form learns the pairing
        // through learn_lid_pn_pairs and merges the threads itself.
        let mut trigger = msg("in2", &lid, &lid, 300, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        let history = store.list_messages(&session, &pn, 50, None).unwrap();
        assert_eq!(history.len(), 3, "control: the learn path merged");

        // The bind now inserts nothing, so it must not error and
        // must not corrupt the already merged state.
        let outcome = store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        assert_eq!(outcome, OwnerBindOutcome::NewlyBound);
        let history = store.list_messages(&session, &pn, 50, None).unwrap();
        let ids: Vec<&str> = history.iter().map(|item| item.id.0.as_str()).collect();
        assert_eq!(ids, vec!["in2", "out1", "in1"]);
        let chats = store.list_chats(&session, 50, false, None).unwrap();
        assert!(
            chats.iter().all(|chat| chat.jid == pn),
            "no lid chat may reappear after the bind: {chats:?}"
        );
    }

    #[test]
    fn bind_owner_without_a_lid_or_history_merges_nothing() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        // A bind with a LID but no stored history binds cleanly and
        // creates no chats.
        assert_eq!(
            store.bind_owner(&session, &pn, Some(&lid)).unwrap(),
            OwnerBindOutcome::NewlyBound
        );
        assert_eq!(store.pn_for_lid(&session, &lid).unwrap(), Some(pn.clone()));
        assert!(
            store
                .list_chats(&session, 50, false, None)
                .unwrap()
                .is_empty(),
            "a bind with no history must not create a chat"
        );

        // A bind with no LID records no pairing and merges nothing:
        // split history stays split.
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn2 = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid2 = Jid::parse("19998887776655@lid").unwrap();
        seed_split_lid_history(&store, &session, &lid2, &pn2);
        assert_eq!(
            store.bind_owner(&session, &pn2, None).unwrap(),
            OwnerBindOutcome::NewlyBound
        );
        assert_eq!(store.pn_for_lid(&session, &lid2).unwrap(), None);
        assert_threads_split(&store, &session, &lid2, &pn2);
    }

    #[test]
    fn bind_owner_merge_rolls_back_when_a_later_write_fails() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_split_lid_history(&store, &session, &lid, &pn);
        fail_owner_lid_writes(&store);

        // The pairing insert and the merge run before the owner_lid
        // write the trigger aborts; the one transaction must roll
        // all three back together.
        let result = store.bind_owner(&session, &pn, Some(&lid));
        assert!(result.is_err(), "the injected failure must surface");
        assert_eq!(store.owner_jid(&session).unwrap(), None);
        assert_eq!(store.pn_for_lid(&session, &lid).unwrap(), None);
        assert_threads_split(&store, &session, &lid, &pn);
    }

    #[test]
    fn set_owner_merge_rolls_back_when_a_later_write_fails() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let owner = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let next = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let next_lid = Jid::parse("27170734866654@lid").unwrap();
        store.bind_owner(&session, &owner, None).unwrap();
        seed_split_lid_history(&store, &session, &next_lid, &next);
        fail_owner_lid_writes(&store);

        // The pairing insert and the merge run before the owner_lid
        // write the trigger aborts; the one transaction must roll
        // the whole owner change, merge included, back together.
        let result = store.set_owner(&session, &next, Some(&next_lid));
        assert!(result.is_err(), "the injected failure must surface");
        assert_eq!(store.owner_jid(&session).unwrap(), Some(owner));
        assert_eq!(store.pn_for_lid(&session, &next_lid).unwrap(), None);
        assert_threads_split(&store, &session, &next_lid, &next);
    }

    #[test]
    fn remove_session_forgets_the_lid_pn_mapping() {
        let Some((store, session, _group, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        store
            .upsert_message(
                &session,
                &msg("in1", &lid, &lid, 100, Some("hello one"), false),
            )
            .unwrap();
        let mut trigger = msg("in2", &lid, &lid, 200, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();

        store.remove_session(&session).unwrap();
        store.register_session(&session, false).unwrap();

        // A new session reusing the same id: a lid addressed message
        // with no alternate form must stay in the lid thread, because
        // this session never learned a mapping.
        store
            .upsert_message(
                &session,
                &msg("fresh1", &lid, &lid, 100, Some("fresh body"), false),
            )
            .unwrap();
        let via_lid = store.list_messages(&session, &lid, 50, None).unwrap();
        let via_pn = store.list_messages(&session, &pn, 50, None).unwrap();
        assert_eq!(via_lid.len(), 1, "the fresh session keeps the lid thread");
        assert_eq!(
            via_pn.len(),
            0,
            "a stale mapping leaked across remove_session: {via_pn:?}"
        );
        let chats = store.list_chats(&session, 50, false, None).unwrap();
        assert!(
            chats.iter().all(|chat| chat.jid == lid),
            "fresh session chats must not contain the old pn thread: {chats:?}"
        );
    }

    #[test]
    fn search_by_lid_sender_finds_merged_messages() {
        let Some((store, session, _group, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        store
            .upsert_message(
                &session,
                &msg("in1", &lid, &lid, 100, Some("hello one"), false),
            )
            .unwrap();
        let mut trigger = msg("in2", &lid, &lid, 200, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();

        let by_pn = store
            .search(&session, "hello", None, Some(&pn), None, None, 50)
            .unwrap();
        assert_eq!(by_pn.len(), 1, "control: search by pn sender finds in1");
        let by_lid = store
            .search(&session, "hello", None, Some(&lid), None, None, 50)
            .unwrap();
        assert_eq!(
            by_lid.len(),
            1,
            "search by lid sender must resolve to the same contact after the merge"
        );
    }

    #[test]
    fn search_by_pn_sender_finds_group_messages_sent_under_the_lid() {
        let Some((store, session, group, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        // Learn the pairing through a direct message first.
        store
            .upsert_message(
                &session,
                &msg("in1", &lid, &lid, 100, Some("hello one"), false),
            )
            .unwrap();
        let mut trigger = msg("in2", &lid, &lid, 200, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();

        // Group senders keep the form they arrived in, so the group
        // message stays under the lid even though the pairing is known.
        store
            .upsert_message(
                &session,
                &msg("g1", &group, &lid, 300, Some("group hello"), false),
            )
            .unwrap();
        let by_lid = store
            .search(&session, "group", None, Some(&lid), None, None, 50)
            .unwrap();
        assert_eq!(by_lid.len(), 1, "control: search by lid sender finds g1");
        let by_pn = store
            .search(&session, "group", None, Some(&pn), None, None, 50)
            .unwrap();
        assert_eq!(
            by_pn.len(),
            1,
            "search by pn sender must also match group messages sent under the lid"
        );
    }

    #[test]
    fn merge_moves_edit_id_aliases_to_the_pn_thread() {
        let Some((store, session, _group, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        store
            .upsert_message(
                &session,
                &msg("in1", &lid, &lid, 100, Some("hello one"), false),
            )
            .unwrap();
        let edit_id = MessageId("edit1".to_owned());
        let applied = store
            .apply_edit(
                &session,
                &lid,
                &MessageId("in1".to_owned()),
                "hello edited",
                Some(&edit_id),
            )
            .unwrap();
        assert!(applied, "the edit must land on the stored message");
        assert!(
            store
                .get_message(&session, &lid, &edit_id)
                .unwrap()
                .is_some(),
            "control: the edit id resolves before the merge"
        );

        let mut trigger = msg("in2", &lid, &lid, 200, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();

        let fetched = store.get_message(&session, &pn, &edit_id).unwrap();
        assert!(
            fetched.is_some(),
            "the edit id must still resolve after the merge"
        );
        if let Some(fetched) = fetched {
            assert_eq!(fetched.id.0, "in1");
            assert_eq!(fetched.body.as_deref(), Some("hello edited"));
        }
    }

    #[test]
    fn apply_edit_via_the_lid_lands_on_the_merged_thread() {
        let Some((store, session, _group, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        store
            .upsert_message(
                &session,
                &msg("in1", &lid, &lid, 100, Some("hello one"), false),
            )
            .unwrap();
        let mut trigger = msg("in2", &lid, &lid, 200, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();

        // Control: editing via the pn works.
        let via_pn = store
            .apply_edit(
                &session,
                &pn,
                &MessageId("in1".to_owned()),
                "edited via pn",
                None,
            )
            .unwrap();
        assert!(via_pn, "control: apply_edit via pn must land");

        // An edit addressed through the lid the caller may still
        // hold must land on the merged message, and its edit id
        // alias must be recorded under the pn chat.
        let edit_id = MessageId("edit-after-merge".to_owned());
        let via_lid = store
            .apply_edit(
                &session,
                &lid,
                &MessageId("in1".to_owned()),
                "edited via lid",
                Some(&edit_id),
            )
            .unwrap();
        assert!(
            via_lid,
            "apply_edit via lid after merge must land on the merged message"
        );
        let fetched = store.get_message(&session, &pn, &edit_id).unwrap();
        assert!(
            fetched.is_some(),
            "edit id recorded via lid must resolve under pn"
        );
        if let Some(fetched) = fetched {
            assert_eq!(fetched.body.as_deref(), Some("edited via lid"));
        }
    }

    /// Store the same message id under both the lid thread and the
    /// pn thread with identical bodies, as happens when a contact's
    /// history arrived in both forms before the pairing was learned.
    fn seed_duplicated_message(store: &Store, session: &SessionId, lid: &Jid, pn: &Jid) {
        store
            .upsert_message(
                session,
                &msg(
                    "dup1",
                    lid,
                    lid,
                    100,
                    Some("shared original wording"),
                    false,
                ),
            )
            .unwrap();
        store
            .upsert_message(
                session,
                &msg("dup1", pn, pn, 100, Some("shared original wording"), false),
            )
            .unwrap();
    }

    fn assert_edited_duplicate_survives(
        store: &Store,
        session: &SessionId,
        pn: &Jid,
        edit_id: &MessageId,
    ) {
        let fetched = store
            .get_message(session, pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive the merge under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("edited wording wins"),
            "the edited body must survive the merge, not the unedited pn copy"
        );
        let hits = store
            .search(session, "edited", Some(pn), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must find the edited text");
        assert_eq!(hits[0].id.0, "dup1");
        let stale = store
            .search(session, "original", Some(pn), None, None, None, 50)
            .unwrap();
        assert!(
            stale.is_empty(),
            "search must not keep matching the pre-edit body: {stale:?}"
        );
        let via_alias = store
            .get_message(session, pn, edit_id)
            .unwrap()
            .expect("the edit id must resolve after the merge");
        assert_eq!(via_alias.id.0, "dup1");
        assert_eq!(
            via_alias.body.as_deref(),
            Some("edited wording wins"),
            "the edit alias must resolve to the edited body"
        );
    }

    #[test]
    fn bind_owner_merge_preserves_a_lid_edit_over_an_unedited_pn_duplicate() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_duplicated_message(&store, &session, &lid, &pn);

        // The edit lands under the lid before the pairing is known,
        // so only the lid copy carries it.
        let edit_id = MessageId("edit-dup1".to_owned());
        let applied = store
            .apply_edit(
                &session,
                &lid,
                &MessageId("dup1".to_owned()),
                "edited wording wins",
                Some(&edit_id),
            )
            .unwrap();
        assert!(applied, "the edit must land on the lid copy");

        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        assert_edited_duplicate_survives(&store, &session, &pn, &edit_id);
    }

    #[test]
    fn set_owner_merge_preserves_a_lid_edit_over_an_unedited_pn_duplicate() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_duplicated_message(&store, &session, &lid, &pn);

        let edit_id = MessageId("edit-dup1".to_owned());
        let applied = store
            .apply_edit(
                &session,
                &lid,
                &MessageId("dup1".to_owned()),
                "edited wording wins",
                Some(&edit_id),
            )
            .unwrap();
        assert!(applied, "the edit must land on the lid copy");

        store.set_owner(&session, &pn, Some(&lid)).unwrap();
        assert_edited_duplicate_survives(&store, &session, &pn, &edit_id);
    }

    #[test]
    fn learned_pair_merge_preserves_a_lid_edit_over_an_unedited_pn_duplicate() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_duplicated_message(&store, &session, &lid, &pn);

        let edit_id = MessageId("edit-dup1".to_owned());
        let applied = store
            .apply_edit(
                &session,
                &lid,
                &MessageId("dup1".to_owned()),
                "edited wording wins",
                Some(&edit_id),
            )
            .unwrap();
        assert!(applied, "the edit must land on the lid copy");

        // A message carrying the alternate form learns the pairing
        // through learn_lid_pn_pairs and merges the threads itself.
        let mut trigger = msg("in2", &lid, &lid, 200, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        assert_edited_duplicate_survives(&store, &session, &pn, &edit_id);
    }

    #[test]
    fn merge_keeps_a_pn_edit_over_an_unedited_lid_duplicate() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_duplicated_message(&store, &session, &lid, &pn);

        let edit_id = MessageId("edit-pn".to_owned());
        let applied = store
            .apply_edit(
                &session,
                &pn,
                &MessageId("dup1".to_owned()),
                "pn edited wording",
                Some(&edit_id),
            )
            .unwrap();
        assert!(applied, "the edit must land on the pn copy");

        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive the merge under pn");
        assert_eq!(fetched.body.as_deref(), Some("pn edited wording"));
    }

    #[test]
    fn merge_with_both_copies_edited_keeps_the_pn_body() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_duplicated_message(&store, &session, &lid, &pn);

        // Both copies were edited differently before the pairing was
        // learned. The deterministic rule is that the pn copy wins,
        // exactly as for unedited duplicates.
        let lid_edit = MessageId("edit-lid".to_owned());
        assert!(store
            .apply_edit(
                &session,
                &lid,
                &MessageId("dup1".to_owned()),
                "lid edited wording",
                Some(&lid_edit),
            )
            .unwrap());
        let pn_edit = MessageId("edit-pn".to_owned());
        assert!(store
            .apply_edit(
                &session,
                &pn,
                &MessageId("dup1".to_owned()),
                "pn edited wording",
                Some(&pn_edit),
            )
            .unwrap());

        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive the merge under pn");
        assert_eq!(fetched.body.as_deref(), Some("pn edited wording"));
        let hits = store
            .search(&session, "pn edited", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must match the surviving pn body");
    }

    #[test]
    fn merge_preserves_a_lid_edit_recorded_without_an_edit_id() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_duplicated_message(&store, &session, &lid, &pn);

        // An edit whose send reported no edit id leaves no alias,
        // only the edited marker on the row; the merge must still
        // treat the lid copy as the edited one.
        let applied = store
            .apply_edit(
                &session,
                &lid,
                &MessageId("dup1".to_owned()),
                "edited wording wins",
                None,
            )
            .unwrap();
        assert!(applied, "the edit must land on the lid copy");

        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive the merge under pn");
        assert_eq!(fetched.body.as_deref(), Some("edited wording wins"));
        let hits = store
            .search(&session, "edited", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must find the edited text");
    }

    #[test]
    fn merge_with_a_pn_edit_without_an_edit_id_keeps_the_pn_body() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_duplicated_message(&store, &session, &lid, &pn);

        // Both copies were edited, but the pn edit reported no edit
        // id, so only the lid copy has an alias. The pn copy is
        // still edited, so the deterministic rule keeps its body.
        let lid_edit = MessageId("edit-lid".to_owned());
        assert!(store
            .apply_edit(
                &session,
                &lid,
                &MessageId("dup1".to_owned()),
                "lid edited wording",
                Some(&lid_edit),
            )
            .unwrap());
        assert!(store
            .apply_edit(
                &session,
                &pn,
                &MessageId("dup1".to_owned()),
                "pn edited wording",
                None,
            )
            .unwrap());

        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive the merge under pn");
        assert_eq!(fetched.body.as_deref(), Some("pn edited wording"));
        let hits = store
            .search(&session, "pn edited", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must match the surviving pn body");
    }

    #[test]
    fn a_second_merge_still_sees_the_surviving_copy_as_edited() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_duplicated_message(&store, &session, &lid, &pn);

        // The first merge keeps a lid edit that reported no edit
        // id, so the surviving pn copy has no alias, only the
        // edited marker the merge must carry over with the body.
        assert!(store
            .apply_edit(
                &session,
                &lid,
                &MessageId("dup1".to_owned()),
                "edited wording wins",
                None,
            )
            .unwrap());
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();

        // A second form of the same contact merges later, carrying
        // its own edited copy of the same message. Both surviving
        // copies are edited, so the pn body wins as usual; if the
        // first merge had dropped the marker, the second edit
        // would wrongly overwrite the first one.
        let lid2 = Jid::parse("19998887776655@lid").unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &lid2,
                    &lid2,
                    100,
                    Some("shared original wording"),
                    false,
                ),
            )
            .unwrap();
        let lid2_edit = MessageId("edit-lid2".to_owned());
        assert!(store
            .apply_edit(
                &session,
                &lid2,
                &MessageId("dup1".to_owned()),
                "second lid edit",
                Some(&lid2_edit),
            )
            .unwrap());
        store.set_owner(&session, &pn, Some(&lid2)).unwrap();

        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive both merges under pn");
        assert_eq!(fetched.body.as_deref(), Some("edited wording wins"));
        let hits = store
            .search(&session, "edited wording", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must match the surviving body");
    }

    #[test]
    fn merge_after_upgrade_keeps_the_pn_body_for_a_legacy_both_edited_pair() {
        // Simulate a database written before the edited marker
        // existed: both copies of a duplicate were edited, the pn
        // edit left no alias, the lid edit did. After the upgrade
        // the pn copy's edit state is unknown, so the merge must
        // keep its body instead of treating it as unedited.
        let dir =
            std::path::PathBuf::from(format!("/tmp/whandlr-store-upgrade-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("alpha").unwrap();
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            seed_duplicated_message(&store, &session, &lid, &pn);
            assert!(store
                .apply_edit(
                    &session,
                    &pn,
                    &MessageId("dup1".to_owned()),
                    "pn edited wording",
                    None,
                )
                .unwrap());
            let lid_edit = MessageId("edit-lid".to_owned());
            assert!(store
                .apply_edit(
                    &session,
                    &lid,
                    &MessageId("dup1".to_owned()),
                    "lid edited wording",
                    Some(&lid_edit),
                )
                .unwrap());
        }
        // Roll the schema back to the pre-marker shape.
        let raw = rusqlite::Connection::open(&db).unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edited", [])
            .unwrap();
        drop(raw);

        let store = Store::open(&db).unwrap();
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive the merge under pn");
        assert_eq!(fetched.body.as_deref(), Some("pn edited wording"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upsert_body_change_marks_the_row_so_the_merge_keeps_it() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_duplicated_message(&store, &session, &lid, &pn);

        // The lid copy's body changes through a redelivery upsert,
        // never through apply_edit. That change is an edit for merge
        // purposes: the upsert must mark the row, or the merge keeps
        // the pn copy's original body and the change is lost.
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &lid,
                    &lid,
                    100,
                    Some("edited via upsert wording"),
                    false,
                ),
            )
            .unwrap();
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive the merge under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("edited via upsert wording"),
            "the upsert-delivered body must survive the merge"
        );
        let hits = store
            .search(&session, "upsert wording", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must match the surviving body");
        let stale = store
            .search(&session, "original", Some(&pn), None, None, None, 50)
            .unwrap();
        assert!(stale.is_empty(), "search must not keep the original body");
    }

    #[test]
    fn replay_that_teaches_the_pairing_does_not_revert_an_edit() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        seed_duplicated_message(&store, &session, &lid, &pn);
        let edit_id = MessageId("edit-dup1".to_owned());
        assert!(store
            .apply_edit(
                &session,
                &lid,
                &MessageId("dup1".to_owned()),
                "edited wording wins",
                Some(&edit_id),
            )
            .unwrap());

        // The replay of the duplicated message itself, carrying the
        // pre-edit body, teaches the pairing. The merge it triggers
        // preserves the edit, and the replay's own conflict update
        // must not then overwrite the surviving row with the stale
        // body it carries.
        let mut replay = msg(
            "dup1",
            &lid,
            &lid,
            100,
            Some("shared original wording"),
            false,
        );
        replay.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &replay).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("edited wording wins"),
            "the replay must not revert the edited body"
        );
        let hits = store
            .search(&session, "edited", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must keep matching the edit");
        let stale = store
            .search(&session, "original", Some(&pn), None, None, None, 50)
            .unwrap();
        assert!(stale.is_empty(), "search must not revert to the original");
    }

    #[test]
    fn merge_keeps_the_lid_body_when_unmarked_duplicates_diverge() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        // The lid copy first arrives, for example from a history
        // sync, already carrying the edited text, while the pn copy
        // carries the original. Neither row carries an edit marker
        // or an alias: a first insert has nothing to mark against.
        // The stated rule for diverged unmarked duplicates is that
        // the copy stored first wins and the survivor is marked
        // edited, so the choice is durable against later stale
        // replays.
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &lid,
                    &lid,
                    100,
                    Some("edited via upsert wording"),
                    false,
                ),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &pn,
                    &pn,
                    100,
                    Some("shared original wording"),
                    false,
                ),
            )
            .unwrap();
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive the merge under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("edited via upsert wording"),
            "the diverged lid body must survive the merge"
        );
        let hits = store
            .search(&session, "upsert wording", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must match the surviving body");
    }

    #[test]
    fn merge_keeps_the_pn_body_when_the_pn_duplicate_arrived_first_and_diverges() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        // The mirror image of the lid first case: the pn copy is
        // stored first, already carrying the edited text, and the
        // lid copy arrives later with the original. The first
        // stored copy wins, so the pn body is preserved.
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &pn,
                    &pn,
                    100,
                    Some("edited via upsert wording"),
                    false,
                ),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &lid,
                    &lid,
                    100,
                    Some("shared original wording"),
                    false,
                ),
            )
            .unwrap();
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive the merge under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("edited via upsert wording"),
            "the first stored pn body must survive the merge"
        );
        let hits = store
            .search(&session, "upsert wording", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must match the surviving body");
    }

    #[test]
    fn upsert_after_a_body_is_cleared_does_not_revive_it_in_search() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("stored wording"), false),
            )
            .unwrap();
        // A redelivery with no body clears the stored body and, the
        // body having changed, marks the row edited.
        store
            .upsert_message(&session, &msg("m1", &pn, &pn, 100, None, false))
            .unwrap();
        // A later text redelivery must not revive text in search or
        // the preview while the stored body stays cleared: the
        // survivor lookup must read the stored NULL as no body.
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("zombie wording"), false),
            )
            .unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must still be stored");
        assert_eq!(fetched.body, None, "the cleared body must stay cleared");
        let hits = store
            .search(&session, "zombie", Some(&pn), None, None, None, 50)
            .unwrap();
        assert!(
            hits.is_empty(),
            "search must not revive the cleared body: {hits:?}"
        );
    }

    #[test]
    fn a_merge_move_does_not_cost_a_message_its_arrival_order() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        let lid2 = Jid::parse("19998887776655@lid").unwrap();

        // Copy A is stored first under the first lid form, copy B
        // later under a second form, with a divergent body and no
        // edit marker on either. Binding the first form moves A
        // into the empty pn thread; that move must not cost A its
        // arrival order, or the later merge would take B over the
        // first stored body the divergence rule promises to keep.
        store
            .upsert_message(
                &session,
                &msg("dup1", &lid, &lid, 100, Some("first stored wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &lid2,
                    &lid2,
                    100,
                    Some("later divergent wording"),
                    false,
                ),
            )
            .unwrap();
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        store.set_owner(&session, &pn, Some(&lid2)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive both merges under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("first stored wording"),
            "the first stored body must survive both merges"
        );
        let hits = store
            .search(&session, "first stored", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must match the surviving body");
    }

    #[test]
    fn identical_duplicate_collapse_keeps_the_first_stored_body() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        let lid2 = Jid::parse("19998887776655@lid").unwrap();

        // The same message stored under three forms before any
        // pairing is learned: first under lid (body A), then under
        // a second lid form with a divergent body B, then under the
        // phone number with body A again. The first stored body is
        // A, so A must survive both merges: collapsing the identical
        // lid copy must not cost it its arrival order, or the second
        // merge would compare the later B copy against the phone
        // number copy's younger row and take B.
        store
            .upsert_message(
                &session,
                &msg("dup1", &lid, &lid, 100, Some("shared wording alpha"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &lid2,
                    &lid2,
                    100,
                    Some("divergent wording beta"),
                    false,
                ),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("dup1", &pn, &pn, 100, Some("shared wording alpha"), false),
            )
            .unwrap();
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        store.set_owner(&session, &pn, Some(&lid2)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive both merges under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("shared wording alpha"),
            "the first stored body must survive the identical collapse and the second merge"
        );
        let hits = store
            .search(&session, "alpha", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must match the surviving body");
        let stale = store
            .search(&session, "beta", Some(&pn), None, None, None, 50)
            .unwrap();
        assert!(
            stale.is_empty(),
            "search must not keep matching the later divergent body: {stale:?}"
        );
    }

    #[test]
    fn r5_three_diverged_copies_keep_the_first_stored_body_in_either_merge_order() {
        // The same message id stored under two lid forms and the
        // phone number form, all unmarked and diverged: lid1 holds
        // the first stored body, lid2 the second, the phone number
        // copy the third. Whichever pairing is learned first, the
        // survivor must be the first stored body.
        for lid2_first in [true, false] {
            let Some((store, session, _chat, _sender)) = fixtures() else {
                return;
            };
            let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
            let lid1 = Jid::parse("27170734866654@lid").unwrap();
            let lid2 = Jid::parse("19998887776655@lid").unwrap();
            store
                .upsert_message(
                    &session,
                    &msg(
                        "dup1",
                        &lid1,
                        &lid1,
                        100,
                        Some("first stored wording alpha"),
                        false,
                    ),
                )
                .unwrap();
            store
                .upsert_message(
                    &session,
                    &msg(
                        "dup1",
                        &lid2,
                        &lid2,
                        100,
                        Some("second stored wording beta"),
                        false,
                    ),
                )
                .unwrap();
            store
                .upsert_message(
                    &session,
                    &msg(
                        "dup1",
                        &pn,
                        &pn,
                        100,
                        Some("third stored wording gamma"),
                        false,
                    ),
                )
                .unwrap();
            if lid2_first {
                store.bind_owner(&session, &pn, Some(&lid2)).unwrap();
                store.set_owner(&session, &pn, Some(&lid1)).unwrap();
            } else {
                store.bind_owner(&session, &pn, Some(&lid1)).unwrap();
                store.set_owner(&session, &pn, Some(&lid2)).unwrap();
            }
            let fetched = store
                .get_message(&session, &pn, &MessageId("dup1".to_owned()))
                .unwrap()
                .expect("the duplicated message must survive under pn");
            assert_eq!(
                fetched.body.as_deref(),
                Some("first stored wording alpha"),
                "lid2_first={lid2_first}: the first stored body must survive both merges"
            );
            let hits = store
                .search(&session, "alpha", Some(&pn), None, None, None, 50)
                .unwrap();
            assert_eq!(hits.len(), 1, "search must match the surviving body");
        }
    }

    #[test]
    fn r6_merge_keeps_the_newest_edit_key_of_both_edited_copies() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        store
            .upsert_message(
                &session,
                &msg("dup1", &pn, &pn, 100, Some("shared wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("dup1", &lid, &lid, 100, Some("shared wording"), false),
            )
            .unwrap();
        // Both copies are edited, the lid edit (key 300_000) newer
        // than the phone number edit (key 100_000). The phone
        // number body wins the merge, as for both edited pairs.
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("dup1".to_owned()),
                "pn edited wording",
                None,
                Some(100_000),
            )
            .unwrap());
        assert!(store
            .apply_edit_at(
                &session,
                &lid,
                &MessageId("dup1".to_owned()),
                "lid edited wording",
                None,
                Some(300_000),
            )
            .unwrap());
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("pn edited wording"));
        // An edit keyed between the two (200_000) was already
        // superseded on the lid side before the merge: it must
        // stay refused after the merge.
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("dup1".to_owned()),
                "mid edit wording",
                Some(&MessageId("e-mid".to_owned())),
                Some(200_000),
            )
            .unwrap());
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("pn edited wording"),
            "the merged row must keep the newest edit key of either copy"
        );
    }

    #[test]
    fn r6_merge_candidates_exclude_an_unrelated_lid_thread() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        let stranger = Jid::parse("555000111222333@lid").unwrap();
        // An unrelated contact's lid thread holds a message with
        // the same id, stored first. It is a different conversation
        // and must never supply the body for this merge.
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &stranger,
                    &stranger,
                    100,
                    Some("unrelated wording"),
                    false,
                ),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("dup1", &lid, &lid, 100, Some("contact lid wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("dup1", &pn, &pn, 100, Some("contact pn wording"), false),
            )
            .unwrap();
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("contact lid wording"),
            "the first stored copy of this contact must win, not an unrelated thread"
        );
    }

    #[test]
    fn r6_confirmed_edit_displaces_an_inferred_merge_winner() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid1 = Jid::parse("27170734866654@lid").unwrap();
        let lid2 = Jid::parse("19998887776655@lid").unwrap();
        // Diverged unmarked copies under lid1 and pn: the merge
        // infers the first stored (lid1) body as the winner.
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &lid1,
                    &lid1,
                    100,
                    Some("first stored wording"),
                    false,
                ),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("dup1", &pn, &pn, 100, Some("pn original wording"), false),
            )
            .unwrap();
        store.bind_owner(&session, &pn, Some(&lid1)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("first stored wording"));
        // The inferred winner still blocks a plain stale replay of
        // the losing phone number body.
        store
            .upsert_message(
                &session,
                &msg("dup1", &pn, &pn, 100, Some("pn original wording"), false),
            )
            .unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("first stored wording"),
            "a stale replay must not revert an inferred winner"
        );
        // A second lid form holds a confirmed edit of the same
        // message: when its pairing is learned, the confirmed edit
        // replaces the merely inferred winner.
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &lid2,
                    &lid2,
                    100,
                    Some("lid2 original wording"),
                    false,
                ),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &lid2,
                &MessageId("dup1".to_owned()),
                "confirmed edit wording",
                None,
                Some(200_000),
            )
            .unwrap());
        store.set_owner(&session, &pn, Some(&lid2)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("confirmed edit wording"),
            "a confirmed edit must displace an inferred merge winner"
        );
    }

    #[test]
    fn r7_fallback_insert_reports_whether_its_body_was_stored() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        // A fresh fallback insert stores its body: reports true.
        assert!(store
            .upsert_edited_message(
                &session,
                &msg("m1", &pn, &pn, 300, Some("newer fallback wording"), false),
                Some(&MessageId("e-new".to_owned())),
            )
            .unwrap());
        // An older edit reaching the fallback after the newer one
        // landed keeps the newer body and reports false.
        assert!(!store
            .upsert_edited_message(
                &session,
                &msg("m1", &pn, &pn, 200, Some("older fallback wording"), false),
                Some(&MessageId("e-old".to_owned())),
            )
            .unwrap());
        // A redelivery of the stored edit is a duplicate: false.
        assert!(!store
            .upsert_edited_message(
                &session,
                &msg("m1", &pn, &pn, 300, Some("newer fallback wording"), false),
                Some(&MessageId("e-new".to_owned())),
            )
            .unwrap());
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("newer fallback wording"));
    }

    #[test]
    fn r7_superseded_edit_still_records_its_alias() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "newer inbound wording",
                Some(&MessageId("e-new".to_owned())),
                Some(300_000),
            )
            .unwrap());
        // An edit that was genuinely sent (its id was handed out)
        // but whose body a newer inbound edit already superseded:
        // the body stands, and the sent edit's id still resolves.
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "superseded sent wording",
                Some(&MessageId("e-sent".to_owned())),
                Some(200_000),
            )
            .unwrap());
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("newer inbound wording"));
        let via_alias = store
            .get_message(&session, &pn, &MessageId("e-sent".to_owned()))
            .unwrap()
            .expect("the superseded edit id must still resolve to its target");
        assert_eq!(via_alias.id.0, "m1");
    }

    #[test]
    fn r7_inferred_provenance_follows_an_earlier_copy_with_the_same_body() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid1 = Jid::parse("27170734866654@lid").unwrap();
        let lid2 = Jid::parse("19998887776655@lid").unwrap();
        let lid3 = Jid::parse("16667778889900@lid").unwrap();
        // Arrival order: lid1 A, lid2 C, pn A, lid3 B.
        store
            .upsert_message(
                &session,
                &msg("dup1", &lid1, &lid1, 100, Some("alpha wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("dup1", &lid2, &lid2, 100, Some("charlie wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("dup1", &pn, &pn, 100, Some("alpha wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("dup1", &lid3, &lid3, 100, Some("bravo wording"), false),
            )
            .unwrap();
        // Learn the pairings in the order lid3, lid1, lid2: the
        // first stored body (alpha, row 1) must survive all three
        // merges even though the pn copy that carries it was
        // stored third.
        store.bind_owner(&session, &pn, Some(&lid3)).unwrap();
        store.set_owner(&session, &pn, Some(&lid1)).unwrap();
        store.set_owner(&session, &pn, Some(&lid2)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("alpha wording"),
            "the first stored body must survive every merge order"
        );
    }

    #[test]
    fn r7_moved_nonduplicate_message_stays_searchable_after_a_merge() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        // A message that exists only in the lid thread is moved
        // in place by the merge: it must stay searchable under
        // the phone number thread.
        store
            .upsert_message(
                &session,
                &msg(
                    "solo1",
                    &lid,
                    &lid,
                    100,
                    Some("solo searchable wording"),
                    false,
                ),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("dup1", &lid, &lid, 100, Some("shared wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("dup1", &pn, &pn, 100, Some("shared wording"), false),
            )
            .unwrap();
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let hits = store
            .search(&session, "solo searchable", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(
            hits.len(),
            1,
            "a moved nonduplicate message must stay searchable: {hits:?}"
        );
    }

    #[test]
    fn r8_legacy_copy_does_not_join_the_inferred_provenance() {
        // A legacy (pre-marker, edited = -1) copy is excluded
        // from the inferred winner rule, so it must also be
        // excluded from lowering an inferred winner's provenance:
        // the outcome must not depend on whether the legacy
        // pairing is learned before or after the other forms.
        for legacy_first in [true, false] {
            let Some((store, session, _chat, _sender)) = fixtures() else {
                return;
            };
            let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
            let lid1 = Jid::parse("27170734866654@lid").unwrap();
            let lid2 = Jid::parse("19998887776655@lid").unwrap();
            let lid3 = Jid::parse("16667778889900@lid").unwrap();
            // The legacy lid1 copy of dup1, stored first, written
            // directly with the unknown marker, as a pre-upgrade
            // database holds it.
            {
                let conn = store.lock();
                conn.execute(
                    "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                     body, media_json, is_from_me, quoted_id, read_flag, edited) \
                     VALUES ('alpha', ?1, 'dup1', ?1, 100, 'text', 'alpha wording', \
                             NULL, 0, NULL, 0, -1)",
                    params![lid1.as_str()],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO messages_fts (session, chat_jid, msg_id, body) \
                     VALUES ('alpha', ?1, 'dup1', 'alpha wording')",
                    params![lid1.as_str()],
                )
                .unwrap();
            }
            store
                .upsert_message(
                    &session,
                    &msg("dup1", &lid2, &lid2, 100, Some("charlie wording"), false),
                )
                .unwrap();
            store
                .upsert_message(
                    &session,
                    &msg("dup1", &pn, &pn, 100, Some("alpha wording"), false),
                )
                .unwrap();
            store
                .upsert_message(
                    &session,
                    &msg("dup1", &lid3, &lid3, 100, Some("bravo wording"), false),
                )
                .unwrap();
            if legacy_first {
                store.bind_owner(&session, &pn, Some(&lid1)).unwrap();
                store.set_owner(&session, &pn, Some(&lid2)).unwrap();
                store.set_owner(&session, &pn, Some(&lid3)).unwrap();
            } else {
                store.bind_owner(&session, &pn, Some(&lid3)).unwrap();
                store.set_owner(&session, &pn, Some(&lid1)).unwrap();
                store.set_owner(&session, &pn, Some(&lid2)).unwrap();
            }
            let fetched = store
                .get_message(&session, &pn, &MessageId("dup1".to_owned()))
                .unwrap()
                .expect("the duplicated message must survive under pn");
            assert_eq!(
                fetched.body.as_deref(),
                Some("charlie wording"),
                "legacy_first={legacy_first}: the legacy copy is excluded, \
                 so the first stored post-upgrade copy wins in either order"
            );
        }
    }

    #[test]
    fn r8_original_after_fallback_corrects_the_chat_activity() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        // An edit arrives before its target: the fallback stores
        // the target at the edit delivery time (300).
        store
            .upsert_edited_message(
                &session,
                &msg("m1", &pn, &pn, 300, Some("edited wording"), false),
                Some(&MessageId("e1".to_owned())),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("n1", &pn, &pn, 200, Some("middle wording"), false),
            )
            .unwrap();
        // The original arrives with its own time (100): the row
        // is corrected to 100 and keeps the edited body, so the
        // chat's newest message is now n1 at 200.
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("original wording"), false),
            )
            .unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("edited wording"));
        let chats = store.list_chats(&session, 10, false, None).unwrap();
        let chat = chats
            .iter()
            .find(|chat| chat.jid == pn)
            .expect("the chat must be listed");
        assert_eq!(
            chat.last_message_at,
            Some(200),
            "the chat activity must follow the corrected timestamps"
        );
        assert_eq!(chat.last_preview.as_deref(), Some("middle wording"));
    }

    #[test]
    fn r9_replay_of_the_edit_that_lost_a_merge_keeps_the_surviving_body() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        // The phone number copy carries a confirmed edit at key
        // 100000; the lid copy carries a same id edit at key
        // 300999. The merge keeps the phone number body (confirmed
        // precedence) and raises the watermark to 300999.
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "pn edit wording",
                Some(&MessageId("e-pn".to_owned())),
                Some(100_000),
            )
            .unwrap());
        store
            .upsert_message(
                &session,
                &msg("m1", &lid, &lid, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &lid,
                &MessageId("m1".to_owned()),
                "lid edit wording",
                None,
                Some(300_999),
            )
            .unwrap());
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("pn edit wording"));
        // The exact replay of the discarded lid edit (same key,
        // same body, no alias) must not replace the surviving
        // body under the equal key rule.
        assert_eq!(
            store
                .apply_edit_detailed(
                    &session,
                    &pn,
                    &MessageId("m1".to_owned()),
                    "lid edit wording",
                    None,
                    Some(300_999),
                )
                .unwrap(),
            EditOutcome::Duplicate,
            "the replay of the edit that lost the merge must be refused"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("pn edit wording"));
        // A genuinely newer edit still applies.
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "newest wording",
                Some(&MessageId("e-new".to_owned())),
                Some(400_000),
            )
            .unwrap());
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("newest wording"));
    }

    #[test]
    fn r10_caption_enrichment_does_not_outrank_a_confirmed_lid_edit() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        // The phone number copy is first stored without a
        // caption, then a plain redelivery supplies one. That
        // enrichment is not an edit: it must not give the row a
        // confirmed edit marker.
        store
            .upsert_message(&session, &msg("m1", &pn, &pn, 100, None, false))
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("caption wording"), false),
            )
            .unwrap();
        // The lid copy carries a confirmed edit.
        store
            .upsert_message(
                &session,
                &msg("m1", &lid, &lid, 100, Some("caption wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit(
                &session,
                &lid,
                &MessageId("m1".to_owned()),
                "lid edit wording",
                Some(&MessageId("e1".to_owned())),
            )
            .unwrap());
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("lid edit wording"),
            "a caption enrichment is not a confirmed edit: the lid edit must win the merge"
        );
    }

    #[test]
    fn r10_replay_of_an_equal_key_edit_that_lost_a_merge_is_refused() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        // Both copies carry confirmed edits at the same key with
        // different bodies: the phone number body wins the merge,
        // and the discarded lid body is superseded at that key.
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "pn edit wording",
                Some(&MessageId("e-pn".to_owned())),
                Some(300_999),
            )
            .unwrap());
        store
            .upsert_message(
                &session,
                &msg("m1", &lid, &lid, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &lid,
                &MessageId("m1".to_owned()),
                "lid edit wording",
                None,
                Some(300_999),
            )
            .unwrap());
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("pn edit wording"));
        assert_eq!(
            store
                .apply_edit_detailed(
                    &session,
                    &pn,
                    &MessageId("m1".to_owned()),
                    "lid edit wording",
                    None,
                    Some(300_999),
                )
                .unwrap(),
            EditOutcome::Duplicate,
            "the replay of the equal key edit that lost the merge must be refused"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("pn edit wording"));
    }

    #[test]
    fn r10_fallback_replay_of_a_same_id_edit_reports_not_stored() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        // A same id edit whose target is not stored yet: the
        // fallback inserts it. The exact replay (same key, same
        // body) reaches the fallback update path and must report
        // not stored, like the normal path's duplicate outcome.
        let delivery = msg("m1", &pn, &pn, 200, Some("edited wording"), false);
        let mut first = delivery.clone();
        first.edit_of = Some(MessageId("m1".to_owned()));
        assert!(store
            .upsert_edited_message(&session, &first, Some(&MessageId("m1".to_owned())))
            .unwrap());
        let mut replay = delivery;
        replay.edit_of = Some(MessageId("m1".to_owned()));
        assert!(
            !store
                .upsert_edited_message(&session, &replay, Some(&MessageId("m1".to_owned())))
                .unwrap(),
            "an exact replay through the fallback must report not stored"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("edited wording"));
    }

    #[test]
    fn r11_two_discarded_edit_bodies_at_one_key_both_stay_refused() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid1 = Jid::parse("27170734866654@lid").unwrap();
        let lid2 = Jid::parse("19998887776655@lid").unwrap();
        // The phone number copy carries a confirmed edit; each
        // lid copy carries a different same id edit at the same
        // key. Both merges keep the phone number body, and both
        // discarded bodies must stay refused afterwards.
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "pn edit wording",
                Some(&MessageId("e-pn".to_owned())),
                Some(100_000),
            )
            .unwrap());
        for (lid, body) in [
            (&lid1, "lid one edit wording"),
            (&lid2, "lid two edit wording"),
        ] {
            store
                .upsert_message(
                    &session,
                    &msg("m1", lid, lid, 100, Some("original wording"), false),
                )
                .unwrap();
            assert!(store
                .apply_edit_at(
                    &session,
                    lid,
                    &MessageId("m1".to_owned()),
                    body,
                    None,
                    Some(300_999),
                )
                .unwrap());
        }
        store.bind_owner(&session, &pn, Some(&lid1)).unwrap();
        store.set_owner(&session, &pn, Some(&lid2)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("pn edit wording"));
        for body in ["lid one edit wording", "lid two edit wording"] {
            assert_eq!(
                store
                    .apply_edit_detailed(
                        &session,
                        &pn,
                        &MessageId("m1".to_owned()),
                        body,
                        None,
                        Some(300_999),
                    )
                    .unwrap(),
                EditOutcome::Duplicate,
                "the replay of discarded edit {body:?} must be refused"
            );
        }
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("pn edit wording"));
        // A genuinely newer edit still applies.
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "newest wording",
                Some(&MessageId("e-new".to_owned())),
                Some(400_000),
            )
            .unwrap());
    }

    #[test]
    fn r11_a_discarded_body_does_not_block_a_fresh_edit_at_a_later_key() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid1 = Jid::parse("27170734866654@lid").unwrap();
        let lid2 = Jid::parse("19998887776655@lid").unwrap();
        // The first merge discards the lid edit body "bravo
        // wording" at key 200000, keeping the phone number edit.
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "pn edit wording",
                Some(&MessageId("e-pn".to_owned())),
                Some(100_000),
            )
            .unwrap());
        store
            .upsert_message(
                &session,
                &msg("m1", &lid1, &lid1, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &lid1,
                &MessageId("m1".to_owned()),
                "bravo wording",
                None,
                Some(200_000),
            )
            .unwrap());
        store.bind_owner(&session, &pn, Some(&lid1)).unwrap();
        // A second lid copy carries the surviving body at a newer
        // key, advancing the watermark to 300999.
        store
            .upsert_message(
                &session,
                &msg("m1", &lid2, &lid2, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &lid2,
                &MessageId("m1".to_owned()),
                "pn edit wording",
                None,
                Some(300_999),
            )
            .unwrap());
        store.set_owner(&session, &pn, Some(&lid2)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("pn edit wording"));
        // A fresh edit with a distinct id that restores the
        // discarded body at the new key is a new edit, not a
        // replay of the discarded one: it applies and its alias
        // resolves.
        assert_eq!(
            store
                .apply_edit_detailed(
                    &session,
                    &pn,
                    &MessageId("m1".to_owned()),
                    "bravo wording",
                    Some(&MessageId("e-fresh".to_owned())),
                    Some(300_999),
                )
                .unwrap(),
            EditOutcome::Applied,
            "a fresh edit at the advanced key must not be refused as a replay"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("bravo wording"));
        let via_alias = store
            .get_message(&session, &pn, &MessageId("e-fresh".to_owned()))
            .unwrap()
            .expect("the fresh edit id must resolve as an alias");
        assert_eq!(via_alias.id.0, "m1");
    }

    #[test]
    fn r12_history_deletion_forgets_superseded_edit_bodies() {
        // Build one superseded record through a merge, then check
        // each history deletion scope forgets it: a discarded
        // body must not outlive the history it belonged to.
        fn store_with_superseded_record() -> (Store, SessionId, Jid) {
            let (store, session, _chat, _sender) = fixtures().expect("fixtures");
            let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
            let lid = Jid::parse("27170734866654@lid").unwrap();
            store
                .upsert_message(
                    &session,
                    &msg("m1", &pn, &pn, 100, Some("original wording"), false),
                )
                .unwrap();
            assert!(store
                .apply_edit_at(
                    &session,
                    &pn,
                    &MessageId("m1".to_owned()),
                    "pn edit wording",
                    Some(&MessageId("e-pn".to_owned())),
                    Some(100_000),
                )
                .unwrap());
            store
                .upsert_message(
                    &session,
                    &msg("m1", &lid, &lid, 100, Some("original wording"), false),
                )
                .unwrap();
            assert!(store
                .apply_edit_at(
                    &session,
                    &lid,
                    &MessageId("m1".to_owned()),
                    "lid edit wording",
                    None,
                    Some(300_999),
                )
                .unwrap());
            store.bind_owner(&session, &pn, Some(&lid)).unwrap();
            (store, session, pn)
        }
        fn record_count(store: &Store) -> i64 {
            let conn = store.lock();
            conn.query_row("SELECT COUNT(*) FROM superseded_edits", [], |row| {
                row.get(0)
            })
            .unwrap()
        }
        let (store, session, pn) = store_with_superseded_record();
        assert_eq!(record_count(&store), 1, "the merge must record the discard");
        store.clear_chat(&session, &pn).unwrap();
        assert_eq!(record_count(&store), 0, "clear_chat must forget the record");
        let (store, session, pn) = store_with_superseded_record();
        store.delete_chat(&session, &pn).unwrap();
        assert_eq!(
            record_count(&store),
            0,
            "delete_chat must forget the record"
        );
        let (store, session, _pn) = store_with_superseded_record();
        store.remove_session(&session).unwrap();
        assert_eq!(
            record_count(&store),
            0,
            "remove_session must forget the record"
        );
    }

    #[test]
    fn r12_a_legacy_envelope_row_does_not_shadow_its_edit_alias() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        // A pre-upgrade database can hold the edit envelope
        // itself as a standalone bodyless row under the edit id,
        // carrying the legacy unknown edit marker.
        {
            let conn = store.lock();
            conn.execute(
                "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                 body, media_json, is_from_me, quoted_id, read_flag, edited) \
                 VALUES ('alpha', ?1, 'e1', ?1, 200, 'other', NULL, NULL, 0, NULL, 0, -1)",
                params![pn.as_str()],
            )
            .unwrap();
        }
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("original wording"), false),
            )
            .unwrap();
        // The redelivered edit applies to m1 and records e1 as
        // its alias: the alias must now resolve to m1 instead of
        // the bodyless envelope row shadowing it.
        assert!(store
            .apply_edit(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "edited wording",
                Some(&MessageId("e1".to_owned())),
            )
            .unwrap());
        let via_alias = store
            .get_message(&session, &pn, &MessageId("e1".to_owned()))
            .unwrap()
            .expect("the edit id must resolve to the edited message");
        assert_eq!(via_alias.id.0, "m1");
        assert_eq!(via_alias.body.as_deref(), Some("edited wording"));
        // An ordinary message whose id collides with an edit id
        // is not deleted: it carries a body of its own.
        store
            .upsert_message(
                &session,
                &msg("e2", &pn, &pn, 100, Some("ordinary wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("m2", &pn, &pn, 100, Some("second original"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit(
                &session,
                &pn,
                &MessageId("m2".to_owned()),
                "second edit",
                Some(&MessageId("e2".to_owned())),
            )
            .unwrap());
        let ordinary = store
            .get_message(&session, &pn, &MessageId("e2".to_owned()))
            .unwrap()
            .expect("the ordinary message must still be stored");
        assert_eq!(ordinary.id.0, "e2");
        assert_eq!(ordinary.body.as_deref(), Some("ordinary wording"));
    }

    #[test]
    fn r13_envelope_reconciliation_also_runs_on_the_stale_and_fallback_paths() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let insert_envelope = |store: &Store, id: &str, ts: i64| {
            let conn = store.lock();
            conn.execute(
                "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                 body, media_json, is_from_me, quoted_id, read_flag, edited) \
                 VALUES ('alpha', ?1, ?2, ?1, ?3, 'other', NULL, NULL, 0, NULL, 0, -1)",
                params![pn.as_str(), id, ts],
            )
            .unwrap();
        };
        // Stale path: m1 already carries a newer edit when the
        // legacy envelope e1 is redelivered. The edit is refused,
        // its alias is recorded, and the envelope row must still
        // be reconciled so the alias resolves.
        insert_envelope(&store, "e1", 200);
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "newer wording",
                Some(&MessageId("e-new".to_owned())),
                Some(300_000),
            )
            .unwrap());
        assert_eq!(
            store
                .apply_edit_detailed(
                    &session,
                    &pn,
                    &MessageId("m1".to_owned()),
                    "stale wording",
                    Some(&MessageId("e1".to_owned())),
                    Some(100_000),
                )
                .unwrap(),
            EditOutcome::Stale
        );
        let via_alias = store
            .get_message(&session, &pn, &MessageId("e1".to_owned()))
            .unwrap()
            .expect("the stale edit id must resolve to the edited message");
        assert_eq!(via_alias.id.0, "m1");
        assert_eq!(
            via_alias.body.as_deref(),
            Some("newer wording"),
            "the stale path keeps the newer body"
        );
        // Fallback path: the target is not stored, the fallback
        // inserts it and records the alias; the envelope row
        // under the edit id is reconciled the same way.
        insert_envelope(&store, "e2", 200);
        let mut fallback = msg("m2", &pn, &pn, 200, Some("fallback wording"), false);
        fallback.edit_timestamp_ms = Some(200_000);
        assert!(store
            .upsert_edited_message(&session, &fallback, Some(&MessageId("e2".to_owned())))
            .unwrap());
        let via_alias = store
            .get_message(&session, &pn, &MessageId("e2".to_owned()))
            .unwrap()
            .expect("the fallback edit id must resolve to the inserted message");
        assert_eq!(via_alias.id.0, "m2");
        assert_eq!(via_alias.body.as_deref(), Some("fallback wording"));
        // A bodyless row stored by the current code (marker 0,
        // not the legacy unknown marker) is an ordinary message
        // of the current schema and is never reconciled away.
        store
            .upsert_message(&session, &msg("e3", &pn, &pn, 200, None, false))
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("m3", &pn, &pn, 100, Some("third original"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit(
                &session,
                &pn,
                &MessageId("m3".to_owned()),
                "third edit",
                Some(&MessageId("e3".to_owned())),
            )
            .unwrap());
        let ordinary = store
            .get_message(&session, &pn, &MessageId("e3".to_owned()))
            .unwrap()
            .expect("the current bodyless row must still be stored");
        assert_eq!(ordinary.id.0, "e3");
    }

    #[test]
    fn r14_a_kept_ordinary_message_keeps_its_search_entry() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        // An ordinary message whose id later arrives as an edit
        // id: the message is kept (it carries a body), and its
        // search entry must be kept with it.
        store
            .upsert_message(
                &session,
                &msg("e2", &pn, &pn, 100, Some("ordinary wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("m2", &pn, &pn, 100, Some("second original"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit(
                &session,
                &pn,
                &MessageId("m2".to_owned()),
                "second edit",
                Some(&MessageId("e2".to_owned())),
            )
            .unwrap());
        let hits = store
            .search(&session, "ordinary", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(
            hits.len(),
            1,
            "the kept message must stay findable in search"
        );
        assert_eq!(hits[0].id.0, "e2");
    }

    #[test]
    fn r14_a_body_that_won_the_merge_is_not_a_superseded_replay() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        // The lid copy carries the only confirmed edit: the merge
        // adopts its body. That body won; it was not discarded,
        // so no replay record may refuse it later.
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("original wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &lid, &lid, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &lid,
                &MessageId("m1".to_owned()),
                "lid edit wording",
                Some(&MessageId("e-lid".to_owned())),
                Some(300_999),
            )
            .unwrap());
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("lid edit wording"));
        // A different edit lands at the same key, then an edit
        // without a distinct id restores the winning body at that
        // key: a genuine edit back, not a replay of a discard.
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "interim wording",
                Some(&MessageId("e-interim".to_owned())),
                Some(300_999),
            )
            .unwrap());
        assert_eq!(
            store
                .apply_edit_detailed(
                    &session,
                    &pn,
                    &MessageId("m1".to_owned()),
                    "lid edit wording",
                    None,
                    Some(300_999),
                )
                .unwrap(),
            EditOutcome::Applied,
            "restoring the body that won the merge must apply"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("lid edit wording"));
    }

    #[test]
    fn r15_a_pre_upgrade_edit_recovers_its_ordering_key_from_its_receipt() {
        let dir =
            std::path::PathBuf::from(format!("/tmp/whandlr-store-r15-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("alpha").unwrap();
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        // The legacy state: a message edited before the upgrade
        // (marker restored by the alias, no ordering key), the
        // edit's alias, and the edit's saved send receipt.
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            let conn = store.lock();
            conn.execute(
                "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                 body, media_json, is_from_me, quoted_id, read_flag, edited, edit_ts) \
                 VALUES ('alpha', ?1, 'm1', ?1, 100, 'text', \
                         'pre-upgrade edit wording', NULL, 0, NULL, 0, 1, 0)",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('alpha', ?1, 'e1', 'm1')",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations (op_id, session, status, result_json, content_hash) \
                 VALUES ('op1', 'alpha', 'succeeded', \
                         '{\"operation_id\":\"op1\",\"status\":\"sent\",\
                           \"message_id\":\"e1\",\"chat_jid\":\"6281234567890@s.whatsapp.net\",\
                           \"timestamp_unix\":300,\"edit_timestamp_ms\":null}', '')",
                [],
            )
            .unwrap();
        }
        // Reopening recovers the key from the receipt (second
        // 300, start of second at millisecond precision): an
        // inbound edit made earlier must now be refused, and a
        // demonstrably newer one still applies.
        let store = Store::open(&db).unwrap();
        assert_eq!(
            store
                .apply_edit_detailed(
                    &session,
                    &pn,
                    &MessageId("m1".to_owned()),
                    "older inbound wording",
                    Some(&MessageId("e-old".to_owned())),
                    Some(200_000),
                )
                .unwrap(),
            EditOutcome::Stale,
            "an edit older than the recovered key must be refused"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must be stored");
        assert_eq!(fetched.body.as_deref(), Some("pre-upgrade edit wording"));
        assert_eq!(
            store
                .apply_edit_detailed(
                    &session,
                    &pn,
                    &MessageId("m1".to_owned()),
                    "newer inbound wording",
                    Some(&MessageId("e-new".to_owned())),
                    Some(400_000),
                )
                .unwrap(),
            EditOutcome::Applied
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r16_a_later_merge_does_not_forget_an_earlier_discard() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid1 = Jid::parse("27170734866654@lid").unwrap();
        let lid2 = Jid::parse("19998887776655@lid").unwrap();
        // The first merge discards the lid edit body at key
        // 300999, keeping the phone number edit.
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "pn edit wording",
                Some(&MessageId("e-pn".to_owned())),
                Some(100_000),
            )
            .unwrap());
        store
            .upsert_message(
                &session,
                &msg("m1", &lid1, &lid1, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &lid1,
                &MessageId("m1".to_owned()),
                "lid edit wording",
                None,
                Some(300_999),
            )
            .unwrap());
        store.bind_owner(&session, &pn, Some(&lid1)).unwrap();
        // The discard is recorded as a hash, not the body text.
        {
            let conn = store.lock();
            let stored: String = conn
                .query_row("SELECT body_hash FROM superseded_edits", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(stored.len(), 64, "the record holds a hash, got {stored}");
            assert_ne!(stored, "lid edit wording");
        }
        // A distinct edit legitimately restores the discarded
        // body at the same key.
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "lid edit wording",
                Some(&MessageId("e-restore".to_owned())),
                Some(300_999),
            )
            .unwrap());
        // A second lid merges into the same chat, carrying an
        // unrelated message: it does not touch m1, and it must
        // not forget the earlier discard record.
        store
            .upsert_message(
                &session,
                &msg("m2", &lid2, &lid2, 100, Some("unrelated wording"), false),
            )
            .unwrap();
        store.set_owner(&session, &pn, Some(&lid2)).unwrap();
        // A distinct edit writes a third body at the same key.
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "third wording",
                Some(&MessageId("e-third".to_owned())),
                Some(300_999),
            )
            .unwrap());
        // The exact replay of the discarded edit is still
        // refused: it must not overwrite the third body.
        assert_eq!(
            store
                .apply_edit_detailed(
                    &session,
                    &pn,
                    &MessageId("m1".to_owned()),
                    "lid edit wording",
                    None,
                    Some(300_999),
                )
                .unwrap(),
            EditOutcome::Duplicate,
            "the replay of the edit discarded by the first merge must stay refused"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(fetched.body.as_deref(), Some("third wording"));
    }

    #[test]
    fn r16_receipt_key_recovery_matches_a_receipt_recorded_under_the_lid() {
        let dir =
            std::path::PathBuf::from(format!("/tmp/whandlr-store-r16-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("alpha").unwrap();
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        // Legacy state as in the r15 recovery construction, but
        // the send happened under the lid thread, so the receipt
        // names the lid while the alias now lives under the
        // phone number chat after the merge.
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            let conn = store.lock();
            conn.execute(
                "INSERT INTO lid_pn_map (session, lid, pn) VALUES ('alpha', ?1, ?2)",
                params![lid.as_str(), pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                 body, media_json, is_from_me, quoted_id, read_flag, edited, edit_ts) \
                 VALUES ('alpha', ?1, 'm1', ?1, 100, 'text', \
                         'pre-upgrade edit wording', NULL, 0, NULL, 0, 1, 0)",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('alpha', ?1, 'e1', 'm1')",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations (op_id, session, status, result_json, content_hash) \
                 VALUES ('op1', 'alpha', 'succeeded', \
                         '{\"operation_id\":\"op1\",\"status\":\"sent\",\
                           \"message_id\":\"e1\",\"chat_jid\":\"27170734866654@lid\",\
                           \"timestamp_unix\":300,\"edit_timestamp_ms\":null}', '')",
                [],
            )
            .unwrap();
        }
        let store = Store::open(&db).unwrap();
        assert_eq!(
            store
                .apply_edit_detailed(
                    &session,
                    &pn,
                    &MessageId("m1".to_owned()),
                    "older inbound wording",
                    Some(&MessageId("e-old".to_owned())),
                    Some(200_000),
                )
                .unwrap(),
            EditOutcome::Stale,
            "the lid receipt must still recover the key after canonicalization"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_preview_follows_an_edited_duplicate_that_is_the_newest_message() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        // The duplicated message is the newest one in both threads:
        // the lid copy at ts 100, the phone number copy at ts 200.
        // The lid copy is edited before the pairing is learned, so
        // the merge copies the edited body over the phone number
        // row; the surviving chat preview must follow that body,
        // not keep the pre-edit preview the phone number chat's
        // later last_ts would otherwise win with.
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &lid,
                    &lid,
                    100,
                    Some("shared original wording"),
                    false,
                ),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &pn,
                    &pn,
                    200,
                    Some("shared original wording"),
                    false,
                ),
            )
            .unwrap();
        let edit_id = MessageId("edit1".to_owned());
        assert!(store
            .apply_edit(
                &session,
                &lid,
                &MessageId("dup1".to_owned()),
                "edited wording wins",
                Some(&edit_id),
            )
            .unwrap());
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the duplicated message must survive the merge under pn");
        assert_eq!(fetched.body.as_deref(), Some("edited wording wins"));
        let chats = store.list_chats(&session, 10, false, None).unwrap();
        let chat = chats
            .iter()
            .find(|chat| chat.jid == pn)
            .expect("the phone number chat must survive the merge");
        assert_eq!(chat.last_message_at, Some(200));
        assert_eq!(
            chat.last_preview.as_deref(),
            Some("edited wording wins"),
            "the preview must follow the edited body of the newest surviving message"
        );
    }

    #[test]
    fn merge_preview_keeps_a_genuinely_newer_pn_message() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        // Same edited duplicate as above, but the phone number
        // thread also holds a genuinely newer message that is not
        // a duplicate: it stays the preview source after the merge.
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &lid,
                    &lid,
                    100,
                    Some("shared original wording"),
                    false,
                ),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "dup1",
                    &pn,
                    &pn,
                    200,
                    Some("shared original wording"),
                    false,
                ),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("pn2", &pn, &pn, 300, Some("newer pn wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit(
                &session,
                &lid,
                &MessageId("dup1".to_owned()),
                "edited wording wins",
                None,
            )
            .unwrap());
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let chats = store.list_chats(&session, 10, false, None).unwrap();
        let chat = chats
            .iter()
            .find(|chat| chat.jid == pn)
            .expect("the phone number chat must survive the merge");
        assert_eq!(chat.last_message_at, Some(300));
        assert_eq!(
            chat.last_preview.as_deref(),
            Some("newer pn wording"),
            "a genuinely newer non-duplicate message stays the preview source"
        );
    }

    #[test]
    fn r4_collapse_keeps_chat_preview_consistent_with_survivors() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        // Identical duplicate M: LID copy ts 100, PN copy ts 200.
        // A PN-only message N at ts 150. After the collapse the
        // retained M carries ts 100, so the newest surviving
        // message is N at ts 150: the chat row must not keep
        // reporting ts 200 with M's body as the preview.
        store
            .upsert_message(
                &session,
                &msg("dupm", &lid, &lid, 100, Some("shared wording alpha"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("dupm", &pn, &pn, 200, Some("shared wording alpha"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("pnn", &pn, &pn, 150, Some("pn middle wording"), false),
            )
            .unwrap();
        store.bind_owner(&session, &pn, Some(&lid)).unwrap();
        let chats = store.list_chats(&session, 10, false, None).unwrap();
        let chat = chats
            .iter()
            .find(|chat| chat.jid == pn)
            .expect("the phone number chat must survive the merge");
        assert_eq!(
            chat.last_message_at,
            Some(150),
            "the chat timestamp must match the newest surviving message"
        );
        assert_eq!(
            chat.last_preview.as_deref(),
            Some("pn middle wording"),
            "the chat preview must match the newest surviving message"
        );
    }

    #[test]
    fn r4_edited_insert_applies_a_fresh_edit_on_conflict_and_no_ops_a_replay() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        // First fallback insert for a never stored target.
        store
            .upsert_edited_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("first edited wording"), false),
                Some(&MessageId("e1".to_owned())),
            )
            .unwrap();
        // A second, fresh edit reaching the fallback after the row
        // was created by the first (the two store operations of two
        // writers interleaved): its body must apply, not be kept
        // out by the marked row while its alias is recorded.
        store
            .upsert_edited_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("second edited wording"), false),
                Some(&MessageId("e2".to_owned())),
            )
            .unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("second edited wording"));
        // A replay of the first edit through the same path is a
        // no-op: its alias is already recorded.
        store
            .upsert_edited_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("first edited wording"), false),
                Some(&MessageId("e1".to_owned())),
            )
            .unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("second edited wording"));
    }

    #[test]
    fn r5_edited_insert_refuses_an_edit_older_than_the_applied_one() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        // The fallback message carries the edit delivery timestamp:
        // the newer edit (300) lands first on a never stored target.
        store
            .upsert_edited_message(
                &session,
                &msg("m1", &pn, &pn, 300, Some("newer fallback wording"), false),
                Some(&MessageId("e-new".to_owned())),
            )
            .unwrap();
        // The older edit (200) reaches the fallback second: its
        // body must not replace the newer edit's body.
        store
            .upsert_edited_message(
                &session,
                &msg("m1", &pn, &pn, 200, Some("older fallback wording"), false),
                Some(&MessageId("e-old".to_owned())),
            )
            .unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("newer fallback wording"),
            "an older fallback edit must not revert a newer one"
        );
    }

    #[test]
    fn r5_edited_insert_in_arrival_order_still_reaches_the_newer_body() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        store
            .upsert_edited_message(
                &session,
                &msg("m1", &pn, &pn, 200, Some("older fallback wording"), false),
                Some(&MessageId("e-old".to_owned())),
            )
            .unwrap();
        store
            .upsert_edited_message(
                &session,
                &msg("m1", &pn, &pn, 300, Some("newer fallback wording"), false),
                Some(&MessageId("e-new".to_owned())),
            )
            .unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("newer fallback wording"));
    }

    #[test]
    fn r5_edit_preview_tie_break_follows_arrival_order_on_exact_ties() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        // Two messages with the exact same timestamp: zzz stored
        // first, aaa stored second. The preview rule is arrival
        // order (rowid) on a tie, the same rule the merge recompute
        // uses, so the newest message is aaa and an edit of zzz
        // must not move the preview to zzz.
        store
            .upsert_message(
                &session,
                &msg("zzz", &pn, &pn, 100, Some("zzz stored body"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("aaa", &pn, &pn, 100, Some("aaa stored body"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit(
                &session,
                &pn,
                &MessageId("zzz".to_owned()),
                "zzz edited body",
                None,
            )
            .unwrap());
        let chats = store.list_chats(&session, 10, false, None).unwrap();
        let chat = chats
            .iter()
            .find(|chat| chat.jid == pn)
            .expect("the chat must be listed");
        assert_eq!(
            chat.last_preview.as_deref(),
            Some("aaa stored body"),
            "on an exact timestamp tie the preview must follow arrival order"
        );
    }

    #[test]
    fn r5_edited_insert_preview_tie_break_follows_arrival_order() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        store
            .upsert_message(
                &session,
                &msg("zzz", &pn, &pn, 100, Some("zzz stored body"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("aaa", &pn, &pn, 100, Some("aaa stored body"), false),
            )
            .unwrap();
        // A fallback edit that lands on the existing zzz row
        // refreshes the preview with the same arrival order rule.
        store
            .upsert_edited_message(
                &session,
                &msg("zzz", &pn, &pn, 200, Some("zzz edited body"), false),
                Some(&MessageId("e-zzz".to_owned())),
            )
            .unwrap();
        let chats = store.list_chats(&session, 10, false, None).unwrap();
        let chat = chats
            .iter()
            .find(|chat| chat.jid == pn)
            .expect("the chat must be listed");
        assert_eq!(
            chat.last_preview.as_deref(),
            Some("aaa stored body"),
            "the fallback preview refresh must use the same tie break"
        );
    }

    #[test]
    fn upsert_does_not_supersede_a_marked_edit_but_apply_edit_does() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("shared original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "first edited wording",
                None,
            )
            .unwrap());

        // An upsert carries no edit signal of its own, so once a row
        // is marked edited an upsert with a different body is treated
        // as a stale redelivery and never supersedes the marked edit,
        // whatever body it carries. A genuine second edit arrives
        // through apply_edit, which does supersede it.
        store
            .upsert_message(
                &session,
                &msg(
                    "m1",
                    &pn,
                    &pn,
                    100,
                    Some("second wording via upsert"),
                    false,
                ),
            )
            .unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must still be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("first edited wording"),
            "an upsert must not supersede a marked edit"
        );
        assert!(store
            .apply_edit(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "second edited wording",
                None,
            )
            .unwrap());
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("second edited wording"));
        let hits = store
            .search(&session, "second edited", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must match the second edit");
    }

    #[test]
    fn upsert_redelivery_of_a_marked_row_keeps_its_metadata() {
        let Some((store, session, chat, sender)) = fixtures() else {
            return;
        };
        let other = Jid::parse("6289998887770@s.whatsapp.net").unwrap();
        let mut original = msg(
            "m1",
            &chat,
            &sender,
            100,
            Some("shared original wording"),
            false,
        );
        original.kind = MessageKind::Image;
        original.media = Some(MediaMeta {
            kind: MessageKind::Image,
            mime: Some("image/jpeg".to_owned()),
            size_bytes: Some(42),
            file_name: Some("photo.jpg".to_owned()),
        });
        original.quoted_id = Some(MessageId("q1".to_owned()));
        store.upsert_message(&session, &original).unwrap();
        assert!(store
            .apply_edit(
                &session,
                &chat,
                &MessageId("m1".to_owned()),
                "first edited wording",
                None,
            )
            .unwrap());
        // A divergent redelivery of the pre-edit original: its body
        // is refused for a marked row, so its other fields must be
        // refused too, or the stored record mixes two versions.
        // The timestamp is the one exception: a redelivery that
        // corrects it (the original arriving after an edit fallback
        // stored the row at the edit time) still applies, as
        // r8_original_after_fallback_corrects_the_chat_activity pins.
        let mut replay = msg(
            "m1",
            &chat,
            &other,
            200,
            Some("second wording via upsert"),
            true,
        );
        replay.kind = MessageKind::Video;
        replay.media = Some(MediaMeta {
            kind: MessageKind::Video,
            mime: Some("video/mp4".to_owned()),
            size_bytes: Some(99),
            file_name: Some("clip.mp4".to_owned()),
        });
        replay.quoted_id = Some(MessageId("q2".to_owned()));
        store.upsert_message(&session, &replay).unwrap();
        let fetched = store
            .get_message(&session, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("first edited wording"));
        assert_eq!(fetched.kind, MessageKind::Image, "kind must stay");
        assert_eq!(fetched.media, original.media, "media must stay");
        assert_eq!(fetched.sender_jid, sender, "sender must stay");
        assert!(!fetched.is_from_me, "is_from_me must stay");
        assert_eq!(
            fetched.quoted_id,
            Some(MessageId("q1".to_owned())),
            "quoted_id must stay"
        );
        assert_eq!(
            fetched.timestamp_unix, 200,
            "a ts correction on redelivery is intentional and still applies"
        );
    }

    #[test]
    fn upsert_after_an_edit_fallback_fills_the_missing_quoted_target() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        // An edit arrives before its original: the fallback row is
        // stored from the edit envelope, which carries no quoted
        // target, at the edit time.
        store
            .upsert_edited_message(
                &session,
                &msg("m1", &pn, &pn, 300, Some("edited wording"), false),
                Some(&MessageId("e1".to_owned())),
            )
            .unwrap();
        // The original arrives with its quoted target and its own
        // time: the edited body stands, the timestamp is corrected,
        // and the quoted target the fallback never stored is filled.
        let mut original = msg("m1", &pn, &pn, 100, Some("original wording"), false);
        original.quoted_id = Some(MessageId("q1".to_owned()));
        store.upsert_message(&session, &original).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("edited wording"));
        assert_eq!(fetched.timestamp_unix, 100);
        assert_eq!(
            fetched.quoted_id,
            Some(MessageId("q1".to_owned())),
            "the original must restore the quoted target the fallback lacked"
        );
    }

    #[test]
    fn upsert_still_updates_the_body_of_an_unedited_row() {
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("shared original wording"), false),
            )
            .unwrap();
        // An identical redelivery is a no-op, and a changed body on
        // a row that was never edited still updates in place: the
        // ordinary redelivery semantics are unchanged.
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("shared original wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "m1",
                    &pn,
                    &pn,
                    100,
                    Some("updated redelivery wording"),
                    false,
                ),
            )
            .unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must still be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("updated redelivery wording"),
            "an unedited row must still take the redelivered body"
        );
        let hits = store
            .search(&session, "redelivery", Some(&pn), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must match the updated body");
    }

    #[test]
    fn b22_a_carried_forward_alias_does_not_protect_the_original_body() {
        // B22: a database produced by the pre-upgrade binary in
        // which a lid thread merge discarded the edited lid body,
        // kept the original phone number body, and carried the
        // edit id alias onto that survivor (the state the phase 1
        // reproduction on the pre-PR #44 tree produces, verified
        // against that binary). The upgrade migration must not
        // treat the carried-forward alias as proof that the
        // surviving original body was edited: the row stays
        // unknown (-1), so a later delivery carrying the edited
        // body can still land. A row whose alias was recorded
        // directly in its own chat (no pairing was ever learned
        // for that chat, so no merge could have carried the alias)
        // is genuinely edited and stays protected (1), and a
        // legacy row with no alias stays unknown (-1).
        let dir =
            std::path::PathBuf::from(format!("/tmp/whandlr-store-b22-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("alpha").unwrap();
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        let pn2 = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            let conn = store.lock();
            // The pairing the pre-upgrade merge learned.
            conn.execute(
                "INSERT INTO lid_pn_map (session, lid, pn) VALUES ('alpha', ?1, ?2)",
                params![lid.as_str(), pn.as_str()],
            )
            .unwrap();
            // The poisoned survivor: original body under the
            // phone number chat, edit alias carried onto it.
            conn.execute(
                "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                 body, media_json, is_from_me, quoted_id, read_flag) \
                 VALUES ('alpha', ?1, 'dup1', ?1, 100, 'text', \
                         'shared original wording', NULL, 0, NULL, 0)",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('alpha', ?1, 'edit-dup1', 'dup1')",
                params![pn.as_str()],
            )
            .unwrap();
            // A genuinely edited row: the edit was applied
            // directly in this chat and no pairing exists for it,
            // so its alias could only have been recorded by the
            // edit itself.
            conn.execute(
                "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                 body, media_json, is_from_me, quoted_id, read_flag) \
                 VALUES ('alpha', ?1, 'g1', ?1, 100, 'text', \
                         'genuine edited wording', NULL, 0, NULL, 0)",
                params![pn2.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('alpha', ?1, 'edit-g1', 'g1')",
                params![pn2.as_str()],
            )
            .unwrap();
            // A plain legacy row with no alias at all.
            conn.execute(
                "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                 body, media_json, is_from_me, quoted_id, read_flag) \
                 VALUES ('alpha', ?1, 'p1', ?1, 100, 'text', \
                         'plain legacy wording', NULL, 0, NULL, 0)",
                params![pn2.as_str()],
            )
            .unwrap();
        }
        // Roll the schema back to the pre-upgrade shape: none of
        // the edit state columns existed yet.
        let raw = rusqlite::Connection::open(&db).unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edited", [])
            .unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edit_ts", [])
            .unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN winner_rowid", [])
            .unwrap();
        drop(raw);

        let store = Store::open(&db).unwrap();
        {
            let conn = store.lock();
            let mut stmt = conn
                .prepare("SELECT id, edited FROM messages ORDER BY id")
                .unwrap();
            let marks: Vec<(String, i64)> = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .map(|row| row.unwrap())
                .collect();
            assert_eq!(
                marks,
                vec![
                    ("dup1".to_owned(), -1),
                    ("g1".to_owned(), 1),
                    ("p1".to_owned(), -1),
                ],
                "the carried-forward alias must leave its row unknown, \
                 the direct alias must still prove its row, and a row \
                 without an alias stays unknown"
            );
        }
        // The corrected delivery (the edited body, delivered as a
        // plain message) must land on the poisoned survivor
        // instead of being refused as a stale replay.
        let landed = store
            .upsert_message(
                &session,
                &msg("dup1", &pn, &pn, 100, Some("edited wording"), false),
            )
            .unwrap();
        assert!(landed, "the corrected delivery must be stored");
        let fetched = store
            .get_message(&session, &pn, &MessageId("dup1".to_owned()))
            .unwrap()
            .expect("the survivor must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("edited wording"));
        // The genuinely edited row stays protected: a stale
        // redelivery of its pre-edit body is refused.
        let landed = store
            .upsert_message(
                &session,
                &msg(
                    "g1",
                    &pn2,
                    &pn2,
                    100,
                    Some("genuine original wording"),
                    false,
                ),
            )
            .unwrap();
        assert!(!landed, "the stale redelivery must be refused");
        let fetched = store
            .get_message(&session, &pn2, &MessageId("g1".to_owned()))
            .unwrap()
            .expect("the genuine row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("genuine edited wording"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22_the_migration_rolls_back_atomically_under_a_poisoned_trigger() {
        // The edited column migration commits in one transaction:
        // a trigger that aborts the alias backfill must leave the
        // column absent, so the next open retries the whole
        // migration instead of keeping unmarked legacy rows.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22-rollback-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("alpha").unwrap();
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            store
                .upsert_message(
                    &session,
                    &msg("m1", &pn, &pn, 100, Some("legacy wording"), false),
                )
                .unwrap();
        }
        let raw = rusqlite::Connection::open(&db).unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edited", [])
            .unwrap();
        raw.execute(
            "CREATE TRIGGER fail_edited_backfill BEFORE UPDATE ON messages \
             BEGIN SELECT RAISE(ABORT, 'poisoned'); END",
            [],
        )
        .unwrap();
        drop(raw);
        // The open must fail and roll the column back with it.
        assert!(Store::open(&db).is_err());
        let raw = rusqlite::Connection::open(&db).unwrap();
        let cols: i64 = raw
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('messages') WHERE name = 'edited'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(cols, 0, "the aborted migration must not keep the column");
        raw.execute("DROP TRIGGER fail_edited_backfill", [])
            .unwrap();
        drop(raw);
        // With the trigger gone the retry succeeds and the legacy
        // row is unknown, not unedited.
        let store = Store::open(&db).unwrap();
        let conn = store.lock();
        let mark: i64 = conn
            .query_row("SELECT edited FROM messages WHERE id = 'm1'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(mark, -1);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22_alias_rows_in_a_paired_chat_recover_their_key_but_stay_unknown() {
        // B22 follow-up: two alias rows in a paired phone number
        // chat, both left unknown by the migration, one with a
        // send receipt naming the phone number chat and one with
        // a receipt naming the lid. Neither receipt promotes its
        // row back to edited: an alias plus a receipt proves a
        // send happened, not that its body landed on this row
        // (the stale branch of apply_edit records an alias for an
        // edit it refused to apply), so both rows stay unknown
        // (-1). Both ordering keys are still recovered, so an
        // older edit is refused for both rows while a corrected
        // plain delivery can still land on either.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22-receipt-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("alpha").unwrap();
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            let conn = store.lock();
            conn.execute(
                "INSERT INTO lid_pn_map (session, lid, pn) VALUES ('alpha', ?1, ?2)",
                params![lid.as_str(), pn.as_str()],
            )
            .unwrap();
            for (id, body, alias) in [
                ("a1", "direct edited wording", "e-a"),
                ("b1", "shared original wording", "e-b"),
            ] {
                conn.execute(
                    "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                     body, media_json, is_from_me, quoted_id, read_flag) \
                     VALUES ('alpha', ?1, ?2, ?1, 100, 'text', ?3, NULL, 0, NULL, 0)",
                    params![pn.as_str(), id, body],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                     VALUES ('alpha', ?1, ?2, ?3)",
                    params![pn.as_str(), alias, id],
                )
                .unwrap();
            }
            for (op, alias, chat) in [("op-a", "e-a", pn.as_str()), ("op-b", "e-b", lid.as_str())] {
                let json = format!(
                    "{{\"operation_id\":\"{op}\",\"status\":\"sent\",\
                     \"message_id\":\"{alias}\",\"chat_jid\":\"{chat}\",\
                     \"timestamp_unix\":300,\"edit_timestamp_ms\":null}}"
                );
                conn.execute(
                    "INSERT INTO operations (op_id, session, status, result_json, content_hash) \
                     VALUES (?1, 'alpha', 'succeeded', ?2, '')",
                    params![op, json],
                )
                .unwrap();
            }
        }
        let raw = rusqlite::Connection::open(&db).unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edited", [])
            .unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edit_ts", [])
            .unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN winner_rowid", [])
            .unwrap();
        drop(raw);

        let store = Store::open(&db).unwrap();
        {
            let conn = store.lock();
            let mut stmt = conn
                .prepare("SELECT id, edited, edit_ts FROM messages ORDER BY id")
                .unwrap();
            let marks: Vec<(String, i64, i64)> = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .unwrap()
                .map(|row| row.unwrap())
                .collect();
            assert_eq!(
                marks,
                vec![
                    ("a1".to_owned(), -1, 300_000),
                    ("b1".to_owned(), -1, 300_000),
                ],
                "both rows must stay unknown and both must recover \
                 the ordering key"
            );
        }
        // Both rows refuse an edit older than the recovered key.
        for id in ["a1", "b1"] {
            assert_eq!(
                store
                    .apply_edit_detailed(
                        &session,
                        &pn,
                        &MessageId(id.to_owned()),
                        "older inbound wording",
                        Some(&MessageId(format!("e-{id}-old"))),
                        Some(200_000),
                    )
                    .unwrap(),
                EditOutcome::Stale,
                "an edit older than the recovered key must be refused for {id}"
            );
        }
        // The unknown row still accepts the corrected delivery.
        let landed = store
            .upsert_message(
                &session,
                &msg("b1", &pn, &pn, 100, Some("edited wording"), false),
            )
            .unwrap();
        assert!(landed, "the corrected delivery must be stored");
        let fetched = store
            .get_message(&session, &pn, &MessageId("b1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("edited wording"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Build the genuine B22 poison in the current schema and
    // run it through the upgrade migration: a survivor under the
    // phone number chat carrying the original body and an edit
    // alias a pre-upgrade merge carried onto it, with the
    // pairing recorded. With `receipt`, a send receipt naming
    // the carried alias at second 950 is stored first, so the
    // migration recovers an ordering key of 950_000 for the row
    // while still leaving it unknown. Returns the reopened
    // store, the session, the phone number chat and the dir.
    fn b22r2_poisoned(suffix: &str, receipt: bool) -> (Store, SessionId, Jid, std::path::PathBuf) {
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r2-{suffix}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("alpha").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            let conn = store.lock();
            conn.execute(
                "INSERT INTO lid_pn_map (session, lid, pn) VALUES ('alpha', ?1, ?2)",
                params![lid.as_str(), pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                 body, media_json, is_from_me, quoted_id, read_flag) \
                 VALUES ('alpha', ?1, 'x1', ?1, 100, 'text', \
                         'r2 original phrasing one', NULL, 0, NULL, 0)",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('alpha', ?1, 'r2-edit-1', 'x1')",
                params![pn.as_str()],
            )
            .unwrap();
            // A second carried alias for the same survivor: a
            // message edited twice under the lid before the merge
            // carries both edit ids onto the phone number row.
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('alpha', ?1, 'r2-edit-0', 'x1')",
                params![pn.as_str()],
            )
            .unwrap();
            if receipt {
                let json = format!(
                    "{{\"operation_id\":\"op-r2\",\"status\":\"sent\",\
                     \"message_id\":\"r2-edit-1\",\"chat_jid\":\"{}\",\
                     \"timestamp_unix\":950,\"edit_timestamp_ms\":null}}",
                    pn.as_str()
                );
                conn.execute(
                    "INSERT INTO operations (op_id, session, status, result_json, content_hash) \
                     VALUES ('op-r2', 'alpha', 'succeeded', ?1, '')",
                    params![json],
                )
                .unwrap();
            }
        }
        let raw = rusqlite::Connection::open(&db).unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edited", [])
            .unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edit_ts", [])
            .unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN winner_rowid", [])
            .unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN body_ts", [])
            .unwrap();
        // The alias provenance column goes too, so the reopen
        // exercises the first-open marking pass as well.
        raw.execute("ALTER TABLE message_aliases DROP COLUMN unproven", [])
            .unwrap();
        drop(raw);
        let store = Store::open(&db).unwrap();
        (store, session, pn, dir)
    }

    fn b22r2_mark(store: &Store) -> (i64, i64) {
        let conn = store.lock();
        conn.query_row(
            "SELECT edited, edit_ts FROM messages WHERE id = 'x1'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
    }

    #[test]
    fn b22r2_the_edit_envelope_lands_on_the_unknown_row() {
        // B22 round 2: the migration leaves the poisoned row
        // unknown (-1) because its alias may have been carried
        // onto it, so the alias cannot also prove in apply_edit
        // that the edit already landed on this row. A redelivery
        // of that edit through the edit envelope route, naming
        // the carried alias as its edit id, must land on the row
        // instead of short-circuiting as a duplicate.
        let (store, session, pn, dir) = b22r2_poisoned("envelope", false);
        assert_eq!(b22r2_mark(&store), (-1, 0));
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 corrected phrasing two",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(900_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Applied,
            "the edit envelope carrying the carried alias must land on the unknown row"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 corrected phrasing two"));
        assert_eq!(
            b22r2_mark(&store),
            (1, 900_000),
            "the landed edit must mark the row edited and record its key"
        );
        // Once the edit has genuinely landed and the row is
        // marked, a replay of the same edit id is a duplicate
        // again, and it stays one after a newer edit lands.
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 corrected phrasing two",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(900_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Duplicate);
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 third phrasing",
                Some(&MessageId("r2-edit-2".to_owned())),
                Some(950_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Applied);
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 corrected phrasing two",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(900_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "a replay of the older edit must not revert the newer body"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 third phrasing"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_same_body_delivery_on_the_unknown_row_is_a_no_op() {
        // The fall-through on an unknown row is not a free pass:
        // a delivery whose body already equals the stored body
        // changed no body and no marker, so it is a duplicate.
        // Its key still advances the watermark (the stored body
        // is this edit's body), which the dedicated watermark
        // test below exercises against a second carried alias.
        let (store, session, pn, dir) = b22r2_poisoned("samebody", false);
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 original phrasing one",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(900_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Duplicate);
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 original phrasing one"));
        assert_eq!(b22r2_mark(&store), (-1, 900_000));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_stale_edit_on_the_unknown_row_is_refused_by_the_recovered_key() {
        // The fall-through still passes the ordering guard: the
        // poisoned row recovered a key of 950_000 from its send
        // receipt, so the carried edit redelivered with an older
        // key is stale, not applied, and the row stays unknown.
        let (store, session, pn, dir) = b22r2_poisoned("stale", true);
        assert_eq!(b22r2_mark(&store), (-1, 950_000));
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 corrected phrasing two",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(900_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Stale,
            "an edit older than the recovered key must be refused on the fall-through path"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 original phrasing one"));
        assert_eq!(b22r2_mark(&store), (-1, 950_000));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_replay_of_a_landed_edit_on_a_marked_row_stays_a_duplicate() {
        // The B-A guarantee from PR #44: an edit that genuinely
        // landed on a marked row replays as a duplicate no-op,
        // never as a fresh application.
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("original wording"), false),
            )
            .unwrap();
        assert!(store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "edited wording",
                Some(&MessageId("e1".to_owned())),
                Some(100_000),
            )
            .unwrap());
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "edited wording",
                Some(&MessageId("e1".to_owned())),
                Some(100_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "a replay of a landed edit on a marked row must stay a duplicate"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("edited wording"));
    }

    #[test]
    fn b22r2_an_alias_on_an_inferred_winner_row_still_short_circuits() {
        // Marker ruling: only an alias marked unproven at open
        // (one sitting in a paired phone number chat, where a
        // merge may have carried it) can fall through at all,
        // and only while its row is unknown or its key beats
        // the watermark a landed correction left. The alias in
        // this test is unmarked: it was recorded by a path that
        // adjudicated its edit against this row. An inferred
        // winner (2) is a positive merge determination that
        // this row's body won, not an absence of evidence: the
        // divergence rule never selects an alias-carrying copy
        // as its candidate, and a confirmed edit landing on
        // such a row upgrades it to 1, so an alias recorded
        // against a 2 row was already adjudicated for that row
        // (the stale branch records exactly such aliases) and
        // a replay of its edit stays a duplicate at any key.
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        store
            .upsert_message(
                &session,
                &msg("w1", &pn, &pn, 100, Some("winner wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            // The merge that made this row a winner also raised
            // its watermark to the newest key of either copy, so
            // every edit the merge adjudicated sits at or below
            // 950_000.
            conn.execute(
                "UPDATE messages SET edited = 2, winner_rowid = 1, edit_ts = 950_000 \
                 WHERE id = 'w1'",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('alpha', ?1, 'e-w', 'w1')",
                params![pn.as_str()],
            )
            .unwrap();
        }
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("w1".to_owned()),
                "discarded wording",
                Some(&MessageId("e-w".to_owned())),
                Some(900_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "an alias on an inferred winner must keep the duplicate short-circuit \
             at or below the watermark the merge raised"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("w1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("winner wording"));
        // Even a key above the merge-raised watermark stays a
        // duplicate for an unmarked alias: the alias was
        // adjudicated against this row, and a redelivery of
        // the same edit id carrying a different key is the
        // recorded edit, not a new one. The watermark bound
        // only demotes aliases marked unproven at open.
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("w1".to_owned()),
                "newer wording",
                Some(&MessageId("e-w".to_owned())),
                Some(960_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "an unmarked alias must stay proven above the watermark too"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("w1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("winner wording"));
    }

    #[test]
    fn b22r2_a_same_body_carried_delivery_still_advances_the_watermark() {
        // A same body delivery through a carried alias is a
        // duplicate, but its key is real ordering evidence: the
        // stored body is that edit's body, so the watermark must
        // advance to its key. Otherwise a second carried alias
        // for an older edit of the same row, delivered after it,
        // would pass the ordering guard against the unmoved
        // watermark and overwrite the newer body.
        let (store, session, pn, dir) = b22r2_poisoned("watermark", false);
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 original phrasing one",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Duplicate);
        assert_eq!(
            b22r2_mark(&store),
            (-1, 300_000),
            "the same body duplicate must advance the watermark without marking the row"
        );
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 older phrasing zero",
                Some(&MessageId("r2-edit-0".to_owned())),
                Some(200_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Stale,
            "the older carried edit must be refused by the advanced watermark"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 original phrasing one"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_newer_carried_alias_still_lands_after_the_first_correction() {
        // Two carried aliases, two corrections arriving oldest
        // first: the first lands and marks the row, but the
        // second alias was never proven either, and its key
        // beats the watermark the first correction left, so it
        // must land too instead of being read as a duplicate of
        // an edit that never landed on this row.
        let (store, session, pn, dir) = b22r2_poisoned("twoalias", false);
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 older phrasing zero",
                Some(&MessageId("r2-edit-0".to_owned())),
                Some(200_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Applied);
        assert_eq!(b22r2_mark(&store), (1, 200_000));
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 corrected phrasing two",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Applied,
            "the newer carried edit must land even after the first correction marked the row"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 corrected phrasing two"));
        assert_eq!(b22r2_mark(&store), (1, 300_000));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_direct_alias_with_no_recovered_key_stays_a_duplicate() {
        // The key bound on the alias proof needs a known
        // watermark. A legacy row in an unpaired chat whose
        // alias was recorded directly migrates to edited (1),
        // but when no receipt recovers its key the watermark
        // stays 0, which means unknown, not uncovered: a
        // redelivery of an older recorded edit with a positive
        // key must stay a duplicate, or it would revert the
        // body the newer edit left.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r2-direct-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("alpha").unwrap();
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            let conn = store.lock();
            conn.execute(
                "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                 body, media_json, is_from_me, quoted_id, read_flag) \
                 VALUES ('alpha', ?1, 'd1', ?1, 100, 'text', \
                         'newer direct wording', NULL, 0, NULL, 0)",
                params![pn.as_str()],
            )
            .unwrap();
            for alias in ["e-d-old", "e-d-new"] {
                conn.execute(
                    "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                     VALUES ('alpha', ?1, ?2, 'd1')",
                    params![pn.as_str(), alias],
                )
                .unwrap();
            }
        }
        let raw = rusqlite::Connection::open(&db).unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edited", [])
            .unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edit_ts", [])
            .unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN winner_rowid", [])
            .unwrap();
        drop(raw);
        let store = Store::open(&db).unwrap();
        {
            let conn = store.lock();
            let state: (i64, i64) = conn
                .query_row(
                    "SELECT edited, edit_ts FROM messages WHERE id = 'd1'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                state,
                (1, 0),
                "the direct alias must migrate to edited with no recovered key"
            );
        }
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("d1".to_owned()),
                "older direct wording",
                Some(&MessageId("e-d-old".to_owned())),
                Some(500_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "a zero watermark is unknown, so the direct alias must stay proven"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("d1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("newer direct wording"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_direct_alias_stays_proven_under_partial_key_recovery() {
        // Partial recovery: the same direct row as the previous
        // test, but the oldest of its three edits left a send
        // receipt, so the watermark recovers to 100_000 while
        // the two later edits (inbound, so no receipts exist for
        // them) stay unrecovered. The watermark therefore sits
        // below edits that genuinely landed, and it must not
        // demote the direct aliases: provenance is carried by
        // the unproven mark, which an unpaired chat never gets.
        // A replay of the intermediate edit stays a duplicate.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r2-partial-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("alpha").unwrap();
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            let conn = store.lock();
            conn.execute(
                "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                 body, media_json, is_from_me, quoted_id, read_flag) \
                 VALUES ('alpha', ?1, 'p1', ?1, 100, 'text', \
                         'latest direct wording', NULL, 0, NULL, 0)",
                params![pn.as_str()],
            )
            .unwrap();
            for alias in ["e-p-old", "e-p-mid", "e-p-new"] {
                conn.execute(
                    "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                     VALUES ('alpha', ?1, ?2, 'p1')",
                    params![pn.as_str(), alias],
                )
                .unwrap();
            }
            let json = format!(
                "{{\"operation_id\":\"op-p\",\"status\":\"sent\",\
                 \"message_id\":\"e-p-old\",\"chat_jid\":\"{}\",\
                 \"timestamp_unix\":100,\"edit_timestamp_ms\":null}}",
                pn.as_str()
            );
            conn.execute(
                "INSERT INTO operations (op_id, session, status, result_json, content_hash) \
                 VALUES ('op-p', 'alpha', 'succeeded', ?1, '')",
                params![json],
            )
            .unwrap();
        }
        let raw = rusqlite::Connection::open(&db).unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edited", [])
            .unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edit_ts", [])
            .unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN winner_rowid", [])
            .unwrap();
        drop(raw);
        let store = Store::open(&db).unwrap();
        {
            let conn = store.lock();
            let state: (i64, i64) = conn
                .query_row(
                    "SELECT edited, edit_ts FROM messages WHERE id = 'p1'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                state,
                (1, 100_000),
                "only the oldest edit's key can be recovered"
            );
        }
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("p1".to_owned()),
                "intermediate direct wording",
                Some(&MessageId("e-p-mid".to_owned())),
                Some(200_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "a partially recovered watermark must not demote a direct alias"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("p1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("latest direct wording"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_landed_carried_edit_confirms_its_alias() {
        // Landing through a marked alias proves it: the mark is
        // cleared in the same transaction, so a timestamped
        // redelivery of the applied correction is a duplicate
        // again, not a second fall-through that could revert a
        // later edit. The later edit carries a positive key
        // below the replay key, so its body is keyed: without
        // the confirmation the replay would demote the alias
        // and revert it, which is what makes this test reach
        // the confirmation at all. The confirmation survives a
        // reopen: the marking pass only re-marks aliases whose
        // row is still unknown.
        let (store, session, pn, dir) = b22r2_poisoned("confirm", false);
        let db = dir.join("whandlr.db");
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 corrected phrasing two",
                Some(&MessageId("r2-edit-1".to_owned())),
                None,
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Applied);
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 third phrasing",
                Some(&MessageId("r2-edit-2".to_owned())),
                Some(400_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Applied);
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 corrected phrasing two",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(500_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "the landed correction's alias must be proven again"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 third phrasing"));
        drop(store);
        let store = Store::open(&db).unwrap();
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 corrected phrasing two",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(500_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "the confirmation must survive a reopen"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 third phrasing"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_same_body_confirmation_survives_a_reopen() {
        // A same body delivery through a marked alias confirms
        // the alias (its body is the stored body) while the row
        // stays unknown, so a plain correction can still land.
        // The confirmation is recorded on the alias itself, so
        // the reopen marking pass, which re-marks unknown rows'
        // aliases, must not mark it again: after a reopen and a
        // later untimestamped edit, a timestamped redelivery of
        // the confirmed edit stays a duplicate.
        let (store, session, pn, dir) = b22r2_poisoned("reconfirm", false);
        let db = dir.join("whandlr.db");
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 original phrasing one",
                Some(&MessageId("r2-edit-1".to_owned())),
                None,
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Duplicate);
        assert_eq!(
            b22r2_mark(&store).0,
            -1,
            "the row stays unknown after a same body confirmation"
        );
        drop(store);
        let store = Store::open(&db).unwrap();
        {
            let conn = store.lock();
            let flags: (i64, i64) = conn
                .query_row(
                    "SELECT unproven, confirmed FROM message_aliases \
                     WHERE alias_id = 'r2-edit-1'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                flags,
                (0, 1),
                "the same body confirmation must survive the reopen unmarked"
            );
        }
        // The later edit carries a positive key below the
        // replay key, so its body is keyed: without the
        // confirmation asserted above, the replay below would
        // demote the alias and revert it.
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 later phrasing",
                Some(&MessageId("r2-edit-2".to_owned())),
                Some(400_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Applied);
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 original phrasing one",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(500_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "the confirmed alias must not be marked unproven again at reopen"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 later phrasing"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_the_alias_marking_rolls_back_atomically() {
        // The unproven column and its initial marking commit in
        // one transaction: a trigger that aborts the marking
        // must leave the column absent, so the next open retries
        // the initial classification (every paired alias)
        // instead of taking the narrower later-open pass.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r2-rollback-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("alpha").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            let conn = store.lock();
            conn.execute(
                "INSERT INTO lid_pn_map (session, lid, pn) VALUES ('alpha', ?1, ?2)",
                params![lid.as_str(), pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                 body, media_json, is_from_me, quoted_id, read_flag, edited) \
                 VALUES ('alpha', ?1, 'x1', ?1, 100, 'text', \
                         'r2 original phrasing one', NULL, 0, NULL, 0, 1)",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('alpha', ?1, 'r2-edit-1', 'x1')",
                params![pn.as_str()],
            )
            .unwrap();
        }
        let raw = rusqlite::Connection::open(&db).unwrap();
        raw.execute("ALTER TABLE message_aliases DROP COLUMN unproven", [])
            .unwrap();
        raw.execute("ALTER TABLE message_aliases DROP COLUMN confirmed", [])
            .unwrap();
        raw.execute(
            "CREATE TRIGGER fail_alias_marking BEFORE UPDATE ON message_aliases \
             BEGIN SELECT RAISE(ABORT, 'poisoned'); END",
            [],
        )
        .unwrap();
        drop(raw);
        assert!(Store::open(&db).is_err());
        let raw = rusqlite::Connection::open(&db).unwrap();
        let cols: i64 = raw
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('message_aliases') \
                 WHERE name = 'unproven'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(cols, 0, "the aborted marking must not keep the column");
        raw.execute("DROP TRIGGER fail_alias_marking", []).unwrap();
        drop(raw);
        // The retry runs the initial classification: the paired
        // alias is marked even though its row is already marked
        // edited, the state a correction under the older code
        // leaves behind.
        let store = Store::open(&db).unwrap();
        let conn = store.lock();
        let mark: i64 = conn
            .query_row(
                "SELECT unproven FROM message_aliases WHERE alias_id = 'r2-edit-1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(mark, 1, "the retry must mark the paired alias");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_stale_refusal_stays_refused_across_a_reopen() {
        // An edit the ordering guard refuses as stale on an
        // unknown row is adjudicated by this code, not an
        // unclassified legacy alias: the reopen marking pass
        // must not reclassify it, so a retry of the same id at
        // a higher key stays a duplicate.
        let (store, session, pn, dir) = b22r2_poisoned("stalekeep", true);
        let db = dir.join("whandlr.db");
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 stale phrasing",
                Some(&MessageId("r2-edit-stale".to_owned())),
                Some(200_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Stale);
        drop(store);
        let store = Store::open(&db).unwrap();
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 stale phrasing retried",
                Some(&MessageId("r2-edit-stale".to_owned())),
                Some(990_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "a stale refusal must not be reclassified at reopen"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 original phrasing one"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_merge_discarded_carried_alias_stays_refused_at_the_stored_key() {
        // A merge that keeps the PN body records the discarded
        // LID body as superseded and moves the edit's alias
        // into the PN chat. This fixture is the confirmed alias
        // control: the alias was recorded as confirmed when its
        // edit applied on the LID copy, the merge copies that
        // confirmation, and a reopen does not clear it, so its
        // redelivery at the stored key is refused at the alias
        // gate. The companion round 3 test below builds the
        // unconfirmed fixture whose replay falls through the
        // gate and is refused by the discard record itself, on
        // both edit paths.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r2-discard-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r2fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("x1", &pn, &pn, 100, Some("r2 original phrasing one"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "x1",
                    &lid,
                    &lid,
                    100,
                    Some("r2 original phrasing one"),
                    false,
                ),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1 WHERE chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
        }
        let outcome = store
            .apply_edit_detailed(
                &session,
                &lid,
                &MessageId("x1".to_owned()),
                "r2 lid corrected phrasing",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(300),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Applied);
        let mut trigger = msg("x2", &lid, &lid, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("r2 original phrasing one"),
            "the merge must keep the PN body of the unknown row"
        );
        {
            let conn = store.lock();
            let discarded: i64 = conn
                .query_row("SELECT COUNT(*) FROM superseded_edits", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(discarded, 1, "the merge must record the discarded body");
        }
        drop(store);
        let store = Store::open(&db).unwrap();
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 lid corrected phrasing",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(300),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "the merge discarded this edit; its alias must not revive it"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 original phrasing one"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_the_fallback_ignores_a_bodyless_carried_delivery() {
        // A bodyless delivery through a carried alias stores
        // no body, so it must not mark the unknown row edited
        // or confirm the alias either.
        let (store, session, pn, dir) = b22r2_poisoned("bodyless", false);
        let mut carried = msg("x1", &pn, &pn, 100, None, false);
        carried.edit_timestamp_ms = Some(900_000);
        let stored = store
            .upsert_edited_message(&session, &carried, Some(&MessageId("r2-edit-1".to_owned())))
            .unwrap();
        assert!(!stored, "a bodyless carried delivery stores nothing");
        assert_eq!(
            b22r2_mark(&store),
            (-1, 0),
            "the row stays unknown after a bodyless carried delivery"
        );
        // The alias was not confirmed either: the real
        // correction still lands through it.
        let mut correction = msg(
            "x1",
            &pn,
            &pn,
            100,
            Some("r2 corrected phrasing two"),
            false,
        );
        correction.edit_timestamp_ms = Some(900_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &correction,
                Some(&MessageId("r2-edit-1".to_owned())),
            )
            .unwrap();
        assert!(stored, "the correction must still land afterwards");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_the_fallback_ignores_a_bodyless_delivery_on_a_bodyless_row() {
        // The bodyless guard runs before the body comparison:
        // on a row whose stored body is also empty, a bodyless
        // carried delivery would otherwise compare equal and
        // advance the watermark and confirm the alias without
        // storing anything.
        let (store, session, pn, dir) = b22r2_poisoned("bodylessrow", false);
        {
            let conn = store.lock();
            conn.execute("UPDATE messages SET body = NULL WHERE id = 'x1'", [])
                .unwrap();
        }
        let mut carried = msg("x1", &pn, &pn, 100, None, false);
        carried.edit_timestamp_ms = Some(900_000);
        let stored = store
            .upsert_edited_message(&session, &carried, Some(&MessageId("r2-edit-1".to_owned())))
            .unwrap();
        assert!(!stored, "a bodyless carried delivery stores nothing");
        assert_eq!(
            b22r2_mark(&store),
            (-1, 0),
            "the watermark must not advance for a bodyless delivery"
        );
        let mut correction = msg(
            "x1",
            &pn,
            &pn,
            100,
            Some("r2 corrected phrasing two"),
            false,
        );
        correction.edit_timestamp_ms = Some(900_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &correction,
                Some(&MessageId("r2-edit-1".to_owned())),
            )
            .unwrap();
        assert!(stored, "the alias must not be confirmed either");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_fallback_stale_refusal_stays_refused_across_a_reopen() {
        // The fallback records a fresh alias for an edit it
        // refuses as stale; that refusal is an adjudication by
        // this code, so the reopen marking pass must not
        // reclassify the alias either.
        let (store, session, pn, dir) = b22r2_poisoned("fallbackstale", true);
        let db = dir.join("whandlr.db");
        let mut stale = msg("x1", &pn, &pn, 100, Some("r2 fresh stale phrasing"), false);
        stale.edit_timestamp_ms = Some(200_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &stale,
                Some(&MessageId("r2-edit-fresh".to_owned())),
            )
            .unwrap();
        assert!(!stored, "the stale fallback delivery stores nothing");
        drop(store);
        let store = Store::open(&db).unwrap();
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 fresh stale phrasing retried",
                Some(&MessageId("r2-edit-fresh".to_owned())),
                Some(990_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "a fallback stale refusal must not be reclassified at reopen"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_an_earlier_same_key_edit_stays_refused_after_a_merge_and_reopen() {
        // The LID copy was edited twice at the same ordering
        // key; the merge keeps the unknown PN body and records
        // only the final LID body as superseded. Both moved
        // aliases were adjudicated by that discard, so neither
        // replay revives its edit after a reopen, including
        // the earlier edit, whose body is not in the record.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r2-samekey-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r2fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("x1", &pn, &pn, 100, Some("r2 original phrasing one"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "x1",
                    &lid,
                    &lid,
                    100,
                    Some("r2 original phrasing one"),
                    false,
                ),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1 WHERE chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
        }
        for (edit_id, body) in [
            ("r2-edit-a", "r2 first correction"),
            ("r2-edit-b", "r2 second correction"),
        ] {
            let outcome = store
                .apply_edit_detailed(
                    &session,
                    &lid,
                    &MessageId("x1".to_owned()),
                    body,
                    Some(&MessageId(edit_id.to_owned())),
                    Some(300_000),
                )
                .unwrap();
            assert_eq!(outcome, EditOutcome::Applied);
        }
        let mut trigger = msg("x2", &lid, &lid, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        drop(store);
        let store = Store::open(&db).unwrap();
        for (edit_id, body) in [
            ("r2-edit-a", "r2 first correction"),
            ("r2-edit-b", "r2 second correction"),
        ] {
            let outcome = store
                .apply_edit_detailed(
                    &session,
                    &pn,
                    &MessageId("x1".to_owned()),
                    body,
                    Some(&MessageId(edit_id.to_owned())),
                    Some(300_000),
                )
                .unwrap();
            assert_eq!(
                outcome,
                EditOutcome::Duplicate,
                "the merge adjudicated {edit_id}; its replay must stay refused"
            );
        }
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 original phrasing one"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_stale_refusal_on_the_lid_copy_survives_the_merge() {
        // A stale refusal recorded on the LID copy is an
        // adjudication by this code; the merge move carries
        // the confirmation, so a retry above the watermark
        // after the merge and a reopen stays a duplicate.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r2-lidstale-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r2fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("x1", &pn, &pn, 100, Some("r2 original phrasing one"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "x1",
                    &lid,
                    &lid,
                    100,
                    Some("r2 original phrasing one"),
                    false,
                ),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1 WHERE chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
        }
        let outcome = store
            .apply_edit_detailed(
                &session,
                &lid,
                &MessageId("x1".to_owned()),
                "r2 lid corrected phrasing",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Applied);
        let outcome = store
            .apply_edit_detailed(
                &session,
                &lid,
                &MessageId("x1".to_owned()),
                "r2 lid stale phrasing",
                Some(&MessageId("r2-edit-stale".to_owned())),
                Some(200_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Stale);
        let mut trigger = msg("x2", &lid, &lid, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        drop(store);
        let store = Store::open(&db).unwrap();
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 lid stale phrasing",
                Some(&MessageId("r2-edit-stale".to_owned())),
                Some(990_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "the stale refusal on the lid copy must survive the merge"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 original phrasing one"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_converged_same_key_edit_stays_refused_after_a_merge_and_reopen() {
        // The LID copy was edited twice at the same key and
        // the second edit restored the original body, so the
        // merge records no discard. Both aliases were still
        // adjudicated when their edits landed, so neither
        // replay revives its edit after a reopen.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r2-converged-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r2fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("x1", &pn, &pn, 100, Some("r2 original phrasing one"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "x1",
                    &lid,
                    &lid,
                    100,
                    Some("r2 original phrasing one"),
                    false,
                ),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1 WHERE chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
        }
        for (edit_id, body) in [
            ("r2-edit-a", "r2 first correction"),
            ("r2-edit-b", "r2 original phrasing one"),
        ] {
            let outcome = store
                .apply_edit_detailed(
                    &session,
                    &lid,
                    &MessageId("x1".to_owned()),
                    body,
                    Some(&MessageId(edit_id.to_owned())),
                    Some(300_000),
                )
                .unwrap();
            assert_eq!(outcome, EditOutcome::Applied);
        }
        let mut trigger = msg("x2", &lid, &lid, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        drop(store);
        let store = Store::open(&db).unwrap();
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 first correction",
                Some(&MessageId("r2-edit-a".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "a landed edit stays adjudicated even when the merge records no discard"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_discard_does_not_confirm_an_unrelated_pn_alias() {
        // A merge discard adjudicates the discarded edit, not
        // every alias of the message: a pre-existing PN alias
        // for a correction that was never adjudicated keeps
        // its flags, so the correction can still land after
        // the merge and a reopen.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r2-unrelated-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r2fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("x1", &pn, &pn, 100, Some("r2 original phrasing one"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "x1",
                    &lid,
                    &lid,
                    100,
                    Some("r2 original phrasing one"),
                    false,
                ),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1 WHERE chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r2fix', ?1, 'r2-edit-c', 'x1')",
                params![pn.as_str()],
            )
            .unwrap();
        }
        let outcome = store
            .apply_edit_detailed(
                &session,
                &lid,
                &MessageId("x1".to_owned()),
                "r2 lid corrected phrasing",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Applied);
        let mut trigger = msg("x2", &lid, &lid, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        drop(store);
        let store = Store::open(&db).unwrap();
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 outstanding correction",
                Some(&MessageId("r2-edit-c".to_owned())),
                Some(400_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Applied,
            "the unrelated alias was never adjudicated; its correction must land"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_confirmed_lid_alias_survives_a_merge_collision() {
        // Both chats hold the same alias id for the same
        // message: the PN row is an unclassified legacy alias,
        // the LID row carries a confirmed stale refusal. The
        // merge keeps the PN row, but the confirmation must
        // survive the collision.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r2-collision-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r2fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("x1", &pn, &pn, 100, Some("r2 original phrasing one"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "x1",
                    &lid,
                    &lid,
                    100,
                    Some("r2 original phrasing one"),
                    false,
                ),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1 WHERE chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r2fix', ?1, 'r2-edit-1', 'x1')",
                params![pn.as_str()],
            )
            .unwrap();
        }
        let outcome = store
            .apply_edit_detailed(
                &session,
                &lid,
                &MessageId("x1".to_owned()),
                "r2 lid corrected phrasing",
                Some(&MessageId("r2-edit-2".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Applied);
        let outcome = store
            .apply_edit_detailed(
                &session,
                &lid,
                &MessageId("x1".to_owned()),
                "r2 stale phrasing",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(200_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Stale);
        let mut trigger = msg("x2", &lid, &lid, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        drop(store);
        let store = Store::open(&db).unwrap();
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 stale phrasing",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "the confirmed refusal must survive the alias collision"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_a_confirmed_collision_wins_over_the_unproven_mark() {
        // The PN alias was already marked unproven by an
        // earlier open when a merge collision merges a
        // confirmed LID alias into it: the surviving row then
        // carries both flags. Confirmation wins, because it
        // records an adjudication of that exact alias, while
        // the mark only records that the alias was once
        // unclassified.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r2-bothflags-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r2fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            store
                .upsert_message(
                    &session,
                    &msg("x1", &pn, &pn, 100, Some("r2 original phrasing one"), false),
                )
                .unwrap();
            let conn = store.lock();
            // An earlier pairing for a different LID of the
            // same account: pairings accumulate, and any one of
            // them makes the chat a paired phone number chat
            // for the marking pass.
            let lid1 = Jid::parse("99887766554433@lid").unwrap();
            conn.execute(
                "INSERT INTO lid_pn_map (session, lid, pn) VALUES ('r2fix', ?1, ?2)",
                params![lid1.as_str(), pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE messages SET edited = -1 WHERE chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r2fix', ?1, 'r2-edit-1', 'x1')",
                params![pn.as_str()],
            )
            .unwrap();
        }
        // This open marks the PN alias unproven, before the
        // second LID's thread ever merges.
        let store = Store::open(&db).unwrap();
        store
            .upsert_message(
                &session,
                &msg(
                    "x1",
                    &lid,
                    &lid,
                    100,
                    Some("r2 original phrasing one"),
                    false,
                ),
            )
            .unwrap();
        let outcome = store
            .apply_edit_detailed(
                &session,
                &lid,
                &MessageId("x1".to_owned()),
                "r2 lid corrected phrasing",
                Some(&MessageId("r2-edit-2".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Applied);
        let outcome = store
            .apply_edit_detailed(
                &session,
                &lid,
                &MessageId("x1".to_owned()),
                "r2 stale phrasing",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(200_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Stale);
        let mut trigger = msg("x2", &lid, &lid, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        drop(store);
        let store = Store::open(&db).unwrap();
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r2 stale phrasing",
                Some(&MessageId("r2-edit-1".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "a confirmed alias must not fall through, even if it is also marked"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_the_fallback_lands_on_the_unknown_row_despite_the_carried_alias() {
        // The fallback insert path has the same alias check, so
        // it gets the same ruling: called directly on the
        // poisoned row (its target exists, but with the unknown
        // marker), the carried alias must not make it report the
        // edit as already landed.
        let (store, session, pn, dir) = b22r2_poisoned("fallback", false);
        let mut delivery = msg(
            "x1",
            &pn,
            &pn,
            100,
            Some("r2 corrected phrasing two"),
            false,
        );
        delivery.edit_timestamp_ms = Some(900_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &delivery,
                Some(&MessageId("r2-edit-1".to_owned())),
            )
            .unwrap();
        assert!(stored, "the fallback must store the corrected body");
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r2 corrected phrasing two"));
        assert_eq!(b22r2_mark(&store), (1, 900_000));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r2_the_fallback_ignores_an_alias_recorded_in_another_chat() {
        // The fallback alias check is scoped to the delivery's
        // own (canonicalized) chat: an alias with the same id in
        // a different conversation is a different edit and must
        // not block a first insert in this one.
        let Some((store, session, _chat, _sender)) = fixtures() else {
            return;
        };
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let other = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        store
            .upsert_message(
                &session,
                &msg("o1", &other, &other, 100, Some("other wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('alpha', ?1, 'e-x', 'o1')",
                params![other.as_str()],
            )
            .unwrap();
        }
        let mut delivery = msg("n1", &pn, &pn, 200, Some("fresh edited wording"), false);
        delivery.edit_timestamp_ms = Some(200_000);
        let stored = store
            .upsert_edited_message(&session, &delivery, Some(&MessageId("e-x".to_owned())))
            .unwrap();
        assert!(
            stored,
            "a cross-chat alias must not block the fallback insert"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("n1".to_owned()))
            .unwrap()
            .expect("the fallback row must be stored");
        assert_eq!(fetched.body.as_deref(), Some("fresh edited wording"));
    }

    #[test]
    fn b22r3_a_legacy_lid_alias_keeps_its_replay_protection_after_a_merge() {
        // Round 3, finding 1: a legacy LID message edited twice
        // before the upgrade, with no send receipts, whose latest
        // body the unknown PN copy also holds. The migration
        // proves the LID row edited (its aliases sit in a chat no
        // pairing names as a phone number side), so both direct
        // aliases are proven on that row. When the pairing is
        // learned after the upgrade, the merge records no discard
        // (both copies hold the latest body and no key was ever
        // recovered) and moves the aliases onto the unknown PN
        // survivor. Replaying the older edit must stay a
        // duplicate after a reopen, exactly as the merge base
        // refused it by its recorded id: the reopen marking pass
        // must not reclassify an alias whose edit genuinely
        // landed on the LID copy.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-legacy-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            let conn = store.lock();
            conn.execute(
                "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                 body, media_json, is_from_me, quoted_id, read_flag) \
                 VALUES ('r3fix', ?1, 'x1', ?1, 100, 'text', \
                         'r3 latest wording', NULL, 0, NULL, 0)",
                params![lid.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO messages (session, chat_jid, id, sender_jid, ts, kind, \
                 body, media_json, is_from_me, quoted_id, read_flag) \
                 VALUES ('r3fix', ?1, 'x1', ?1, 100, 'text', \
                         'r3 latest wording', NULL, 0, NULL, 0)",
                params![pn.as_str()],
            )
            .unwrap();
            for alias in ["r3-edit-a", "r3-edit-b"] {
                conn.execute(
                    "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                     VALUES ('r3fix', ?1, ?2, 'x1')",
                    params![lid.as_str(), alias],
                )
                .unwrap();
            }
        }
        // Roll the schema back to the pre-upgrade shape: none of
        // the edit state or alias provenance columns existed yet,
        // and no pairing was recorded before the upgrade.
        let raw = rusqlite::Connection::open(&db).unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edited", [])
            .unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN edit_ts", [])
            .unwrap();
        raw.execute("ALTER TABLE messages DROP COLUMN winner_rowid", [])
            .unwrap();
        raw.execute("ALTER TABLE message_aliases DROP COLUMN unproven", [])
            .unwrap();
        raw.execute("ALTER TABLE message_aliases DROP COLUMN confirmed", [])
            .unwrap();
        drop(raw);
        let store = Store::open(&db).unwrap();
        {
            let conn = store.lock();
            let lid_edited: i64 = conn
                .query_row(
                    "SELECT edited FROM messages WHERE chat_jid = ?1 AND id = 'x1'",
                    params![lid.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                lid_edited, 1,
                "control: the migration must prove the directly edited LID row"
            );
            let pn_edited: i64 = conn
                .query_row(
                    "SELECT edited FROM messages WHERE chat_jid = ?1 AND id = 'x1'",
                    params![pn.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(pn_edited, -1, "control: the PN copy stays unknown");
        }
        // Learn the pairing after the upgrade: the merge moves
        // the LID aliases onto the unknown PN survivor.
        let mut trigger = msg("x2", &lid, &lid, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        // Control: while the store stays open, the older edit is
        // refused by its recorded id.
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r3 older wording",
                Some(&MessageId("r3-edit-a".to_owned())),
                None,
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "control: the older edit is refused while the store stays open"
        );
        drop(store);
        let store = Store::open(&db).unwrap();
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r3 older wording",
                Some(&MessageId("r3-edit-a".to_owned())),
                None,
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "the older edit must stay refused after a reopen"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r3 latest wording"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_moved_alias_is_eligible_for_correction_without_a_reopen() {
        // Round 3, finding 2: a merge copies an unmarked alias
        // onto a phone number row that is still unknown (-1).
        // The reopen marking pass would mark that alias unproven,
        // so a correction through it applies after a reopen; the
        // same correction must not return Duplicate while the
        // store stays open. Merge time and open time must apply
        // one eligibility rule to a moved alias.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-moved-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("x1", &pn, &pn, 100, Some("r3 original wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("x1", &lid, &lid, 100, Some("r3 original wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1 WHERE chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            // An unclassified alias on the LID copy: no path has
            // adjudicated its edit against either row.
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r3fix', ?1, 'r3-edit-1', 'x1')",
                params![lid.as_str()],
            )
            .unwrap();
        }
        let mut trigger = msg("x2", &lid, &lid, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        {
            let conn = store.lock();
            let flags: (i64, i64) = conn
                .query_row(
                    "SELECT unproven, confirmed FROM message_aliases \
                     WHERE chat_jid = ?1 AND alias_id = 'r3-edit-1'",
                    params![pn.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                flags,
                (1, 0),
                "the merge itself must mark a moved unclassified alias on an unknown row"
            );
        }
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r3 corrected wording",
                Some(&MessageId("r3-edit-1".to_owned())),
                Some(400_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Applied,
            "the correction must land without waiting for a reopen"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r3 corrected wording"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_same_id_fallback_must_not_confirm_an_existing_alias() {
        // Round 3, finding 3: the fallback path skips the alias
        // insert when the delivery's edit id equals its message
        // id, but its trailing confirmation still ran for that
        // id, so a stale same-id fallback confirmed a
        // pre-existing unproven alias it never recorded or
        // adjudicated. A later legitimate correction through
        // that alias was then refused as if the alias were
        // proven. The stale fallback must leave the alias
        // unproven, and the correction must still land.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-sameid-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            store
                .upsert_message(
                    &session,
                    &msg("m1", &pn, &pn, 100, Some("r3 original wording"), false),
                )
                .unwrap();
            let conn = store.lock();
            conn.execute(
                "INSERT INTO lid_pn_map (session, lid, pn) VALUES ('r3fix', ?1, ?2)",
                params![lid.as_str(), pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 WHERE id = 'm1'",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r3fix', ?1, 'r3-alias-a', 'm1')",
                params![pn.as_str()],
            )
            .unwrap();
        }
        // This open marks the carried alias unproven.
        let store = Store::open(&db).unwrap();
        {
            let conn = store.lock();
            let flags: (i64, i64) = conn
                .query_row(
                    "SELECT unproven, confirmed FROM message_aliases \
                     WHERE alias_id = 'r3-alias-a'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(flags, (1, 0), "control: the alias starts unproven");
        }
        // A same-id fallback at an older key: its message id is
        // the alias id itself, so it records no alias; the
        // ordering guard refuses it as stale.
        let mut stale = msg("r3-alias-a", &pn, &pn, 200, Some("r3 stale wording"), false);
        stale.edit_timestamp_ms = Some(200_000);
        let stored = store
            .upsert_edited_message(&session, &stale, Some(&MessageId("r3-alias-a".to_owned())))
            .unwrap();
        assert!(!stored, "control: the stale fallback is not stored");
        {
            let conn = store.lock();
            let flags: (i64, i64) = conn
                .query_row(
                    "SELECT unproven, confirmed FROM message_aliases \
                     WHERE alias_id = 'r3-alias-a'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                flags,
                (1, 0),
                "a same-id fallback adjudicates no alias and must not confirm one"
            );
        }
        // The later legitimate correction through the alias, at
        // a key above the watermark, must still land.
        let mut correction = msg("m1", &pn, &pn, 400, Some("r3 corrected wording"), false);
        correction.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &correction,
                Some(&MessageId("r3-alias-a".to_owned())),
            )
            .unwrap();
        assert!(stored, "the correction through the alias must be stored");
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r3 corrected wording"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_an_unconfirmed_carried_alias_reaches_the_discard_check() {
        // Round 3, finding 5: the round 2 discard test's alias
        // is confirmed before the reopen, so its replay stops
        // at the alias gate and would pass even without the
        // discard check. This fixture keeps both aliases
        // unconfirmed: each LID copy carries a body and an
        // ordering key but no adjudicated alias (its row was
        // never marked edited), so the merge records each LID
        // body as superseded at the stored key, moves each
        // alias onto the unknown PN survivor, and marks it
        // unproven (the reopen pass keeps that mark). A replay
        // at the stored key whose body matches the discard
        // record then falls through the alias gate and can only
        // be refused by the discard lookup itself: the stored
        // body differs, so the body match no-op cannot produce
        // the refusal. Both edit paths are checked, one message
        // per path, because each path confirms the alias it
        // adjudicates.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-discard-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        for (id, kept, discarded) in [
            ("x1", "r3 kept wording one", "r3 discarded wording one"),
            ("x2", "r3 kept wording two", "r3 discarded wording two"),
        ] {
            store
                .upsert_message(&session, &msg(id, &pn, &pn, 100, Some(kept), false))
                .unwrap();
            store
                .upsert_message(&session, &msg(id, &lid, &lid, 100, Some(discarded), false))
                .unwrap();
        }
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1 WHERE chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE messages SET edit_ts = 300_000, body_ts = 300_000 WHERE chat_jid = ?1",
                params![lid.as_str()],
            )
            .unwrap();
            for (alias, id) in [("r3-discard-1", "x1"), ("r3-discard-2", "x2")] {
                conn.execute(
                    "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                     VALUES ('r3fix', ?1, ?2, ?3)",
                    params![lid.as_str(), alias, id],
                )
                .unwrap();
            }
        }
        let mut trigger = msg("x9", &lid, &lid, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        {
            let conn = store.lock();
            let discarded: i64 = conn
                .query_row("SELECT COUNT(*) FROM superseded_edits", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(
                discarded, 2,
                "the merge must record both discarded LID bodies"
            );
        }
        drop(store);
        let store = Store::open(&db).unwrap();
        {
            let conn = store.lock();
            for alias in ["r3-discard-1", "r3-discard-2"] {
                let flags: (i64, i64) = conn
                    .query_row(
                        "SELECT unproven, confirmed FROM message_aliases \
                         WHERE alias_id = ?1",
                        params![alias],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .unwrap();
                assert_eq!(
                    flags,
                    (1, 0),
                    "the alias must reach the replay unproven and unconfirmed, \
                     so the alias gate demotes it instead of refusing it"
                );
            }
        }
        // The normal edit path: the replay is refused by the
        // discard record, not by the alias gate.
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r3 discarded wording one",
                Some(&MessageId("r3-discard-1".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "a replay matching the discard record must be refused by it"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r3 kept wording one"));
        // The fallback path: the same refusal, reported as not
        // stored, with the body unchanged.
        let mut delivery = msg("x2", &pn, &pn, 400, Some("r3 discarded wording two"), false);
        delivery.edit_timestamp_ms = Some(300_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &delivery,
                Some(&MessageId("r3-discard-2".to_owned())),
            )
            .unwrap();
        assert!(
            !stored,
            "the fallback replay matching the discard record must not be stored"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x2".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r3 kept wording two"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_zero_watermark_does_not_make_a_carried_edit_newer() {
        // Round 3, final review: a keyless edit can land on an
        // unknown row and mark it edited while leaving both its
        // watermark at zero (no key was ever recorded for the
        // stored edit) and a carried alias unproven. A later
        // keyed replay through that alias was then demoted by
        // the key beats watermark branch, because any positive
        // key beats zero, and replaced the keyless body: a zero
        // watermark is the absence of ordering evidence, not
        // evidence that the carried edit is newer than the
        // stored one. The merge base refused the recorded alias
        // outright. Both edit paths are checked, one message
        // per path.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-zerowm-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            for id in ["m1", "m2"] {
                store
                    .upsert_message(
                        &session,
                        &msg(id, &pn, &pn, 100, Some("r3 original wording"), false),
                    )
                    .unwrap();
            }
            let conn = store.lock();
            conn.execute(
                "INSERT INTO lid_pn_map (session, lid, pn) VALUES ('r3fix', ?1, ?2)",
                params![lid.as_str(), pn.as_str()],
            )
            .unwrap();
            conn.execute("UPDATE messages SET edited = -1", []).unwrap();
            for (alias, id) in [("r3-alias-z1", "m1"), ("r3-alias-z2", "m2")] {
                conn.execute(
                    "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                     VALUES ('r3fix', ?1, ?2, ?3)",
                    params![pn.as_str(), alias, id],
                )
                .unwrap();
            }
        }
        // This open marks both carried aliases unproven.
        let store = Store::open(&db).unwrap();
        for id in ["m1", "m2"] {
            let applied = store
                .apply_edit_at(
                    &session,
                    &pn,
                    &MessageId(id.to_owned()),
                    "r3 keyless wording",
                    None,
                    None,
                )
                .unwrap();
            assert!(applied, "control: the keyless edit must land");
        }
        {
            let conn = store.lock();
            let mark: (i64, i64) = conn
                .query_row(
                    "SELECT edited, edit_ts FROM messages WHERE id = 'm1'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                mark,
                (1, 0),
                "control: the keyless edit marks the row but leaves a zero watermark"
            );
        }
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "r3 older wording",
                Some(&MessageId("r3-alias-z1".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "a zero watermark must not demote the carried alias on the edit path"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r3 keyless wording"));
        let mut delivery = msg("m2", &pn, &pn, 400, Some("r3 older wording"), false);
        delivery.edit_timestamp_ms = Some(300_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &delivery,
                Some(&MessageId("r3-alias-z2".to_owned())),
            )
            .unwrap();
        assert!(
            !stored,
            "a zero watermark must not demote the carried alias on the fallback path"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("m2".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r3 keyless wording"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_bodyless_same_id_fallback_must_not_mark_the_unknown_row() {
        // Round 3, final review: a bodyless fallback delivery
        // whose message id is itself an unproven alias resolves
        // through that alias to an unknown row. The carried
        // alias bodyless guard never runs for it, because that
        // check requires a distinct edit id, so the delivery
        // marked the row edited and advanced its watermark
        // without writing any body, losing the unknown marker
        // and refusing later corrections. A bodyless delivery
        // that only reaches its target through an unproven
        // alias must be refused before any row or alias write;
        // a readable delivery through the same alias keeps the
        // normal path.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-bodyless-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            store
                .upsert_message(
                    &session,
                    &msg("m1", &pn, &pn, 100, Some("r3 original wording"), false),
                )
                .unwrap();
            let conn = store.lock();
            conn.execute(
                "INSERT INTO lid_pn_map (session, lid, pn) VALUES ('r3fix', ?1, ?2)",
                params![lid.as_str(), pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 WHERE id = 'm1'",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r3fix', ?1, 'r3-alias-b', 'm1')",
                params![pn.as_str()],
            )
            .unwrap();
        }
        // This open marks the carried alias unproven.
        let store = Store::open(&db).unwrap();
        let mut bodyless = msg("r3-alias-b", &pn, &pn, 400, None, false);
        bodyless.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r3-alias-b".to_owned())),
            )
            .unwrap();
        assert!(
            !stored,
            "a bodyless delivery stores no body and must report not stored"
        );
        {
            let conn = store.lock();
            let mark: (i64, i64) = conn
                .query_row(
                    "SELECT edited, edit_ts FROM messages WHERE id = 'm1'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                mark,
                (-1, 300_000),
                "the bodyless delivery must not mark the row or advance its watermark"
            );
        }
        // Control: a readable delivery through the same alias
        // still lands on the unknown row.
        let mut correction = msg("m1", &pn, &pn, 400, Some("r3 corrected wording"), false);
        correction.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &correction,
                Some(&MessageId("r3-alias-b".to_owned())),
            )
            .unwrap();
        assert!(stored, "the readable correction must still land");
        let fetched = store
            .get_message(&session, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r3 corrected wording"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_carried_replay_must_not_replace_an_unkeyed_body() {
        // Round 3, second full review: the watermark orders
        // only bodies that carry a key. A row can hold a
        // positive watermark (recovered from a send receipt)
        // while its stored body arrives through a write that
        // carries no ordering key: a plain delivery with a
        // changed body on an unknown row, or a keyless edit.
        // Both writes mark the row edited and leave the
        // watermark untouched, so a second carried alias whose
        // key merely beats that watermark was demoted and
        // replaced a body the watermark never described. One
        // message per write path.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-unkeyed-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            for id in ["x1", "x2"] {
                store
                    .upsert_message(
                        &session,
                        &msg(id, &pn, &pn, 100, Some("r3 original wording"), false),
                    )
                    .unwrap();
            }
            let conn = store.lock();
            conn.execute(
                "INSERT INTO lid_pn_map (session, lid, pn) VALUES ('r3fix', ?1, ?2)",
                params![lid.as_str(), pn.as_str()],
            )
            .unwrap();
            conn.execute("UPDATE messages SET edited = -1, edit_ts = 950_000", [])
                .unwrap();
            for (alias, id) in [("r3-edit-0", "x1"), ("r3-edit-9", "x2")] {
                conn.execute(
                    "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                     VALUES ('r3fix', ?1, ?2, ?3)",
                    params![pn.as_str(), alias, id],
                )
                .unwrap();
            }
        }
        // This open marks both carried aliases unproven.
        let store = Store::open(&db).unwrap();
        // Path 1: a plain delivery with a changed body lands
        // on the unknown row and marks it, keylessly.
        let landed = store
            .upsert_message(
                &session,
                &msg("x1", &pn, &pn, 100, Some("r3 delivered correction"), false),
            )
            .unwrap();
        assert!(landed, "control: the plain correction must land");
        // Path 2: a keyless edit lands on the unknown row.
        let applied = store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("x2".to_owned()),
                "r3 keyless correction",
                None,
                None,
            )
            .unwrap();
        assert!(applied, "control: the keyless edit must land");
        for (id, alias, kept) in [
            ("x1", "r3-edit-0", "r3 delivered correction"),
            ("x2", "r3-edit-9", "r3 keyless correction"),
        ] {
            let outcome = store
                .apply_edit_detailed(
                    &session,
                    &pn,
                    &MessageId(id.to_owned()),
                    "r3 older wording",
                    Some(&MessageId(alias.to_owned())),
                    Some(990_000),
                )
                .unwrap();
            assert_eq!(
                outcome,
                EditOutcome::Duplicate,
                "a carried replay must not replace a body that has no ordering key ({id})"
            );
            let fetched = store
                .get_message(&session, &pn, &MessageId(id.to_owned()))
                .unwrap()
                .expect("the row must still be stored");
            assert_eq!(fetched.body.as_deref(), Some(kept));
        }
        // The same replay through the fallback path, whose
        // gate must compare against the body key, not the
        // watermark: the delivery key beats the watermark
        // (990_000 > 950_000), so a gate keyed on the
        // watermark would demote the alias and store it.
        let mut fallback = msg("x1", &pn, &pn, 400, Some("r3 older wording"), false);
        fallback.edit_timestamp_ms = Some(990_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &fallback,
                Some(&MessageId("r3-edit-0".to_owned())),
            )
            .unwrap();
        assert!(!stored, "the fallback replay must not be stored");
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r3 delivered correction"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_an_alias_used_only_as_an_address_is_not_confirmed() {
        // Round 3, third full review: an edit addressed
        // through an unproven alias (original_id is the alias,
        // edit_id the same id) uses the alias only to resolve
        // its target. The stale and landed branches compared
        // the edit id against the resolved target instead of
        // the incoming address, so both confirmed the alias
        // even though the call adjudicated no distinct edit
        // id for it. A later correction addressed to the
        // canonical id with that alias as its distinct edit
        // id was then refused as if the alias were proven.
        // One message per branch.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-address-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        for (id, alias) in [("m1", "r3-addr-1"), ("m2", "r3-addr-2")] {
            store
                .upsert_message(
                    &session,
                    &msg(id, &pn, &pn, 100, Some("r3 current wording"), false),
                )
                .unwrap();
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = 1, edit_ts = 300_000, body_ts = 300_000 \
                 WHERE id = ?1",
                params![id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases \
                 (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                 VALUES ('r3fix', ?1, ?2, ?3, 1, 0)",
                params![pn.as_str(), alias, id],
            )
            .unwrap();
        }
        // The stale branch: an older edit addressed through
        // the alias is refused, and must not confirm it.
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("r3-addr-1".to_owned()),
                "r3 stale wording",
                Some(&MessageId("r3-addr-1".to_owned())),
                Some(200_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Stale,
            "control: the older edit is refused"
        );
        // The landed branch: a newer edit addressed through
        // the alias lands, and must not confirm it either.
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("r3-addr-2".to_owned()),
                "r3 landed wording",
                Some(&MessageId("r3-addr-2".to_owned())),
                Some(400_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Applied,
            "control: the newer edit lands"
        );
        {
            let conn = store.lock();
            for alias in ["r3-addr-1", "r3-addr-2"] {
                let flags: (i64, i64) = conn
                    .query_row(
                        "SELECT unproven, confirmed FROM message_aliases \
                         WHERE alias_id = ?1",
                        params![alias],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .unwrap();
                assert_eq!(
                    flags,
                    (1, 0),
                    "an alias used only as an address must stay unproven ({alias})"
                );
            }
        }
        // The later correction addressed to the canonical id,
        // with the first alias as its distinct edit id and a
        // key above the stored body key, must still land.
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "r3 corrected wording",
                Some(&MessageId("r3-addr-1".to_owned())),
                Some(400_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Applied,
            "the correction through the still unproven alias must land"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_an_unkeyed_discard_records_nothing_and_refuses_nothing() {
        // Round 3, third full review: the merge records a
        // discarded LID body at the surviving row's watermark,
        // but that watermark can have been raised by receipt
        // recovery while the discarded body itself has no key
        // (body_ts = 0). The record then claims a key the
        // discarded edit never had, and a carried correction
        // arriving at that key with that body is refused and
        // its alias confirmed, even though the merge never
        // adjudicated that edit. A discard record is only
        // sound evidence against a carried alias when backed
        // by the discarded body's own key. The fifth review
        // split the difference: the unkeyed discard is
        // recorded as unkeyed, carried aliases ignore unkeyed
        // records, and the id-less exact replay path, which
        // the merge base always protected with this record,
        // still refuses an identical replay at the stored
        // key. Both halves are asserted below.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-unkeyeddiscard-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("x1", &pn, &pn, 100, Some("r3 kept wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("x1", &lid, &lid, 100, Some("r3 lid wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 WHERE chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            // The LID copy's watermark was raised by receipt
            // recovery; its body was never keyed.
            conn.execute(
                "UPDATE messages SET edited = 1, edit_ts = 300_000, body_ts = 0 \
                 WHERE chat_jid = ?1",
                params![lid.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r3fix', ?1, 'r3-edit-e', 'x1')",
                params![pn.as_str()],
            )
            .unwrap();
        }
        let mut trigger = msg("x9", &lid, &lid, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        {
            let conn = store.lock();
            let discarded: Vec<i64> = {
                let mut stmt = conn.prepare("SELECT keyed FROM superseded_edits").unwrap();
                let rows = stmt.query_map([], |row| row.get(0)).unwrap();
                rows.collect::<Result<Vec<i64>, _>>().unwrap()
            };
            assert_eq!(
                discarded,
                vec![0],
                "the unkeyed discard must be recorded as unkeyed, and only that"
            );
        }
        drop(store);
        let store = Store::open(&db).unwrap();
        // The id-less exact replay of the discarded body at
        // the stored key is refused by the unkeyed record,
        // the protection the merge base gave this path.
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r3 lid wording",
                None,
                Some(300_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "the id-less exact replay of the discarded body must be refused"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r3 kept wording"));
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r3 lid wording",
                Some(&MessageId("r3-edit-e".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Applied,
            "the equal key carried correction must ignore the unkeyed record and land"
        );
        let fetched = store
            .get_message(&session, &pn, &MessageId("x1".to_owned()))
            .unwrap()
            .expect("the row must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("r3 lid wording"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_the_body_ts_migration_restores_a_missing_column() {
        // Round 3, third full review: the shared poisoned
        // fixture drops body_ts along with the older migration
        // columns, so every test using it exercises the upgrade
        // from a schema without the column. The migrated row
        // must start unkeyed (body_ts = 0, the conservative
        // reading for a body whose key was never recorded),
        // and a keyed edit landing after the upgrade must
        // record its key on the body it stores.
        let (store, session, pn, dir) = b22r2_poisoned("bodyts", false);
        {
            let conn = store.lock();
            let columns: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pragma_table_info('messages') \
                     WHERE name = 'body_ts'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(columns, 1, "the migration must restore the dropped column");
            let body_ts: i64 = conn
                .query_row("SELECT body_ts FROM messages WHERE id = 'x1'", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(body_ts, 0, "a migrated legacy body starts unkeyed");
        }
        let applied = store
            .apply_edit_at(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r3 keyed wording",
                Some(&MessageId("r3-edit-keyed".to_owned())),
                Some(900_000),
            )
            .unwrap();
        assert!(applied, "the keyed edit must land on the unknown row");
        let conn = store.lock();
        let body_ts: i64 = conn
            .query_row("SELECT body_ts FROM messages WHERE id = 'x1'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(body_ts, 900_000, "the landed edit must key its body");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_discard_match_refuses_without_confirming_another_alias() {
        // Round 3, fourth full review: a superseded record
        // identifies a discarded body by message, key and body
        // hash; it contains no edit id. A different unproven
        // alias whose delivery happens to present the discarded
        // body at the discarded key was refused by the record
        // (correct) but also confirmed by it (wrong: the record
        // adjudicated the discarded edit, not this alias, the
        // same ruling the merge side already follows for
        // unrelated aliases). The refusal must stand without
        // the confirmation, on both edit paths; one message
        // per path, each with its own alias for the same
        // discarded body and key.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-discardconfirm-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        for (id, kept, discarded) in [
            ("x1", "r3 kept wording one", "r3 discarded wording"),
            ("x2", "r3 kept wording two", "r3 discarded wording"),
        ] {
            store
                .upsert_message(&session, &msg(id, &pn, &pn, 100, Some(kept), false))
                .unwrap();
            store
                .upsert_message(&session, &msg(id, &lid, &lid, 100, Some(discarded), false))
                .unwrap();
        }
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1 WHERE chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE messages SET edit_ts = 300_000, body_ts = 300_000 WHERE chat_jid = ?1",
                params![lid.as_str()],
            )
            .unwrap();
            for (alias, id) in [("r3-other-1", "x1"), ("r3-other-2", "x2")] {
                conn.execute(
                    "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                     VALUES ('r3fix', ?1, ?2, ?3)",
                    params![pn.as_str(), alias, id],
                )
                .unwrap();
            }
        }
        let mut trigger = msg("x9", &lid, &lid, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        drop(store);
        let store = Store::open(&db).unwrap();
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r3 discarded wording",
                Some(&MessageId("r3-other-1".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "control: the discard record must still refuse the replay"
        );
        let mut delivery = msg("x2", &pn, &pn, 400, Some("r3 discarded wording"), false);
        delivery.edit_timestamp_ms = Some(300_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &delivery,
                Some(&MessageId("r3-other-2".to_owned())),
            )
            .unwrap();
        assert!(!stored, "control: the fallback replay must not be stored");
        {
            let conn = store.lock();
            for alias in ["r3-other-1", "r3-other-2"] {
                let flags: (i64, i64) = conn
                    .query_row(
                        "SELECT unproven, confirmed FROM message_aliases \
                         WHERE alias_id = ?1",
                        params![alias],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .unwrap();
                assert_eq!(
                    flags,
                    (1, 0),
                    "a discard match adjudicates the discarded edit, not this alias ({alias})"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_bodyless_alias_delivery_is_refused_before_any_merge() {
        // Round 3, fourth full review: the bodyless fallback
        // guard runs inside the write transaction, but pairing
        // discovery runs before it and commits on its own: a
        // bodyless delivery addressed through an unproven alias
        // that also teaches a new pairing merged the LID thread
        // (raising the unknown target's watermark) before the
        // guard refused it. The refusal must come first: a
        // refused delivery teaches no pairing and merges
        // nothing.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-bodylessmerge-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            store
                .upsert_message(
                    &session,
                    &msg("y1", &lid, &lid, 100, Some("r3 lid only wording"), false),
                )
                .unwrap();
            {
                let conn = store.lock();
                conn.execute(
                    "INSERT INTO lid_pn_map (session, lid, pn) \
                     VALUES ('r3fix', '99887766554433@lid', ?1)",
                    params![pn.as_str()],
                )
                .unwrap();
            }
            store
                .upsert_message(
                    &session,
                    &msg("m1", &pn, &pn, 100, Some("r3 original wording"), false),
                )
                .unwrap();
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 WHERE id = 'm1'",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r3fix', ?1, 'r3-alias-m', 'm1')",
                params![pn.as_str()],
            )
            .unwrap();
        }
        // This open marks the carried alias unproven (the chat
        // is a paired phone number chat through the other LID).
        let store = Store::open(&db).unwrap();
        // A bodyless delivery addressed through the alias,
        // carrying this contact's LID as its sender with the
        // phone number as its alt: accepting it would learn
        // the pairing and merge the LID thread.
        let mut bodyless = msg("r3-alias-m", &pn, &lid, 400, None, false);
        bodyless.sender_alt = Some(pn.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r3-alias-m".to_owned())),
            )
            .unwrap();
        assert!(!stored, "control: the bodyless delivery is refused");
        {
            let conn = store.lock();
            let pairs: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM lid_pn_map WHERE lid = ?1",
                    params![lid.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(pairs, 0, "a refused delivery must not teach a pairing");
            let mark: (i64, i64) = conn
                .query_row(
                    "SELECT edited, edit_ts FROM messages WHERE id = 'm1'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                mark,
                (-1, 300_000),
                "a refused delivery must not merge or raise the watermark"
            );
        }
        {
            let conn = store.lock();
            let chat_of_y1: String = conn
                .query_row("SELECT chat_jid FROM messages WHERE id = 'y1'", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(
                chat_of_y1,
                lid.as_str(),
                "the LID thread must still hold its own message"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_lid_addressed_bodyless_alias_delivery_is_refused_before_any_merge() {
        // The LID addressed twin of the previous test, from the
        // same review's follow-up: the alias lives in the phone
        // number chat, but the bodyless delivery is addressed
        // to the LID chat, which has no pairing yet, so a
        // pre-check that only looks in the addressed chat
        // cannot see the alias. Pairing discovery then merges
        // (here the LID copy carries the higher watermark, so
        // the merge raises the target's watermark) before the
        // in-transaction guard refuses the delivery. The
        // pre-check must also look in the chat the delivery's
        // own pairing would canonicalize to.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-bodylesslid-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            store
                .upsert_message(
                    &session,
                    &msg("m1", &lid, &lid, 100, Some("r3 lid wording"), false),
                )
                .unwrap();
            {
                let conn = store.lock();
                conn.execute(
                    "INSERT INTO lid_pn_map (session, lid, pn) \
                     VALUES ('r3fix', '99887766554433@lid', ?1)",
                    params![pn.as_str()],
                )
                .unwrap();
            }
            store
                .upsert_message(
                    &session,
                    &msg("m1", &pn, &pn, 100, Some("r3 original wording"), false),
                )
                .unwrap();
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 WHERE id = 'm1' AND chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE messages SET edit_ts = 500_000 WHERE id = 'm1' AND chat_jid = ?1",
                params![lid.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r3fix', ?1, 'r3-alias-m', 'm1')",
                params![pn.as_str()],
            )
            .unwrap();
        }
        // This open marks the carried alias unproven (the chat
        // is a paired phone number chat through the other LID).
        let store = Store::open(&db).unwrap();
        // A bodyless delivery addressed to the LID chat
        // through the alias, carrying the pairing in its
        // sender alt.
        let mut bodyless = msg("r3-alias-m", &lid, &lid, 400, None, false);
        bodyless.sender_alt = Some(pn.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r3-alias-m".to_owned())),
            )
            .unwrap();
        assert!(!stored, "control: the bodyless delivery is refused");
        {
            let conn = store.lock();
            let pairs: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM lid_pn_map WHERE lid = ?1",
                    params![lid.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(pairs, 0, "a refused delivery must not teach a pairing");
            let mark: i64 = conn
                .query_row(
                    "SELECT edit_ts FROM messages WHERE id = 'm1' AND chat_jid = ?1",
                    params![pn.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                mark, 300_000,
                "a refused delivery must not merge or raise the watermark"
            );
            let lid_rows: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM messages WHERE chat_jid = ?1",
                    params![lid.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(lid_rows, 1, "the LID copy must stay in its own thread");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_moved_unmarked_alias_bodyless_delivery_is_refused_before_any_merge() {
        // The third shape of the same review thread: the alias
        // still sits unmarked in the LID chat (the state the
        // moved alias fixture creates), so no probe of its
        // current flags can refuse the bodyless delivery: the
        // flags are clean. But the merge the delivery would
        // teach moves the alias onto an unknown phone number
        // row and marks it unproven in the same commit, after
        // which the in-transaction guard refuses it, too late:
        // the pairing and the merge (here raising the
        // watermark from the higher LID copy) already
        // committed. The pre-check must refuse up front when
        // an unconfirmed alias in the LID chat of a pairing the
        // delivery would teach targets a row that is unknown
        // on the phone number side, because that is exactly
        // the alias the merge would mark.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-bodylessmoved-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("r3 original wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &lid, &lid, 100, Some("r3 lid wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 WHERE id = 'm1' AND chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE messages SET edit_ts = 500_000 WHERE id = 'm1' AND chat_jid = ?1",
                params![lid.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r3fix', ?1, 'r3-alias-m', 'm1')",
                params![lid.as_str()],
            )
            .unwrap();
        }
        let mut bodyless = msg("r3-alias-m", &lid, &lid, 400, None, false);
        bodyless.sender_alt = Some(pn.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r3-alias-m".to_owned())),
            )
            .unwrap();
        assert!(!stored, "control: the bodyless delivery is refused");
        {
            let conn = store.lock();
            let pairs: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM lid_pn_map WHERE lid = ?1",
                    params![lid.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(pairs, 0, "a refused delivery must not teach a pairing");
            let mark: i64 = conn
                .query_row(
                    "SELECT edit_ts FROM messages WHERE id = 'm1' AND chat_jid = ?1",
                    params![pn.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                mark, 300_000,
                "a refused delivery must not merge or raise the watermark"
            );
            let alias_chat: String = conn
                .query_row(
                    "SELECT chat_jid FROM message_aliases WHERE alias_id = 'r3-alias-m'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                alias_chat,
                lid.as_str(),
                "a refused delivery must not move the alias"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_bodyless_edit_id_alias_delivery_is_refused_before_any_merge() {
        // The edit id twin of the bodyless pre-check, from the
        // review of bac70d5: the bodyless delivery names its
        // target directly and carries the unproven alias as
        // its distinct edit id. The in-transaction alias gate
        // refuses it, but only after pairing discovery has
        // committed the pairing the delivery teaches and the
        // merge that follows it (here the LID copy raises the
        // watermark). The pre-check must probe the edit id in
        // the same chats it probes the message id.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-bodylesseditid-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            store
                .upsert_message(
                    &session,
                    &msg("m1", &lid, &lid, 100, Some("r3 lid wording"), false),
                )
                .unwrap();
            {
                let conn = store.lock();
                conn.execute(
                    "INSERT INTO lid_pn_map (session, lid, pn) \
                     VALUES ('r3fix', '99887766554433@lid', ?1)",
                    params![pn.as_str()],
                )
                .unwrap();
            }
            store
                .upsert_message(
                    &session,
                    &msg("m1", &pn, &pn, 100, Some("r3 original wording"), false),
                )
                .unwrap();
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 WHERE id = 'm1' AND chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE messages SET edit_ts = 500_000 WHERE id = 'm1' AND chat_jid = ?1",
                params![lid.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r3fix', ?1, 'r3-alias-e', 'm1')",
                params![pn.as_str()],
            )
            .unwrap();
        }
        // This open marks the alias unproven (the chat is a
        // paired phone number chat through the other LID).
        let store = Store::open(&db).unwrap();
        let mut bodyless = msg("m1", &pn, &lid, 400, None, false);
        bodyless.sender_alt = Some(pn.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r3-alias-e".to_owned())),
            )
            .unwrap();
        assert!(!stored, "control: the bodyless delivery is refused");
        {
            let conn = store.lock();
            let pairs: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM lid_pn_map WHERE lid = ?1",
                    params![lid.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(pairs, 0, "a refused delivery must not teach a pairing");
            let mark: i64 = conn
                .query_row(
                    "SELECT edit_ts FROM messages WHERE id = 'm1' AND chat_jid = ?1",
                    params![pn.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                mark, 300_000,
                "a refused delivery must not merge or raise the watermark"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_an_address_only_edit_still_clears_a_shadowing_envelope_row() {
        // From the review of bac70d5: an edit addressed
        // through an alias, with the same id as its edit id,
        // adjudicates no alias (the round 3 address rule), so
        // the stale and landed branches skip recording and
        // confirming it. They also skipped the envelope
        // cleanup that runs for adjudicated aliases, leaving
        // a legacy envelope row under the edit id in place to
        // shadow the alias. The cleanup is not part of the
        // adjudication: it must run whenever the edit id is
        // distinct from the target. One message per branch.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-envelope-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        for (id, alias, body) in [
            ("m1", "r3-env-1", "r3 kept wording one"),
            ("m2", "r3-env-2", "r3 kept wording two"),
        ] {
            store
                .upsert_message(&session, &msg(id, &pn, &pn, 100, Some(body), false))
                .unwrap();
            store
                .upsert_message(&session, &msg(alias, &pn, &pn, 100, None, false))
                .unwrap();
        }
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1 WHERE id IN ('r3-env-1', 'r3-env-2')",
                [],
            )
            .unwrap();
            conn.execute(
                "UPDATE messages SET edited = 1, edit_ts = 300_000, body_ts = 300_000 \
                 WHERE id IN ('m1', 'm2')",
                [],
            )
            .unwrap();
            for (alias, id) in [("r3-env-1", "m1"), ("r3-env-2", "m2")] {
                conn.execute(
                    "INSERT INTO message_aliases \
                     (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                     VALUES ('r3fix', ?1, ?2, ?3, 1, 0)",
                    params![pn.as_str(), alias, id],
                )
                .unwrap();
            }
        }
        // Landed branch: the address-only edit at a newer key
        // applies to m1.
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("r3-env-1".to_owned()),
                "r3 corrected wording one",
                Some(&MessageId("r3-env-1".to_owned())),
                Some(400_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Applied);
        // Stale branch: the address-only edit at an older key
        // is refused for m2.
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("r3-env-2".to_owned()),
                "r3 older wording two",
                Some(&MessageId("r3-env-2".to_owned())),
                Some(200_000),
            )
            .unwrap();
        assert_eq!(outcome, EditOutcome::Stale);
        {
            let conn = store.lock();
            let envelopes: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM messages WHERE id IN ('r3-env-1', 'r3-env-2')",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                envelopes, 0,
                "both branches must clear the shadowing envelope row"
            );
            for alias in ["r3-env-1", "r3-env-2"] {
                let flags: (i64, i64) = conn
                    .query_row(
                        "SELECT unproven, confirmed FROM message_aliases \
                         WHERE alias_id = ?1",
                        params![alias],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .unwrap();
                assert_eq!(
                    flags,
                    (1, 0),
                    "control: the cleanup must not adjudicate the alias ({alias})"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_group_bodyless_delivery_is_not_refused_by_a_dm_alias() {
        // Round 3, fifth full review: the bodyless pre-check
        // probed the sender's own paired chats even for a
        // delivery in a group chat, where the alias gate never
        // looks: an unproven alias that happens to share the
        // delivery's id in the sender's direct chat refused a
        // valid group delivery. Pairing discovery still
        // learns the sender's pairing from the delivery; only
        // the refusal probes are scoped to the chats the
        // delivery's own alias decision can touch, which for
        // a group is the group chat alone.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-groupbodyless-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let group = Jid::parse("120363000000000000@g.us").unwrap();
        let sender_pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let sender_lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "INSERT INTO message_aliases \
                 (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                 VALUES ('r3fix', ?1, 'g1', 'some-other-message', 1, 0)",
                params![sender_pn.as_str()],
            )
            .unwrap();
        }
        let mut delivery = msg("g1", &group, &sender_lid, 400, None, false);
        delivery.sender_alt = Some(sender_pn.clone());
        let stored = store
            .upsert_edited_message(&session, &delivery, None)
            .unwrap();
        assert!(
            stored,
            "a group delivery must not be refused by an alias in the sender's direct chat"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_bodyless_alias_the_merge_would_confirm_is_not_refused_up_front() {
        // Round 3, fifth full review: the moved alias
        // pre-check refused a bodyless delivery whenever the
        // alias's phone number target was unknown, without
        // asking what the merge would do to the alias itself.
        // When the alias's own LID row is proven edited, the
        // merge confirms the alias before moving it, so the
        // in-transaction guard accepts the delivery; refusing
        // it up front diverged from that decision and blocked
        // the pairing as a side effect. The pre-check must
        // mirror the merge: refuse only when the alias would
        // still be unproven and unconfirmed after it.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-bodylessconfirm-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("r3 original wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &lid, &lid, 100, Some("r3 lid wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 WHERE id = 'm1' AND chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE messages SET edited = 1 WHERE id = 'm1' AND chat_jid = ?1",
                params![lid.as_str()],
            )
            .unwrap();
            // The alias sits unmarked in the LID chat: the
            // marking passes only ever mark aliases in phone
            // number chats, so this is the state the merge's
            // own classification decides.
            conn.execute(
                "INSERT INTO message_aliases \
                 (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                 VALUES ('r3fix', ?1, 'r3-alias-l', 'm1', 0, 0)",
                params![lid.as_str()],
            )
            .unwrap();
        }
        let mut bodyless = msg("r3-alias-l", &lid, &lid, 400, None, false);
        bodyless.sender_alt = Some(pn.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let _ = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r3-alias-l".to_owned())),
            )
            .unwrap();
        {
            let conn = store.lock();
            let pairs: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM lid_pn_map WHERE lid = ?1",
                    params![lid.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                pairs, 1,
                "a delivery the merge would accept must teach its pairing"
            );
            let flags: (i64, i64, String) = conn
                .query_row(
                    "SELECT unproven, confirmed, chat_jid FROM message_aliases \
                     WHERE alias_id = 'r3-alias-l'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            assert_eq!(
                flags,
                (0, 1, pn.as_str().to_owned()),
                "the merge must have confirmed the alias on its proven row and moved it"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_an_outgoing_bodyless_delivery_is_not_refused_by_the_own_alias() {
        // Round 3, fifth review follow-up: on an outgoing
        // direct delivery the sender pair is the account's
        // own LID and phone number, not the contact's. The
        // probe scoping must not treat the account's own
        // pairing as one of the delivery's chats: an unproven
        // alias sharing the delivery's id in the account's
        // own chat refused the contact's bodyless delivery.
        // The delivery is stored, and pairing discovery still
        // learns the account's own pairing from it.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-outgoingbodyless-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let own_pn = Jid::parse("628111222333@s.whatsapp.net").unwrap();
        let own_lid = Jid::parse("99887766554433@lid").unwrap();
        let contact_pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let contact_lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "INSERT INTO message_aliases \
                 (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                 VALUES ('r3fix', ?1, 's1', 'some-other-message', 1, 0)",
                params![own_pn.as_str()],
            )
            .unwrap();
        }
        let mut delivery = msg("s1", &contact_pn, &own_pn, 400, None, true);
        delivery.sender_alt = Some(own_lid.clone());
        delivery.recipient_alt = Some(contact_lid.clone());
        let stored = store
            .upsert_edited_message(&session, &delivery, None)
            .unwrap();
        assert!(
            stored,
            "an outgoing delivery must not be refused by an alias in the account's own chat"
        );
        {
            let conn = store.lock();
            let pairs: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM lid_pn_map WHERE lid = ?1 AND pn = ?2",
                    params![own_lid.as_str(), own_pn.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                pairs, 1,
                "pairing discovery must still learn the account's own pairing"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_keyed_discard_survives_an_unkeyed_record_for_the_same_body() {
        // Round 3, sixth full review: two merges can discard
        // the same body at the same key, once without a body
        // key (unkeyed) and once with one (keyed). The record
        // table keys on the body and key, so the second insert
        // collided with the first and was ignored, keeping
        // whichever classification arrived first: a keyed
        // discard could be masked by an earlier unkeyed
        // record, and a carried replay of that body would
        // then fall through instead of being refused. The
        // insert must keep the greater classification.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-keyedcollision-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid1 = Jid::parse("11223344556677@lid").unwrap();
        let lid2 = Jid::parse("22334455667788@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("x1", &pn, &pn, 100, Some("r3 kept wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("x1", &lid1, &lid1, 100, Some("r3 discarded wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 WHERE chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            // The first LID copy's body was never keyed; its
            // watermark came from receipt recovery.
            conn.execute(
                "UPDATE messages SET edited = 1, edit_ts = 300_000, body_ts = 0 \
                 WHERE chat_jid = ?1",
                params![lid1.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r3fix', ?1, 'r3-edit-e', 'x1')",
                params![pn.as_str()],
            )
            .unwrap();
        }
        let mut trigger = msg("x9", &lid1, &lid1, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        // The second LID form of the same contact holds the
        // same discarded body, this time keyed.
        store
            .upsert_message(
                &session,
                &msg("x1", &lid2, &lid2, 100, Some("r3 discarded wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = 1, edit_ts = 300_000, body_ts = 300_000 \
                 WHERE chat_jid = ?1",
                params![lid2.as_str()],
            )
            .unwrap();
        }
        let mut trigger = msg("x8", &lid2, &lid2, 400, Some("trigger body"), false);
        trigger.sender_alt = Some(pn.clone());
        store.upsert_message(&session, &trigger).unwrap();
        {
            let conn = store.lock();
            let keyed: i64 = conn
                .query_row(
                    "SELECT keyed FROM superseded_edits WHERE msg_id = 'x1'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                keyed, 1,
                "the keyed discard must win the collision with the unkeyed record"
            );
        }
        drop(store);
        let store = Store::open(&db).unwrap();
        let outcome = store
            .apply_edit_detailed(
                &session,
                &pn,
                &MessageId("x1".to_owned()),
                "r3 discarded wording",
                Some(&MessageId("r3-edit-e".to_owned())),
                Some(300_000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            EditOutcome::Duplicate,
            "the carried replay of the keyed discarded body must be refused"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_bodyless_delivery_teaching_a_second_lid_pairing_is_refused_up_front() {
        // Round 3, seventh full review: the contact has two
        // LID forms. The delivery arrives in the first LID
        // chat, which is already paired, and teaches the
        // second form's pairing through its sender. The
        // alias it is addressed through sits unmarked in the
        // second LID chat, targeting an unknown phone number
        // row: the merge that pairing commits would move and
        // mark it, and the in-transaction guard would refuse
        // the bodyless delivery, too late. The probe pairs
        // must include pairings whose phone number side is
        // the addressed conversation's canonical chat, not
        // only pairings involving the raw addressed JID.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-secondlid-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid1 = Jid::parse("11223344556677@lid").unwrap();
        let lid2 = Jid::parse("22334455667788@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("r3 original wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "INSERT INTO lid_pn_map (session, lid, pn) VALUES ('r3fix', ?1, ?2)",
                params![lid1.as_str(), pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 WHERE id = 'm1'",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r3fix', ?1, 'r3-alias-s', 'm1')",
                params![lid2.as_str()],
            )
            .unwrap();
        }
        // A bodyless delivery in the first LID chat,
        // addressed through the alias, sent from the second
        // LID form with the phone number as its alt.
        let mut bodyless = msg("r3-alias-s", &lid1, &lid2, 400, None, false);
        bodyless.sender_alt = Some(pn.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r3-alias-s".to_owned())),
            )
            .unwrap();
        assert!(!stored, "control: the bodyless delivery is refused");
        {
            let conn = store.lock();
            let pairs: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM lid_pn_map WHERE lid = ?1",
                    params![lid2.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(pairs, 0, "a refused delivery must not teach a pairing");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_bodyless_alias_the_merge_would_confirm_from_the_lid_side_is_accepted() {
        // Round 3, seventh full review: the same alias id is
        // recorded in both chats of a pairing the delivery
        // teaches: unproven in the phone number chat,
        // confirmed in the LID chat. The merge resolves the
        // collision in favour of the confirmation, so the
        // in-transaction bodyless guard accepts the delivery;
        // the pre-check, which looked only at the phone
        // number flags, refused it first and blocked the
        // pairing. For a delivery with no distinct edit id,
        // the pre-check must judge the address alias against
        // the state the merge produces.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-bodylessboth-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("r3 original wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 WHERE id = 'm1'",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases \
                 (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                 VALUES ('r3fix', ?1, 'r3-alias-b', 'm1', 1, 0)",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases \
                 (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                 VALUES ('r3fix', ?1, 'r3-alias-b', 'm1', 0, 1)",
                params![lid.as_str()],
            )
            .unwrap();
        }
        let mut bodyless = msg("r3-alias-b", &pn, &lid, 400, None, false);
        bodyless.sender_alt = Some(pn.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let _ = store
            .upsert_edited_message(&session, &bodyless, None)
            .unwrap();
        {
            let conn = store.lock();
            let pairs: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM lid_pn_map WHERE lid = ?1",
                    params![lid.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                pairs, 1,
                "a delivery the merge would accept must teach its pairing"
            );
            let flags: (i64, i64) = conn
                .query_row(
                    "SELECT unproven, confirmed FROM message_aliases \
                     WHERE chat_jid = ?1 AND alias_id = 'r3-alias-b'",
                    params![pn.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            // The merge resolves the collision to confirmed.
            // The unproven bit may stay set alongside it (the
            // both flags state): every consumer lets confirmed
            // win, which is the decision this test protects.
            assert_eq!(
                flags.1, 1,
                "the merge must have resolved the alias collision to confirmed"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_bodyless_alias_confirmed_by_the_merge_through_its_edited_lid_row() {
        // Round 3, eighth full review: the LID side alias is
        // not confirmed yet, but its LID row is proven
        // edited, so the merge confirms it there before
        // moving it and the collision resolves the phone
        // number alias to confirmed. The pre-check must
        // account for confirmation the merge produces, not
        // only confirmation already stored, and it must do
        // so for the address alias even when the delivery
        // names a fresh distinct edit id (which is judged
        // separately, on its own flags). One delivery per
        // edit id shape.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-bodylessmergeconfirm-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        for (id, alias, edit_id) in [
            ("m1", "r3-alias-c1", None),
            ("m2", "r3-alias-c2", Some("r3-fresh-e")),
        ] {
            let store = Store::open(&db).unwrap();
            store.register_session(&session, false).unwrap();
            store
                .upsert_message(
                    &session,
                    &msg(id, &pn, &pn, 100, Some("r3 original wording"), false),
                )
                .unwrap();
            store
                .upsert_message(
                    &session,
                    &msg(id, &lid, &lid, 100, Some("r3 lid wording"), false),
                )
                .unwrap();
            {
                let conn = store.lock();
                conn.execute(
                    "UPDATE messages SET edited = -1, edit_ts = 300_000 \
                     WHERE id = ?1 AND chat_jid = ?2",
                    params![id, pn.as_str()],
                )
                .unwrap();
                conn.execute(
                    "UPDATE messages SET edited = 1 WHERE id = ?1 AND chat_jid = ?2",
                    params![id, lid.as_str()],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO message_aliases \
                     (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                     VALUES ('r3fix', ?1, ?2, ?3, 1, 0)",
                    params![pn.as_str(), alias, id],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO message_aliases \
                     (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                     VALUES ('r3fix', ?1, ?2, ?3, 0, 0)",
                    params![lid.as_str(), alias, id],
                )
                .unwrap();
            }
            let mut bodyless = msg(alias, &pn, &lid, 400, None, false);
            bodyless.sender_alt = Some(pn.clone());
            bodyless.edit_timestamp_ms = Some(400_000);
            let edit_id_owned = edit_id.map(|edit| MessageId(edit.to_owned()));
            let _ = store
                .upsert_edited_message(&session, &bodyless, edit_id_owned.as_ref())
                .unwrap();
            {
                let conn = store.lock();
                let pairs: i64 = conn
                    .query_row("SELECT COUNT(*) FROM lid_pn_map", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(
                    pairs, 1,
                    "a delivery the merge would accept must teach its pairing ({id})"
                );
                let confirmed: i64 = conn
                    .query_row(
                        "SELECT confirmed FROM message_aliases \
                         WHERE chat_jid = ?1 AND alias_id = ?2",
                        params![pn.as_str(), alias],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    confirmed, 1,
                    "the merge must have confirmed the alias through its edited LID row ({id})"
                );
                conn.execute("DELETE FROM lid_pn_map", []).unwrap();
            }
            drop(store);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r3_a_bodyless_delivery_teaching_both_lid_pairings_is_refused_up_front() {
        // Round 3, eighth full review: neither LID form is
        // mapped yet. A delivery in the first form's chat
        // from the second form, with the phone number as its
        // sender alt, teaches both pairings at once. The
        // alias it is addressed through sits unmarked in the
        // second form's chat, targeting an unknown phone
        // number row: the first merge would move and mark
        // it, and the guard would refuse the delivery with
        // both pairings already committed. The probe pairs
        // must include every pairing that shares the
        // addressed conversation's phone number side, not
        // only pairings involving the addressed JID or the
        // already canonical chat.
        let dir = std::path::PathBuf::from(format!(
            "/tmp/whandlr-store-b22r3-bothlids-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("whandlr.db");
        let session = SessionId::new("r3fix").unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid1 = Jid::parse("11223344556677@lid").unwrap();
        let lid2 = Jid::parse("22334455667788@lid").unwrap();
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
        store
            .upsert_message(
                &session,
                &msg("m1", &pn, &pn, 100, Some("r3 original wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 WHERE id = 'm1'",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases (session, chat_jid, alias_id, canonical_id) \
                 VALUES ('r3fix', ?1, 'r3-alias-t', 'm1')",
                params![lid2.as_str()],
            )
            .unwrap();
        }
        let mut bodyless = msg("r3-alias-t", &lid1, &lid2, 400, None, false);
        bodyless.sender_alt = Some(pn.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r3-alias-t".to_owned())),
            )
            .unwrap();
        assert!(!stored, "control: the bodyless delivery is refused");
        {
            let conn = store.lock();
            let pairs: i64 = conn
                .query_row("SELECT COUNT(*) FROM lid_pn_map", [], |row| row.get(0))
                .unwrap();
            assert_eq!(pairs, 0, "a refused delivery must not teach any pairing");
            let alias_chat: String = conn
                .query_row(
                    "SELECT chat_jid FROM message_aliases WHERE alias_id = 'r3-alias-t'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                alias_chat,
                lid2.as_str(),
                "a refused delivery must not move the alias"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn b22r4_an_ignored_pairing_is_not_probed_for_a_bodyless_refusal() {
        // Round 4, permutation 1: the LID is already mapped to
        // PN1, so a pairing the delivery carries for a different
        // number PN2 is ignored by the (session, lid) primary
        // key and no merge into PN2 can happen. An unproven
        // alias in PN2's chat therefore says nothing about this
        // delivery: judged on the state the merges actually
        // produce, it lands in the mapped PN1 chat.
        let store = Store::open_in_memory().unwrap();
        let session = SessionId::new("r4fix").unwrap();
        store.register_session(&session, false).unwrap();
        let pn1 = Jid::parse("6285551111111@s.whatsapp.net").unwrap();
        let pn2 = Jid::parse("6285552222222@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        store
            .upsert_message(
                &session,
                &msg("target", &pn1, &pn1, 100, Some("r4 original wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "INSERT INTO lid_pn_map (session, lid, pn) VALUES ('r4fix', ?1, ?2)",
                params![lid.as_str(), pn1.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases \
                 (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                 VALUES ('r4fix', ?1, 'r4-edit-1', 'target', 1, 0)",
                params![pn2.as_str()],
            )
            .unwrap();
        }
        let mut bodyless = msg("target", &lid, &lid, 400, None, false);
        bodyless.sender_alt = Some(pn2.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r4-edit-1".to_owned())),
            )
            .unwrap();
        assert!(stored, "the delivery lands in the mapped PN1 chat");
        let conn = store.lock();
        let edited: i64 = conn
            .query_row(
                "SELECT edited FROM messages WHERE chat_jid = ?1 AND id = 'target'",
                params![pn1.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(edited, 1, "the mapped chat row is marked edited");
        let pairs: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM lid_pn_map WHERE pn = ?1",
                params![pn2.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(pairs, 0, "the ignored pairing is never created");
    }

    #[test]
    fn b22r4_an_ignored_pairing_control_without_the_pn2_alias() {
        // Control for the previous test: the same delivery
        // without the PN2 alias lands on the starting code too.
        let store = Store::open_in_memory().unwrap();
        let session = SessionId::new("r4fix").unwrap();
        store.register_session(&session, false).unwrap();
        let pn1 = Jid::parse("6285551111111@s.whatsapp.net").unwrap();
        let pn2 = Jid::parse("6285552222222@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        store
            .upsert_message(
                &session,
                &msg("target", &pn1, &pn1, 100, Some("r4 original wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "INSERT INTO lid_pn_map (session, lid, pn) VALUES ('r4fix', ?1, ?2)",
                params![lid.as_str(), pn1.as_str()],
            )
            .unwrap();
        }
        let mut bodyless = msg("target", &lid, &lid, 400, None, false);
        bodyless.sender_alt = Some(pn2.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r4-edit-1".to_owned())),
            )
            .unwrap();
        assert!(stored, "control: the delivery lands in the mapped PN1 chat");
    }

    #[test]
    fn b22r4_a_surviving_confirmed_alias_is_not_refused_by_the_moved_check() {
        // Round 4, permutation 2: a confirmed phone number
        // alias for the edit id survives the merge (the LID
        // copy is unmarked and is dropped on the collision, and
        // a confirmed alias is exempt from unproven marking),
        // so a bodyless delivery addressed through the alias
        // must not be refused over the LID copy the merge drops.
        let store = Store::open_in_memory().unwrap();
        let session = SessionId::new("r4fix").unwrap();
        store.register_session(&session, false).unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        store
            .upsert_message(
                &session,
                &msg("target", &pn, &pn, 100, Some("r4 original wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("target", &lid, &lid, 100, Some("r4 lid wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 \
                 WHERE id = 'target' AND chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases \
                 (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                 VALUES ('r4fix', ?1, 'r4-edit-2', 'target', 1, 1)",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases \
                 (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                 VALUES ('r4fix', ?1, 'r4-edit-2', 'target', 0, 0)",
                params![lid.as_str()],
            )
            .unwrap();
        }
        let mut bodyless = msg("r4-edit-2", &lid, &lid, 400, None, false);
        bodyless.sender_alt = Some(pn.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r4-edit-2".to_owned())),
            )
            .unwrap();
        assert!(stored, "the confirmed alias survives the merge and the edit lands");
        let conn = store.lock();
        let edited: i64 = conn
            .query_row(
                "SELECT edited FROM messages WHERE chat_jid = ?1 AND id = 'target'",
                params![pn.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(edited, 1, "the phone number row is marked edited");
    }

    #[test]
    fn b22r4_a_surviving_confirmed_alias_control_after_the_merge() {
        // Control for the previous test: the identical delivery
        // sent after the pairing was already learned (so the
        // merge already happened) is accepted on the starting
        // code too.
        let store = Store::open_in_memory().unwrap();
        let session = SessionId::new("r4fix").unwrap();
        store.register_session(&session, false).unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid = Jid::parse("11223344556677@lid").unwrap();
        store
            .upsert_message(
                &session,
                &msg("target", &pn, &pn, 100, Some("r4 original wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("target", &lid, &lid, 100, Some("r4 lid wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 \
                 WHERE id = 'target' AND chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases \
                 (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                 VALUES ('r4fix', ?1, 'r4-edit-2', 'target', 1, 1)",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases \
                 (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                 VALUES ('r4fix', ?1, 'r4-edit-2', 'target', 0, 0)",
                params![lid.as_str()],
            )
            .unwrap();
        }
        let mut seed = msg("seed", &lid, &lid, 50, Some("r4 seed wording"), false);
        seed.sender_alt = Some(pn.clone());
        store.learn_message_pairings(&session, &seed).unwrap();
        let mut bodyless = msg("r4-edit-2", &lid, &lid, 400, None, false);
        bodyless.sender_alt = Some(pn.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r4-edit-2".to_owned())),
            )
            .unwrap();
        assert!(stored, "control: the post merge delivery is accepted");
    }

    #[test]
    fn b22r4_a_second_pairing_that_confirms_the_shared_alias_is_not_refused() {
        // Round 4, permutation 3: one bodyless delivery teaches
        // two pairings. The shared alias sits unmarked in both
        // LID chats; judged on the first pairing alone it looks
        // refusable, but the second merge confirms it on its
        // proven (edited) row before moving it, and the
        // collision resolves the phone number alias to
        // confirmed, so the delivery lands.
        let store = Store::open_in_memory().unwrap();
        let session = SessionId::new("r4fix").unwrap();
        store.register_session(&session, false).unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid1 = Jid::parse("11223344556677@lid").unwrap();
        let lid2 = Jid::parse("22334455667788@lid").unwrap();
        store
            .upsert_message(
                &session,
                &msg("target", &pn, &pn, 100, Some("r4 original wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("target", &lid1, &lid1, 100, Some("r4 lid1 wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("target", &lid2, &lid2, 100, Some("r4 lid2 wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 \
                 WHERE id = 'target' AND chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE messages SET edited = 1 WHERE id = 'target' AND chat_jid = ?1",
                params![lid1.as_str()],
            )
            .unwrap();
            for lid in [&lid1, &lid2] {
                conn.execute(
                    "INSERT INTO message_aliases \
                     (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                     VALUES ('r4fix', ?1, 'r4-edit-3', 'target', 0, 0)",
                    params![lid.as_str()],
                )
                .unwrap();
            }
        }
        let mut bodyless = msg("r4-edit-3", &lid1, &lid2, 400, None, false);
        bodyless.sender_alt = Some(pn.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r4-edit-3".to_owned())),
            )
            .unwrap();
        assert!(stored, "the second merge confirms the shared alias and the edit lands");
        let conn = store.lock();
        let pairs: i64 = conn
            .query_row("SELECT COUNT(*) FROM lid_pn_map", [], |row| row.get(0))
            .unwrap();
        assert_eq!(pairs, 2, "both pairings are taught");
        let confirmed: i64 = conn
            .query_row(
                "SELECT confirmed FROM message_aliases \
                 WHERE chat_jid = ?1 AND alias_id = 'r4-edit-3'",
                params![pn.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(confirmed, 1, "the shared alias resolves to confirmed");
    }

    #[test]
    fn b22r4_a_second_pairing_control_without_the_unproven_side_alias() {
        // Control for the previous test: with the second LID
        // chat's alias removed, the same delivery lands and
        // teaches both pairings on the starting code too.
        let store = Store::open_in_memory().unwrap();
        let session = SessionId::new("r4fix").unwrap();
        store.register_session(&session, false).unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let lid1 = Jid::parse("11223344556677@lid").unwrap();
        let lid2 = Jid::parse("22334455667788@lid").unwrap();
        store
            .upsert_message(
                &session,
                &msg("target", &pn, &pn, 100, Some("r4 original wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("target", &lid1, &lid1, 100, Some("r4 lid1 wording"), false),
            )
            .unwrap();
        store
            .upsert_message(
                &session,
                &msg("target", &lid2, &lid2, 100, Some("r4 lid2 wording"), false),
            )
            .unwrap();
        {
            let conn = store.lock();
            conn.execute(
                "UPDATE messages SET edited = -1, edit_ts = 300_000 \
                 WHERE id = 'target' AND chat_jid = ?1",
                params![pn.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE messages SET edited = 1 WHERE id = 'target' AND chat_jid = ?1",
                params![lid1.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO message_aliases \
                 (session, chat_jid, alias_id, canonical_id, unproven, confirmed) \
                 VALUES ('r4fix', ?1, 'r4-edit-3', 'target', 0, 0)",
                params![lid1.as_str()],
            )
            .unwrap();
        }
        let mut bodyless = msg("r4-edit-3", &lid1, &lid2, 400, None, false);
        bodyless.sender_alt = Some(pn.clone());
        bodyless.edit_timestamp_ms = Some(400_000);
        let stored = store
            .upsert_edited_message(
                &session,
                &bodyless,
                Some(&MessageId("r4-edit-3".to_owned())),
            )
            .unwrap();
        assert!(stored, "control: the delivery lands");
        let conn = store.lock();
        let pairs: i64 = conn
            .query_row("SELECT COUNT(*) FROM lid_pn_map", [], |row| row.get(0))
            .unwrap();
        assert_eq!(pairs, 2, "control: both pairings are taught");
    }

    #[test]
    fn b22r4_lid_for_pn_returns_the_lowest_lid_regardless_of_insertion_order() {
        // The documented contract of lid_for_pn is the lowest
        // LID recorded for a phone number, so the result must
        // not depend on the order the mappings were inserted.
        let store = Store::open_in_memory().unwrap();
        let session = SessionId::new("r4fix").unwrap();
        store.register_session(&session, false).unwrap();
        let pn = Jid::parse("6285559876543@s.whatsapp.net").unwrap();
        let high = Jid::parse("22334455667788@lid").unwrap();
        let low = Jid::parse("11223344556677@lid").unwrap();
        store.record_lid_pn_pair(&session, &high, &pn).unwrap();
        store.record_lid_pn_pair(&session, &low, &pn).unwrap();
        assert_eq!(
            store.lid_for_pn(&session, &pn).unwrap(),
            Some(low.clone()),
            "the lowest LID wins regardless of insertion order"
        );
        assert_eq!(store.pn_for_lid(&session, &low).unwrap(), Some(pn.clone()));
        assert_eq!(
            store.lid_for_pn_unambiguous(&session, &pn).unwrap(),
            None,
            "two distinct LIDs stay ambiguous for the unambiguous variant"
        );
    }
}
