//! Per session actor: owns the adapter, the session file lock, the current
//! state, and event ordering (store first, then publish with the next seq).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use fs2::FileExt;
use tokio::sync::{broadcast, mpsc, oneshot};
use whandlr_core::{
    now_unix, BackoffReason, BusinessProfile, CatalogProduct, ContactInfo, EventKind, EventSink,
    GroupInfo, GroupJoinOutcome, Jid, JidKind, LabelInfo, MediaDownload, MessageId, MessageKind,
    MessageTarget, NewsletterInfo, NormalizedEvent, NormalizedMessage, OwnInfo, QuickReplyInfo,
    QuoteRef, ReadGroup, RegisteredCheck, SendOutcome, Seq, SessionId, SessionState, StopReason,
    WaError, WaPort,
};
use whandlr_store::{AuditEntry, OwnerBindOutcome, Store};
use whandlr_wa::{AdapterConfig, FakeHandle, WaAdapter};

use crate::{AdapterMode, PairingInfo, PAIRING_TTL_SECS};

pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub enum Command {
    Start {
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    Pair {
        phone: Option<String>,
        /// Start time of the daemon attempt this command belongs to,
        /// when the caller holds one. The actor binds its attempt
        /// lifetime to this instant so the actor and daemon TTL
        /// clocks share one start.
        started_unix: Option<i64>,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    PairRestart {
        phone: Option<String>,
        started_unix: Option<i64>,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    Stop {
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    Logout {
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    SendText {
        chat: Jid,
        text: String,
        quote: Option<QuoteRef>,
        reply: oneshot::Sender<Result<SendOutcome, WaError>>,
    },
    SendMedia {
        chat: Jid,
        path: PathBuf,
        kind: MessageKind,
        caption: Option<String>,
        reply: oneshot::Sender<Result<SendOutcome, WaError>>,
    },
    SendReaction {
        chat: Jid,
        message_id: MessageId,
        target: MessageTarget,
        emoji: String,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    MarkRead {
        chat: Jid,
        groups: Vec<ReadGroup>,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    Typing {
        chat: Jid,
        composing: bool,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    Catalog {
        business: Jid,
        reply: oneshot::Sender<Result<Vec<CatalogProduct>, WaError>>,
    },
    Profile {
        business: Jid,
        reply: oneshot::Sender<Result<BusinessProfile, WaError>>,
    },
    Labels {
        reply: oneshot::Sender<Result<Vec<LabelInfo>, WaError>>,
    },
    QuickReplies {
        reply: oneshot::Sender<Result<Vec<QuickReplyInfo>, WaError>>,
    },
    GroupInfo {
        group: Jid,
        reply: oneshot::Sender<Result<GroupInfo, WaError>>,
    },
    OwnInfo {
        reply: oneshot::Sender<Result<OwnInfo, WaError>>,
    },
    ContactCheck {
        phone: String,
        reply: oneshot::Sender<Result<RegisteredCheck, WaError>>,
    },
    ContactInfo {
        jid: Jid,
        reply: oneshot::Sender<Result<ContactInfo, WaError>>,
    },
    ContactAbout {
        jid: Jid,
        reply: oneshot::Sender<Result<Option<String>, WaError>>,
    },
    ContactPicture {
        jid: Jid,
        reply: oneshot::Sender<Result<Option<String>, WaError>>,
    },
    ContactDevices {
        jid: Jid,
        reply: oneshot::Sender<Result<Vec<Jid>, WaError>>,
    },
    ChatArchive {
        jid: Jid,
        archived: bool,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    ChatPin {
        jid: Jid,
        pinned: bool,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    ChatMute {
        jid: Jid,
        muted: bool,
        until_ms: Option<i64>,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    ChatLock {
        jid: Jid,
        locked: bool,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    ChatDelete {
        jid: Jid,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    ChatClear {
        jid: Jid,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    ChatSetEphemeral {
        jid: Jid,
        seconds: u32,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    ChatSetReadState {
        jid: Jid,
        read: bool,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    SendLocation {
        chat: Jid,
        lat: f64,
        lon: f64,
        name: Option<String>,
        reply: oneshot::Sender<Result<SendOutcome, WaError>>,
    },
    SendContactCard {
        chat: Jid,
        name: String,
        phone: String,
        reply: oneshot::Sender<Result<SendOutcome, WaError>>,
    },
    EditMessage {
        chat: Jid,
        message_id: MessageId,
        text: String,
        reply: oneshot::Sender<Result<SendOutcome, WaError>>,
    },
    RevokeMessage {
        chat: Jid,
        message_id: MessageId,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    PinMessage {
        chat: Jid,
        message_id: MessageId,
        target: MessageTarget,
        pinned: bool,
        duration_days: Option<u32>,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    ForwardMessage {
        from_chat: Jid,
        message_id: MessageId,
        to_chat: Jid,
        reply: oneshot::Sender<Result<SendOutcome, WaError>>,
    },
    StarMessage {
        chat: Jid,
        message_id: MessageId,
        target: MessageTarget,
        starred: bool,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    DownloadMedia {
        chat: Jid,
        message_id: MessageId,
        reply: oneshot::Sender<Result<MediaDownload, WaError>>,
    },
    GroupCreate {
        subject: String,
        participants: Vec<Jid>,
        reply: oneshot::Sender<Result<GroupInfo, WaError>>,
    },
    GroupAddParticipants {
        group: Jid,
        participants: Vec<Jid>,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    GroupRemoveParticipants {
        group: Jid,
        participants: Vec<Jid>,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    GroupSetAdmin {
        group: Jid,
        participants: Vec<Jid>,
        admin: bool,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    GroupSetSubject {
        group: Jid,
        subject: String,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    GroupSetDescription {
        group: Jid,
        description: String,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    GroupSetPicture {
        group: Jid,
        path: PathBuf,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    GroupInviteLink {
        group: Jid,
        revoke: bool,
        reply: oneshot::Sender<Result<String, WaError>>,
    },
    GroupJoin {
        target: String,
        reply: oneshot::Sender<Result<GroupJoinOutcome, WaError>>,
    },
    GroupLeave {
        group: Jid,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    GroupSetAnnounce {
        group: Jid,
        announce: bool,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    GroupSetLocked {
        group: Jid,
        locked: bool,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    PresenceSet {
        available: bool,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    PresenceSubscribe {
        jid: Jid,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    SendRecording {
        jid: Jid,
        recording: bool,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    BusinessUpdateProfile {
        jid: Jid,
        name: Option<String>,
        description: Option<String>,
        email: Option<String>,
        websites: Vec<String>,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    CatalogProduct {
        business: Jid,
        product_id: String,
        reply: oneshot::Sender<Result<CatalogProduct, WaError>>,
    },
    QuickReplySave {
        id: Option<String>,
        shortcut: String,
        text: String,
        reply: oneshot::Sender<Result<QuickReplyInfo, WaError>>,
    },
    QuickReplyDelete {
        id: String,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    LabelSave {
        id: Option<String>,
        name: String,
        color: Option<i64>,
        reply: oneshot::Sender<Result<LabelInfo, WaError>>,
    },
    LabelDelete {
        id: String,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    LabelAssign {
        label_id: String,
        chat: Jid,
        assigned: bool,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    StatusPostText {
        text: String,
        reply: oneshot::Sender<Result<SendOutcome, WaError>>,
    },
    StatusPostMedia {
        path: PathBuf,
        caption: Option<String>,
        reply: oneshot::Sender<Result<SendOutcome, WaError>>,
    },
    NewsletterList {
        reply: oneshot::Sender<Result<Vec<NewsletterInfo>, WaError>>,
    },
    NewsletterInfo {
        jid: Jid,
        reply: oneshot::Sender<Result<NewsletterInfo, WaError>>,
    },
    NewsletterSubscribe {
        jid: Jid,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
    NewsletterUnsubscribe {
        jid: Jid,
        reply: oneshot::Sender<Result<(), WaError>>,
    },
}

/// Shared identity of the live pairing attempt, held by both the
/// actor and the daemon. Every attempt the actor arms mints a new
/// generation here; the daemon vetoes that specific generation
/// when it settles that attempt failed or expired. A link only publishes
/// `pairing_success` when its generation is still the live one, so
/// a settled attempt can never be re-armed by a later command that
/// does not mint a generation of its own, and a fresh attempt never
/// inherits a settled attempt's presentation stamp or start time.
///
/// The generation counter is not the gate's own: the daemon owns
/// one counter and hands a clone to every gate it spawns, so
/// generations are unique for the daemon's whole lifetime and never
/// restart when an actor respawns. A veto captured from a settled
/// attempt on a dead actor therefore can never match the live mark
/// of an attempt armed on a respawned actor, even when the veto is
/// delivered through the respawned actor's re-resolved handle.
#[derive(Debug, Default)]
pub struct PairingGate {
    next_generation: Arc<AtomicU64>,
    live_generation: AtomicU64,
}

impl PairingGate {
    /// A gate with its own private counter. Only tests build one
    /// of these: production gates always share the daemon counter
    /// through `with_shared_counter`, so their generations can
    /// never restart at an actor respawn.
    #[cfg(test)]
    pub fn new() -> Self {
        Self::default()
    }

    /// A gate that mints generations from a shared counter, so no
    /// two gates built on it ever mint the same generation.
    pub fn with_shared_counter(next_generation: Arc<AtomicU64>) -> Self {
        Self {
            next_generation,
            live_generation: AtomicU64::new(0),
        }
    }

    /// Mint a new live generation, replacing any previous one.
    fn arm(&self) -> u64 {
        let generation = self.next_generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.live_generation.store(generation, Ordering::SeqCst);
        generation
    }

    fn is_live(&self, generation: u64) -> bool {
        generation != 0 && self.live_generation.load(Ordering::SeqCst) == generation
    }

    /// The generation that is live right now, or 0 when none is.
    /// The daemon reads this right after an attempt's start returns
    /// (the actor arms the attempt before answering its command, so
    /// the live generation at that point is that attempt's) and
    /// stores it on the attempt, so a later settle can veto exactly
    /// that generation and no other.
    pub fn live_generation(&self) -> u64 {
        self.live_generation.load(Ordering::SeqCst)
    }

    /// Consume the live mark for `generation`: returns true when it
    /// was still live, and clears it either way it matched.
    fn consume(&self, generation: u64) -> bool {
        self.live_generation
            .compare_exchange(generation, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Veto one specific generation: clear the live mark only when
    /// `generation` is still the live one. Returns true when it was.
    /// A veto that lands late, after a replacement attempt has armed
    /// its own generation, finds a different live generation and is
    /// a no-op, so a settle for a dead attempt can never kill the
    /// fresh attempt that replaced it. Generation 0 is never live,
    /// so vetoing it is always a no-op.
    pub fn veto(&self, generation: u64) -> bool {
        if generation == 0 {
            return false;
        }
        self.live_generation
            .compare_exchange(generation, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }
}

#[derive(Clone)]
pub struct ActorHandle {
    pub cmd_tx: mpsc::Sender<Command>,
    pub state: Arc<Mutex<SessionState>>,
    pub pairing: Arc<Mutex<PairingInfo>>,
    /// Shared attempt identity and veto for the `pairing_success`
    /// event; see `PairingGate`.
    pub pairing_gate: Arc<PairingGate>,
    /// Join handle of the actor task, shared so the daemon can wait for
    /// the actor to finish (and abort it when it does not) on stop.
    pub join: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

impl ActorHandle {
    /// True once the actor task has finished, for example because it
    /// could not take the per session file lock at startup.
    pub fn is_finished(&self) -> bool {
        match lock(&self.join).as_ref() {
            Some(join) => join.is_finished(),
            None => self.cmd_tx.is_closed(),
        }
    }
}

pub struct SessionActor {
    id: SessionId,
    mode: AdapterMode,
    session_dir: PathBuf,
    store: Arc<Store>,
    hub: broadcast::Sender<NormalizedEvent>,
    fake_handles: Arc<Mutex<HashMap<SessionId, FakeHandle>>>,
    state_shared: Arc<Mutex<SessionState>>,
    pairing_shared: Arc<Mutex<PairingInfo>>,
    adapter: Option<WaAdapter>,
    pair_phone: Option<String>,
    /// True while a daemon pairing attempt is in flight: set by the
    /// Pair and PairRestart commands, which are the only commands
    /// that begin an attempt. The actor's own reconnects never set
    /// this, so a retry after a failed attempt cannot re-arm it.
    pairing_armed: bool,
    /// Generation of the current attempt in the shared gate. The
    /// presentation stamp and the start time below belong to this
    /// generation only: arming a new attempt replaces the generation
    /// and clears both, so nothing stale can leak across attempts.
    pairing_generation: u64,
    /// When the current attempt began. The actor turns a link into
    /// the single `pairing_success` event subscribers wait for, and
    /// only inside the attempt lifetime (PAIRING_TTL_SECS from this
    /// start): after that the daemon may already report the attempt
    /// expired, so a late link must not fire it. The daemon binds
    /// its attempt to the same start: `start_pairing` passes its
    /// `started_unix` into the Pair and PairRestart commands, so
    /// both TTL clocks run from one instant instead of the actor
    /// clock running from whenever a payload happened to land.
    pairing_started_at: Option<i64>,
    /// When the current attempt's connect first presented a pairing
    /// payload. Only its presence matters: a link with no
    /// presentation for its own generation is a plain reconnect.
    pairing_presented_at: Option<i64>,
    /// Shared attempt identity: the actor mints a generation when
    /// an attempt is armed, and the daemon vetoes it when it
    /// settles that attempt failed or expired, so a link that
    /// arrives after the settle cannot fire `pairing_success` for
    /// a dead attempt, and no later command can revive the settled
    /// generation.
    pairing_gate: Arc<PairingGate>,
    state: SessionState,
    seq: u64,
    seq_high_water: Arc<Mutex<HashMap<SessionId, u64>>>,
    attempt: u32,
    /// Daemon audit key, used for the content hash of the owner bind
    /// audit row this actor writes when pairing completes.
    audit_key: [u8; 32],
    event_tx: mpsc::Sender<NormalizedEvent>,
    event_rx: mpsc::Receiver<NormalizedEvent>,
    cmd_rx: mpsc::Receiver<Command>,
}

/// Map a persisted session state name to the actor's starting state.
/// Only the terminal states survive a respawn: a session that was
/// logged out or stopped must not silently come back as Created, or
/// the daemon view would disagree with the store and a logged out
/// session could be started instead of re-paired. Every transient
/// state (created, pairing, connecting, online, backoff, unknown)
/// restarts as Created.
/// The starting seq for a respawned actor: whichever of the persisted
/// and in-memory high-water values is further ahead.
pub fn merge_seq(persisted: u64, memory: u64) -> u64 {
    persisted.max(memory)
}

/// What the persist step hands the publisher: the message to
/// publish, the stored row it came from when known, that row's
/// publication-mark sequence, and the chat the row is filed
/// under, as `persist_incoming_message` documents.
type PersistedMessage = (NormalizedMessage, Option<MessageId>, i64, Jid);

/// Persist one incoming message with the edit routing applied:
/// a delivery carrying an edit signal is an edit of a stored
/// message, not a new message, so it is routed to `apply_edit` so
/// a genuine later edit lands even on a row an earlier edit
/// already marked, which an upsert would read as a stale replay
/// and drop. Any pairing the delivery carries is learned before
/// the target is resolved, so an edit arriving under the LID
/// thread before the pairing is known still lands on the phone
/// number row. An edit whose target was never stored falls back
/// to storing the edited body under the target id, recorded as
/// an edit (marker set, edit alias recorded), so the original
/// delivery that arrives later is read as a stale redelivery of
/// a marked row instead of overwriting the edited body. A
/// secret encrypted edit carries no readable body (decrypting it
/// needs the edited message's stored secret, which whandlr does
/// not keep), so nothing is stored for it and the envelope must
/// not become a message of its own; the pairings it carries are
/// still learned, exactly as on the applied edit path, so a
/// bodyless edit can be the delivery that merges the threads.
/// Edits are applied with the delivery's own stanza timestamp as
/// the ordering key, so an edit that was made earlier cannot
/// overwrite a later edit whichever path persists it first. An
/// edit applies only when its sender authored the stored
/// target: a non-author edit delivery is refused whole, with
/// nothing stored and nothing published, whichever legacy form
/// (protocol envelope or stanza attribute) it arrived in.
/// Returns the message to publish, or `None` when nothing may be
/// published (a bodyless edit, a delivery the store refused, or a
/// duplicate whose row owes no announcement). A duplicate whose
/// row still owes one publishes the stored row, so a redelivery
/// surfaces an edit whose first publish never reached the hub,
/// or a survivor a merge marked pending.
/// For an applied edit the message to publish is the delivery
/// with its body, kind, and media taken from the stored row, so
/// subscribers receive the message as the store holds it: a text
/// form edit of an image stores the new caption and keeps the
/// image, and the event must announce that image, not the text
/// form as received. Shared by the actor's event route and the
/// adapter channel overflow fallback, so both paths persist
/// edits the same way. The second element is the stored row
/// the message came from, when present, resolved inside the
/// transaction that wrote or read it: the publisher
/// acknowledges exactly that row, and never resolves the edit
/// target again after persistence, where another writer could
/// have inserted an alias that redirects the acknowledgement
/// to another row. It is absent only on the persist only route,
/// which publishes nothing. The third element is the row's
/// publication-mark sequence as the persist's own transaction
/// left it: the caller binds its clear to it, so a merge that
/// (re)marks the row after the persist cannot have its mark
/// cleared by this event's ack. It is 0 on the persist only
/// route, which publishes nothing and clears nothing. The fourth
/// element is the chat the row is filed under as the persist's
/// own transaction left it, for a plain delivery: the caller
/// binds its clear to it instead of looking the canonical chat
/// up again after the persist returns, where a pairing learned
/// in between would redirect the clear onto a row the persist
/// never saw. An edit delivery still reports the canonical chat
/// looked up after its persist returns, as before: the edit
/// entry points do not return it, so the same window stays open
/// for edits until they do. On the persist only route the fourth
/// element is the delivery chat, which no caller uses.
fn persist_incoming_message(
    store: &Store,
    session: &SessionId,
    message: &NormalizedMessage,
) -> Result<Option<PersistedMessage>, whandlr_store::StoreError> {
    persist_incoming_message_impl(store, session, message, true)
}

/// The persist half of `persist_incoming_message` for the
/// overflow fallback, which publishes nothing: the edit writes
/// run through the outcome only store entry points, so they do
/// not perform or depend on the snapshot read the publishing
/// route needs.
fn persist_incoming_message_only(
    store: &Store,
    session: &SessionId,
    message: &NormalizedMessage,
) -> Result<(), whandlr_store::StoreError> {
    persist_incoming_message_impl(store, session, message, false)?;
    Ok(())
}

fn persist_incoming_message_impl(
    store: &Store,
    session: &SessionId,
    message: &NormalizedMessage,
    want_snapshot: bool,
) -> Result<Option<PersistedMessage>, whandlr_store::StoreError> {
    if let Some(edit_of) = &message.edit_of {
        let body = match message.body.as_deref() {
            Some(body) => body,
            None => {
                store.learn_message_pairings(session, message)?;
                tracing::warn!(
                    session = %session,
                    target = %edit_of.0,
                    "incoming secret encrypted edit cannot be decrypted without the edited message secret; edit not applied"
                );
                return Ok(None);
            }
        };
        let edit_id = if edit_of == &message.id {
            None
        } else {
            Some(&message.id)
        };
        store.learn_message_pairings(session, message)?;
        // The delivery describes the edited message in full, media
        // included, and the store applies the delivery's kind and
        // media alongside the body when it carries them. What
        // subscribers receive is the message as the edit's own
        // transaction left it, which the store returns with the
        // outcome: a delivery that carries no media description
        // leaves the stored kind and media standing, and the
        // event announces those, not the form the delivery
        // arrived in, and never a later edit's content picked up
        // by a separate read. The delivery sender rides along
        // as the edit author: the store applies the edit only
        // when that sender authored the stored target, so a
        // non-author edit delivery cannot replace another
        // member's body.
        let author = whandlr_store::EditAuthor::from_message(message);
        let (outcome, snapshot, seq) = if want_snapshot {
            store.apply_edit_delivery_snapshot_from(
                session,
                &message.chat_jid,
                edit_of,
                body,
                edit_id,
                Some(message.edit_order_key()),
                message.kind,
                message.media.as_ref(),
                &author,
            )?
        } else {
            (
                store.apply_edit_delivery_from(
                    session,
                    &message.chat_jid,
                    edit_of,
                    body,
                    edit_id,
                    Some(message.edit_order_key()),
                    message.kind,
                    message.media.as_ref(),
                    &author,
                )?,
                None,
                0,
            )
        };
        match outcome {
            whandlr_store::EditOutcome::Applied => {
                // Without a snapshot (the persist only route)
                // the delivery itself stands in; that route
                // publishes nothing, so the value is discarded,
                // and no row id is known to return with it. The
                // chat is looked up after the edit's persist
                // returns, as before: the edit entry points do
                // not return the chat the persist saw, so the
                // same window stays open for edits until they do.
                // An edit over a fallback row whose authorship
                // the original has not arbitrated yet is stored
                // but held unpublished: the row may be a
                // non-author forgery claiming the target id, and
                // the original's arrival publishes the outcome.
                if snapshot
                    .as_ref()
                    .is_some_and(|stored| stored.author_unproven)
                {
                    return Ok(None);
                }
                let chat = store.canonical_chat(session, &message.chat_jid);
                return Ok(match snapshot {
                    Some(stored) => Some((
                        event_message(message, &stored),
                        Some(stored.id.clone()),
                        seq,
                        chat,
                    )),
                    None => Some((message.clone(), None, seq, chat)),
                });
            }
            // A stale edit changed nothing in the store, so the
            // delivery is not published: subscribers must not see
            // a body the store refused. A duplicate changed
            // nothing either, but its row may still owe an
            // announcement (a merge marked it, or the edit's own
            // publish never reached the hub): the store returns
            // the stored row with the outcome when that is so,
            // and the redelivery publishes exactly that stored
            // content, never the redelivered body.
            whandlr_store::EditOutcome::Stale => return Ok(None),
            // A non-author edit is refused whole: no body was
            // stored, nothing is published, and the fallback
            // below must not store the forged body under the
            // target id either. The pairing the delivery carries
            // was still learned above: it is server stamped
            // identity information, and learning it before the
            // check is what lets the check judge both identity
            // forms and the merged thread.
            whandlr_store::EditOutcome::Refused => {
                tracing::warn!(
                    session = %session,
                    target = %edit_of.0,
                    "incoming edit sender is not the stored message author; edit refused"
                );
                return Ok(None);
            }
            // An edit conflicting only with an unproven fallback
            // row is retained as a claim for the original's
            // arbitration: nothing publishes now, and the
            // original's arrival applies it when its sender
            // authored the original.
            whandlr_store::EditOutcome::Deferred => {
                tracing::warn!(
                    session = %session,
                    target = %edit_of.0,
                    "incoming edit conflicts with an unproven fallback row; held for the original to arbitrate"
                );
                return Ok(None);
            }
            whandlr_store::EditOutcome::Duplicate => {
                // A recovered announcement for a row whose
                // authorship is still unproven stays held, as on
                // the applied path above.
                if snapshot
                    .as_ref()
                    .is_some_and(|stored| stored.author_unproven)
                {
                    return Ok(None);
                }
                // The chat is looked up after the edit's persist
                // returns, as on the applied path above.
                let chat = store.canonical_chat(session, &message.chat_jid);
                return Ok(snapshot.map(|stored| {
                    (
                        event_message(message, &stored),
                        Some(stored.id.clone()),
                        seq,
                        chat,
                    )
                }));
            }
            whandlr_store::EditOutcome::Missing => {}
        }
        let mut fallback = message.clone();
        fallback.id = edit_of.clone();
        fallback.edit_of = None;
        // One store operation, one transaction: the insert, the
        // edited marker and the alias commit together, so the
        // fallback row can never be left unmarked. The fallback
        // reports whether this edit's body was stored, with the
        // row as its transaction left it: a refusal (a newer edit
        // landed in between, or this edit already landed)
        // publishes nothing, exactly like the stale path above.
        let (stored, snapshot, seq) = if want_snapshot {
            store.upsert_edited_message_snapshot(session, &fallback, edit_id)?
        } else {
            (
                store.upsert_edited_message(session, &fallback, edit_id)?,
                None,
                0,
            )
        };
        if stored {
            // A fallback row the original has not arbitrated
            // yet is stored under the edit sender but held
            // unpublished, as on the applied path above: the
            // original's arrival publishes the edited body when
            // it confirms the author, or itself as the
            // correction when it displaces a forgery.
            if snapshot.as_ref().is_some_and(|row| row.author_unproven) {
                return Ok(None);
            }
            // The chat is looked up after the edit's persist
            // returns, as before: the edit entry points do not
            // return the chat the persist saw, so the same
            // window stays open for edits until they do.
            let chat = store.canonical_chat(session, &message.chat_jid);
            return Ok(match snapshot {
                Some(row) => Some((
                    event_message(message, &row),
                    Some(row.id.clone()),
                    seq,
                    chat,
                )),
                None => Some((message.clone(), None, seq, chat)),
            });
        }
        return Ok(None);
    }
    // A plain delivery publishes only when its body, kind, and
    // media are the ones now stored: a replay whose content a
    // marked edit rejected must not be published with content
    // the store does not hold. A delivery the store did not
    // take whole can still have changed the stored content (a
    // redelivery completing a marked row's inherited media
    // description): that committed enrichment publishes with
    // the stored content, like an applied edit.
    // The chat the row is filed under comes back with the
    // snapshot on the publishing route, bound to the persist's
    // own transaction: a pairing learned after this call returns
    // cannot redirect the clear that follows the send onto a row
    // the persist never saw. The persist only route publishes
    // nothing, so it reports the delivery chat, which no caller
    // uses.
    let (stored, enriched, seq, chat) = if want_snapshot {
        store.upsert_message_snapshot_with_canonical_chat(session, message)?
    } else {
        (
            store.upsert_message(session, message)?,
            None,
            0,
            message.chat_jid.clone(),
        )
    };
    if stored {
        return Ok(Some((message.clone(), Some(message.id.clone()), seq, chat)));
    }
    if let Some(snapshot) = enriched {
        return Ok(Some((
            event_message(message, &snapshot),
            Some(snapshot.id.clone()),
            seq,
            chat,
        )));
    }
    Ok(None)
}

/// The message to publish for an applied edit: the delivery,
/// with its body, kind, and media taken from the row as the
/// edit's own transaction left it, so every content field
/// subscribers read is the stored one for this edit. The
/// delivery's own identity (its id, its edit reference, its
/// timestamps) stands, so the event names the edit it always
/// named.
fn event_message(
    delivered: &NormalizedMessage,
    stored: &whandlr_store::EditSnapshot,
) -> NormalizedMessage {
    let mut published = delivered.clone();
    published.body = stored.body.clone();
    published.kind = stored.kind;
    published.media = stored.media.clone();
    published
}

pub fn initial_state_from_persisted(persisted: Option<&str>) -> SessionState {
    match persisted {
        Some("logged_out") => SessionState::LoggedOut,
        Some("stopped") => SessionState::Stopped {
            reason: StopReason::User,
        },
        _ => SessionState::Created,
    }
}

impl SessionActor {
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        id: SessionId,
        mode: AdapterMode,
        session_dir: PathBuf,
        store: Arc<Store>,
        hub: broadcast::Sender<NormalizedEvent>,
        fake_handles: Arc<Mutex<HashMap<SessionId, FakeHandle>>>,
        seq_high_water: Arc<Mutex<HashMap<SessionId, u64>>>,
        audit_key: [u8; 32],
        pairing_gate_counter: Arc<AtomicU64>,
    ) -> ActorHandle {
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let (event_tx, event_rx) = mpsc::channel(256);
        let initial_state = initial_state_from_persisted(
            store
                .session(&id)
                .ok()
                .flatten()
                .map(|record| record.state)
                .as_deref(),
        );
        let state_shared = Arc::new(Mutex::new(initial_state));
        let pairing_shared = Arc::new(Mutex::new(PairingInfo::default()));
        let pairing_gate = Arc::new(PairingGate::with_shared_counter(pairing_gate_counter));
        // Resume the event sequence where the previous actor (or daemon
        // process) left it, so seq stays monotonic across respawns.
        // The daemon's in-memory high-water mark covers the case where
        // the persisted value is stale or its write failed.
        let persisted_seq = store.last_seq(&id).unwrap_or(0);
        let memory_seq = lock(&seq_high_water).get(&id).copied().unwrap_or(0);
        let seq = merge_seq(persisted_seq, memory_seq);
        let actor = Self {
            id,
            mode,
            session_dir,
            store,
            hub,
            fake_handles,
            state_shared: Arc::clone(&state_shared),
            pairing_shared: Arc::clone(&pairing_shared),
            adapter: None,
            pair_phone: None,
            pairing_armed: false,
            pairing_generation: 0,
            pairing_started_at: None,
            pairing_presented_at: None,
            pairing_gate: Arc::clone(&pairing_gate),
            state: initial_state,
            seq,
            seq_high_water,
            attempt: 0,
            audit_key,
            event_tx,
            event_rx,
            cmd_rx,
        };
        // Build the fake adapter eagerly so its handle is available
        // for test controls (such as holding a pairing attempt)
        // before the first connect runs.
        let mut actor = actor;
        if mode == AdapterMode::Fake {
            actor.ensure_adapter();
        }
        let join = tokio::spawn(async move {
            actor.run().await;
        });
        ActorHandle {
            cmd_tx,
            state: state_shared,
            pairing: pairing_shared,
            pairing_gate,
            join: Arc::new(Mutex::new(Some(join))),
        }
    }

    /// Begin a new pairing attempt: mint a fresh generation in the
    /// shared gate and clear every per attempt mark, so the new
    /// attempt can never inherit a predecessor's presentation stamp
    /// or start time. `started_unix` is the daemon attempt's start
    /// when the caller holds one, binding both TTL clocks to it.
    fn arm_new_attempt(&mut self, started_unix: Option<i64>) {
        let started = started_unix.unwrap_or_else(now_unix);
        self.pairing_generation = self.pairing_gate.arm();
        self.pairing_armed = true;
        self.pairing_started_at = Some(started);
        self.pairing_presented_at = None;
    }

    /// End the current attempt without linking, and veto its
    /// generation so a late link for it can never fire.
    fn end_attempt(&mut self) {
        let generation = self.pairing_generation;
        self.pairing_armed = false;
        self.pairing_generation = 0;
        self.pairing_started_at = None;
        self.pairing_presented_at = None;
        self.pairing_gate.veto(generation);
    }

    fn set_state(&mut self, state: SessionState) {
        // Enforce the state machine: an adapter supplied state that is
        // not a legal transition from the current state is ignored.
        if !self.state.can_transition_to(&state) {
            return;
        }
        let previous = self.state;
        self.state = state;
        *lock(&self.state_shared) = state;
        if previous != SessionState::Online && state == SessionState::Online {
            // Pairing is complete: drop any QR code or pairing code so
            // a stale payload can never be served for this session.
            *lock(&self.pairing_shared) = PairingInfo::default();
        }
        let _ = self.store.set_session_state(&self.id, state.name(), None);
    }

    /// Publish the current state as a connection event. Adapter
    /// driven transitions arrive as adapter events, but stop and
    /// logout shut the adapter down first, so without this the hub
    /// would never report the session going offline.
    fn publish_connection_state(&mut self) {
        let mut event = NormalizedEvent::new(self.id.clone(), EventKind::Connection, now_unix());
        event.state = Some(self.state);
        self.publish(event);
    }

    /// Publish a just-sent text as a `message_new` event, so event
    /// subscribers and `wait_new_message` callers see own sends the
    /// same way they see incoming messages. The event goes through
    /// the normal path (store first, then publish). Without a known
    /// own JID there is no truthful sender for the record, so
    /// nothing is published, mirroring the daemon's stored record
    /// of a send.
    fn publish_own_text(
        &mut self,
        chat: &Jid,
        text: &str,
        quote: Option<&QuoteRef>,
        outcome: &SendOutcome,
    ) {
        let own_jid = match self.store.session(&self.id) {
            Ok(Some(record)) => record.own_jid,
            _ => None,
        };
        let Some(sender_jid) = own_jid else {
            tracing::warn!(
                session = %self.id,
                "skipping the event for a sent message: own jid unknown"
            );
            return;
        };
        let message = NormalizedMessage {
            id: outcome.message_id.clone(),
            chat_jid: chat.clone(),
            sender_jid,
            timestamp_unix: outcome.timestamp_unix,
            kind: MessageKind::Text,
            body: Some(text.to_owned()),
            media: None,
            is_from_me: true,
            quoted_id: quote.map(|quote| quote.message_id.clone()),
            sender_alt: None,
            recipient_alt: None,
            edit_of: None,
            edit_timestamp_ms: None,
        };
        let mut event = NormalizedEvent::new(
            self.id.clone(),
            EventKind::MessageNew,
            message.timestamp_unix,
        );
        event.message = Some(message);
        self.handle_event(event);
    }

    fn publish(&mut self, mut event: NormalizedEvent) -> bool {
        self.seq += 1;
        event.seq = Seq(self.seq);
        // Update the in-memory high-water mark first: even when the
        // store write below fails, a respawn inside this daemon will
        // resume past this seq instead of reusing it.
        {
            let mut high_water = lock(&self.seq_high_water);
            let entry = high_water.entry(self.id.clone()).or_insert(0);
            if self.seq > *entry {
                *entry = self.seq;
            }
        }
        if self.store.set_last_seq(&self.id, self.seq).is_err() {
            tracing::warn!(
                session = %self.id,
                "failed to persist last event seq; in-memory high-water mark retained"
            );
        }
        // Pairing payloads are secrets: they live only in the actor's
        // pairing slot, which the daemon hands to local and admin
        // callers in a pairing start response. The broadcast copy is
        // redacted so hub subscribers (any token with session access,
        // for example over the websocket) never receive a live QR
        // payload or pairing code.
        let outbound = if matches!(event.kind, EventKind::PairingQr | EventKind::PairingCode) {
            let mut redacted = event.clone();
            redacted.text = None;
            redacted
        } else {
            event
        };
        // Whether any subscriber received the event: a broadcast
        // send fails when no receiver is subscribed, and the
        // caller that promised a publication must know.
        self.hub.send(outbound).is_ok()
    }

    fn handle_event(&mut self, event: NormalizedEvent) {
        match event.kind {
            EventKind::MessageNew => {
                let mut event = event;
                // The stored row the published event describes,
                // captured while the delivery is in scope: the
                // row id the persist step returns with the
                // message, resolved inside the transaction that
                // wrote or read the row, so the acknowledgement
                // names exactly the row the event announced. The
                // chat comes back with the persist call, bound to
                // the persist's own transaction for a plain
                // delivery: it is the form the store filed the
                // row under, so a pairing learned by another
                // delivery after the persist cannot redirect the
                // clear that follows the send onto a row the
                // persist never saw. A plain delivery that
                // teaches a pairing itself still reports the
                // phone number thread, since the persist resolved
                // it after inserting the pairing; only a pairing
                // learned after the persist leaves the delivery
                // chat standing, and clearing under it then
                // matches no row, which is the point: the merged
                // row keeps its mark. An edit delivery still
                // reports the chat looked up after its persist
                // returns, as before. The row id is never
                // resolved again after persistence: another
                // writer could insert an alias between the two
                // store calls and redirect the acknowledgement
                // to another row. When the persist step returns
                // no row id (only the persist only route does),
                // the literal target stands in; the publishing
                // route always returns one. The sequence binds
                // the clear to the mark instance the persist
                // observed.
                let mut published_row: Option<(Jid, MessageId, i64)> = None;
                if let Some(message) = event.message.clone() {
                    // Store first: an event whose message cannot
                    // be persisted is not published, so subscribers
                    // never see a message the store does not have.
                    // A bodyless edit envelope stores nothing, so
                    // it is not published either: subscribers
                    // cannot rely on the store for an event that
                    // names a message the store never recorded.
                    // What is published is the message as the
                    // store holds it, which the persist step
                    // returns.
                    let (published_row_id, seq, chat_jid) =
                        match persist_incoming_message(&self.store, &self.id, &message) {
                            Ok(Some((stored, row_id, seq, chat))) => {
                                event.message = Some(stored);
                                (row_id, seq, chat)
                            }
                            Ok(None) => return,
                            Err(err) => {
                                let kind = match &err {
                                    whandlr_store::StoreError::Sqlite(_) => "sqlite",
                                    whandlr_store::StoreError::Json(_) => "json",
                                    whandlr_store::StoreError::NotFound(_) => "not_found",
                                    whandlr_store::StoreError::TooBroad(_) => "too_broad",
                                    whandlr_store::StoreError::InvalidPath(_) => "invalid_path",
                                };
                                tracing::error!(
                                    session = %self.id,
                                    error_kind = kind,
                                    "failed to persist incoming message; event not published"
                                );
                                return;
                            }
                        };
                    let row_id = published_row_id.unwrap_or_else(|| {
                        message
                            .edit_of
                            .clone()
                            .unwrap_or_else(|| message.id.clone())
                    });
                    // The published event names the same thread as
                    // the acknowledgement below: the chat the
                    // persist reported, the thread the row lives
                    // in. A delivery can arrive under the
                    // pre-merge form of the chat while the row
                    // already sits under the canonical form, and
                    // the event keeps the delivery's chat unless
                    // it is rewritten here. A subscriber waiting
                    // on the canonical thread would then never
                    // match the event, and the mark still clears
                    // under the canonical chat after the send, so
                    // the update would stay invisible until the
                    // history was reloaded. The pre-merge thread
                    // no longer exists once the threads merge, so
                    // no subscriber waits on it.
                    if let Some(stored) = event.message.as_mut() {
                        stored.chat_jid = chat_jid.clone();
                    }
                    published_row = Some((chat_jid, row_id, seq));
                }
                // The published content, captured before the send
                // consumes the event: the event message carries
                // the stored row's body, kind, and media.
                let published_content = event.message.clone();
                let sent = self.publish(event);
                // The publication mark is cleared only after a
                // successful hub send, and only when the row still
                // holds the published content and the mark instance
                // this event's snapshot observed: the row can
                // change between the persist call and this clear,
                // and an older event must not erase a newer
                // merge's mark. A failed send keeps the mark, so a
                // later redelivery can publish the merged row. A
                // failed clear only republishes the current
                // content on the next redelivery, so it warns
                // instead of failing the event.
                if sent {
                    if let (Some((chat_jid, row_id, seq)), Some(published)) =
                        (published_row, published_content)
                    {
                        if let Err(err) = self.store.clear_pending_publish(
                            &self.id,
                            &chat_jid,
                            &row_id,
                            published.body.as_deref(),
                            published.kind,
                            published.media.as_ref(),
                            seq,
                        ) {
                            let kind = match &err {
                                whandlr_store::StoreError::Sqlite(_) => "sqlite",
                                whandlr_store::StoreError::Json(_) => "json",
                                whandlr_store::StoreError::NotFound(_) => "not_found",
                                whandlr_store::StoreError::TooBroad(_) => "too_broad",
                                whandlr_store::StoreError::InvalidPath(_) => "invalid_path",
                            };
                            tracing::warn!(
                                session = %self.id,
                                error_kind = kind,
                                "failed to clear pending publish mark after publishing; a later redelivery will republish"
                            );
                        }
                    }
                }
            }
            EventKind::Connection => {
                let reported = event.state;
                if let Some(state) = reported {
                    self.set_state(state);
                }
                self.publish(event);
                if reported == Some(SessionState::Online) && self.state == SessionState::Online {
                    // The connect that presented a payload for a
                    // daemon pairing attempt has linked. Publish
                    // exactly one pairing_success, and only when this
                    // link's generation is still the live one: a
                    // generation the daemon settled can never fire,
                    // and no command can revive it. The lifetime runs
                    // from the attempt start, the same instant the
                    // daemon TTL runs from, so the two clocks cannot
                    // disagree about expiry. The mark is consumed
                    // here either way, and a reconnect of an already
                    // linked session never arms it, so this cannot
                    // fire twice or for a plain reconnect.
                    let generation = self.pairing_generation;
                    let started_at = self.pairing_started_at.take();
                    let presented_at = self.pairing_presented_at.take();
                    let armed = std::mem::replace(&mut self.pairing_armed, false);
                    self.pairing_generation = 0;
                    let live = armed && self.pairing_gate.consume(generation);
                    if live
                        && presented_at.is_some()
                        && started_at.is_some_and(|at| now_unix() - at <= PAIRING_TTL_SECS)
                    {
                        let success = NormalizedEvent::new(
                            self.id.clone(),
                            EventKind::PairingSuccess,
                            now_unix(),
                        );
                        self.publish(success);
                    }
                }
                if matches!(
                    reported,
                    Some(SessionState::Backoff { .. })
                        | Some(SessionState::LoggedOut)
                        | Some(SessionState::Stopped { .. })
                ) {
                    // The attempt is over without linking: a failure
                    // backoff, a logout, or a stop ends it. The
                    // actor's own retry is a new connect the daemon
                    // never began an attempt for, so it must not
                    // re-arm the mark.
                    self.end_attempt();
                }
            }
            EventKind::PairingQr => {
                if self.pairing_armed && self.pairing_presented_at.is_none() {
                    self.pairing_presented_at = Some(now_unix());
                }
                lock(&self.pairing_shared).qr = event.text.clone();
                self.publish(event);
            }
            EventKind::PairingCode => {
                if self.pairing_armed && self.pairing_presented_at.is_none() {
                    self.pairing_presented_at = Some(now_unix());
                }
                lock(&self.pairing_shared).code = event.text.clone();
                self.publish(event);
            }
            _ => {
                let _ = self.publish(event);
            }
        }
    }

    fn ensure_adapter(&mut self) {
        if self.adapter.is_some() {
            return;
        }
        let cfg = AdapterConfig {
            session_id: self.id.clone(),
            data_dir: self.session_dir.clone(),
            device_os_name: "whandlr".to_owned(),
        };
        match self.mode {
            AdapterMode::Fake => {
                let (adapter, handle) = WaAdapter::fake(cfg);
                lock(&self.fake_handles).insert(self.id.clone(), handle);
                self.adapter = Some(adapter);
            }
            AdapterMode::Upstream => {
                self.adapter = Some(WaAdapter::upstream(cfg));
            }
        }
    }

    async fn try_connect(&mut self) -> Result<(), WaError> {
        self.ensure_adapter();
        if let Some(adapter) = self.adapter.as_mut() {
            adapter.set_pair_phone(self.pair_phone.clone());
        }
        self.attempt = self.attempt.saturating_add(1);
        let attempt = self.attempt;
        self.set_state(SessionState::Connecting);
        let event_tx = self.event_tx.clone();
        let sink_store = Arc::clone(&self.store);
        let sink_session = self.id.clone();
        let sink: EventSink = Arc::new(move |event| {
            // No silent drops: when the bounded channel is full, message
            // events are persisted straight to the store as a fallback
            // (the actor would upsert them on receipt anyway) and the
            // overflow is logged. Other event kinds are logged as well.
            match event_tx.try_send(event) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(event)) => {
                    tracing::warn!(
                        session = %sink_session,
                        kind = ?event.kind,
                        "adapter event channel full; applying store fallback"
                    );
                    if let Some(message) = &event.message {
                        // The overflow fallback persists without
                        // publication, but with the same edit
                        // routing as the actor route: a raw upsert
                        // would store an edit envelope as its own
                        // row, drop an edit of a marked message,
                        // and store a bodyless envelope the actor
                        // route suppresses.
                        let _ = persist_incoming_message_only(&sink_store, &sink_session, message);
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    tracing::warn!(
                        session = %sink_session,
                        "adapter event channel closed; event dropped"
                    );
                }
            }
        });
        let adapter = match self.adapter.as_mut() {
            Some(adapter) => adapter,
            None => return Err(WaError::NotConnected),
        };
        let outcome = adapter.connect(sink).await;
        let online = adapter.adapter_state() == SessionState::Online;
        match outcome {
            Ok(()) => {
                self.attempt = 0;
                if online {
                    self.set_state(SessionState::Online);
                    self.refresh_own_jid().await;
                }
                Ok(())
            }
            Err(WaError::LoggedOut) => {
                self.set_state(SessionState::LoggedOut);
                Err(WaError::LoggedOut)
            }
            Err(WaError::TemporaryBan { expire_unix }) => {
                self.set_state(SessionState::Backoff {
                    attempt,
                    reason: BackoffReason::TemporaryBan { expire_unix },
                });
                Ok(())
            }
            Err(_) => {
                self.set_state(SessionState::Backoff {
                    attempt,
                    reason: BackoffReason::Network,
                });
                Ok(())
            }
        }
    }

    /// Persist the adapter account JID as the session own JID
    /// whenever the session is online. Both connect success in
    /// `try_connect` and the connection event that completes pairing
    /// call this, so an already paired start and a fresh pair are
    /// both covered for either adapter. The stored JID is compared
    /// on every call and overwritten when it differs, so a session
    /// re-paired to a different account stops reporting the previous
    /// account JID. A read failure is not fatal: the next connection
    /// event retries, and while the JID is unknown sent messages are
    /// not stored under a false sender.
    async fn refresh_own_jid(&mut self) {
        if self.state != SessionState::Online {
            return;
        }
        let Some(adapter) = self.adapter.as_mut() else {
            return;
        };
        if let Ok(info) = adapter.own_info().await {
            let stored = match self.store.session(&self.id) {
                Ok(Some(record)) => record.own_jid,
                _ => None,
            };
            if stored.as_ref() != Some(&info.jid) {
                let _ = self
                    .store
                    .set_session_state(&self.id, self.state.name(), Some(&info.jid));
            }
            self.bind_owner_at_link(&info);
        }
    }

    /// Bind the trusted owner principal for this session from the
    /// paired account identity. Pairing completion is observed here,
    /// in the actor, for every flow (the local wizard pairs through
    /// an in-process daemon, the daemon pairing flow through this
    /// same actor), so this is the one place the bind has to happen.
    /// The default owner is the paired account itself, in phone
    /// number form, with its LID recorded alongside in the D4 map.
    /// The store bind is first-bind-wins, so reconnects and re-pairs
    /// never move an already bound owner on their own. A fresh bind
    /// and its audit row commit in one transaction, so a failed
    /// audit write leaves the owner unbound and the next link
    /// retries the bind instead of leaving a bound owner with no
    /// audit row.
    fn bind_owner_at_link(&self, info: &OwnInfo) {
        let (pn, lid) = match info.jid.kind() {
            JidKind::User => (crate::pn_form(&info.jid), info.lid.clone()),
            JidKind::Lid => (
                self.store.pn_for_lid(&self.id, &info.jid).ok().flatten(),
                Some(info.jid.clone()),
            ),
            _ => (None, info.lid.clone()),
        };
        let Some(pn) = pn else {
            // Without a phone number form there is no principal to
            // bind yet; a later identity refresh that learns the
            // pairing through the lid map retries the bind.
            return;
        };
        let entry = AuditEntry {
            id: 0,
            ts_unix: now_unix(),
            caller: "local".to_owned(),
            session: self.id.as_str().to_owned(),
            action: "owner_bind".to_owned(),
            target: pn.masked(),
            content_hash: crate::content_hash(&self.audit_key, "owner_bind"),
            decision: "allow".to_owned(),
            result: "bound".to_owned(),
            operation_id: None,
        };
        match self
            .store
            .bind_owner_audited(&self.id, &pn, lid.as_ref(), &entry)
        {
            Ok(OwnerBindOutcome::NewlyBound) => {}
            Ok(OwnerBindOutcome::AlreadyBound) => {}
            Err(err) => {
                tracing::warn!(
                    session = %self.id,
                    "binding the owner principal failed: {err}"
                );
            }
        }
    }

    async fn shutdown_adapter(&mut self) {
        if let Some(adapter) = self.adapter.as_mut() {
            let _ = adapter.shutdown().await;
        }
    }

    pub async fn run(&mut self) {
        // A session dir (or sessions root) swapped for a symlink
        // would move the lock and state files outside the tree and
        // land the mode tightening below on the link target; the
        // actor refuses to start, like the guarded lock open below.
        for candidate in
            std::iter::once(self.session_dir.as_path()).chain(self.session_dir.parent())
        {
            if let Ok(meta) = std::fs::symlink_metadata(candidate) {
                if meta.file_type().is_symlink() {
                    return;
                }
            }
        }
        // A retained purge in progress quarantines the id: an
        // actor stalled before this point must not recreate the
        // directory the purge is deleting.
        if let Some(data_dir) = self.session_dir.parent().and_then(|p| p.parent()) {
            let record = data_dir.join("retained-purges").join(self.id.as_str());
            if std::fs::symlink_metadata(&record).is_ok() {
                return;
            }
        }
        // No directory creation here: the spawn path already
        // ensured the directory, and an actor stalled in startup
        // must not recreate it after a retained purge deleted it
        // and cleared its record. A missing directory fails the
        // guarded lock open below instead.
        if let Ok(meta) = std::fs::symlink_metadata(&self.session_dir) {
            if meta.file_type().is_symlink() {
                return;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&self.session_dir, std::fs::Permissions::from_mode(0o700));
        }
        let lock_path = self.session_dir.join("session.lock");
        // Guarded open: a planted FIFO, symlink, or hardlink at the
        // lock path fails the start here instead of blocking the
        // actor forever or flocking a foreign inode; the caller sees
        // the dead actor as a clean start error.
        let lock_file = match crate::open_lock_file_guarded(&lock_path) {
            Ok(file) => file,
            Err(_) => return,
        };
        if lock_file.try_lock_exclusive().is_err() {
            return;
        }
        // Recheck the purge quarantine after taking the lock: a
        // purge that began while this actor was stalled in
        // startup must not be raced by it.
        if let Some(data_dir) = self.session_dir.parent().and_then(|p| p.parent()) {
            let record = data_dir.join("retained-purges").join(self.id.as_str());
            if std::fs::symlink_metadata(&record).is_ok() {
                return;
            }
        }
        // The locked file must still be the one linked at
        // session.lock: a retained purge can have deleted the
        // directory under a stalled actor, and locking the
        // unlinked inode must not restart it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let linked = std::fs::symlink_metadata(&lock_path);
            let held = lock_file.metadata();
            match (linked, held) {
                (Ok(linked), Ok(held))
                    if linked.dev() == held.dev() && linked.ino() == held.ino() => {}
                _ => return,
            }
        }
        loop {
            let backoff_dur = match self.state {
                SessionState::Backoff { attempt, .. } => {
                    Duration::from_secs((2u64.saturating_mul(u64::from(attempt))).min(30))
                }
                _ => Duration::from_secs(86_400),
            };
            tokio::select! {
                maybe_cmd = self.cmd_rx.recv() => {
                    let cmd = match maybe_cmd {
                        Some(cmd) => cmd,
                        None => break,
                    };
                    if self.handle_command(cmd).await {
                        break;
                    }
                }
                maybe_event = self.event_rx.recv() => {
                    if let Some(event) = maybe_event {
                        let connection = event.kind == EventKind::Connection;
                        self.handle_event(event);
                        if connection {
                            self.refresh_own_jid().await;
                        }
                    }
                }
                _ = tokio::time::sleep(backoff_dur) => {
                    if matches!(self.state, SessionState::Backoff { .. }) {
                        let _ = self.try_connect().await;
                    }
                }
            }
        }
        let _ = lock_file.unlock();
    }

    /// Returns true when the actor loop should exit.
    async fn handle_command(&mut self, cmd: Command) -> bool {
        match cmd {
            Command::Start { reply } => {
                let result = if self.state == SessionState::Online {
                    Ok(())
                } else if self.state == SessionState::Connecting {
                    // A connect is already in flight and will drive
                    // the state; starting a second upstream connect on
                    // the same session store must never happen.
                    Ok(())
                } else if self.state == SessionState::LoggedOut {
                    // A logged out session must be re-paired by a human;
                    // connecting again cannot repair it. The daemon view
                    // already flags this state as needs_repair.
                    Err(WaError::LoggedOut)
                } else {
                    self.try_connect().await
                };
                let _ = reply.send(result);
                false
            }
            Command::PairRestart {
                phone,
                started_unix,
                reply,
            } => {
                self.pair_phone = phone;
                // A fresh attempt replaces the previous one: shut the
                // in-flight connect down and run a new one so the
                // adapter mints new pairing payloads and the old code
                // stops working at once.
                self.shutdown_adapter().await;
                *lock(&self.pairing_shared) = PairingInfo::default();
                // The replacement attempt starts clean: a new
                // generation is armed here, and only payloads the new
                // connect presents may stamp it.
                self.arm_new_attempt(started_unix);
                if self.state == SessionState::LoggedOut {
                    // The only legal exit from LoggedOut is into
                    // Pairing; a direct move to Connecting is rejected
                    // by the state machine, so take the same step the
                    // Pair command takes before connecting.
                    self.set_state(SessionState::Pairing);
                }
                let result = self.try_connect().await;
                let _ = reply.send(result);
                false
            }
            Command::Pair {
                phone,
                started_unix,
                reply,
            } => {
                self.pair_phone = phone;
                let result = match self.state {
                    SessionState::Online => Ok(()),
                    SessionState::Connecting => {
                        if self.pairing_armed && self.pairing_gate.is_live(self.pairing_generation)
                        {
                            // Re-entrant Pair for the live in-flight
                            // attempt: same generation, and the
                            // presentation the in-flight connect may
                            // already have made still counts.
                        } else if self.pairing_armed {
                            // The in-flight attempt was settled by
                            // the daemon (its generation was vetoed).
                            // Pair must not resurrect it: minting or
                            // re-arming here would let the dead
                            // attempt's link fire pairing_success. A
                            // genuinely new attempt goes through
                            // PairRestart or a Pair once this connect
                            // has ended.
                        } else {
                            // No attempt yet: a plain connect is in
                            // flight, and this Pair adopts it as a new
                            // attempt, including a presentation it may
                            // already have made into the pairing slot.
                            self.arm_new_attempt(started_unix);
                            let presented = {
                                let slot = lock(&self.pairing_shared);
                                slot.qr.is_some() || slot.code.is_some()
                            };
                            if presented {
                                self.pairing_presented_at = Some(now_unix());
                            }
                        }
                        // Same re-entrant guard as Start: the
                        // in-flight connect will drive the state.
                        Ok(())
                    }
                    SessionState::LoggedOut => {
                        // A fresh attempt begins: a new generation,
                        // with no stamp or start inherited from any
                        // predecessor.
                        self.arm_new_attempt(started_unix);
                        // The one legal exit from LoggedOut is into
                        // Pairing; from there the connect flow runs and
                        // the adapter produces fresh pairing events.
                        self.set_state(SessionState::Pairing);
                        self.try_connect().await
                    }
                    _ => {
                        self.arm_new_attempt(started_unix);
                        self.try_connect().await
                    }
                };
                let _ = reply.send(result);
                false
            }
            Command::Stop { reply } => {
                self.end_attempt();
                self.shutdown_adapter().await;
                self.set_state(SessionState::Stopped {
                    reason: StopReason::User,
                });
                self.publish_connection_state();
                let _ = reply.send(Ok(()));
                true
            }
            Command::Logout { reply } => {
                self.end_attempt();
                self.shutdown_adapter().await;
                if self.state == SessionState::Created {
                    // Nothing was ever paired or connected, so there is
                    // nothing to log out of: treat it as a plain stop.
                    self.set_state(SessionState::Stopped {
                        reason: StopReason::User,
                    });
                } else {
                    self.set_state(SessionState::LoggedOut);
                }
                self.publish_connection_state();
                let _ = reply.send(Ok(()));
                true
            }
            Command::SendText {
                chat,
                text,
                quote,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.send_text(&chat, &text, quote.as_ref()).await,
                    None => Err(WaError::NotConnected),
                };
                if let Ok(outcome) = &result {
                    self.publish_own_text(&chat, &text, quote.as_ref(), outcome);
                }
                let _ = reply.send(result);
                false
            }
            Command::SendMedia {
                chat,
                path,
                kind,
                caption,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => {
                        adapter
                            .send_media(&chat, &path, kind, caption.as_deref())
                            .await
                    }
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::SendReaction {
                chat,
                message_id,
                target,
                emoji,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => {
                        adapter
                            .send_reaction(&chat, &message_id, &target, &emoji)
                            .await
                    }
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::MarkRead {
                chat,
                groups,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.mark_read(&chat, &groups).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::Typing {
                chat,
                composing,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.send_typing(&chat, composing).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::Catalog { business, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.business_catalog(&business).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::Profile { business, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.business_profile(&business).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::Labels { reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.labels().await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::QuickReplies { reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.quick_replies().await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::GroupInfo { group, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.group_info(&group).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::OwnInfo { reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.own_info().await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ContactCheck { phone, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.contact_check(&phone).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ContactInfo { jid, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.contact_info(&jid).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ContactAbout { jid, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.contact_about(&jid).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ContactPicture { jid, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.contact_picture(&jid).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ContactDevices { jid, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.contact_devices(&jid).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ChatArchive {
                jid,
                archived,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.chat_archive(&jid, archived).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ChatPin { jid, pinned, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.chat_pin_chat(&jid, pinned).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ChatMute {
                jid,
                muted,
                until_ms,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.chat_mute(&jid, muted, until_ms).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ChatLock { jid, locked, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.chat_lock(&jid, locked).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ChatDelete { jid, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.chat_delete(&jid).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ChatClear { jid, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.chat_clear(&jid).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ChatSetEphemeral {
                jid,
                seconds,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.chat_set_ephemeral(&jid, seconds).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ChatSetReadState { jid, read, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.chat_set_read_state(&jid, read).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::SendLocation {
                chat,
                lat,
                lon,
                name,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => {
                        adapter
                            .send_location(&chat, lat, lon, name.as_deref())
                            .await
                    }
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::SendContactCard {
                chat,
                name,
                phone,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.send_contact_card(&chat, &name, &phone).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::EditMessage {
                chat,
                message_id,
                text,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.edit_message(&chat, &message_id, &text).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::RevokeMessage {
                chat,
                message_id,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.revoke_message(&chat, &message_id).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::PinMessage {
                chat,
                message_id,
                target,
                pinned,
                duration_days,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => {
                        adapter
                            .pin_message(&chat, &message_id, &target, pinned, duration_days)
                            .await
                    }
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::ForwardMessage {
                from_chat,
                message_id,
                to_chat,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => {
                        adapter
                            .forward_message(&from_chat, &message_id, &to_chat)
                            .await
                    }
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::StarMessage {
                chat,
                message_id,
                target,
                starred,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => {
                        adapter
                            .star_message(&chat, &message_id, &target, starred)
                            .await
                    }
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::DownloadMedia {
                chat,
                message_id,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.download_media(&chat, &message_id).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::GroupCreate {
                subject,
                participants,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.group_create(&subject, &participants).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::GroupAddParticipants {
                group,
                participants,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.group_add_participants(&group, &participants).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::GroupRemoveParticipants {
                group,
                participants,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => {
                        adapter
                            .group_remove_participants(&group, &participants)
                            .await
                    }
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::GroupSetAdmin {
                group,
                participants,
                admin,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.group_set_admin(&group, &participants, admin).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::GroupSetSubject {
                group,
                subject,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.group_set_subject(&group, &subject).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::GroupSetDescription {
                group,
                description,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.group_set_description(&group, &description).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::GroupSetPicture { group, path, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.group_set_picture(&group, &path).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::GroupInviteLink {
                group,
                revoke,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.group_invite_link(&group, revoke).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::GroupJoin { target, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.group_join(&target).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::GroupLeave { group, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.group_leave(&group).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::GroupSetAnnounce {
                group,
                announce,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.group_set_announce(&group, announce).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::GroupSetLocked {
                group,
                locked,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.group_set_locked(&group, locked).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::PresenceSet { available, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.presence_set(available).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::PresenceSubscribe { jid, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.presence_subscribe(&jid).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::SendRecording {
                jid,
                recording,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.send_recording(&jid, recording).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::BusinessUpdateProfile {
                jid,
                name,
                description,
                email,
                websites,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => {
                        adapter
                            .business_update_profile(
                                &jid,
                                name.as_deref(),
                                description.as_deref(),
                                email.as_deref(),
                                &websites,
                            )
                            .await
                    }
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::CatalogProduct {
                business,
                product_id,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.catalog_product(&business, &product_id).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::QuickReplySave {
                id,
                shortcut,
                text,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => {
                        adapter
                            .quick_reply_save(id.as_deref(), &shortcut, &text)
                            .await
                    }
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::QuickReplyDelete { id, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.quick_reply_delete(&id).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::LabelSave {
                id,
                name,
                color,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.label_save(id.as_deref(), &name, color).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::LabelDelete { id, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.label_delete(&id).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::LabelAssign {
                label_id,
                chat,
                assigned,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.label_assign(&label_id, &chat, assigned).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::StatusPostText { text, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.status_post_text(&text).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::StatusPostMedia {
                path,
                caption,
                reply,
            } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.status_post_media(&path, caption.as_deref()).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::NewsletterList { reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.newsletter_list().await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::NewsletterInfo { jid, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.newsletter_info(&jid).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::NewsletterSubscribe { jid, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.newsletter_subscribe(&jid).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
            Command::NewsletterUnsubscribe { jid, reply } => {
                let result = match self.adapter.as_mut() {
                    Some(adapter) => adapter.newsletter_unsubscribe(&jid).await,
                    None => Err(WaError::NotConnected),
                };
                let _ = reply.send(result);
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_actor(store: Arc<Store>, id: SessionId) -> SessionActor {
        let (_cmd_tx, cmd_rx) = mpsc::channel(64);
        let (event_tx, event_rx) = mpsc::channel(256);
        let (hub, _rx) = broadcast::channel(16);
        SessionActor {
            id,
            mode: AdapterMode::Fake,
            session_dir: std::env::temp_dir().join("whandlr-actor-test"),
            store,
            hub,
            fake_handles: Arc::new(Mutex::new(HashMap::new())),
            state_shared: Arc::new(Mutex::new(SessionState::Created)),
            pairing_shared: Arc::new(Mutex::new(PairingInfo::default())),
            adapter: None,
            pair_phone: None,
            pairing_armed: false,
            pairing_generation: 0,
            pairing_started_at: None,
            pairing_presented_at: None,
            pairing_gate: Arc::new(PairingGate::new()),
            state: SessionState::Created,
            seq: 0,
            seq_high_water: Arc::new(Mutex::new(HashMap::new())),
            attempt: 0,
            audit_key: [0; 32],
            event_tx,
            event_rx,
            cmd_rx,
        }
    }

    #[test]
    fn actor_illegal_adapter_transition_is_ignored() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        let mut actor = test_actor(store, id);
        // Created cannot jump straight to Online.
        actor.set_state(SessionState::Online);
        assert_eq!(actor.state, SessionState::Created);
        assert_eq!(*lock(&actor.state_shared), SessionState::Created);
        // Legal transitions still apply.
        actor.set_state(SessionState::Connecting);
        assert_eq!(actor.state, SessionState::Connecting);
        actor.set_state(SessionState::Online);
        assert_eq!(actor.state, SessionState::Online);
        // Online cannot go back to Created.
        actor.set_state(SessionState::Created);
        assert_eq!(actor.state, SessionState::Online);
    }

    #[test]
    fn actor_merge_seq_takes_the_further_ahead_value() {
        assert_eq!(merge_seq(7, 3), 7);
        assert_eq!(merge_seq(3, 9), 9);
        assert_eq!(merge_seq(0, 0), 0);
        assert_eq!(merge_seq(5, 5), 5);
    }

    fn message_event(
        id: &SessionId,
        chat: &Jid,
        msg_id: &str,
        body: Option<&str>,
        edit_of: Option<&str>,
    ) -> NormalizedEvent {
        let message = NormalizedMessage {
            id: MessageId(msg_id.to_owned()),
            chat_jid: chat.clone(),
            sender_jid: chat.clone(),
            timestamp_unix: 1_700_000_000,
            kind: MessageKind::Text,
            body: body.map(str::to_owned),
            media: None,
            is_from_me: false,
            quoted_id: None,
            sender_alt: None,
            recipient_alt: None,
            edit_of: edit_of.map(|target| MessageId(target.to_owned())),
            edit_timestamp_ms: None,
        };
        let mut event = NormalizedEvent::new(id.clone(), EventKind::MessageNew, 1_700_000_000);
        event.message = Some(message);
        event
    }

    fn message_event_from(
        id: &SessionId,
        chat: &Jid,
        sender: &Jid,
        msg_id: &str,
        body: Option<&str>,
        edit_of: Option<&str>,
    ) -> NormalizedEvent {
        let mut event = message_event(id, chat, msg_id, body, edit_of);
        event.message.as_mut().unwrap().sender_jid = sender.clone();
        event
    }

    #[test]
    fn actor_refuses_a_non_author_protocol_edit() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("120207012345678901@g.us").unwrap();
        let author = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let other = Jid::parse("6281234567891@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &author,
            "m1",
            Some("original wording"),
            None,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        // A protocol MESSAGE_EDIT envelope from another group
        // member naming the author's message: the stored body
        // must stand and the forged body must not publish.
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &other,
            "edit-1",
            Some("forged wording"),
            Some("m1"),
        ));
        assert!(
            rx.try_recv().is_err(),
            "a non-author edit must not be published"
        );
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("original wording"));
        assert!(
            store
                .get_message(&id, &chat, &MessageId("edit-1".to_owned()))
                .unwrap()
                .is_none(),
            "a refused edit id must not resolve as an alias"
        );
        // The author's own protocol edit still applies.
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &author,
            "edit-2",
            Some("author edited wording"),
            Some("m1"),
        ));
        assert!(rx.try_recv().is_ok(), "the author edit must publish");
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("author edited wording"));
    }

    #[test]
    fn actor_refuses_a_non_author_stanza_edit() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("120207012345678901@g.us").unwrap();
        let author = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let other = Jid::parse("6281234567891@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &author,
            "m1",
            Some("original wording"),
            None,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        // The stanza edit form: the edited message redelivered
        // under its own id, here by another group member.
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &other,
            "m1",
            Some("forged wording"),
            Some("m1"),
        ));
        assert!(
            rx.try_recv().is_err(),
            "a non-author stanza edit must not be published"
        );
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("original wording"));
        // The author's own stanza edit still applies.
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &author,
            "m1",
            Some("author edited wording"),
            Some("m1"),
        ));
        assert!(rx.try_recv().is_ok(), "the author edit must publish");
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("author edited wording"));
    }

    #[test]
    fn actor_applies_an_author_edit_across_lid_and_phone_forms() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("120207012345678901@g.us").unwrap();
        let author_pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let author_lid = Jid::parse("27170734866654@lid").unwrap();
        // Stored under the phone number form; the edit arrives
        // under the LID form carrying the phone number as its
        // alternate sender form.
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &author_pn,
            "m1",
            Some("original wording"),
            None,
        ));
        let mut edit = message_event_from(
            &id,
            &chat,
            &author_lid,
            "edit-1",
            Some("edited under the lid form"),
            Some("m1"),
        );
        edit.message.as_mut().unwrap().sender_alt = Some(author_pn.clone());
        actor.handle_event(edit);
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("edited under the lid form"),
            "the author's lid form edit must apply to the phone number row"
        );
        // Stored under the LID form; the edit arrives under the
        // phone number form carrying the LID as its alternate.
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &author_lid,
            "m2",
            Some("second original wording"),
            None,
        ));
        let mut edit = message_event_from(
            &id,
            &chat,
            &author_pn,
            "edit-2",
            Some("edited under the phone number form"),
            Some("m2"),
        );
        edit.message.as_mut().unwrap().sender_alt = Some(author_lid.clone());
        actor.handle_event(edit);
        let fetched = store
            .get_message(&id, &chat, &MessageId("m2".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("edited under the phone number form"),
            "the author's phone number form edit must apply to the lid row"
        );
    }

    #[test]
    fn actor_non_author_edit_before_the_original_yields_to_the_original() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("120207012345678901@g.us").unwrap();
        let author = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let other = Jid::parse("6281234567891@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        // A non-author protocol edit naming a target that is not
        // stored yet: authorship is unproven until the original
        // arbitrates, so the forged body must not publish.
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &other,
            "edit-1",
            Some("forged wording"),
            Some("m1"),
        ));
        assert!(
            rx.try_recv().is_err(),
            "an edit whose authorship is unproven must not be published"
        );
        // The author's original arrives afterwards: it displaces
        // the forged row, publishes as the correction, and the
        // stored record is the author's again.
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &author,
            "m1",
            Some("original wording"),
            None,
        ));
        let published = rx.try_recv().expect("the displacing original must publish");
        let published = published.message.expect("the correction carries a message");
        assert_eq!(published.body.as_deref(), Some("original wording"));
        assert_eq!(published.sender_jid, author);
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("original wording"));
        assert_eq!(fetched.sender_jid, author);
        assert!(
            store
                .get_message(&id, &chat, &MessageId("edit-1".to_owned()))
                .unwrap()
                .is_none(),
            "the forged edit id must not resolve as an alias"
        );
        // The author's own edit applies: the forged edit did not
        // lock the author out.
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &author,
            "edit-2",
            Some("author edited wording"),
            Some("m1"),
        ));
        assert!(rx.try_recv().is_ok(), "the author edit must publish");
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("author edited wording"));
        // A redelivery of the forged edit is refused now that the
        // author's row stands.
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &other,
            "edit-1",
            Some("forged wording"),
            Some("m1"),
        ));
        assert!(
            rx.try_recv().is_err(),
            "the forged edit redelivery must not be published"
        );
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("author edited wording"));
    }

    #[test]
    fn actor_author_edit_before_the_original_publishes_when_the_original_confirms_it() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("120207012345678901@g.us").unwrap();
        let author = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        // The author's own edit arrives before the original, as
        // history sync ordering presents it: held unpublished
        // until the original confirms the authorship.
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &author,
            "edit-1",
            Some("edited wording"),
            Some("m1"),
        ));
        assert!(
            rx.try_recv().is_err(),
            "an unconfirmed edit must not publish before its original"
        );
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &author,
            "m1",
            Some("original wording"),
            None,
        ));
        let published = rx
            .try_recv()
            .expect("the confirming original must publish the edited body");
        let published = published.message.expect("the publish carries a message");
        assert_eq!(published.body.as_deref(), Some("edited wording"));
        assert_eq!(published.sender_jid, author);
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("edited wording"),
            "the original must not overwrite the author's earlier edit"
        );
        assert_eq!(fetched.sender_jid, author);
    }

    #[test]
    fn actor_genuine_edit_before_the_original_survives_a_forged_claimant() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("120207012345678901@g.us").unwrap();
        let author = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let other = Jid::parse("6281234567891@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        // A forged edit claims the target first, then the
        // author's genuine edit arrives, both before the
        // original: neither publishes, and the provisional
        // claimant must not veto the genuine edit.
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &other,
            "edit-1",
            Some("forged wording"),
            Some("m1"),
        ));
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &author,
            "edit-2",
            Some("author edited wording"),
            Some("m1"),
        ));
        assert!(
            rx.try_recv().is_err(),
            "no unproven edit may publish before the original"
        );
        // The original arbitrates for the author: the genuine
        // edit is the body that stands and publishes.
        actor.handle_event(message_event_from(
            &id,
            &chat,
            &author,
            "m1",
            Some("original wording"),
            None,
        ));
        let published = rx
            .try_recv()
            .expect("the arbitrating original must publish");
        let published = published.message.expect("the publish carries a message");
        assert_eq!(published.body.as_deref(), Some("author edited wording"));
        assert_eq!(published.sender_jid, author);
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("author edited wording"));
        assert_eq!(fetched.sender_jid, author);
    }

    #[test]
    fn actor_routes_a_signalled_second_edit_to_the_marked_row() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();

        // The original delivery, then a first edit arriving on the
        // same-id redelivery channel (the edit signal names the
        // message itself): the row is stored and marked edited.
        actor.handle_event(message_event(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
        ));
        actor.handle_event(message_event(
            &id,
            &chat,
            "m1",
            Some("first edited wording"),
            Some("m1"),
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must be stored");
        assert_eq!(fetched.body.as_deref(), Some("first edited wording"));

        // A second genuine edit with the edit signal must land on
        // the marked row: before the signal was plumbed, this
        // delivery went through upsert_message and was dropped as
        // a stale replay.
        actor.handle_event(message_event(
            &id,
            &chat,
            "m1",
            Some("second edited wording"),
            Some("m1"),
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must still be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("second edited wording"),
            "a signalled second edit must supersede the first edit"
        );
        let hits = store
            .search(&id, "second edited", Some(&chat), None, None, None, 50)
            .unwrap();
        assert_eq!(hits.len(), 1, "search must follow the second edit");

        // The stale replay protection still holds: an unmarked
        // redelivery carrying the pre-edit body must not revert it.
        actor.handle_event(message_event(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must still be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("second edited wording"),
            "an unmarked stale redelivery must not revert the edit"
        );
    }

    #[test]
    fn actor_routes_a_protocol_edit_envelope_to_its_target() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();

        actor.handle_event(message_event(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
        ));
        // A protocol MESSAGE_EDIT envelope: its own id is the edit
        // id, the signal names the target, and the body is the
        // edited text extracted from the envelope.
        actor.handle_event(message_event(
            &id,
            &chat,
            "edit-1",
            Some("edited via protocol wording"),
            Some("m1"),
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target message must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("edited via protocol wording"));
        // The envelope id resolves as an edit alias, and no message
        // row of its own was created for it.
        let via_alias = store
            .get_message(&id, &chat, &MessageId("edit-1".to_owned()))
            .unwrap()
            .expect("the edit id must resolve to the edited message");
        assert_eq!(via_alias.id.0, "m1");
        let messages = store.list_messages(&id, &chat, 10, None).unwrap();
        assert_eq!(
            messages.len(),
            1,
            "the envelope must not store a row of its own"
        );
    }

    #[test]
    fn actor_does_not_store_a_secret_encrypted_edit_envelope() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();

        actor.handle_event(message_event(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
        ));
        // A secret encrypted edit: the signal names the target but
        // no readable body arrived, so nothing is applied and the
        // envelope is not stored as a message.
        actor.handle_event(message_event(&id, &chat, "edit-9", None, Some("m1")));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target message must still be stored");
        assert_eq!(fetched.body.as_deref(), Some("original wording"));
        let messages = store.list_messages(&id, &chat, 10, None).unwrap();
        assert_eq!(
            messages.len(),
            1,
            "the envelope must not store a row of its own"
        );
    }

    fn r4_event_with_alt(
        id: &SessionId,
        chat: &Jid,
        sender_alt: Option<Jid>,
        msg_id: &str,
        body: Option<&str>,
        edit_of: Option<&str>,
    ) -> NormalizedEvent {
        let message = NormalizedMessage {
            id: MessageId(msg_id.to_owned()),
            chat_jid: chat.clone(),
            sender_jid: chat.clone(),
            timestamp_unix: 1_700_000_000,
            kind: MessageKind::Text,
            body: body.map(str::to_owned),
            media: None,
            is_from_me: false,
            quoted_id: None,
            sender_alt,
            recipient_alt: None,
            edit_of: edit_of.map(|target| MessageId(target.to_owned())),
            edit_timestamp_ms: None,
        };
        let mut event = NormalizedEvent::new(id.clone(), EventKind::MessageNew, 1_700_000_000);
        event.message = Some(message);
        event
    }

    #[test]
    fn r4_replayed_older_edit_envelope_must_not_revert_newer_edit() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();

        actor.handle_event(message_event(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
        ));
        actor.handle_event(message_event(
            &id,
            &chat,
            "edit-1",
            Some("first edited wording"),
            Some("m1"),
        ));
        actor.handle_event(message_event(
            &id,
            &chat,
            "edit-2",
            Some("second edited wording"),
            Some("m1"),
        ));
        // Redelivery of the FIRST edit envelope after the second
        // edit landed: the newer body must stand.
        actor.handle_event(message_event(
            &id,
            &chat,
            "edit-1",
            Some("first edited wording"),
            Some("m1"),
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must still be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("second edited wording"),
            "a replayed older edit must not revert a newer edit"
        );
    }

    fn message_event_ts(
        id: &SessionId,
        chat: &Jid,
        msg_id: &str,
        body: Option<&str>,
        edit_of: Option<&str>,
        ts: i64,
    ) -> NormalizedEvent {
        let message = NormalizedMessage {
            id: MessageId(msg_id.to_owned()),
            chat_jid: chat.clone(),
            sender_jid: chat.clone(),
            timestamp_unix: ts,
            kind: MessageKind::Text,
            body: body.map(str::to_owned),
            media: None,
            is_from_me: false,
            quoted_id: None,
            sender_alt: None,
            recipient_alt: None,
            edit_of: edit_of.map(|target| MessageId(target.to_owned())),
            edit_timestamp_ms: None,
        };
        let mut event = NormalizedEvent::new(id.clone(), EventKind::MessageNew, ts);
        event.message = Some(message);
        event
    }

    #[test]
    fn r5_newer_edit_arriving_first_is_not_reverted_by_an_older_edit() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();

        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
            100,
        ));
        // The newer edit (stanza timestamp 300) is persisted first,
        // for example through the channel overflow sink, while the
        // older edit (timestamp 200) is still queued.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-new",
            Some("newer edit wording"),
            Some("m1"),
            300,
        ));
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-old",
            Some("older edit wording"),
            Some("m1"),
            200,
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("newer edit wording"),
            "an older first time edit must not revert a newer edit"
        );
    }

    #[test]
    fn r5_older_edit_arriving_first_is_superseded_by_the_newer_edit() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();

        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
            100,
        ));
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-old",
            Some("older edit wording"),
            Some("m1"),
            200,
        ));
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-new",
            Some("newer edit wording"),
            Some("m1"),
            300,
        ));
        // Redelivery of the newer edit itself stays a no-op.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-new",
            Some("newer edit wording"),
            Some("m1"),
            300,
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("newer edit wording"),
            "the newer edit must win in arrival order too"
        );
    }

    #[test]
    fn r5_bodyless_edit_delivery_still_learns_the_pairing_it_carries() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        // The same message stored under both threads, pairing not
        // yet learned.
        for chat in [&pn, &lid] {
            let message = NormalizedMessage {
                id: MessageId("m1".to_owned()),
                chat_jid: chat.clone(),
                sender_jid: chat.clone(),
                timestamp_unix: 100,
                kind: MessageKind::Text,
                body: Some("shared wording".to_owned()),
                media: None,
                is_from_me: false,
                quoted_id: None,
                sender_alt: None,
                recipient_alt: None,
                edit_of: None,
                edit_timestamp_ms: None,
            };
            store.upsert_message(&id, &message).unwrap();
        }
        assert_eq!(store.list_chats(&id, 10, false, None).unwrap().len(), 2);
        // A bodyless (secret encrypted) edit under the lid thread
        // carrying the phone number form as sender_alt: the body
        // cannot be applied and nothing is stored, but the pairing
        // it carries must still be learned and the threads merged.
        let bodyless = NormalizedMessage {
            id: MessageId("edit-9".to_owned()),
            chat_jid: lid.clone(),
            sender_jid: lid.clone(),
            timestamp_unix: 200,
            kind: MessageKind::Text,
            body: None,
            media: None,
            is_from_me: false,
            quoted_id: None,
            sender_alt: Some(pn.clone()),
            recipient_alt: None,
            edit_of: Some(MessageId("m1".to_owned())),
            edit_timestamp_ms: None,
        };
        assert!(persist_incoming_message(&store, &id, &bodyless)
            .unwrap()
            .is_none());
        let chats = store.list_chats(&id, 10, false, None).unwrap();
        assert_eq!(
            chats.len(),
            1,
            "a bodyless edit must learn its pairing and merge the threads"
        );
        assert_eq!(chats[0].jid, pn);
        let fetched = store
            .get_message(&id, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the message must survive under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("shared wording"),
            "the bodyless edit must not change the stored body"
        );
    }

    #[test]
    fn r6_stale_edit_delivery_is_not_published() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
            100,
        ));
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-new",
            Some("newer edit wording"),
            Some("m1"),
            300,
        ));
        // Drain the two published events.
        assert!(rx.try_recv().is_ok(), "the original must publish");
        assert!(rx.try_recv().is_ok(), "the applied edit must publish");
        // The older edit is refused by the store, so nothing about
        // it may be published: subscribers must not see a body the
        // store rejected.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-old",
            Some("older edit wording"),
            Some("m1"),
            200,
        ));
        assert!(
            rx.try_recv().is_err(),
            "a stale edit refused by the store must not be published"
        );
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("newer edit wording"));
    }

    #[test]
    fn r6_same_second_edits_are_ordered_by_the_protocol_millisecond_key() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
            300,
        ));
        // Both edits carry stanza timestamp 300 (same second); the
        // protocol millisecond key separates them: 300900 is the
        // newer edit and lands first.
        let mut newer = message_event_ts(
            &id,
            &chat,
            "edit-new",
            Some("newer edit wording"),
            Some("m1"),
            300,
        );
        newer.message.as_mut().unwrap().edit_timestamp_ms = Some(300_900);
        actor.handle_event(newer);
        let mut older = message_event_ts(
            &id,
            &chat,
            "edit-old",
            Some("older edit wording"),
            Some("m1"),
            300,
        );
        older.message.as_mut().unwrap().edit_timestamp_ms = Some(300_400);
        actor.handle_event(older);
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("newer edit wording"),
            "the millisecond key must order edits made in the same second"
        );
    }

    #[test]
    fn r7_plain_replay_of_a_superseded_body_is_not_published() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
            100,
        ));
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-1",
            Some("edited wording"),
            Some("m1"),
            200,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        assert!(rx.try_recv().is_ok(), "the applied edit must publish");
        // A plain redelivery of the pre-edit body: the store keeps
        // the edited body, so the replay must not be published
        // with a body the store does not hold.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
            100,
        ));
        assert!(
            rx.try_recv().is_err(),
            "a replay whose body the store rejected must not be published"
        );
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("edited wording"));
    }

    #[allow(clippy::too_many_arguments)]
    fn media_event(
        id: &SessionId,
        chat: &Jid,
        msg_id: &str,
        caption: Option<&str>,
        kind: MessageKind,
        media: Option<whandlr_core::MediaMeta>,
        edit_of: Option<&str>,
        ts: i64,
    ) -> NormalizedEvent {
        let message = NormalizedMessage {
            id: MessageId(msg_id.to_owned()),
            chat_jid: chat.clone(),
            sender_jid: chat.clone(),
            timestamp_unix: ts,
            kind,
            body: caption.map(str::to_owned),
            media,
            is_from_me: false,
            quoted_id: None,
            sender_alt: None,
            recipient_alt: None,
            edit_of: edit_of.map(|target| MessageId(target.to_owned())),
            edit_timestamp_ms: None,
        };
        let mut event = NormalizedEvent::new(id.clone(), EventKind::MessageNew, ts);
        event.message = Some(message);
        event
    }

    fn image_meta(size: u64, mime: &str) -> whandlr_core::MediaMeta {
        whandlr_core::MediaMeta {
            kind: MessageKind::Image,
            mime: Some(mime.to_owned()),
            size_bytes: Some(size),
            file_name: None,
        }
    }

    fn video_meta(size: u64, mime: &str) -> whandlr_core::MediaMeta {
        whandlr_core::MediaMeta {
            kind: MessageKind::Video,
            mime: Some(mime.to_owned()),
            size_bytes: Some(size),
            file_name: None,
        }
    }

    #[test]
    fn actor_media_edit_publishes_the_media_the_store_keeps() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("old caption"),
            MessageKind::Image,
            Some(image_meta(100, "image/jpeg")),
            None,
            100,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        // A protocol edit of the media message: the envelope
        // carries the new caption and the edited message's own
        // media description, here of a different kind than the
        // original, so the kind assertion below can catch a
        // stale stored kind. The published event must match what
        // the store keeps for the message, media included: a
        // subscriber that fetches the stored message after this
        // event must see the same media the event announced.
        actor.handle_event(media_event(
            &id,
            &chat,
            "edit-1",
            Some("new caption"),
            MessageKind::Video,
            Some(video_meta(200, "video/mp4")),
            Some("m1"),
            200,
        ));
        let published = rx.try_recv().expect("the applied edit must publish");
        let announced = published.message.expect("the event carries a message");
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("new caption"));
        assert_eq!(
            announced.body, fetched.body,
            "the published caption must be the stored caption"
        );
        assert_eq!(
            announced.kind, fetched.kind,
            "the published kind must be the stored kind"
        );
        assert_eq!(
            announced.media, fetched.media,
            "the published media must be the stored media"
        );
        assert_eq!(
            fetched.media,
            Some(video_meta(200, "video/mp4")),
            "the store must keep the edited message's media"
        );
        assert_eq!(
            fetched.kind,
            MessageKind::Video,
            "the store must keep the edited message's kind"
        );
    }

    #[test]
    fn actor_text_form_edit_publishes_the_stored_kind_and_media() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("old caption"),
            MessageKind::Image,
            Some(image_meta(100, "image/jpeg")),
            None,
            100,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        // A text form edit of the image: the delivery carries
        // the new caption and no media description, so the store
        // keeps the image and its media. The published event
        // must announce the message as the store holds it, kind
        // and media included, not the text form delivery as
        // received.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-1",
            Some("new caption"),
            Some("m1"),
            200,
        ));
        let published = rx.try_recv().expect("the applied edit must publish");
        let announced = published.message.expect("the event carries a message");
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("new caption"));
        assert_eq!(fetched.kind, MessageKind::Image);
        assert_eq!(
            announced.kind, fetched.kind,
            "the published kind must be the stored kind"
        );
        assert_eq!(
            announced.media, fetched.media,
            "the published media must be the stored media"
        );
        assert_eq!(
            announced.body, fetched.body,
            "the published caption must be the stored caption"
        );
    }

    #[test]
    fn actor_plain_redelivery_publishes_a_committed_metadata_enrichment() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        // An image with a size but no file name, then a caption
        // edit: the media stays the inherited original's.
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("caption a"),
            MessageKind::Image,
            Some(image_meta(100, "image/jpeg")),
            None,
            100,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-1",
            Some("caption b"),
            Some("m1"),
            200,
        ));
        assert!(rx.try_recv().is_ok(), "the caption edit must publish");
        // A plain redelivery of the edited message whose media
        // description supplies the file name but omits the size:
        // the store commits the enrichment (the file name lands,
        // the size stands), and the enriched stored content is
        // what subscribers must receive.
        let mut enriched = image_meta(100, "image/jpeg");
        enriched.size_bytes = None;
        enriched.file_name = Some("photo.jpg".to_owned());
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("caption b"),
            MessageKind::Image,
            Some(enriched),
            None,
            300,
        ));
        let published = rx.try_recv().expect("a committed enrichment must publish");
        let announced = published.message.expect("the event carries a message");
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        let stored_media = fetched.media.expect("the stored message has media");
        assert_eq!(stored_media.file_name.as_deref(), Some("photo.jpg"));
        assert_eq!(stored_media.size_bytes, Some(100));
        assert_eq!(
            announced.media,
            Some(stored_media),
            "the published media must be the enriched stored media"
        );
    }

    #[test]
    fn actor_same_id_media_edit_publishes_the_media_the_store_keeps() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("old caption"),
            MessageKind::Image,
            Some(image_meta(100, "image/jpeg")),
            None,
            100,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        // The same id form of a media edit: the delivery is the
        // edited form of the message under its own id, carrying
        // the edited media description alongside the new caption.
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("new caption"),
            MessageKind::Image,
            Some(image_meta(200, "image/png")),
            Some("m1"),
            200,
        ));
        let published = rx.try_recv().expect("the applied edit must publish");
        let announced = published.message.expect("the event carries a message");
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("new caption"));
        assert_eq!(
            announced.media, fetched.media,
            "the published media must be the stored media"
        );
        assert_eq!(
            fetched.media,
            Some(image_meta(200, "image/png")),
            "the store must keep the edited message's media"
        );
    }

    #[test]
    fn actor_plain_replay_does_not_roll_back_an_applied_media_edit() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("old caption"),
            MessageKind::Image,
            Some(image_meta(100, "image/jpeg")),
            None,
            100,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        actor.handle_event(media_event(
            &id,
            &chat,
            "edit-1",
            Some("new caption"),
            MessageKind::Image,
            Some(image_meta(200, "image/png")),
            Some("m1"),
            200,
        ));
        assert!(rx.try_recv().is_ok(), "the applied edit must publish");
        // A plain redelivery of the pre-edit original: the store
        // protects the edited caption, and the edited media must
        // stand with it. Nothing may be published for the replay,
        // and the stored record must not come back mixed (edited
        // caption paired with the pre-edit media).
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("old caption"),
            MessageKind::Image,
            Some(image_meta(100, "image/jpeg")),
            None,
            100,
        ));
        assert!(rx.try_recv().is_err(), "the replay must not be published");
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("new caption"));
        assert_eq!(
            fetched.media,
            Some(image_meta(200, "image/png")),
            "the replay must not roll back the media the edit stored"
        );
    }

    #[test]
    fn actor_media_only_replay_with_an_unchanged_caption_is_not_published() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("same caption"),
            MessageKind::Image,
            Some(image_meta(100, "image/jpeg")),
            None,
            100,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        // An edit that changes only the media: the caption is
        // untouched, so a body only comparison cannot tell the
        // edited message from the original.
        actor.handle_event(media_event(
            &id,
            &chat,
            "edit-1",
            Some("same caption"),
            MessageKind::Image,
            Some(image_meta(200, "image/png")),
            Some("m1"),
            200,
        ));
        assert!(rx.try_recv().is_ok(), "the applied edit must publish");
        // A plain redelivery of the original: its caption matches
        // the stored caption, but its media is the pre-edit media
        // the store no longer holds, so it must not be published.
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("same caption"),
            MessageKind::Image,
            Some(image_meta(100, "image/jpeg")),
            None,
            100,
        ));
        assert!(
            rx.try_recv().is_err(),
            "a replay whose media the store does not hold must not be published"
        );
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(
            fetched.media,
            Some(image_meta(200, "image/png")),
            "the store must keep the edited media"
        );
    }

    #[test]
    fn actor_same_id_media_only_edit_at_the_same_key_still_applies() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("same caption"),
            MessageKind::Image,
            Some(image_meta(100, "image/jpeg")),
            None,
            100,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("same caption"),
            MessageKind::Image,
            Some(image_meta(200, "image/png")),
            Some("m1"),
            200,
        ));
        assert!(rx.try_recv().is_ok(), "the first edit must publish");
        // A second same id edit in the same second, with the same
        // caption but different media: the ordering key and the
        // caption match the first edit, but the media does not, so
        // it is a distinct edit, not an exact replay, and it must
        // apply and publish.
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("same caption"),
            MessageKind::Image,
            Some(image_meta(300, "image/gif")),
            Some("m1"),
            200,
        ));
        assert!(
            rx.try_recv().is_ok(),
            "a media only edit at the same key must publish"
        );
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(
            fetched.media,
            Some(image_meta(300, "image/gif")),
            "the store must keep the second edit's media"
        );
    }

    #[test]
    fn actor_redelivered_media_only_edit_does_not_roll_back_the_newer_media() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("same caption"),
            MessageKind::Image,
            Some(image_meta(100, "image/jpeg")),
            None,
            100,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        // Two media only edits in the same second, same caption:
        // both are distinct edits and both apply.
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("same caption"),
            MessageKind::Image,
            Some(image_meta(200, "image/png")),
            Some("m1"),
            200,
        ));
        assert!(rx.try_recv().is_ok(), "the first edit must publish");
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("same caption"),
            MessageKind::Image,
            Some(image_meta(300, "image/gif")),
            Some("m1"),
            200,
        ));
        assert!(rx.try_recv().is_ok(), "the second edit must publish");
        // A redelivery of the first edit: its payload was
        // discarded when the second edit replaced it at the same
        // key, so it must be refused, not applied again over the
        // newer media.
        actor.handle_event(media_event(
            &id,
            &chat,
            "m1",
            Some("same caption"),
            MessageKind::Image,
            Some(image_meta(200, "image/png")),
            Some("m1"),
            200,
        ));
        assert!(
            rx.try_recv().is_err(),
            "a redelivered discarded edit must not be published"
        );
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(
            fetched.media,
            Some(image_meta(300, "image/gif")),
            "the store must keep the newer edit's media"
        );
    }

    #[test]
    fn r7_replayed_edit_envelope_is_not_published_again() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
            100,
        ));
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-1",
            Some("first edit wording"),
            Some("m1"),
            200,
        ));
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-2",
            Some("second edit wording"),
            Some("m1"),
            300,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        assert!(rx.try_recv().is_ok(), "the first edit must publish");
        assert!(rx.try_recv().is_ok(), "the second edit must publish");
        // A redelivery of the first edit envelope: its alias is
        // known and nothing changes in the store, so it must not
        // be published with its superseded body.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-1",
            Some("first edit wording"),
            Some("m1"),
            200,
        ));
        assert!(
            rx.try_recv().is_err(),
            "a duplicate edit delivery must not be published again"
        );
    }

    #[test]
    fn b42_edit_redelivery_publishes_a_merge_marked_survivor() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let lid = Jid::parse("27170734866654@lid").unwrap();
        let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        // The original and its readable edit land under the LID
        // thread and both publish.
        actor.handle_event(message_event_ts(
            &id,
            &lid,
            "m1",
            Some("original wording"),
            None,
            100,
        ));
        actor.handle_event(message_event_ts(
            &id,
            &lid,
            "edit-1",
            Some("edited wording"),
            Some("m1"),
            200,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        assert!(rx.try_recv().is_ok(), "the applied edit must publish");
        // A bodyless edit teaches the pairing: the merge moves the
        // row and its alias to the phone number thread and marks
        // the survivor pending. It publishes nothing itself.
        actor.handle_event(r4_event_with_alt(
            &id,
            &lid,
            Some(pn.clone()),
            "edit-2",
            None,
            Some("m1"),
        ));
        assert!(rx.try_recv().is_err(), "the bodyless edit must not publish");
        let held = store
            .get_message(&id, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the merged row must sit under the phone number thread");
        assert_eq!(held.body.as_deref(), Some("edited wording"));
        // The readable edit redelivers: it is a Duplicate, but the
        // survivor still owes its announcement, so it must publish
        // with the stored body.
        actor.handle_event(message_event_ts(
            &id,
            &lid,
            "edit-1",
            Some("edited wording"),
            Some("m1"),
            200,
        ));
        let published = rx
            .try_recv()
            .expect("the merge-marked survivor must publish on the edit redelivery");
        assert_eq!(
            published
                .message
                .as_ref()
                .and_then(|message| message.body.as_deref()),
            Some("edited wording"),
            "the redelivery must announce the stored body"
        );
        // The publish cleared the mark: a further redelivery is a
        // silent duplicate, not a republication.
        actor.handle_event(message_event_ts(
            &id,
            &lid,
            "edit-1",
            Some("edited wording"),
            Some("m1"),
            200,
        ));
        assert!(
            rx.try_recv().is_err(),
            "a cleared mark must not publish the survivor again"
        );
    }

    #[test]
    fn b46_edit_redelivery_publishes_after_an_interrupted_publish() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        // No hub subscriber yet: the actor's publishes fail, so the
        // applied edit's announcement never reaches the hub and its
        // mark stays set, exactly as an interruption between the
        // store commit and the hub send leaves it.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
            100,
        ));
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-1",
            Some("edited wording"),
            Some("m1"),
            200,
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("edited wording"));
        // A subscriber arrives; the redelivery is the only live
        // chance to surface the edit.
        let mut rx = actor.hub.subscribe();
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-1",
            Some("edited wording"),
            Some("m1"),
            200,
        ));
        let published = rx
            .try_recv()
            .expect("the interrupted edit must surface on redelivery");
        assert_eq!(
            published
                .message
                .as_ref()
                .and_then(|message| message.body.as_deref()),
            Some("edited wording"),
            "the redelivery must announce the stored body"
        );
        // The publish cleared the mark: a further redelivery is a
        // silent duplicate, not a republication.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-1",
            Some("edited wording"),
            Some("m1"),
            200,
        ));
        assert!(
            rx.try_recv().is_err(),
            "a cleared mark must not publish the edit again"
        );
    }

    #[test]
    fn chained_edit_redelivery_stays_silent_after_its_publish() {
        // CodeRabbit review 6216017011 on PR #55: the actor
        // acknowledged a recovered announcement by the incoming
        // edit target, but the store files the survivor under
        // its canonical id. A chained edit (edit-2 targets the
        // alias edit-1) published once, then its redelivery
        // published again on every repeat, because the clear
        // matched no row and the mark stayed set.
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
            100,
        ));
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-1",
            Some("edited wording"),
            Some("m1"),
            200,
        ));
        // The chained edit targets the alias edit-1 and applies
        // to the same row.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-2",
            Some("twice edited"),
            Some("edit-1"),
            300,
        ));
        assert!(rx.try_recv().is_ok(), "the original must publish");
        assert!(rx.try_recv().is_ok(), "the first edit must publish");
        let published = rx.try_recv().expect("the chained edit must publish");
        assert_eq!(
            published
                .message
                .as_ref()
                .and_then(|message| message.body.as_deref()),
            Some("twice edited"),
            "the chained edit must announce the stored body"
        );
        // The publish acknowledged the canonical row: the
        // redelivery is a silent duplicate, not a republication.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-2",
            Some("twice edited"),
            Some("edit-1"),
            300,
        ));
        assert!(
            rx.try_recv().is_err(),
            "a redelivery of a published chained edit must stay silent"
        );
    }

    #[test]
    fn chained_edit_redelivery_recovers_a_pending_row() {
        // CodeRabbit review 6217503213 on PR #55: the test
        // above subscribes before the chained edit lands, so it
        // would pass even if the store suppressed every chained
        // duplicate, because the first delivery publishes and
        // the retry only has to stay silent. This case commits
        // the chained edit with no hub receiver, so its row
        // keeps the mark; the retry must then publish it once,
        // and the next retry stays silent.
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
            100,
        ));
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-1",
            Some("edited wording"),
            Some("m1"),
            200,
        ));
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-2",
            Some("twice edited"),
            Some("edit-1"),
            300,
        ));
        let mut rx = actor.hub.subscribe();
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-2",
            Some("twice edited"),
            Some("edit-1"),
            300,
        ));
        let published = rx
            .try_recv()
            .expect("the retry of a pending chained edit must publish it");
        assert_eq!(
            published
                .message
                .as_ref()
                .and_then(|message| message.body.as_deref()),
            Some("twice edited"),
            "the recovered chained edit must announce the stored body"
        );
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-2",
            Some("twice edited"),
            Some("edit-1"),
            300,
        ));
        assert!(
            rx.try_recv().is_err(),
            "a further redelivery of the recovered chained edit must stay silent"
        );
    }

    #[test]
    fn recovered_edit_after_a_merge_publishes_under_the_canonical_chat() {
        // CodeRabbit review 6217503213 on PR #55: after a
        // LID to phone number merge the stored row belongs to
        // the phone number thread, but the recovered event
        // kept the delivered LID chat while the acknowledgement
        // already used the canonical phone number chat. A
        // subscriber waiting on the phone number thread never
        // matched the event, and the mark cleared on the send,
        // so the update stayed invisible until the history was
        // reloaded. The recovered event must name the thread
        // the row lives in.
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();
        actor.handle_event(message_event_ts(
            &id,
            &lid,
            "m1",
            Some("original wording"),
            None,
            100,
        ));
        // A bodyless edit under the LID thread carrying the
        // phone number form as sender_alt teaches the pairing
        // and merges the threads; the row moves to the phone
        // number thread.
        let bodyless = NormalizedMessage {
            id: MessageId("edit-9".to_owned()),
            chat_jid: lid.clone(),
            sender_jid: lid.clone(),
            timestamp_unix: 200,
            kind: MessageKind::Text,
            body: None,
            media: None,
            is_from_me: false,
            quoted_id: None,
            sender_alt: Some(pn.clone()),
            recipient_alt: None,
            edit_of: Some(MessageId("m1".to_owned())),
            edit_timestamp_ms: None,
        };
        let mut event = NormalizedEvent::new(id.clone(), EventKind::MessageNew, 200);
        event.message = Some(bodyless);
        actor.handle_event(event);
        let chats = store.list_chats(&id, 10, false, None).unwrap();
        assert_eq!(
            chats.len(),
            1,
            "the pairing must merge the threads before the edit lands"
        );
        assert_eq!(chats[0].jid, pn);
        // The readable edit lands under the LID address with no
        // hub receiver, so its row keeps the mark.
        actor.handle_event(message_event_ts(
            &id,
            &lid,
            "edit-1",
            Some("edited wording"),
            Some("m1"),
            300,
        ));
        let mut rx = actor.hub.subscribe();
        actor.handle_event(message_event_ts(
            &id,
            &lid,
            "edit-1",
            Some("edited wording"),
            Some("m1"),
            300,
        ));
        let published = rx
            .try_recv()
            .expect("the retry of a pending merged edit must publish it");
        assert_eq!(
            published.message.as_ref().map(|message| &message.chat_jid),
            Some(&pn),
            "the recovered event must name the thread the row lives in"
        );
        assert_eq!(
            published
                .message
                .as_ref()
                .and_then(|message| message.body.as_deref()),
            Some("edited wording"),
            "the recovered edit must announce the stored body"
        );
        actor.handle_event(message_event_ts(
            &id,
            &lid,
            "edit-1",
            Some("edited wording"),
            Some("m1"),
            300,
        ));
        assert!(
            rx.try_recv().is_err(),
            "a further redelivery of the recovered merged edit must stay silent"
        );
    }

    #[test]
    fn ordinary_row_acknowledgement_is_not_redirected_through_an_edit_alias() {
        // CodeRabbit review 6216124266 on PR #55: an ordinary
        // row can share its id with an edit alias, so an
        // ordinary acknowledgement must name its own row, not
        // resolve through the alias table. The ordinary row e2
        // and the edit alias e2 (for the edit of m2) share the
        // id; acknowledging the plain redelivery of e2 must
        // clear e2's mark and leave m2's mark for the edit
        // redelivery to recover.
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        // No hub subscriber yet: both edits fail to publish, so
        // both rows keep their marks.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "e2",
            Some("shared wording"),
            None,
            100,
        ));
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m2",
            Some("second original"),
            None,
            100,
        ));
        // The edit of e2 itself lands first, while e2 names no
        // alias yet, and marks the ordinary row.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "edit-e2",
            Some("shared wording"),
            Some("e2"),
            300,
        ));
        // The edit of m2 carries the same id as the ordinary
        // row, so e2 becomes an alias for m2 as well.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "e2",
            Some("shared wording"),
            Some("m2"),
            200,
        ));
        let mut rx = actor.hub.subscribe();
        // The plain redelivery of the ordinary row publishes it
        // and must clear only its own mark.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "e2",
            Some("shared wording"),
            None,
            100,
        ));
        let published = rx.try_recv().expect("the ordinary row must publish");
        assert_eq!(
            published
                .message
                .as_ref()
                .and_then(|message| message.body.as_deref()),
            Some("shared wording"),
            "the plain redelivery must announce the ordinary row"
        );
        // The edit of m2 still owes its announcement: its
        // redelivery must publish it, not stay silent on a mark
        // the ordinary acknowledgement stole.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "e2",
            Some("shared wording"),
            Some("m2"),
            200,
        ));
        let recovered = rx
            .try_recv()
            .expect("the edit of m2 must still publish on redelivery");
        assert_eq!(
            recovered
                .message
                .as_ref()
                .and_then(|message| message.body.as_deref()),
            Some("shared wording"),
            "the recovered edit must announce the stored body"
        );
        // Both marks are cleared now: a further redelivery of
        // the recovered edit stays silent, and a plain delivery
        // carrying a different body for the edited ordinary row
        // is refused and publishes nothing while its mark is
        // cleared.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "e2",
            Some("shared wording"),
            Some("m2"),
            200,
        ));
        assert!(
            rx.try_recv().is_err(),
            "a further redelivery of the recovered edit must stay silent"
        );
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "e2",
            Some("other wording"),
            None,
            100,
        ));
        assert!(
            rx.try_recv().is_err(),
            "the cleared ordinary row must not publish a refused body"
        );
    }

    #[test]
    fn r7_stanza_edit_in_the_same_second_as_a_protocol_edit_applies() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
            100,
        ));
        // A protocol edit keyed at millisecond 300400.
        let mut protocol = message_event_ts(
            &id,
            &chat,
            "edit-p",
            Some("protocol edit wording"),
            Some("m1"),
            300,
        );
        protocol.message.as_mut().unwrap().edit_timestamp_ms = Some(300_400);
        actor.handle_event(protocol);
        // A later edit delivered in the stanza form: it carries
        // only its second (300), which overlaps the protocol
        // edit's second, so it must not be read as older.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("stanza edit wording"),
            Some("m1"),
            300,
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("stanza edit wording"),
            "a stanza edit in the same second as a protocol edit must apply"
        );
        // A stanza edit from an earlier second stays stale.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("ancient edit wording"),
            Some("m1"),
            200,
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("stanza edit wording"));
    }

    #[test]
    fn r8_exact_replay_of_a_same_id_edit_is_not_published() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
            100,
        ));
        // A same id stanza edit: the delivery is the edited form
        // of the message under its own id, so it carries no
        // distinct edit id.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("edited wording"),
            Some("m1"),
            200,
        ));
        let first = rx.try_recv().expect("the original must publish");
        assert_eq!(first.kind, EventKind::MessageNew);
        let second = rx.try_recv().expect("the edit must publish");
        assert_eq!(second.kind, EventKind::MessageNew);
        // The exact replay (same key, same body) changes nothing:
        // it must not publish a second time.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("edited wording"),
            Some("m1"),
            200,
        ));
        assert!(
            rx.try_recv().is_err(),
            "an exact replay of a same id edit must not be published"
        );
        // A different body at the same key still applies under
        // the equal key rule.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("reworded wording"),
            Some("m1"),
            200,
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some("reworded wording"));
    }

    #[test]
    fn r9_an_edit_with_an_empty_body_clears_the_stored_caption() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "m1",
            Some("caption wording"),
            None,
            100,
        ));
        // A readable edit that removed the caption arrives with
        // an empty body (not a bodyless envelope): it applies and
        // clears the stored body and its search text.
        actor.handle_event(message_event_ts(
            &id,
            &chat,
            "e1",
            Some(""),
            Some("m1"),
            200,
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(fetched.body.as_deref(), Some(""));
        let hits = store
            .search(&id, "caption", Some(&chat), None, None, None, 50)
            .unwrap();
        assert!(
            hits.is_empty(),
            "the removed caption must leave the search index, got {} hits",
            hits.len()
        );
    }

    #[test]
    fn r4_fallback_edit_insert_must_survive_the_original_delivery() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();

        // Edit arrives before its target: fallback stores the
        // edited body under the target id.
        actor.handle_event(message_event(
            &id,
            &chat,
            "edit-7",
            Some("edited unseen wording"),
            Some("m9"),
        ));
        // The original message is delivered afterwards: it must
        // not overwrite the edited body that is already stored.
        actor.handle_event(message_event(
            &id,
            &chat,
            "m9",
            Some("original wording"),
            None,
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m9".to_owned()))
            .unwrap()
            .expect("the target must be stored");
        assert_eq!(
            fetched.body.as_deref(),
            Some("edited unseen wording"),
            "the original delivery must not overwrite a fallback-stored edit"
        );
    }

    #[test]
    fn r4_edit_under_lid_before_pairing_learned_must_land() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let pn = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let lid = Jid::parse("27170734866654@lid").unwrap();

        // The PN copy is stored and marked edited; the pairing is
        // not yet recorded in the store.
        let mut original = NormalizedMessage {
            id: MessageId("m1".to_owned()),
            chat_jid: pn.clone(),
            sender_jid: pn.clone(),
            timestamp_unix: 1_700_000_000,
            kind: MessageKind::Text,
            body: Some("original wording".to_owned()),
            media: None,
            is_from_me: false,
            quoted_id: None,
            sender_alt: None,
            recipient_alt: None,
            edit_of: None,
            edit_timestamp_ms: None,
        };
        store.upsert_message(&id, &original).unwrap();
        original.body = Some("pn edited wording".to_owned());
        assert!(store
            .apply_edit(
                &id,
                &pn,
                &MessageId("m1".to_owned()),
                "pn edited wording",
                None,
            )
            .unwrap());
        // A newer edit arrives under the LID thread, carrying the
        // pairing on sender_alt: it must land on the PN row.
        actor.handle_event(r4_event_with_alt(
            &id,
            &lid,
            Some(pn.clone()),
            "edit-5",
            Some("lid newer edit wording"),
            Some("m1"),
        ));
        let fetched = store
            .get_message(&id, &pn, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("the target must be stored under pn");
        assert_eq!(
            fetched.body.as_deref(),
            Some("lid newer edit wording"),
            "an edit under the lid thread must land once its pairing is carried"
        );
    }

    #[test]
    fn r4_replayed_same_edit_before_any_newer_edit_is_a_no_op() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        actor.handle_event(message_event(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
        ));
        actor.handle_event(message_event(
            &id,
            &chat,
            "edit-1",
            Some("first edited wording"),
            Some("m1"),
        ));
        actor.handle_event(message_event(
            &id,
            &chat,
            "edit-1",
            Some("first edited wording"),
            Some("m1"),
        ));
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("target stored");
        assert_eq!(fetched.body.as_deref(), Some("first edited wording"));
        let messages = store.list_messages(&id, &chat, 10, None).unwrap();
        assert_eq!(messages.len(), 1);
    }

    #[test]
    fn r4_bodyless_edit_envelope_is_not_published_as_message_new() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let mut rx = actor.hub.subscribe();
        // An ordinary message is published, proving the hub path works.
        actor.handle_event(message_event(
            &id,
            &chat,
            "m1",
            Some("original wording"),
            None,
        ));
        let published = rx.try_recv().expect("ordinary message must be published");
        assert_eq!(published.kind, EventKind::MessageNew);
        // A bodyless (secret encrypted) edit envelope stores nothing
        // under its own id, so it must not be published as MessageNew.
        actor.handle_event(message_event(&id, &chat, "edit-9", None, Some("m1")));
        assert!(
            rx.try_recv().is_err(),
            "a bodyless edit envelope must not be published"
        );
        let fetched = store
            .get_message(&id, &chat, &MessageId("m1".to_owned()))
            .unwrap()
            .expect("target stored");
        assert_eq!(fetched.body.as_deref(), Some("original wording"));
    }

    #[test]
    fn r4_shared_persist_path_routes_edits_like_the_actor_route() {
        // The channel overflow fallback persists through the same
        // shared path as the actor route: a protocol edit for a
        // never stored target must land under the target id as a
        // marked edit, and a bodyless envelope must store nothing.
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let edit = NormalizedMessage {
            id: MessageId("edit-7".to_owned()),
            chat_jid: chat.clone(),
            sender_jid: chat.clone(),
            timestamp_unix: 1_700_000_000,
            kind: MessageKind::Text,
            body: Some("edited unseen wording".to_owned()),
            media: None,
            is_from_me: false,
            quoted_id: None,
            sender_alt: None,
            recipient_alt: None,
            edit_of: Some(MessageId("m9".to_owned())),
            edit_timestamp_ms: None,
        };
        // Stored under the target id, but held unpublished
        // until the original arbitrates the authorship.
        assert!(persist_incoming_message(&store, &id, &edit)
            .unwrap()
            .is_none());
        let fetched = store
            .get_message(&id, &chat, &MessageId("m9".to_owned()))
            .unwrap()
            .expect("the edited body must be stored under the target id");
        assert_eq!(fetched.body.as_deref(), Some("edited unseen wording"));
        let messages = store.list_messages(&id, &chat, 10, None).unwrap();
        assert_eq!(messages.len(), 1, "no stray envelope row may be stored");
        let mut bodyless = edit.clone();
        bodyless.id = MessageId("edit-9".to_owned());
        bodyless.body = None;
        bodyless.edit_of = Some(MessageId("m9".to_owned()));
        assert!(persist_incoming_message(&store, &id, &bodyless)
            .unwrap()
            .is_none());
        let messages = store.list_messages(&id, &chat, 10, None).unwrap();
        assert_eq!(messages.len(), 1, "a bodyless envelope must store nothing");
        // The persist only entry point the overflow sink itself
        // calls routes the same cases the same way: a missing
        // target edit lands under its target, and a bodyless
        // envelope stores nothing.
        let mut edit2 = edit.clone();
        edit2.id = MessageId("edit-8".to_owned());
        edit2.edit_of = Some(MessageId("m10".to_owned()));
        edit2.body = Some("second unseen wording".to_owned());
        persist_incoming_message_only(&store, &id, &edit2).unwrap();
        let fetched = store
            .get_message(&id, &chat, &MessageId("m10".to_owned()))
            .unwrap()
            .expect("the persist only edit must be stored under the target id");
        assert_eq!(fetched.body.as_deref(), Some("second unseen wording"));
        let mut bodyless2 = edit2.clone();
        bodyless2.id = MessageId("edit-10".to_owned());
        bodyless2.body = None;
        persist_incoming_message_only(&store, &id, &bodyless2).unwrap();
        let messages = store.list_messages(&id, &chat, 10, None).unwrap();
        assert_eq!(
            messages.len(),
            2,
            "a bodyless envelope must store nothing on the persist only route either"
        );
    }

    #[test]
    fn actor_publish_updates_the_high_water_mark() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(store, id.clone());
        let high_water = Arc::clone(&actor.seq_high_water);
        let event = NormalizedEvent::new(id.clone(), EventKind::Presence, 1_700_000_000);
        actor.publish(event);
        assert_eq!(lock(&high_water).get(&id).copied(), Some(1));
        // A respawned actor whose store value was rewound still
        // resumes past the mark through the merge.
        assert_eq!(
            merge_seq(0, lock(&high_water).get(&id).copied().unwrap_or(0)),
            1
        );
    }

    #[test]
    fn actor_stop_state_publishes_a_connection_event() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(store, id.clone());
        let mut rx = actor.hub.subscribe();
        actor.set_state(SessionState::Stopped {
            reason: StopReason::User,
        });
        actor.publish_connection_state();
        let event = rx.try_recv().unwrap();
        assert_eq!(event.kind, EventKind::Connection);
        assert_eq!(
            event.state,
            Some(SessionState::Stopped {
                reason: StopReason::User
            })
        );
        assert_eq!(event.seq, Seq(1));
    }

    #[test]
    fn actor_initial_state_restores_terminal_persisted_states() {
        assert_eq!(
            initial_state_from_persisted(Some("logged_out")),
            SessionState::LoggedOut
        );
        assert_eq!(
            initial_state_from_persisted(Some("stopped")),
            SessionState::Stopped {
                reason: StopReason::User
            }
        );
        for other in [
            Some("created"),
            Some("pairing"),
            Some("connecting"),
            Some("online"),
            Some("backoff"),
            Some("mystery"),
            None,
        ] {
            assert_eq!(
                initial_state_from_persisted(other),
                SessionState::Created,
                "persisted {other:?} restarts as Created"
            );
        }
    }

    #[test]
    fn actor_pairing_events_are_redacted_on_the_hub() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        let mut actor = test_actor(store, id.clone());
        let mut receiver = actor.hub.subscribe();
        let mut qr = NormalizedEvent::new(id.clone(), EventKind::PairingQr, 1_700_000_000);
        qr.text = Some("FAKE-QR-PAYLOAD".to_owned());
        actor.handle_event(qr);
        let mut code = NormalizedEvent::new(id.clone(), EventKind::PairingCode, 1_700_000_000);
        code.text = Some("FAKE1234".to_owned());
        actor.handle_event(code);
        for _ in 0..2 {
            let received = receiver.try_recv().unwrap();
            assert_eq!(received.text, None, "hub copy must be redacted");
        }
        // The internal pairing slot keeps the real payloads for the
        // daemon's local pair_session return.
        let pairing = lock(&actor.pairing_shared);
        assert_eq!(pairing.qr.as_deref(), Some("FAKE-QR-PAYLOAD"));
        assert_eq!(pairing.code.as_deref(), Some("FAKE1234"));
    }

    #[tokio::test]
    async fn actor_start_and_pair_while_connecting_do_not_reconnect() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(store, id);
        // Model the in-flight connect window directly: the actor is
        // Connecting and no adapter connect has completed yet.
        actor.state = SessionState::Connecting;
        *lock(&actor.state_shared) = SessionState::Connecting;

        let (reply_tx, reply_rx) = oneshot::channel();
        let exits = actor
            .handle_command(Command::Start { reply: reply_tx })
            .await;
        assert!(!exits);
        assert!(matches!(reply_rx.await, Ok(Ok(()))));
        assert_eq!(actor.attempt, 0, "Start while Connecting reconnected");
        assert!(actor.adapter.is_none());
        assert_eq!(actor.state, SessionState::Connecting);

        let (reply_tx, reply_rx) = oneshot::channel();
        let exits = actor
            .handle_command(Command::Pair {
                phone: None,
                started_unix: None,
                reply: reply_tx,
            })
            .await;
        assert!(!exits);
        assert!(matches!(reply_rx.await, Ok(Ok(()))));
        assert_eq!(actor.attempt, 0, "Pair while Connecting reconnected");
        assert!(actor.adapter.is_none());
        assert_eq!(actor.state, SessionState::Connecting);
    }

    #[tokio::test]
    async fn critic_pair_resurrects_vetoed_attempt() {
        // The daemon vetoed the in-flight attempt (its generation
        // was cleared from the gate). A Pair command for the same
        // in-flight connect must not re-arm it: its link emits no
        // pairing_success.
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(store, id.clone());
        actor.state = SessionState::Connecting;
        *lock(&actor.state_shared) = SessionState::Connecting;
        actor.pairing_generation = actor.pairing_gate.arm();
        actor.pairing_armed = true;
        actor.pairing_started_at = Some(now_unix());
        actor.pairing_presented_at = Some(now_unix());
        // The daemon settle vetoes the attempt's own generation.
        let generation = actor.pairing_generation;
        assert!(actor.pairing_gate.veto(generation));
        let mut receiver = actor.hub.subscribe();
        let (reply_tx, reply_rx) = oneshot::channel();
        let exits = actor
            .handle_command(Command::Pair {
                phone: None,
                started_unix: None,
                reply: reply_tx,
            })
            .await;
        assert!(!exits);
        assert!(matches!(reply_rx.await, Ok(Ok(()))));
        let mut connection = NormalizedEvent::new(id.clone(), EventKind::Connection, now_unix());
        connection.state = Some(SessionState::Online);
        actor.handle_event(connection);
        let mut successes = 0;
        while let Ok(event) = receiver.try_recv() {
            if event.kind == EventKind::PairingSuccess {
                successes += 1;
            }
        }
        assert_eq!(successes, 0, "a vetoed attempt must stay dead");
    }

    #[tokio::test]
    async fn critic_late_veto_for_replaced_attempt_must_not_kill_fresh_link() {
        // Attempt 1 arms and presents. A replacement attempt arms
        // and presents. Only then does attempt 1's settle veto land:
        // the daemon settled attempt 1 (for example a status read
        // found it expired) without holding anything that blocks the
        // replacement start, so its veto can arrive after the fresh
        // attempt is already live. The veto is for attempt 1 only:
        // the fresh attempt's genuine link must still emit exactly
        // one pairing_success.
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(store, id.clone());
        actor.state = SessionState::Connecting;
        *lock(&actor.state_shared) = SessionState::Connecting;
        // Attempt 1 arms and presents.
        actor.arm_new_attempt(Some(now_unix()));
        let first_generation = actor.pairing_generation;
        actor.pairing_presented_at = Some(now_unix());
        // The replacement attempt arms and presents.
        actor.arm_new_attempt(Some(now_unix()));
        assert_ne!(actor.pairing_generation, first_generation);
        actor.pairing_presented_at = Some(now_unix());
        // Attempt 1's veto lands late, after the replacement is live.
        // Scoped to attempt 1's generation, it must be a no-op: the
        // live generation belongs to the replacement now.
        assert!(
            !actor.pairing_gate.veto(first_generation),
            "a veto for a replaced generation must not clear the live one"
        );
        assert!(actor.pairing_gate.is_live(actor.pairing_generation));
        let mut receiver = actor.hub.subscribe();
        // The replacement links.
        let mut connection = NormalizedEvent::new(id.clone(), EventKind::Connection, now_unix());
        connection.state = Some(SessionState::Online);
        actor.handle_event(connection);
        let mut successes = 0;
        while let Ok(event) = receiver.try_recv() {
            if event.kind == EventKind::PairingSuccess {
                successes += 1;
            }
        }
        assert_eq!(
            successes, 1,
            "a late veto for the replaced attempt must not kill the fresh link"
        );
    }

    #[tokio::test]
    async fn critic_pair_stale_stamp_suppresses_fresh_link() {
        // A predecessor attempt presented long past the TTL and
        // never linked. A fresh Pair flow starts a new connect; the
        // stale stamp must not suppress the fresh link's
        // pairing_success.
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        let mut actor = test_actor(store, id.clone());
        let stale = now_unix() - PAIRING_TTL_SECS - 60;
        actor.pairing_generation = actor.pairing_gate.arm();
        actor.pairing_armed = true;
        actor.pairing_started_at = Some(stale);
        actor.pairing_presented_at = Some(stale);
        let mut receiver = actor.hub.subscribe();
        let (reply_tx, reply_rx) = oneshot::channel();
        let exits = actor
            .handle_command(Command::Pair {
                phone: None,
                started_unix: None,
                reply: reply_tx,
            })
            .await;
        assert!(!exits);
        assert!(matches!(reply_rx.await, Ok(Ok(()))));
        // Drain the fresh connect's queued adapter events through
        // the actor, as the run loop would.
        let mut queued = Vec::new();
        while let Ok(event) = actor.event_rx.try_recv() {
            queued.push(event);
        }
        assert!(!queued.is_empty(), "the fresh connect queued events");
        for event in queued {
            actor.handle_event(event);
        }
        let mut successes = 0;
        while let Ok(event) = receiver.try_recv() {
            if event.kind == EventKind::PairingSuccess {
                successes += 1;
            }
        }
        assert_eq!(successes, 1, "the fresh link must emit pairing_success");
    }

    #[test]
    fn actor_publish_continues_seq_loaded_from_store() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let id = SessionId::new("alpha").unwrap();
        store.register_session(&id, false).unwrap();
        // A previous actor published up to seq 7 and persisted it.
        store.set_last_seq(&id, 7).unwrap();
        let mut actor = test_actor(Arc::clone(&store), id.clone());
        // spawn() loads exactly this value into the new actor.
        actor.seq = store.last_seq(&id).unwrap();
        let mut receiver = actor.hub.subscribe();
        let event = NormalizedEvent::new(id.clone(), EventKind::Presence, 1_700_000_000);
        actor.publish(event);
        let received = receiver.try_recv().unwrap();
        assert_eq!(received.seq, Seq(8), "seq continues from the stored value");
        assert_eq!(
            store.last_seq(&id).unwrap(),
            8,
            "publish persists the new seq"
        );
    }
}
