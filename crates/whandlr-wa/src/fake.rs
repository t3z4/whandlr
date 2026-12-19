use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use whandlr_core::{
    now_unix, BusinessProfile, CatalogProduct, ContactInfo, EventKind, EventSink, GroupInfo,
    GroupJoinOutcome, GroupParticipant, Jid, JidKind, LabelInfo, MediaDownload, MessageId,
    MessageKind, MessageTarget, NewsletterInfo, NormalizedEvent, NormalizedMessage, OwnInfo,
    PresenceInfo, PresenceKind, QuickReplyInfo, QuoteRef, ReadGroup, ReceiptInfo, ReceiptKind,
    RegisteredCheck, SecurityInfo, SendOutcome, SessionId, SessionState, WaError, WaPort,
};

use crate::AdapterConfig;

pub const FAKE_OWN_JID: &str = "15550100001@s.whatsapp.net";
pub const FAKE_DM_JID: &str = "15550100002@s.whatsapp.net";
pub const FAKE_GROUP_JID: &str = "120207000000000001@g.us";
pub const FAKE_GROUP_SENDER_JID: &str = "15550100003@s.whatsapp.net";

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChatFlags {
    pub archived: bool,
    pub pinned: bool,
    pub muted: bool,
    pub locked: bool,
    pub ephemeral_seconds: u32,
    pub read: bool,
}

/// A group minted by `group_create` on the fake adapter. Created groups
/// are tracked so the full group lifecycle (info, add, remove, admin)
/// works on them exactly like on the fixture group.
#[derive(Clone, Debug)]
pub struct CreatedGroup {
    pub subject: String,
    pub participants: Vec<Jid>,
    pub admins: Vec<Jid>,
    /// The group creator, who is its super admin. `None` for a group
    /// registered by `group_join`: the account merely joined it, so
    /// it is a plain participant there, not the super admin.
    pub creator: Option<Jid>,
}

/// Name of the file inside the session data dir where the fake
/// adapter keeps the account state it models as durable.
const FAKE_STATE_FILE: &str = "fake-state.json";

/// The fake adapter's durable account state: groups minted by
/// `group_create`, the fixture group's membership, and chat flags.
/// The upstream adapter persists its session database in the same
/// data dir, so the fake mirrors it. Without this file everything
/// here died with the adapter instance on every actor respawn, and
/// the group counter restarted from its seed, reprinting group JIDs
/// whose chat history already sits in the store.
#[derive(serde::Serialize, serde::Deserialize, Default)]
#[serde(default)]
struct PersistedFakeState {
    group_counter: u64,
    created_groups: Vec<PersistedCreatedGroup>,
    group_participants: Option<Vec<String>>,
    group_admins: Option<Vec<String>>,
    chat_flags: Vec<(String, ChatFlags)>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedCreatedGroup {
    jid: String,
    subject: String,
    participants: Vec<String>,
    admins: Vec<String>,
    #[serde(default)]
    creator: Option<String>,
}

/// Why the chain around a session dir may not carry fake state, or
/// `None` when the chain is clean. The session dir itself must not
/// be a symlink, the sessions root above it must not be one either
/// (a live swap of the root is invisible to a leaf-only check,
/// because resolving the leaf path then lands in the outside tree),
/// and the canonicalized session dir must stay under its
/// canonicalized parent. The root check applies when the parent
/// carries the sessions root name, which is the only shape the
/// daemon builds (`<data dir>/sessions/<id>`).
pub(crate) fn session_chain_problem(dir: &Path) -> Option<String> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Some(format!("{} is a symlink", dir.display()));
        }
    }
    let root = dir.parent().filter(|p| !p.as_os_str().is_empty())?;
    if root.file_name() == Some(std::ffi::OsStr::new("sessions")) {
        if let Ok(meta) = std::fs::symlink_metadata(root) {
            if meta.file_type().is_symlink() {
                return Some(format!("{} is a symlink", root.display()));
            }
        }
    }
    if let Ok(canon_dir) = std::fs::canonicalize(dir) {
        if let Ok(canon_root) = std::fs::canonicalize(root) {
            if !canon_dir.starts_with(&canon_root) {
                return Some(format!(
                    "{} escapes the sessions root {}",
                    dir.display(),
                    root.display()
                ));
            }
        }
    }
    None
}

/// Whether `name` is a persist temp left by a crashed write:
/// `fake-state.json.tmp-<pid>-<counter>`, digits only.
fn is_persist_temp_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("fake-state.json.tmp-") else {
        return false;
    };
    let Some((pid, counter)) = rest.split_once('-') else {
        return false;
    };
    !pid.is_empty()
        && !counter.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && counter.bytes().all(|b| b.is_ascii_digit())
}

/// Removes persist temps orphaned by a SIGKILL between the temp
/// create and the rename. Runs when an adapter is created for a
/// session: at that point the daemon is the only writer for the
/// session dir, so every temp matching the pattern is stale. Files
/// of any other shape are never touched.
fn sweep_stale_persist_temps(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_str().map(is_persist_temp_name).unwrap_or(false) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn load_persisted_fake_state(data_dir: &Path) -> Option<PersistedFakeState> {
    // Never load state from outside the session tree: a swapped
    // sessions root or leaf link must not feed foreign state in.
    if session_chain_problem(data_dir).is_some() {
        return None;
    }
    // The leaf file itself is held to the same rule the persist
    // path enforces: a symlink or non-regular file at the state
    // path is treated as no state, never read through.
    let path = data_dir.join(FAKE_STATE_FILE);
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        #[cfg(unix)]
        let linked = {
            use std::os::unix::fs::MetadataExt;
            meta.file_type().is_symlink() || !meta.is_file() || meta.nlink() > 1
        };
        #[cfg(not(unix))]
        let linked = meta.file_type().is_symlink() || !meta.is_file();
        if linked {
            return None;
        }
    }
    let raw = std::fs::read_to_string(&path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// The durable fields of the fake state as a serializable snapshot.
/// Mutations take one before changing anything so a failed persist
/// can put the memory back exactly as it was.
fn durable_snapshot(state: &FakeState) -> PersistedFakeState {
    PersistedFakeState {
        group_counter: state.group_counter,
        created_groups: state
            .created_groups
            .iter()
            .map(|(jid, group)| PersistedCreatedGroup {
                jid: jid.clone(),
                subject: group.subject.clone(),
                participants: group
                    .participants
                    .iter()
                    .map(|j| j.as_str().to_owned())
                    .collect(),
                admins: group.admins.iter().map(|j| j.as_str().to_owned()).collect(),
                creator: group.creator.as_ref().map(|j| j.as_str().to_owned()),
            })
            .collect(),
        group_participants: Some(
            state
                .group_participants
                .iter()
                .map(|j| j.as_str().to_owned())
                .collect(),
        ),
        group_admins: Some(
            state
                .group_admins
                .iter()
                .map(|j| j.as_str().to_owned())
                .collect(),
        ),
        chat_flags: state
            .chat_flags
            .iter()
            .map(|(jid, flags)| (jid.clone(), flags.clone()))
            .collect(),
    }
}

/// Puts the durable fields back from a snapshot taken by
/// `durable_snapshot` (exact restore, unlike the load path in
/// `FakeWaAdapter::new`, which defends against hand-edited files).
fn restore_durable(state: &mut FakeState, snapshot: PersistedFakeState) {
    state.group_counter = snapshot.group_counter;
    state.created_groups = snapshot
        .created_groups
        .into_iter()
        .filter_map(|group| {
            Jid::parse(&group.jid).ok().map(|_| {
                (
                    group.jid,
                    CreatedGroup {
                        subject: group.subject,
                        participants: parse_jids(&group.participants),
                        admins: parse_jids(&group.admins),
                        creator: group
                            .creator
                            .as_deref()
                            .and_then(|raw| Jid::parse(raw).ok()),
                    },
                )
            })
        })
        .collect();
    if let Some(participants) = &snapshot.group_participants {
        state.group_participants = parse_jids(participants);
    }
    if let Some(admins) = &snapshot.group_admins {
        state.group_admins = parse_jids(admins);
    }
    state.chat_flags = snapshot.chat_flags.into_iter().collect();
}

fn parse_jids(raws: &[String]) -> Vec<Jid> {
    raws.iter().filter_map(|raw| Jid::parse(raw).ok()).collect()
}

/// The sequence number embedded in a created group JID. On load it
/// keeps the group counter ahead of every group already minted, so
/// a restored counter can never reprint an existing group's JID.
fn created_group_number(jid: &str) -> Option<u64> {
    jid.strip_prefix("1202070000000000")?
        .strip_suffix("@g.us")?
        .parse()
        .ok()
}

pub struct FakeState {
    session_id: SessionId,
    connected: bool,
    logged_out: bool,
    own_jid: String,
    sink: Option<EventSink>,
    sent: Vec<(String, String)>,
    inject_counter: u64,
    out_counter: u64,
    action_log: Vec<String>,
    chat_flags: HashMap<String, ChatFlags>,
    group_participants: Vec<Jid>,
    group_admins: Vec<Jid>,
    created_groups: HashMap<String, CreatedGroup>,
    group_counter: u64,
    invite_counter: u64,
    quick_counter: u64,
    label_counter: u64,
    pair_phone: Option<String>,
    pairing_hold: bool,
    pairing_pending: bool,
    pairing_counter: u64,
    pairing_failure: Option<String>,
}

fn lock_state(state: &Arc<Mutex<FakeState>>) -> MutexGuard<'_, FakeState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Maximum entries kept in the fake adapter sent and action logs.
/// Older entries are dropped from the front so long test runs cannot
/// grow the logs without bound.
pub const FAKE_LOG_CAP: usize = 1000;

fn push_capped<T>(vec: &mut Vec<T>, item: T) {
    vec.push(item);
    if vec.len() > FAKE_LOG_CAP {
        let excess = vec.len() - FAKE_LOG_CAP;
        vec.drain(0..excess);
    }
}

fn fixture_messages(now: i64) -> Vec<NormalizedMessage> {
    try_fixture_messages(now).unwrap_or_default()
}

fn try_fixture_messages(now: i64) -> Option<Vec<NormalizedMessage>> {
    let dm = Jid::parse(FAKE_DM_JID).ok()?;
    let group = Jid::parse(FAKE_GROUP_JID).ok()?;
    let group_sender = Jid::parse(FAKE_GROUP_SENDER_JID).ok()?;
    Some(vec![
        NormalizedMessage {
            id: MessageId("FAKE-M1".to_owned()),
            chat_jid: dm.clone(),
            sender_jid: dm.clone(),
            timestamp_unix: now - 120,
            kind: MessageKind::Text,
            body: Some("Hi, is the invoice ready?".to_owned()),
            media: None,
            is_from_me: false,
            quoted_id: None,
            sender_alt: None,
            recipient_alt: None,
            edit_of: None,
            edit_timestamp_ms: None,
        },
        NormalizedMessage {
            id: MessageId("FAKE-M2".to_owned()),
            chat_jid: dm.clone(),
            sender_jid: dm,
            timestamp_unix: now - 60,
            kind: MessageKind::Text,
            body: Some("Please send the latest price list".to_owned()),
            media: None,
            is_from_me: false,
            quoted_id: None,
            sender_alt: None,
            recipient_alt: None,
            edit_of: None,
            edit_timestamp_ms: None,
        },
        NormalizedMessage {
            id: MessageId("FAKE-M3".to_owned()),
            chat_jid: group,
            sender_jid: group_sender,
            timestamp_unix: now - 30,
            kind: MessageKind::Text,
            body: Some("Family dinner on Sunday?".to_owned()),
            media: None,
            is_from_me: false,
            quoted_id: None,
            sender_alt: None,
            recipient_alt: None,
            edit_of: None,
            edit_timestamp_ms: None,
        },
    ])
}

fn message_event(session_id: &SessionId, message: NormalizedMessage) -> NormalizedEvent {
    let mut event = NormalizedEvent::new(
        session_id.clone(),
        EventKind::MessageNew,
        message.timestamp_unix,
    );
    event.message = Some(message);
    event
}

/// Mirror the live adapter's addressing rules so tests catch a wrong
/// target: group and status messages from someone else need their sender,
/// and a direct chat target never carries a sender.
fn validate_target(chat: &Jid, target: &MessageTarget) -> Result<(), WaError> {
    let grouped = chat.is_group() || chat.kind() == JidKind::Broadcast;
    if grouped {
        if !target.is_from_me && target.sender.is_none() {
            return Err(WaError::Validation(
                "group message target needs a sender".to_owned(),
            ));
        }
        if let Some(sender) = &target.sender {
            if sender.is_group() {
                return Err(WaError::Validation(
                    "message target sender must be a user jid".to_owned(),
                ));
            }
        }
    } else if target.sender.is_some() {
        return Err(WaError::Validation(
            "direct chat message target must not carry a sender".to_owned(),
        ));
    }
    Ok(())
}

fn sender_log(target: &MessageTarget) -> String {
    match &target.sender {
        Some(sender) => sender.as_str().to_owned(),
        None => "-".to_owned(),
    }
}

fn check_can_send(state: &FakeState) -> Result<(), WaError> {
    if state.logged_out {
        return Err(WaError::LoggedOut);
    }
    if !state.connected {
        return Err(WaError::NotConnected);
    }
    Ok(())
}

#[derive(Clone)]
pub struct FakeHandle {
    inner: Arc<Mutex<FakeState>>,
}

impl FakeHandle {
    pub fn inject_incoming(&self, chat: &Jid, sender: &Jid, body: &str) {
        let (sink, event) = {
            let mut state = lock_state(&self.inner);
            state.inject_counter += 1;
            let n = state.inject_counter;
            let message = NormalizedMessage {
                id: MessageId(format!("FAKE-INJ-{n}")),
                chat_jid: chat.clone(),
                sender_jid: sender.clone(),
                timestamp_unix: now_unix(),
                kind: MessageKind::Text,
                body: Some(body.to_owned()),
                media: None,
                is_from_me: false,
                quoted_id: None,
                sender_alt: None,
                recipient_alt: None,
                edit_of: None,
                edit_timestamp_ms: None,
            };
            let event = message_event(&state.session_id.clone(), message);
            (state.sink.clone(), event)
        };
        if let Some(sink) = sink {
            sink(event);
        }
    }

    pub fn sent_log(&self) -> Vec<(String, String)> {
        lock_state(&self.inner).sent.clone()
    }

    pub fn action_log(&self) -> Vec<String> {
        lock_state(&self.inner).action_log.clone()
    }

    pub fn set_logged_out(&self, logged_out: bool) {
        lock_state(&self.inner).logged_out = logged_out;
    }

    /// Hold the next connect in the pairing state: it emits fresh
    /// pairing payloads but never links until `complete_pairing` or
    /// `fail_pairing` is called. Each held connect mints new payloads,
    /// so a restarted attempt never reuses the previous code.
    pub fn hold_pairing(&self) {
        let mut state = lock_state(&self.inner);
        state.pairing_hold = true;
        state.pairing_failure = None;
    }

    /// Complete a held pairing attempt: the account links and the
    /// session comes online through the sink, as a real link would.
    /// The adapter only reports the link; the session actor publishes
    /// the `pairing_success` event for it, the same way it does for
    /// the upstream adapter, which has no success event of its own.
    pub fn complete_pairing(&self) {
        let (sink, session_id) = {
            let mut state = lock_state(&self.inner);
            state.pairing_hold = false;
            state.pairing_pending = false;
            (state.sink.clone(), state.session_id.clone())
        };
        if let Some(sink) = sink {
            let mut event = NormalizedEvent::new(session_id, EventKind::Connection, now_unix());
            event.state = Some(SessionState::Online);
            sink(event);
        }
    }

    /// Fail a held pairing attempt with `reason`, as an upstream
    /// rejection would. The reason stays readable via
    /// `pairing_failure` so the daemon can report it verbatim.
    pub fn fail_pairing(&self, reason: &str) {
        let (sink, session_id) = {
            let mut state = lock_state(&self.inner);
            state.pairing_hold = false;
            state.pairing_pending = false;
            state.pairing_failure = Some(reason.to_owned());
            (state.sink.clone(), state.session_id.clone())
        };
        if let Some(sink) = sink {
            let mut event = NormalizedEvent::new(session_id, EventKind::Connection, now_unix());
            event.state = Some(SessionState::Backoff {
                attempt: 1,
                reason: whandlr_core::BackoffReason::Network,
            });
            sink(event);
        }
    }

    pub fn pairing_failure(&self) -> Option<String> {
        lock_state(&self.inner).pairing_failure.clone()
    }

    pub fn pair_phone(&self) -> Option<String> {
        lock_state(&self.inner).pair_phone.clone()
    }

    /// Change the account JID `own_info` reports, simulating a
    /// re-pair to a different WhatsApp account.
    pub fn set_own_jid(&self, jid: &Jid) {
        lock_state(&self.inner).own_jid = jid.as_str().to_owned();
    }

    /// Emit a connection event through the sink, as a reconnect of
    /// the live adapter would.
    pub fn inject_connection(&self) {
        let (sink, event) = {
            let state = lock_state(&self.inner);
            let mut event =
                NormalizedEvent::new(state.session_id.clone(), EventKind::Connection, now_unix());
            event.state = Some(SessionState::Online);
            (state.sink.clone(), event)
        };
        if let Some(sink) = sink {
            sink(event);
        }
    }

    /// Emit a receipt event through the sink, as the live adapter
    /// does when a receipt stanza arrives.
    pub fn inject_receipt(
        &self,
        chat: &Jid,
        sender: &Jid,
        message_ids: Vec<MessageId>,
        kind: ReceiptKind,
    ) {
        let (sink, event) = {
            let state = lock_state(&self.inner);
            let mut event =
                NormalizedEvent::new(state.session_id.clone(), EventKind::Receipt, now_unix());
            event.receipt = Some(ReceiptInfo {
                chat_jid: chat.clone(),
                sender_jid: sender.clone(),
                message_ids,
                kind,
                raw_kind: None,
                offline: false,
            });
            (state.sink.clone(), event)
        };
        if let Some(sink) = sink {
            sink(event);
        }
    }

    /// Emit a global presence event through the sink, as the live
    /// adapter does when a contact's availability changes.
    pub fn inject_presence(&self, sender: &Jid, kind: PresenceKind, last_seen_unix: Option<i64>) {
        let (sink, event) = {
            let state = lock_state(&self.inner);
            let mut event =
                NormalizedEvent::new(state.session_id.clone(), EventKind::Presence, now_unix());
            event.presence = Some(PresenceInfo {
                chat_jid: None,
                sender_jid: sender.clone(),
                kind,
                last_seen_unix,
            });
            (state.sink.clone(), event)
        };
        if let Some(sink) = sink {
            sink(event);
        }
    }

    /// Emit a chat presence event through the sink, as the live
    /// adapter does when a participant starts or stops an activity
    /// (typing, recording) inside a chat.
    pub fn inject_chat_presence(&self, chat: &Jid, sender: &Jid, kind: PresenceKind) {
        let (sink, event) = {
            let state = lock_state(&self.inner);
            let mut event =
                NormalizedEvent::new(state.session_id.clone(), EventKind::Presence, now_unix());
            event.presence = Some(PresenceInfo {
                chat_jid: Some(chat.clone()),
                sender_jid: sender.clone(),
                kind,
                last_seen_unix: None,
            });
            (state.sink.clone(), event)
        };
        if let Some(sink) = sink {
            sink(event);
        }
    }

    /// Emit a security event through the sink, as the live adapter
    /// does when a contact's identity key changes.
    pub fn inject_identity_change(&self, user: &Jid, lid: Option<&Jid>, implicit: bool) {
        let (sink, event) = {
            let state = lock_state(&self.inner);
            let mut event =
                NormalizedEvent::new(state.session_id.clone(), EventKind::Security, now_unix());
            event.security = Some(SecurityInfo {
                user_jid: user.clone(),
                lid_jid: lid.cloned(),
                implicit,
            });
            (state.sink.clone(), event)
        };
        if let Some(sink) = sink {
            sink(event);
        }
    }
}

pub struct FakeWaAdapter {
    cfg: AdapterConfig,
    inner: Arc<Mutex<FakeState>>,
}

impl FakeWaAdapter {
    pub fn new(cfg: AdapterConfig) -> Self {
        let mut group_participants: Vec<Jid> = [FAKE_OWN_JID, FAKE_DM_JID, FAKE_GROUP_SENDER_JID]
            .iter()
            .filter_map(|raw| Jid::parse(raw).ok())
            .collect();
        let mut group_admins: Vec<Jid> = Jid::parse(FAKE_OWN_JID).into_iter().collect();
        let mut created_groups: HashMap<String, CreatedGroup> = HashMap::new();
        let mut chat_flags: HashMap<String, ChatFlags> = HashMap::new();
        let mut group_counter: u64 = 10;
        sweep_stale_persist_temps(&cfg.data_dir);
        if let Some(persisted) = load_persisted_fake_state(&cfg.data_dir) {
            group_counter = persisted.group_counter.max(10);
            for group in persisted.created_groups {
                if let Ok(jid) = Jid::parse(&group.jid) {
                    if let Some(n) = created_group_number(jid.as_str()) {
                        group_counter = group_counter.max(n + 1);
                    }
                    created_groups.insert(
                        group.jid,
                        CreatedGroup {
                            subject: group.subject,
                            participants: parse_jids(&group.participants),
                            admins: parse_jids(&group.admins),
                            creator: group
                                .creator
                                .as_deref()
                                .and_then(|raw| Jid::parse(raw).ok()),
                        },
                    );
                }
            }
            if let Some(participants) = &persisted.group_participants {
                group_participants = parse_jids(participants);
            }
            if let Some(admins) = &persisted.group_admins {
                group_admins = parse_jids(admins);
            }
            chat_flags = persisted.chat_flags.into_iter().collect();
        }
        let inner = Arc::new(Mutex::new(FakeState {
            session_id: cfg.session_id.clone(),
            connected: false,
            logged_out: false,
            own_jid: FAKE_OWN_JID.to_owned(),
            sink: None,
            sent: Vec::new(),
            inject_counter: 0,
            out_counter: 0,
            action_log: Vec::new(),
            chat_flags,
            group_participants,
            group_admins,
            created_groups,
            group_counter,
            invite_counter: 1,
            quick_counter: 2,
            label_counter: 3,
            pair_phone: None,
            pairing_hold: false,
            pairing_pending: false,
            pairing_counter: 0,
            pairing_failure: None,
        }));
        Self { cfg, inner }
    }

    /// Stores the durable fake account state in the session data dir
    /// so a respawned adapter (or a restarted daemon) restores it.
    /// The write goes through a uniquely named temp file created
    /// exclusively, then a rename, so a crash mid-write cannot leave
    /// a torn state file behind and nothing planted in the directory
    /// (a symlink, hardlink, or FIFO at any predictable name) can
    /// redirect or block the write.
    fn persist(&self, state: &FakeState) -> Result<(), WaError> {
        let raw = serde_json::to_string(&durable_snapshot(state)).map_err(|e| {
            WaError::Upstream(format!("encoding the fake adapter state failed: {e}"))
        })?;
        let dir = &self.cfg.data_dir;
        // The state dir chain must be real directories inside the
        // sessions tree: if the session dir or the sessions root
        // above it was swapped for a symlink after the session
        // started, writing through it would move the state file
        // outside the tree. create_dir_all reports success on a
        // link, so the refusal has to be explicit, has to come
        // first, and has to be repeated after the create, which can
        // materialize components of its own.
        if let Some(problem) = session_chain_problem(dir) {
            return Err(WaError::Upstream(format!(
                "refusing to write the fake adapter state: {problem}"
            )));
        }
        std::fs::create_dir_all(dir).map_err(|e| {
            WaError::Upstream(format!("creating the fake adapter state dir failed: {e}"))
        })?;
        if let Some(problem) = session_chain_problem(dir) {
            return Err(WaError::Upstream(format!(
                "refusing to write the fake adapter state: {problem}"
            )));
        }
        let final_path = dir.join(FAKE_STATE_FILE);
        // Never replace a linked state file: a symlink or hardlink at
        // the final path means something else owns that name, and the
        // rename would silently adopt it as the state file. Anything
        // that is not a regular file is refused for the same reason.
        if let Ok(meta) = std::fs::symlink_metadata(&final_path) {
            #[cfg(unix)]
            let linked = {
                use std::os::unix::fs::MetadataExt;
                meta.file_type().is_symlink() || !meta.is_file() || meta.nlink() > 1
            };
            #[cfg(not(unix))]
            let linked = meta.file_type().is_symlink() || !meta.is_file();
            if linked {
                return Err(WaError::Upstream(format!(
                    "refusing to write the fake adapter state: {} is a link; remove it and retry",
                    final_path.display()
                )));
            }
        }
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
        let tmp_path = dir.join(format!(
            "fake-state.json.tmp-{}-{}",
            std::process::id(),
            NEXT_TMP.fetch_add(1, Ordering::Relaxed)
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp_path).map_err(|e| {
            WaError::Upstream(format!("writing the fake adapter state failed: {e}"))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    WaError::Upstream(format!(
                        "setting fake adapter state permissions failed: {e}"
                    ))
                })?;
        }
        use std::io::Write;
        let written = file.write_all(raw.as_bytes());
        drop(file);
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(WaError::Upstream(format!(
                "writing the fake adapter state failed: {e}"
            )));
        }
        std::fs::rename(&tmp_path, &final_path).map_err(|e| {
            WaError::Upstream(format!("storing the fake adapter state failed: {e}"))
        })?;
        Ok(())
    }

    /// Persists a mutation, restoring the pre-mutation snapshot when
    /// the write fails. A mutation whose write fails must leave no
    /// trace in memory either: without the rollback a rejected group
    /// create answered info queries until the next respawn, then
    /// vanished while its JID was recycled for the next group.
    fn persist_or_restore(
        &self,
        state: &mut FakeState,
        snapshot: PersistedFakeState,
    ) -> Result<(), WaError> {
        match self.persist(state) {
            Ok(()) => Ok(()),
            Err(err) => {
                restore_durable(state, snapshot);
                Err(err)
            }
        }
    }

    pub fn handle(&self) -> FakeHandle {
        FakeHandle {
            inner: Arc::clone(&self.inner),
        }
    }

    fn next_outcome(&self) -> SendOutcome {
        let mut state = lock_state(&self.inner);
        state.out_counter += 1;
        SendOutcome {
            message_id: MessageId(format!("FAKE-OUT-{}", state.out_counter)),
            timestamp_unix: now_unix(),
            edit_timestamp_ms: None,
        }
    }
}

impl WaPort for FakeWaAdapter {
    fn connect<'a>(
        &'a mut self,
        sink: EventSink,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let now = now_unix();
            let session_id = self.cfg.session_id.clone();
            let held = {
                let mut state = lock_state(&self.inner);
                state.connected = true;
                state.sink = Some(Arc::clone(&sink));
                if state.pairing_hold {
                    state.pairing_counter += 1;
                    state.pairing_pending = true;
                    state.pairing_failure = None;
                    Some(state.pairing_counter)
                } else {
                    None
                }
            };
            let (qr_payload, code_payload) = match held {
                Some(counter) => (
                    format!("FAKE-QR-PAYLOAD-{counter}"),
                    format!("{:08}", 12_340_000 + counter),
                ),
                None => ("FAKE-QR-PAYLOAD".to_owned(), "FAKE1234".to_owned()),
            };
            let mut qr = NormalizedEvent::new(session_id.clone(), EventKind::PairingQr, now);
            qr.text = Some(qr_payload);
            sink(qr);
            let mut code = NormalizedEvent::new(session_id.clone(), EventKind::PairingCode, now);
            code.text = Some(code_payload);
            sink(code);
            if held.is_some() {
                return Ok(());
            }
            for message in fixture_messages(now) {
                sink(message_event(&session_id, message));
            }
            let mut connection =
                NormalizedEvent::new(session_id, EventKind::Connection, now_unix());
            connection.state = Some(SessionState::Online);
            sink(connection);
            Ok(())
        }
    }

    fn set_pair_phone(&mut self, phone: Option<String>) {
        // The fake mints its deterministic payloads either way; the
        // number is only recorded so tests can observe the plumbing.
        lock_state(&self.inner).pair_phone = phone;
    }

    fn shutdown<'a>(&'a mut self) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            state.connected = false;
            state.sink = None;
            Ok(())
        }
    }

    fn send_text<'a>(
        &'a mut self,
        chat: &'a Jid,
        text: &'a str,
        quote: Option<&'a QuoteRef>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            {
                let state = lock_state(&self.inner);
                check_can_send(&state)?;
            }
            let outcome = self.next_outcome();
            let mut state = lock_state(&self.inner);
            push_capped(&mut state.sent, (chat.as_str().to_owned(), text.to_owned()));
            match quote {
                Some(quote) => push_capped(
                    &mut state.action_log,
                    format!("send_text:{chat}:{text}:quote={}", quote.message_id.0),
                ),
                None => push_capped(&mut state.action_log, format!("send_text:{chat}:{text}")),
            }
            Ok(outcome)
        }
    }

    fn send_media<'a>(
        &'a mut self,
        chat: &'a Jid,
        path: &'a Path,
        _kind: MessageKind,
        _caption: Option<&'a str>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            {
                let state = lock_state(&self.inner);
                check_can_send(&state)?;
            }
            std::fs::metadata(path).map_err(|e| {
                WaError::Validation(format!(
                    "media file not accessible for chat {chat}: {}: {e}",
                    path.display()
                ))
            })?;
            Ok(self.next_outcome())
        }
    }

    fn send_reaction<'a>(
        &'a mut self,
        chat: &'a Jid,
        message_id: &'a MessageId,
        target: &'a MessageTarget,
        emoji: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            validate_target(chat, target)?;
            let mut state = lock_state(&self.inner);
            check_can_send(&state)?;
            push_capped(
                &mut state.action_log,
                format!(
                    "reaction:{chat}:{}:{emoji}:from_me={}:sender={}",
                    message_id.0,
                    target.is_from_me,
                    sender_log(target)
                ),
            );
            Ok(())
        }
    }

    fn mark_read<'a>(
        &'a mut self,
        chat: &'a Jid,
        groups: &'a [ReadGroup],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            for group in groups {
                // Read receipts always address incoming messages, so a
                // group with no sender or a sender on a direct chat is
                // exactly the wrong-target shape validate_target rejects.
                let probe = MessageTarget {
                    sender: group.sender.clone(),
                    is_from_me: false,
                };
                validate_target(chat, &probe)?;
            }
            let mut state = lock_state(&self.inner);
            check_can_send(&state)?;
            for group in groups {
                let ids: Vec<&str> = group.ids.iter().map(|id| id.0.as_str()).collect();
                push_capped(
                    &mut state.action_log,
                    format!(
                        "mark_read:{chat}:sender={}:{}",
                        group
                            .sender
                            .as_ref()
                            .map(|sender| sender.as_str())
                            .unwrap_or("-"),
                        ids.join(",")
                    ),
                );
            }
            Ok(())
        }
    }

    fn send_typing<'a>(
        &'a mut self,
        _chat: &'a Jid,
        _composing: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let state = lock_state(&self.inner);
            check_can_send(&state)
        }
    }

    fn group_info<'a>(
        &'a mut self,
        group: &'a Jid,
    ) -> impl Future<Output = Result<GroupInfo, WaError>> + Send + 'a {
        async move {
            if lock_state(&self.inner).logged_out {
                return Err(WaError::LoggedOut);
            }
            let created = {
                let state = lock_state(&self.inner);
                state.created_groups.get(group.as_str()).cloned()
            };
            if group.as_str() != FAKE_GROUP_JID && created.is_none() {
                return Err(WaError::Validation(format!("unknown fake group: {group}")));
            }
            let (member_jids, admin_jids, own_jid) = {
                let state = lock_state(&self.inner);
                match &created {
                    Some(record) => (
                        record.participants.clone(),
                        record.admins.clone(),
                        state.own_jid.clone(),
                    ),
                    None => (
                        state.group_participants.clone(),
                        state.group_admins.clone(),
                        state.own_jid.clone(),
                    ),
                }
            };
            let own = Jid::parse(&own_jid).map_err(|e| WaError::Validation(e.to_string()))?;
            // The fixture lists are built from the initial own JID:
            // substitute the current identity at read time so an
            // identity change is reflected here too.
            let initial =
                Jid::parse(FAKE_OWN_JID).map_err(|e| WaError::Validation(e.to_string()))?;
            let replace_initial = |jid: &Jid| -> Jid {
                if *jid == initial {
                    own.clone()
                } else {
                    jid.clone()
                }
            };
            let member_jids: Vec<Jid> = member_jids.iter().map(&replace_initial).collect();
            let admin_jids: Vec<Jid> = admin_jids.iter().map(&replace_initial).collect();
            // Only the creator is super admin: the fixture group and
            // groups minted by group_create have the account as
            // creator, while a group registered by group_join has no
            // creator, so the account stays a plain participant there.
            let creator: Option<Jid> = match &created {
                Some(record) => record.creator.as_ref().map(&replace_initial),
                None => Some(own.clone()),
            };
            let participants: Vec<GroupParticipant> = member_jids
                .into_iter()
                .map(|jid| {
                    let is_super_admin = creator.as_ref() == Some(&jid);
                    GroupParticipant {
                        is_admin: is_super_admin || admin_jids.contains(&jid),
                        is_super_admin,
                        jid,
                    }
                })
                .collect();
            let (subject, description) = match &created {
                Some(record) => (Some(record.subject.clone()), None),
                None => (
                    Some("Family Test".to_owned()),
                    Some("Fixture group for whandlr tests.".to_owned()),
                ),
            };
            Ok(GroupInfo {
                jid: group.clone(),
                subject,
                description,
                participants,
            })
        }
    }

    fn business_catalog<'a>(
        &'a mut self,
        _business: &'a Jid,
    ) -> impl Future<Output = Result<Vec<CatalogProduct>, WaError>> + Send + 'a {
        async move {
            if lock_state(&self.inner).logged_out {
                return Err(WaError::LoggedOut);
            }
            Ok(vec![
                CatalogProduct {
                    product_id: "FAKE-P1".to_owned(),
                    name: "Kopi Tubruk 200g".to_owned(),
                    price_amount_1000: Some(25_000_000),
                    currency: Some("IDR".to_owned()),
                    image_available: false,
                },
                CatalogProduct {
                    product_id: "FAKE-P2".to_owned(),
                    name: "Teh Melati 100g".to_owned(),
                    price_amount_1000: Some(15_000_000),
                    currency: Some("IDR".to_owned()),
                    image_available: false,
                },
            ])
        }
    }

    fn business_profile<'a>(
        &'a mut self,
        business: &'a Jid,
    ) -> impl Future<Output = Result<BusinessProfile, WaError>> + Send + 'a {
        async move {
            if lock_state(&self.inner).logged_out {
                return Err(WaError::LoggedOut);
            }
            Ok(BusinessProfile {
                jid: business.clone(),
                name: Some("Toko Uji".to_owned()),
                description: Some("Fixture business profile for whandlr tests.".to_owned()),
                email: Some("toko-uji@example.com".to_owned()),
                websites: vec!["https://example.com/toko-uji".to_owned()],
            })
        }
    }

    fn labels<'a>(
        &'a mut self,
    ) -> impl Future<Output = Result<Vec<LabelInfo>, WaError>> + Send + 'a {
        async move {
            if lock_state(&self.inner).logged_out {
                return Err(WaError::LoggedOut);
            }
            Ok(vec![
                LabelInfo {
                    id: "FAKE-L1".to_owned(),
                    name: "priority".to_owned(),
                    color: None,
                },
                LabelInfo {
                    id: "FAKE-L2".to_owned(),
                    name: "follow-up".to_owned(),
                    color: None,
                },
            ])
        }
    }

    fn quick_replies<'a>(
        &'a mut self,
    ) -> impl Future<Output = Result<Vec<QuickReplyInfo>, WaError>> + Send + 'a {
        async move {
            if lock_state(&self.inner).logged_out {
                return Err(WaError::LoggedOut);
            }
            Ok(vec![QuickReplyInfo {
                id: "FAKE-Q1".to_owned(),
                shortcut: "thanks".to_owned(),
                text: "Thank you for your order.".to_owned(),
            }])
        }
    }

    fn own_info<'a>(&'a mut self) -> impl Future<Output = Result<OwnInfo, WaError>> + Send + 'a {
        async move {
            let raw = {
                let state = lock_state(&self.inner);
                if state.logged_out {
                    return Err(WaError::LoggedOut);
                }
                state.own_jid.clone()
            };
            let jid = Jid::parse(&raw).map_err(|e| WaError::Validation(e.to_string()))?;
            let phone = Some(jid.user_part().to_owned());
            Ok(OwnInfo {
                jid,
                lid: None,
                name: Some("Whandlr Test".to_owned()),
                phone,
            })
        }
    }

    fn contact_check<'a>(
        &'a mut self,
        phone: &'a str,
    ) -> impl Future<Output = Result<RegisteredCheck, WaError>> + Send + 'a {
        async move {
            if lock_state(&self.inner).logged_out {
                return Err(WaError::LoggedOut);
            }
            let digits: String = phone.chars().filter(|c| c.is_ascii_digit()).collect();
            let registered = digits.starts_with("15550100");
            let jid = if registered {
                Some(
                    Jid::parse(&format!("{digits}@s.whatsapp.net"))
                        .map_err(|e| WaError::Validation(e.to_string()))?,
                )
            } else {
                None
            };
            Ok(RegisteredCheck {
                query: phone.to_owned(),
                registered,
                jid,
            })
        }
    }

    fn contact_info<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<ContactInfo, WaError>> + Send + 'a {
        async move {
            if lock_state(&self.inner).logged_out {
                return Err(WaError::LoggedOut);
            }
            if jid.as_str() == FAKE_DM_JID {
                Ok(ContactInfo {
                    jid: jid.clone(),
                    lid: None,
                    push_name: Some("Rani Test".to_owned()),
                    name: None,
                    about: Some("Available".to_owned()),
                    is_business: true,
                })
            } else if jid.as_str() == FAKE_GROUP_SENDER_JID {
                Ok(ContactInfo {
                    jid: jid.clone(),
                    lid: None,
                    push_name: Some("Bima Test".to_owned()),
                    name: None,
                    about: None,
                    is_business: false,
                })
            } else {
                Ok(ContactInfo {
                    jid: jid.clone(),
                    lid: None,
                    push_name: None,
                    name: None,
                    about: None,
                    is_business: false,
                })
            }
        }
    }

    fn contact_about<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<Option<String>, WaError>> + Send + 'a {
        async move {
            let info = self.contact_info(jid).await?;
            Ok(info.about)
        }
    }

    fn contact_picture<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<Option<String>, WaError>> + Send + 'a {
        async move {
            if lock_state(&self.inner).logged_out {
                return Err(WaError::LoggedOut);
            }
            let _ = jid;
            Ok(None)
        }
    }

    fn contact_devices<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<Vec<Jid>, WaError>> + Send + 'a {
        async move {
            if lock_state(&self.inner).logged_out {
                return Err(WaError::LoggedOut);
            }
            let device = Jid::parse(&format!("{}:5@s.whatsapp.net", jid.user_part()))
                .map_err(|e| WaError::Validation(e.to_string()))?;
            Ok(vec![device])
        }
    }

    fn chat_archive<'a>(
        &'a mut self,
        jid: &'a Jid,
        archived: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            let snapshot = durable_snapshot(&state);
            state
                .chat_flags
                .entry(jid.as_str().to_owned())
                .or_default()
                .archived = archived;
            self.persist_or_restore(&mut state, snapshot)
        }
    }

    fn chat_pin_chat<'a>(
        &'a mut self,
        jid: &'a Jid,
        pinned: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            let snapshot = durable_snapshot(&state);
            state
                .chat_flags
                .entry(jid.as_str().to_owned())
                .or_default()
                .pinned = pinned;
            self.persist_or_restore(&mut state, snapshot)
        }
    }

    fn chat_mute<'a>(
        &'a mut self,
        jid: &'a Jid,
        muted: bool,
        _until_ms: Option<i64>,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            let snapshot = durable_snapshot(&state);
            state
                .chat_flags
                .entry(jid.as_str().to_owned())
                .or_default()
                .muted = muted;
            self.persist_or_restore(&mut state, snapshot)
        }
    }

    fn chat_lock<'a>(
        &'a mut self,
        jid: &'a Jid,
        locked: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            let snapshot = durable_snapshot(&state);
            state
                .chat_flags
                .entry(jid.as_str().to_owned())
                .or_default()
                .locked = locked;
            self.persist_or_restore(&mut state, snapshot)
        }
    }

    fn chat_delete<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            let snapshot = durable_snapshot(&state);
            state.chat_flags.remove(jid.as_str());
            push_capped(&mut state.action_log, format!("chat_delete:{jid}"));
            self.persist_or_restore(&mut state, snapshot)
        }
    }

    fn chat_clear<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(&mut state.action_log, format!("chat_clear:{jid}"));
            Ok(())
        }
    }

    fn chat_set_ephemeral<'a>(
        &'a mut self,
        jid: &'a Jid,
        seconds: u32,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            let snapshot = durable_snapshot(&state);
            state
                .chat_flags
                .entry(jid.as_str().to_owned())
                .or_default()
                .ephemeral_seconds = seconds;
            self.persist_or_restore(&mut state, snapshot)
        }
    }

    fn chat_set_read_state<'a>(
        &'a mut self,
        jid: &'a Jid,
        read: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            let snapshot = durable_snapshot(&state);
            state
                .chat_flags
                .entry(jid.as_str().to_owned())
                .or_default()
                .read = read;
            self.persist_or_restore(&mut state, snapshot)
        }
    }

    fn send_location<'a>(
        &'a mut self,
        jid: &'a Jid,
        latitude: f64,
        longitude: f64,
        _name: Option<&'a str>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            {
                let state = lock_state(&self.inner);
                check_can_send(&state)?;
            }
            let outcome = self.next_outcome();
            push_capped(
                &mut lock_state(&self.inner).sent,
                (
                    jid.as_str().to_owned(),
                    format!("location:{latitude},{longitude}"),
                ),
            );
            Ok(outcome)
        }
    }

    fn send_contact_card<'a>(
        &'a mut self,
        jid: &'a Jid,
        display_name: &'a str,
        _phone: &'a str,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            {
                let state = lock_state(&self.inner);
                check_can_send(&state)?;
            }
            let outcome = self.next_outcome();
            push_capped(
                &mut lock_state(&self.inner).sent,
                (jid.as_str().to_owned(), format!("contact:{display_name}")),
            );
            Ok(outcome)
        }
    }

    fn edit_message<'a>(
        &'a mut self,
        chat: &'a Jid,
        id: &'a MessageId,
        _text: &'a str,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            {
                let state = lock_state(&self.inner);
                check_can_send(&state)?;
            }
            let outcome = self.next_outcome();
            push_capped(
                &mut lock_state(&self.inner).sent,
                (chat.as_str().to_owned(), format!("edit:{}", id.0)),
            );
            Ok(outcome)
        }
    }

    fn revoke_message<'a>(
        &'a mut self,
        chat: &'a Jid,
        id: &'a MessageId,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(&mut state.action_log, format!("revoke:{chat}:{}", id.0));
            Ok(())
        }
    }

    fn pin_message<'a>(
        &'a mut self,
        chat: &'a Jid,
        id: &'a MessageId,
        target: &'a MessageTarget,
        pinned: bool,
        duration_days: Option<u32>,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            validate_target(chat, target)?;
            if pinned {
                match duration_days {
                    None | Some(1) | Some(7) | Some(30) => {}
                    Some(other) => {
                        return Err(WaError::Validation(format!(
                            "pin duration_days must be 1, 7 or 30 days, got {other}"
                        )))
                    }
                }
            }
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(
                &mut state.action_log,
                format!(
                    "pin_message:{chat}:{}:{pinned}:from_me={}:sender={}",
                    id.0,
                    target.is_from_me,
                    sender_log(target)
                ),
            );
            Ok(())
        }
    }

    fn forward_message<'a>(
        &'a mut self,
        _from_chat: &'a Jid,
        id: &'a MessageId,
        to_chat: &'a Jid,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            {
                let state = lock_state(&self.inner);
                check_can_send(&state)?;
            }
            let outcome = self.next_outcome();
            push_capped(
                &mut lock_state(&self.inner).sent,
                (to_chat.as_str().to_owned(), format!("forward:{}", id.0)),
            );
            Ok(outcome)
        }
    }

    fn star_message<'a>(
        &'a mut self,
        chat: &'a Jid,
        id: &'a MessageId,
        target: &'a MessageTarget,
        starred: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            validate_target(chat, target)?;
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(
                &mut state.action_log,
                format!(
                    "star:{chat}:{}:{starred}:from_me={}:sender={}",
                    id.0,
                    target.is_from_me,
                    sender_log(target)
                ),
            );
            Ok(())
        }
    }

    fn download_media<'a>(
        &'a mut self,
        _chat: &'a Jid,
        id: &'a MessageId,
    ) -> impl Future<Output = Result<MediaDownload, WaError>> + Send + 'a {
        async move {
            if lock_state(&self.inner).logged_out {
                return Err(WaError::LoggedOut);
            }
            let messages = fixture_messages(now_unix());
            let found = messages.iter().find(|m| m.id.0 == id.0);
            match found {
                None => Err(WaError::Validation("unknown message".to_owned())),
                Some(message) => match &message.media {
                    None => Err(WaError::Validation("message has no media".to_owned())),
                    Some(media) => Ok(MediaDownload {
                        path: format!("fake-media/{}", id.0),
                        mime: media.mime.clone(),
                        size_bytes: media.size_bytes.unwrap_or(0),
                    }),
                },
            }
        }
    }

    fn group_create<'a>(
        &'a mut self,
        subject: &'a str,
        participants: &'a [Jid],
    ) -> impl Future<Output = Result<GroupInfo, WaError>> + Send + 'a {
        async move {
            let (jid, own_jid, snapshot) = {
                let mut state = lock_state(&self.inner);
                if state.logged_out {
                    return Err(WaError::LoggedOut);
                }
                let snapshot = durable_snapshot(&state);
                let mut n = state.group_counter;
                while state
                    .created_groups
                    .contains_key(&format!("1202070000000000{n:02}@g.us"))
                {
                    n += 1;
                }
                state.group_counter = n + 1;
                let jid = Jid::parse(&format!("1202070000000000{n:02}@g.us"))
                    .map_err(|e| WaError::Validation(e.to_string()))?;
                (jid, state.own_jid.clone(), snapshot)
            };
            let own = Jid::parse(&own_jid).map_err(|e| WaError::Validation(e.to_string()))?;
            let mut members: Vec<GroupParticipant> = vec![GroupParticipant {
                jid: own,
                is_admin: true,
                is_super_admin: true,
            }];
            for participant in participants {
                if members.iter().any(|m| m.jid == *participant) {
                    continue;
                }
                members.push(GroupParticipant {
                    jid: participant.clone(),
                    is_admin: false,
                    is_super_admin: false,
                });
            }
            {
                let mut state = lock_state(&self.inner);
                state.created_groups.insert(
                    jid.as_str().to_owned(),
                    CreatedGroup {
                        subject: subject.to_owned(),
                        participants: members.iter().map(|m| m.jid.clone()).collect(),
                        admins: members
                            .iter()
                            .filter(|m| m.is_admin)
                            .map(|m| m.jid.clone())
                            .collect(),
                        creator: members.first().map(|m| m.jid.clone()),
                    },
                );
                self.persist_or_restore(&mut state, snapshot)?;
            }
            Ok(GroupInfo {
                jid,
                subject: Some(subject.to_owned()),
                description: None,
                participants: members,
            })
        }
    }

    fn group_add_participants<'a>(
        &'a mut self,
        group: &'a Jid,
        participants: &'a [Jid],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            let snapshot = durable_snapshot(&state);
            if group.as_str() != FAKE_GROUP_JID {
                let record = state
                    .created_groups
                    .get_mut(group.as_str())
                    .ok_or_else(|| WaError::Validation(format!("unknown fake group: {group}")))?;
                for participant in participants {
                    if !record.participants.contains(participant) {
                        record.participants.push(participant.clone());
                    }
                }
                return self.persist_or_restore(&mut state, snapshot);
            }
            for participant in participants {
                if !state.group_participants.contains(participant) {
                    state.group_participants.push(participant.clone());
                }
            }
            self.persist_or_restore(&mut state, snapshot)
        }
    }

    fn group_remove_participants<'a>(
        &'a mut self,
        group: &'a Jid,
        participants: &'a [Jid],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            let snapshot = durable_snapshot(&state);
            if group.as_str() != FAKE_GROUP_JID {
                let record = state
                    .created_groups
                    .get_mut(group.as_str())
                    .ok_or_else(|| WaError::Validation(format!("unknown fake group: {group}")))?;
                record.participants.retain(|p| !participants.contains(p));
                record.admins.retain(|p| !participants.contains(p));
                return self.persist_or_restore(&mut state, snapshot);
            }
            state
                .group_participants
                .retain(|p| !participants.contains(p));
            state.group_admins.retain(|p| !participants.contains(p));
            self.persist_or_restore(&mut state, snapshot)
        }
    }

    fn group_set_admin<'a>(
        &'a mut self,
        group: &'a Jid,
        participants: &'a [Jid],
        admin: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            let snapshot = durable_snapshot(&state);
            if group.as_str() != FAKE_GROUP_JID {
                let record = state
                    .created_groups
                    .get_mut(group.as_str())
                    .ok_or_else(|| WaError::Validation(format!("unknown fake group: {group}")))?;
                for participant in participants {
                    if admin {
                        if !record.admins.contains(participant) {
                            record.admins.push(participant.clone());
                        }
                    } else {
                        record.admins.retain(|p| p != participant);
                    }
                }
                return self.persist_or_restore(&mut state, snapshot);
            }
            for participant in participants {
                if admin {
                    if !state.group_admins.contains(participant) {
                        state.group_admins.push(participant.clone());
                    }
                } else {
                    state.group_admins.retain(|p| p != participant);
                }
            }
            self.persist_or_restore(&mut state, snapshot)
        }
    }

    fn group_set_subject<'a>(
        &'a mut self,
        group: &'a Jid,
        subject: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(
                &mut state.action_log,
                format!("group_set_subject:{group}:{subject}"),
            );
            Ok(())
        }
    }

    fn group_set_description<'a>(
        &'a mut self,
        group: &'a Jid,
        description: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(
                &mut state.action_log,
                format!("group_set_description:{group}:{description}"),
            );
            Ok(())
        }
    }

    fn group_set_picture<'a>(
        &'a mut self,
        group: &'a Jid,
        path: &'a Path,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            {
                let state = lock_state(&self.inner);
                if state.logged_out {
                    return Err(WaError::LoggedOut);
                }
            }
            std::fs::metadata(path).map_err(|e| {
                WaError::Validation(format!(
                    "group picture not accessible for group {group}: {}: {e}",
                    path.display()
                ))
            })?;
            push_capped(
                &mut lock_state(&self.inner).action_log,
                format!("group_set_picture:{group}"),
            );
            Ok(())
        }
    }

    fn group_invite_link<'a>(
        &'a mut self,
        _group: &'a Jid,
        revoke: bool,
    ) -> impl Future<Output = Result<String, WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            if revoke {
                state.invite_counter += 1;
            }
            Ok(format!(
                "https://chat.whatsapp.com/FAKE-{:03}",
                state.invite_counter
            ))
        }
    }

    fn group_join<'a>(
        &'a mut self,
        target: &'a str,
    ) -> impl Future<Output = Result<GroupJoinOutcome, WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(&mut state.action_log, format!("group_join:{target}"));
            // A target that is a group JID joins that group; an
            // invite code joins the seeded fake group, mirroring how
            // the live adapter resolves a code to a group.
            let group = match Jid::parse(target) {
                Ok(parsed) if parsed.kind() == JidKind::Group => parsed,
                _ => Jid::parse(FAKE_GROUP_JID).map_err(|e| WaError::Validation(e.to_string()))?,
            };
            // Register a group the fake has never seen so group_info
            // and the participant operations agree that it exists,
            // with the account itself as the only known member.
            if group.as_str() != FAKE_GROUP_JID
                && !state.created_groups.contains_key(group.as_str())
            {
                let snapshot = durable_snapshot(&state);
                let own =
                    Jid::parse(&state.own_jid).map_err(|e| WaError::Validation(e.to_string()))?;
                state.created_groups.insert(
                    group.as_str().to_owned(),
                    CreatedGroup {
                        subject: String::new(),
                        participants: vec![own],
                        admins: Vec::new(),
                        creator: None,
                    },
                );
                self.persist_or_restore(&mut state, snapshot)?;
            }
            Ok(GroupJoinOutcome {
                group,
                pending_approval: false,
            })
        }
    }

    fn group_leave<'a>(
        &'a mut self,
        group: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(&mut state.action_log, format!("group_leave:{group}"));
            Ok(())
        }
    }

    fn group_set_announce<'a>(
        &'a mut self,
        group: &'a Jid,
        enabled: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(
                &mut state.action_log,
                format!("group_set_announce:{group}:{enabled}"),
            );
            Ok(())
        }
    }

    fn group_set_locked<'a>(
        &'a mut self,
        group: &'a Jid,
        enabled: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(
                &mut state.action_log,
                format!("group_set_locked:{group}:{enabled}"),
            );
            Ok(())
        }
    }

    fn presence_set<'a>(
        &'a mut self,
        available: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(&mut state.action_log, format!("presence_set:{available}"));
            Ok(())
        }
    }

    fn presence_subscribe<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(&mut state.action_log, format!("presence_subscribe:{jid}"));
            Ok(())
        }
    }

    fn send_recording<'a>(
        &'a mut self,
        jid: &'a Jid,
        recording: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(
                &mut state.action_log,
                format!("send_recording:{jid}:{recording}"),
            );
            Ok(())
        }
    }

    fn business_update_profile<'a>(
        &'a mut self,
        jid: &'a Jid,
        name: Option<&'a str>,
        _description: Option<&'a str>,
        _email: Option<&'a str>,
        _websites: &'a [String],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            if name.is_some() {
                return Err(WaError::Validation(
                    "business profile name cannot be changed through business_update_profile"
                        .to_owned(),
                ));
            }
            let own_jid = lock_state(&self.inner).own_jid.clone();
            if jid.as_str() != own_jid {
                return Err(WaError::Validation(
                    "business profile can only be updated for the session own jid".to_owned(),
                ));
            }
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(
                &mut state.action_log,
                format!("business_update_profile:{jid}"),
            );
            Ok(())
        }
    }

    fn catalog_product<'a>(
        &'a mut self,
        _jid: &'a Jid,
        product_id: &'a str,
    ) -> impl Future<Output = Result<CatalogProduct, WaError>> + Send + 'a {
        async move {
            if lock_state(&self.inner).logged_out {
                return Err(WaError::LoggedOut);
            }
            let catalog = vec![
                CatalogProduct {
                    product_id: "FAKE-P1".to_owned(),
                    name: "Kopi Tubruk 200g".to_owned(),
                    price_amount_1000: Some(25_000_000),
                    currency: Some("IDR".to_owned()),
                    image_available: false,
                },
                CatalogProduct {
                    product_id: "FAKE-P2".to_owned(),
                    name: "Teh Melati 100g".to_owned(),
                    price_amount_1000: Some(15_000_000),
                    currency: Some("IDR".to_owned()),
                    image_available: false,
                },
            ];
            catalog
                .into_iter()
                .find(|p| p.product_id == product_id)
                .ok_or_else(|| WaError::Validation(format!("unknown product: {product_id}")))
        }
    }

    fn quick_reply_save<'a>(
        &'a mut self,
        id: Option<&'a str>,
        shortcut: &'a str,
        text: &'a str,
    ) -> impl Future<Output = Result<QuickReplyInfo, WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            let resolved = match id {
                Some(given) => given.to_owned(),
                None => {
                    let n = state.quick_counter;
                    state.quick_counter += 1;
                    format!("FAKE-Q{n}")
                }
            };
            Ok(QuickReplyInfo {
                id: resolved,
                shortcut: shortcut.to_owned(),
                text: text.to_owned(),
            })
        }
    }

    fn quick_reply_delete<'a>(
        &'a mut self,
        id: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(&mut state.action_log, format!("quick_reply_delete:{id}"));
            Ok(())
        }
    }

    fn label_save<'a>(
        &'a mut self,
        id: Option<&'a str>,
        name: &'a str,
        color: Option<i64>,
    ) -> impl Future<Output = Result<LabelInfo, WaError>> + Send + 'a {
        async move {
            if let Some(value) = color {
                i32::try_from(value).map_err(|_| {
                    WaError::Validation(format!("label color {value} does not fit in i32"))
                })?;
            }
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            let resolved = match id {
                Some(given) => given.to_owned(),
                None => {
                    let n = state.label_counter;
                    state.label_counter += 1;
                    format!("FAKE-L{n}")
                }
            };
            Ok(LabelInfo {
                id: resolved,
                name: name.to_owned(),
                color,
            })
        }
    }

    fn label_delete<'a>(
        &'a mut self,
        id: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(&mut state.action_log, format!("label_delete:{id}"));
            Ok(())
        }
    }

    fn label_assign<'a>(
        &'a mut self,
        label_id: &'a str,
        chat: &'a Jid,
        assigned: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(
                &mut state.action_log,
                format!("label_assign:{label_id}:{chat}:{assigned}"),
            );
            Ok(())
        }
    }

    fn status_post_text<'a>(
        &'a mut self,
        _text: &'a str,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            {
                let state = lock_state(&self.inner);
                check_can_send(&state)?;
            }
            let outcome = self.next_outcome();
            push_capped(
                &mut lock_state(&self.inner).sent,
                ("status@broadcast".to_owned(), "status:text".to_owned()),
            );
            Ok(outcome)
        }
    }

    fn status_post_media<'a>(
        &'a mut self,
        path: &'a Path,
        _caption: Option<&'a str>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            {
                let state = lock_state(&self.inner);
                check_can_send(&state)?;
            }
            std::fs::metadata(path).map_err(|e| {
                WaError::Validation(format!(
                    "status media not accessible: {}: {e}",
                    path.display()
                ))
            })?;
            let outcome = self.next_outcome();
            push_capped(
                &mut lock_state(&self.inner).sent,
                ("status@broadcast".to_owned(), "status:media".to_owned()),
            );
            Ok(outcome)
        }
    }

    fn newsletter_list<'a>(
        &'a mut self,
    ) -> impl Future<Output = Result<Vec<NewsletterInfo>, WaError>> + Send + 'a {
        async move {
            if lock_state(&self.inner).logged_out {
                return Err(WaError::LoggedOut);
            }
            let jid = Jid::parse("120207000000000009@newsletter")
                .map_err(|e| WaError::Validation(e.to_string()))?;
            Ok(vec![NewsletterInfo {
                jid,
                name: Some("Whandlr Updates".to_owned()),
                description: Some("Fixture newsletter.".to_owned()),
                subscribers: Some(128),
            }])
        }
    }

    fn newsletter_info<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<NewsletterInfo, WaError>> + Send + 'a {
        async move {
            if lock_state(&self.inner).logged_out {
                return Err(WaError::LoggedOut);
            }
            if jid.as_str() != "120207000000000009@newsletter" {
                return Err(WaError::Validation(format!(
                    "unknown fake newsletter: {jid}"
                )));
            }
            Ok(NewsletterInfo {
                jid: jid.clone(),
                name: Some("Whandlr Updates".to_owned()),
                description: Some("Fixture newsletter.".to_owned()),
                subscribers: Some(128),
            })
        }
    }

    fn newsletter_subscribe<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(&mut state.action_log, format!("newsletter_subscribe:{jid}"));
            Ok(())
        }
    }

    fn newsletter_unsubscribe<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let mut state = lock_state(&self.inner);
            if state.logged_out {
                return Err(WaError::LoggedOut);
            }
            push_capped(
                &mut state.action_log,
                format!("newsletter_unsubscribe:{jid}"),
            );
            Ok(())
        }
    }

    fn adapter_state(&self) -> SessionState {
        let state = lock_state(&self.inner);
        if state.logged_out {
            SessionState::LoggedOut
        } else if state.pairing_pending {
            SessionState::Pairing
        } else if state.pairing_failure.is_some() {
            SessionState::Backoff {
                attempt: 1,
                reason: whandlr_core::BackoffReason::Network,
            }
        } else if state.connected {
            SessionState::Online
        } else {
            SessionState::Created
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WaAdapter;
    use std::sync::Mutex as StdMutex;

    fn test_config() -> AdapterConfig {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        AdapterConfig {
            session_id: SessionId::new("fake-test").unwrap(),
            data_dir: std::path::PathBuf::from(format!(
                "/tmp/whandlr-fake-test-{}-{n}",
                std::process::id()
            )),
            device_os_name: "whandlr".to_owned(),
        }
    }

    fn collecting_sink() -> (EventSink, Arc<StdMutex<Vec<NormalizedEvent>>>) {
        let events = Arc::new(StdMutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let sink: EventSink = Arc::new(move |event| {
            captured.lock().unwrap().push(event);
        });
        (sink, events)
    }

    #[tokio::test]
    async fn fake_held_pairing_completes_and_fails_on_demand() {
        let (mut adapter, handle) = WaAdapter::fake(test_config());
        handle.hold_pairing();
        let (sink, events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        assert_eq!(adapter.adapter_state(), SessionState::Pairing);
        {
            let events = events.lock().unwrap();
            assert_eq!(events.len(), 2);
            assert_eq!(events[1].text.as_deref(), Some("12340001"));
        }
        handle.complete_pairing();
        assert_eq!(adapter.adapter_state(), SessionState::Online);
        {
            let events = events.lock().unwrap();
            // The adapter reports the link as a connection event only:
            // pairing_success is published by the session actor, so it
            // must not appear on the adapter sink.
            assert!(!events.iter().any(|e| e.kind == EventKind::PairingSuccess));
            assert!(events.iter().any(|e| {
                e.kind == EventKind::Connection && e.state == Some(SessionState::Online)
            }));
        }

        let (mut adapter, handle) = WaAdapter::fake(test_config());
        handle.hold_pairing();
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        handle.fail_pairing("link rejected by phone");
        assert_eq!(
            handle.pairing_failure().as_deref(),
            Some("link rejected by phone")
        );
        assert_ne!(adapter.adapter_state(), SessionState::Online);
    }

    #[tokio::test]
    async fn fake_connect_emits_pairing_and_fixtures() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        assert_eq!(adapter.adapter_state(), SessionState::Created);
        let (sink, events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        assert_eq!(adapter.adapter_state(), SessionState::Online);
        let events = events.lock().unwrap();
        let kinds: Vec<EventKind> = events.iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            vec![
                EventKind::PairingQr,
                EventKind::PairingCode,
                EventKind::MessageNew,
                EventKind::MessageNew,
                EventKind::MessageNew,
                EventKind::Connection,
            ]
        );
        assert_eq!(events[0].text.as_deref(), Some("FAKE-QR-PAYLOAD"));
        assert_eq!(events[1].text.as_deref(), Some("FAKE1234"));
        let first = events[2].message.as_ref().unwrap();
        assert_eq!(first.id.0, "FAKE-M1");
        assert_eq!(first.body.as_deref(), Some("Hi, is the invoice ready?"));
        assert_eq!(first.chat_jid.as_str(), FAKE_DM_JID);
        let second = events[3].message.as_ref().unwrap();
        assert_eq!(second.id.0, "FAKE-M2");
        assert_eq!(
            second.body.as_deref(),
            Some("Please send the latest price list")
        );
        let third = events[4].message.as_ref().unwrap();
        assert_eq!(third.id.0, "FAKE-M3");
        assert_eq!(third.chat_jid.as_str(), FAKE_GROUP_JID);
        assert_eq!(third.sender_jid.as_str(), FAKE_GROUP_SENDER_JID);
        assert_eq!(events[5].state, Some(SessionState::Online));
    }

    #[tokio::test]
    async fn fake_send_text_logs_and_outcome() {
        let (mut adapter, handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let chat = Jid::parse(FAKE_DM_JID).unwrap();
        let outcome = adapter
            .send_text(&chat, "Hello from whandlr", None)
            .await
            .unwrap();
        assert_eq!(outcome.message_id.0, "FAKE-OUT-1");
        assert_eq!(
            handle.sent_log(),
            vec![(FAKE_DM_JID.to_owned(), "Hello from whandlr".to_owned())]
        );
    }

    #[tokio::test]
    async fn fake_group_info_returns_fixture() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let group = Jid::parse(FAKE_GROUP_JID).unwrap();
        let info = adapter.group_info(&group).await.unwrap();
        assert_eq!(info.jid.as_str(), FAKE_GROUP_JID);
        assert_eq!(info.subject.as_deref(), Some("Family Test"));
        assert_eq!(info.participants.len(), 3);
        assert!(info.participants[0].is_super_admin);
        assert_eq!(info.participants[0].jid.as_str(), FAKE_OWN_JID);
        let unknown = Jid::parse("120207000000000099@g.us").unwrap();
        assert!(adapter.group_info(&unknown).await.is_err());
    }

    #[tokio::test]
    async fn fake_group_create_skips_a_joined_groups_jid() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        // The first JID group_create would allocate on a fresh adapter:
        // joining it first must not let a later create take it over.
        let joined = Jid::parse("120207000000000010@g.us").unwrap();
        adapter.group_join(joined.as_str()).await.unwrap();
        let created = adapter.group_create("Project Test", &[]).await.unwrap();
        assert_ne!(created.jid, joined);
        let info = adapter.group_info(&joined).await.unwrap();
        assert_eq!(info.jid, joined);
        assert_eq!(info.participants.len(), 1);
    }

    #[tokio::test]
    async fn fake_joined_group_reports_own_as_plain_participant() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let joined = Jid::parse("120207000000000099@g.us").unwrap();
        adapter.group_join(joined.as_str()).await.unwrap();
        let info = adapter.group_info(&joined).await.unwrap();
        assert_eq!(info.participants.len(), 1);
        let own = &info.participants[0];
        assert_eq!(own.jid.as_str(), FAKE_OWN_JID);
        assert!(
            !own.is_admin,
            "a merely joined group must not make the account an admin"
        );
        assert!(
            !own.is_super_admin,
            "a merely joined group must not make the account the super admin"
        );
        // A group the account creates still reports it as super admin.
        let created = adapter.group_create("Owned Group", &[]).await.unwrap();
        let created_info = adapter.group_info(&created.jid).await.unwrap();
        let creator = created_info
            .participants
            .iter()
            .find(|p| p.jid.as_str() == FAKE_OWN_JID)
            .expect("creator present in created group");
        assert!(creator.is_admin);
        assert!(creator.is_super_admin);
    }

    #[tokio::test]
    async fn fake_created_group_supports_full_lifecycle() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let member = Jid::parse(FAKE_DM_JID).unwrap();
        let created = adapter
            .group_create("Project Test", std::slice::from_ref(&member))
            .await
            .unwrap();
        assert_ne!(created.jid.as_str(), FAKE_GROUP_JID);
        assert_eq!(created.subject.as_deref(), Some("Project Test"));
        assert_eq!(created.participants.len(), 2);

        let info = adapter.group_info(&created.jid).await.unwrap();
        assert_eq!(info.jid, created.jid);
        assert_eq!(info.subject.as_deref(), Some("Project Test"));
        assert_eq!(info.participants.len(), 2);

        let extra = Jid::parse(FAKE_GROUP_SENDER_JID).unwrap();
        adapter
            .group_add_participants(&created.jid, std::slice::from_ref(&extra))
            .await
            .unwrap();
        adapter
            .group_set_admin(&created.jid, std::slice::from_ref(&extra), true)
            .await
            .unwrap();
        let info = adapter.group_info(&created.jid).await.unwrap();
        assert_eq!(info.participants.len(), 3);
        let extra_info = info
            .participants
            .iter()
            .find(|p| p.jid == extra)
            .expect("added participant present");
        assert!(extra_info.is_admin);

        adapter
            .group_remove_participants(&created.jid, std::slice::from_ref(&extra))
            .await
            .unwrap();
        let info = adapter.group_info(&created.jid).await.unwrap();
        assert_eq!(info.participants.len(), 2);
        assert!(info.participants.iter().all(|p| p.jid != extra));

        let unknown = Jid::parse("120207000000000099@g.us").unwrap();
        assert!(adapter
            .group_add_participants(&unknown, &[member])
            .await
            .is_err());
    }

    #[tokio::test]
    async fn fake_created_groups_survive_a_fresh_adapter() {
        let dir =
            std::path::PathBuf::from(format!("/tmp/whandlr-fake-respawn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = || AdapterConfig {
            session_id: SessionId::new("fake-respawn").unwrap(),
            data_dir: dir.clone(),
            device_os_name: "whandlr".to_owned(),
        };
        let member = Jid::parse(FAKE_DM_JID).unwrap();
        let sender = Jid::parse(FAKE_GROUP_SENDER_JID).unwrap();
        let created_jid = {
            let (mut adapter, _handle) = WaAdapter::fake(cfg());
            let (sink, _events) = collecting_sink();
            adapter.connect(sink).await.unwrap();
            let created = adapter
                .group_create("Project Test", std::slice::from_ref(&member))
                .await
                .unwrap();
            adapter
                .group_add_participants(&created.jid, std::slice::from_ref(&sender))
                .await
                .unwrap();
            created.jid
        };
        // A fresh adapter over the same data dir models an actor respawn
        // or a daemon restart: the created group must still be there.
        let (mut adapter, _handle) = WaAdapter::fake(cfg());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let info = adapter.group_info(&created_jid).await.unwrap();
        assert_eq!(info.subject.as_deref(), Some("Project Test"));
        assert_eq!(info.participants.len(), 3);
        // The group counter must not restart either: reusing the JID
        // would collide with the first group's chat history in the store.
        let second = adapter.group_create("Second", &[]).await.unwrap();
        assert_ne!(second.jid, created_jid);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fake_state_write_refuses_a_planted_symlink() {
        let dir =
            std::path::PathBuf::from(format!("/tmp/whandlr-fake-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "VICTIM-ORIGINAL").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("fake-state.json")).unwrap();
        let cfg = AdapterConfig {
            session_id: SessionId::new("fake-symlink").unwrap(),
            data_dir: dir.clone(),
            device_os_name: "whandlr".to_owned(),
        };
        let (mut adapter, _handle) = WaAdapter::fake(cfg);
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let member = Jid::parse(FAKE_DM_JID).unwrap();
        let result = adapter
            .group_create("Project Test", std::slice::from_ref(&member))
            .await;
        assert!(
            result.is_err(),
            "persist must refuse a symlinked state file"
        );
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "VICTIM-ORIGINAL");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fake_state_write_refuses_a_symlinked_state_dir() {
        let base =
            std::path::PathBuf::from(format!("/tmp/whandlr-fake-dirlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let cfg = AdapterConfig {
            session_id: SessionId::new("fake-dirlink").unwrap(),
            data_dir: link,
            device_os_name: "whandlr".to_owned(),
        };
        let (mut adapter, _handle) = WaAdapter::fake(cfg);
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let member = Jid::parse(FAKE_DM_JID).unwrap();
        let result = adapter
            .group_create("Project Test", std::slice::from_ref(&member))
            .await;
        assert!(
            result.is_err(),
            "persist must refuse a symlinked state dir, got {result:?}"
        );
        assert!(
            !real.join("fake-state.json").exists(),
            "no state may be written through the dir link"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fake_failed_persist_rolls_back_the_mutation() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::path::PathBuf::from(format!("/tmp/whandlr-fake-rollback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = AdapterConfig {
            session_id: SessionId::new("fake-rollback").unwrap(),
            data_dir: dir.clone(),
            device_os_name: "whandlr".to_owned(),
        };
        let (mut adapter, _handle) = WaAdapter::fake(cfg);
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let member = Jid::parse(FAKE_DM_JID).unwrap();
        let created = adapter
            .group_create("Project Test", std::slice::from_ref(&member))
            .await
            .unwrap();
        assert_eq!(created.jid.as_str(), "120207000000000010@g.us");
        // A read-only data dir makes every persist fail. Mutations whose
        // write fails must leave no trace in memory either: no phantom
        // participant, no phantom group, no advanced group counter.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let extra = Jid::parse(FAKE_GROUP_SENDER_JID).unwrap();
        let added = adapter
            .group_add_participants(&created.jid, std::slice::from_ref(&extra))
            .await;
        assert!(added.is_err(), "add must fail when the write fails");
        let second = adapter.group_create("Second", &[]).await;
        assert!(second.is_err(), "create must fail when the write fails");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let info = adapter.group_info(&created.jid).await.unwrap();
        assert_eq!(info.participants.len(), 2, "the failed add left a phantom");
        let phantom = Jid::parse("120207000000000011@g.us").unwrap();
        assert!(
            adapter.group_info(&phantom).await.is_err(),
            "the failed create left a phantom group"
        );
        let third = adapter.group_create("Third", &[]).await.unwrap();
        assert_eq!(
            third.jid.as_str(),
            "120207000000000011@g.us",
            "the group counter must roll back with the failed create"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fake_state_write_ignores_a_hardlink_at_the_old_temp_name() {
        let dir =
            std::path::PathBuf::from(format!("/tmp/whandlr-fake-tmpname-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "VICTIM-ORIGINAL").unwrap();
        std::fs::hard_link(&victim, dir.join("fake-state.json.tmp")).unwrap();
        let cfg = AdapterConfig {
            session_id: SessionId::new("fake-tmpname").unwrap(),
            data_dir: dir.clone(),
            device_os_name: "whandlr".to_owned(),
        };
        let (mut adapter, _handle) = WaAdapter::fake(cfg);
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let member = Jid::parse(FAKE_DM_JID).unwrap();
        adapter
            .group_create("Project Test", std::slice::from_ref(&member))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "VICTIM-ORIGINAL",
            "a link planted at the old predictable temp name must be inert"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fake_state_write_refuses_a_hardlinked_final_file() {
        let dir =
            std::path::PathBuf::from(format!("/tmp/whandlr-fake-hardlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "VICTIM-ORIGINAL").unwrap();
        std::fs::hard_link(&victim, dir.join("fake-state.json")).unwrap();
        let cfg = AdapterConfig {
            session_id: SessionId::new("fake-hardlink").unwrap(),
            data_dir: dir.clone(),
            device_os_name: "whandlr".to_owned(),
        };
        let (mut adapter, _handle) = WaAdapter::fake(cfg);
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let member = Jid::parse(FAKE_DM_JID).unwrap();
        let result = adapter
            .group_create("Project Test", std::slice::from_ref(&member))
            .await;
        assert!(
            result.is_err(),
            "persist must refuse a hardlinked state file"
        );
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "VICTIM-ORIGINAL");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fake_state_write_does_not_block_on_a_fifo_at_the_old_temp_name() {
        let dir =
            std::path::PathBuf::from(format!("/tmp/whandlr-fake-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("fake-state.json.tmp");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let cfg = AdapterConfig {
            session_id: SessionId::new("fake-fifo").unwrap(),
            data_dir: dir.clone(),
            device_os_name: "whandlr".to_owned(),
        };
        let (mut adapter, _handle) = WaAdapter::fake(cfg);
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let member = Jid::parse(FAKE_DM_JID).unwrap();
        // Opening a FIFO for writing blocks until a reader appears;
        // the write must never touch the planted FIFO at all.
        adapter
            .group_create("Project Test", std::slice::from_ref(&member))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fake_reaction_validates_group_target() {
        let (mut adapter, handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let group = Jid::parse(FAKE_GROUP_JID).unwrap();
        let sender = Jid::parse(FAKE_GROUP_SENDER_JID).unwrap();
        let id = MessageId("FAKE-M3".to_owned());
        let missing_sender = MessageTarget {
            sender: None,
            is_from_me: false,
        };
        let result = adapter
            .send_reaction(&group, &id, &missing_sender, "x")
            .await;
        assert!(matches!(result, Err(WaError::Validation(_))));
        let good = MessageTarget {
            sender: Some(sender),
            is_from_me: false,
        };
        adapter
            .send_reaction(&group, &id, &good, "x")
            .await
            .unwrap();
        let log = handle.action_log();
        assert!(log.iter().any(|entry| entry
            == &format!(
                "reaction:{FAKE_GROUP_JID}:FAKE-M3:x:from_me=false:sender={FAKE_GROUP_SENDER_JID}"
            )));
        let dm = Jid::parse(FAKE_DM_JID).unwrap();
        let dm_target = MessageTarget {
            sender: Some(Jid::parse(FAKE_DM_JID).unwrap()),
            is_from_me: false,
        };
        let result = adapter.send_reaction(&dm, &id, &dm_target, "x").await;
        assert!(matches!(result, Err(WaError::Validation(_))));
    }

    #[tokio::test]
    async fn fake_mark_read_logs_one_entry_per_sender_group() {
        let (mut adapter, handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let group = Jid::parse(FAKE_GROUP_JID).unwrap();
        let sender_a = Jid::parse(FAKE_GROUP_SENDER_JID).unwrap();
        let sender_b = Jid::parse(FAKE_DM_JID).unwrap();
        let groups = vec![
            ReadGroup {
                sender: Some(sender_a),
                ids: vec![MessageId("m1".to_owned())],
            },
            ReadGroup {
                sender: Some(sender_b),
                ids: vec![MessageId("m2".to_owned()), MessageId("m3".to_owned())],
            },
        ];
        adapter.mark_read(&group, &groups).await.unwrap();
        let log = handle.action_log();
        assert!(log.iter().any(|entry| entry
            == &format!("mark_read:{FAKE_GROUP_JID}:sender={FAKE_GROUP_SENDER_JID}:m1")));
        assert!(log.iter().any(
            |entry| entry == &format!("mark_read:{FAKE_GROUP_JID}:sender={FAKE_DM_JID}:m2,m3")
        ));
        let no_sender = vec![ReadGroup {
            sender: None,
            ids: vec![MessageId("m9".to_owned())],
        }];
        let result = adapter.mark_read(&group, &no_sender).await;
        assert!(matches!(result, Err(WaError::Validation(_))));
    }

    #[tokio::test]
    async fn fake_pin_rejects_invalid_duration() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let dm = Jid::parse(FAKE_DM_JID).unwrap();
        let target = MessageTarget {
            sender: None,
            is_from_me: false,
        };
        let id = MessageId("FAKE-M1".to_owned());
        let result = adapter.pin_message(&dm, &id, &target, true, Some(5)).await;
        assert!(matches!(result, Err(WaError::Validation(_))));
        adapter
            .pin_message(&dm, &id, &target, true, Some(7))
            .await
            .unwrap();
        adapter
            .pin_message(&dm, &id, &target, true, None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn fake_label_save_rejects_color_overflow() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let overflow = i64::from(i32::MAX) + 1;
        let result = adapter.label_save(None, "big", Some(overflow)).await;
        assert!(matches!(result, Err(WaError::Validation(_))));
        let ok = adapter.label_save(None, "fine", Some(3)).await.unwrap();
        assert_eq!(ok.color, Some(3));
    }

    #[tokio::test]
    async fn fake_business_update_profile_rejects_name_and_foreign_jid() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let own = Jid::parse(FAKE_OWN_JID).unwrap();
        let other = Jid::parse(FAKE_DM_JID).unwrap();
        let named = adapter
            .business_update_profile(&own, Some("New Name"), None, None, &[])
            .await;
        assert!(matches!(named, Err(WaError::Validation(_))));
        let foreign = adapter
            .business_update_profile(&other, None, Some("desc"), None, &[])
            .await;
        assert!(matches!(foreign, Err(WaError::Validation(_))));
        adapter
            .business_update_profile(&own, None, Some("desc"), None, &[])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn fake_sent_log_is_capped_at_1000() {
        let (mut adapter, handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let chat = Jid::parse(FAKE_DM_JID).unwrap();
        for n in 0..1005 {
            adapter
                .send_text(&chat, &format!("message {n}"), None)
                .await
                .unwrap();
        }
        let log = handle.sent_log();
        assert_eq!(log.len(), 1000);
        assert_eq!(log[0].1, "message 5", "oldest entries drop from the front");
        assert_eq!(log[999].1, "message 1004");
    }

    #[tokio::test]
    async fn fake_logged_out_blocks_send() {
        let (mut adapter, handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        handle.set_logged_out(true);
        assert_eq!(adapter.adapter_state(), SessionState::LoggedOut);
        let chat = Jid::parse(FAKE_DM_JID).unwrap();
        let result = adapter.send_text(&chat, "should not send", None).await;
        assert!(matches!(result, Err(WaError::LoggedOut)));
        assert!(handle.sent_log().is_empty());
    }
    #[tokio::test]
    async fn fake_exp_contact_check_registered_and_unregistered() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let hit = adapter.contact_check("+1 (555) 010-0002").await.unwrap();
        assert!(hit.registered);
        assert_eq!(
            hit.jid.as_ref().map(|j| j.as_str()),
            Some("15550100002@s.whatsapp.net")
        );
        let miss = adapter.contact_check("6281234567890").await.unwrap();
        assert!(!miss.registered);
        assert!(miss.jid.is_none());
    }

    #[tokio::test]
    async fn fake_exp_own_info() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let info = adapter.own_info().await.unwrap();
        assert_eq!(info.jid.as_str(), FAKE_OWN_JID);
        assert_eq!(info.name.as_deref(), Some("Whandlr Test"));
        assert_eq!(info.phone.as_deref(), Some("15550100001"));
        assert!(info.lid.is_none());
    }

    #[tokio::test]
    async fn fake_exp_group_add_and_remove_participant() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let group = Jid::parse(FAKE_GROUP_JID).unwrap();
        let extra = Jid::parse("15550100009@s.whatsapp.net").unwrap();
        adapter
            .group_add_participants(&group, std::slice::from_ref(&extra))
            .await
            .unwrap();
        let info = adapter.group_info(&group).await.unwrap();
        assert_eq!(info.participants.len(), 4);
        assert!(info.participants.iter().any(|p| p.jid == extra));
        adapter
            .group_remove_participants(&group, std::slice::from_ref(&extra))
            .await
            .unwrap();
        let info = adapter.group_info(&group).await.unwrap();
        assert_eq!(info.participants.len(), 3);
        assert!(!info.participants.iter().any(|p| p.jid == extra));
    }

    #[tokio::test]
    async fn fake_exp_invite_link_revoke_rotates() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let group = Jid::parse(FAKE_GROUP_JID).unwrap();
        let first = adapter.group_invite_link(&group, false).await.unwrap();
        assert_eq!(first, "https://chat.whatsapp.com/FAKE-001");
        let rotated = adapter.group_invite_link(&group, true).await.unwrap();
        assert_eq!(rotated, "https://chat.whatsapp.com/FAKE-002");
        assert_ne!(first, rotated);
        let again = adapter.group_invite_link(&group, false).await.unwrap();
        assert_eq!(again, rotated);
    }

    #[tokio::test]
    async fn fake_exp_download_media_no_media_error() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let chat = Jid::parse(FAKE_DM_JID).unwrap();
        let result = adapter
            .download_media(&chat, &MessageId("FAKE-M1".to_owned()))
            .await;
        assert!(matches!(result, Err(WaError::Validation(ref m)) if m == "message has no media"));
        let unknown = adapter
            .download_media(&chat, &MessageId("FAKE-UNKNOWN".to_owned()))
            .await;
        assert!(matches!(unknown, Err(WaError::Validation(ref m)) if m == "unknown message"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fake_persist_refuses_a_live_swapped_sessions_root() {
        let base =
            std::path::PathBuf::from(format!("/tmp/whandlr-fake-rootswap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let sessions = base.join("sessions");
        let session_dir = sessions.join("s1");
        std::fs::create_dir_all(&session_dir).unwrap();
        let cfg = || AdapterConfig {
            session_id: SessionId::new("s1").unwrap(),
            data_dir: session_dir.clone(),
            device_os_name: "whandlr".to_owned(),
        };
        let (mut adapter, _handle) = WaAdapter::fake(cfg());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let member = Jid::parse(FAKE_DM_JID).unwrap();
        adapter
            .group_create("First", std::slice::from_ref(&member))
            .await
            .unwrap();
        // Live swap of the sessions root while the adapter is running:
        // the leaf check alone cannot see it, because resolving the
        // session dir path now lands in the outside tree.
        let real = base.join("sessions-real");
        std::fs::rename(&sessions, &real).unwrap();
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, &sessions).unwrap();
        let result = adapter.group_create("Escape Group", &[]).await;
        assert!(
            result.is_err(),
            "persist must refuse a symlinked sessions root, got {result:?}"
        );
        assert!(
            !outside.join("s1").join("fake-state.json").exists(),
            "state escaped the sessions tree through the swapped root"
        );
        let phantom = Jid::parse("120207000000000011@g.us").unwrap();
        assert!(
            adapter.group_info(&phantom).await.is_err(),
            "the refused create left a phantom group behind"
        );
        std::fs::remove_file(&sessions).unwrap();
        std::fs::rename(&real, &sessions).unwrap();
        adapter.group_create("After Restore", &[]).await.unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn fake_new_adapter_sweeps_stale_state_temps_and_keeps_other_files() {
        let dir =
            std::path::PathBuf::from(format!("/tmp/whandlr-fake-sweep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = || AdapterConfig {
            session_id: SessionId::new("fake-sweep").unwrap(),
            data_dir: dir.clone(),
            device_os_name: "whandlr".to_owned(),
        };
        let member = Jid::parse(FAKE_DM_JID).unwrap();
        let created_jid = {
            let (mut adapter, _handle) = WaAdapter::fake(cfg());
            let (sink, _events) = collecting_sink();
            adapter.connect(sink).await.unwrap();
            adapter
                .group_create("Kept Group", std::slice::from_ref(&member))
                .await
                .unwrap()
                .jid
        };
        // A SIGKILL mid-persist leaves exactly this shape behind.
        let orphan = dir.join("fake-state.json.tmp-999999-7");
        std::fs::write(&orphan, "stale").unwrap();
        let decoys = [
            dir.join("fake-state.json.tmp-abc-1"),
            dir.join("fake-state.json.tmp-12"),
            dir.join("notes.tmp-1-2"),
        ];
        for decoy in &decoys {
            std::fs::write(decoy, "keep").unwrap();
        }
        let (mut adapter, _handle) = WaAdapter::fake(cfg());
        assert!(
            !orphan.exists(),
            "a stale persist temp must be swept when the adapter is created"
        );
        for decoy in &decoys {
            assert!(decoy.exists(), "the sweep removed an unrelated file");
        }
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let info = adapter.group_info(&created_jid).await.unwrap();
        assert_eq!(info.subject.as_deref(), Some("Kept Group"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fake_state_regular_file_loads() {
        let cfg = test_config();
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        std::fs::write(
            cfg.data_dir.join(FAKE_STATE_FILE),
            r#"{"group_counter":42,"created_groups":[],"chat_flags":[]}"#,
        )
        .unwrap();
        let loaded = load_persisted_fake_state(&cfg.data_dir);
        assert!(loaded.is_some(), "a regular state file must load");
        assert_eq!(loaded.unwrap().group_counter, 42);
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
    }

    #[cfg(unix)]
    #[test]
    fn fake_state_symlinked_leaf_is_not_loaded() {
        let cfg = test_config();
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let foreign = cfg.data_dir.join("foreign-state.json");
        std::fs::write(
            &foreign,
            r#"{"group_counter":99,"created_groups":[],"chat_flags":[]}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(&foreign, cfg.data_dir.join(FAKE_STATE_FILE)).unwrap();
        assert!(
            load_persisted_fake_state(&cfg.data_dir).is_none(),
            "a symlinked state file must be treated as no state"
        );
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
    }

    #[cfg(unix)]
    #[test]
    fn fake_state_hardlinked_leaf_is_not_loaded() {
        let cfg = test_config();
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let foreign = cfg.data_dir.join("foreign-state.json");
        std::fs::write(
            &foreign,
            r#"{"group_counter":99,"created_groups":[],"chat_flags":[]}"#,
        )
        .unwrap();
        std::fs::hard_link(&foreign, cfg.data_dir.join(FAKE_STATE_FILE)).unwrap();
        assert!(
            load_persisted_fake_state(&cfg.data_dir).is_none(),
            "a hardlinked state file must be treated as no state"
        );
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
    }

    #[cfg(unix)]
    #[test]
    fn fake_state_fifo_leaf_is_not_loaded() {
        let cfg = test_config();
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(cfg.data_dir.join(FAKE_STATE_FILE))
            .status()
            .unwrap();
        assert!(status.success());
        assert!(
            load_persisted_fake_state(&cfg.data_dir).is_none(),
            "a FIFO state file must be treated as no state, without blocking"
        );
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
    }

    #[tokio::test]
    async fn fake_exp_catalog_product_found_and_missing() {
        let (mut adapter, _handle) = WaAdapter::fake(test_config());
        let (sink, _events) = collecting_sink();
        adapter.connect(sink).await.unwrap();
        let business = Jid::parse(FAKE_DM_JID).unwrap();
        let found = adapter.catalog_product(&business, "FAKE-P1").await.unwrap();
        assert_eq!(found.product_id, "FAKE-P1");
        assert_eq!(found.name, "Kopi Tubruk 200g");
        let missing = adapter.catalog_product(&business, "FAKE-P9").await;
        assert!(matches!(missing, Err(WaError::Validation(_))));
    }
}
