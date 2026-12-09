//! Session daemon for whandlr: supervises one actor per session, enforces
//! policy on every read and write, and keeps writes idempotent per
//! operation id.

#![cfg_attr(
    test,
    allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)
)]

mod actor;
pub mod util;

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, oneshot};
use whandlr_core::{
    clamp_page_limit, effective_limit, now_unix, paginate_by_key, BusinessProfile, CatalogProduct,
    ChatSummary, Confirmation, ContactInfo, EventKind, GroupInfo, GroupJoinOutcome,
    GroupParticipant, Jid, JidKind, LabelInfo, MediaDownload, MessageId, MessageKind,
    MessageTarget, NewsletterInfo, NormalizedEvent, NormalizedMessage, OperationId, OwnInfo,
    OwnerConfig, Page, QuickReplyInfo, QuoteRef, ReadGroup, RegisteredCheck, SendOutcome,
    SessionId, SessionState, WaError, MAX_MEDIA_BYTES, MAX_PAGE_SIZE, MAX_TEXT_CHARS,
    PAGE_DEFAULT_CHATS, PAGE_DEFAULT_CONTACTS, PAGE_DEFAULT_GROUPS, PAGE_DEFAULT_MESSAGES,
    PAGE_DEFAULT_SEARCH, PAGE_DEFAULT_SESSIONS,
};

pub use util::{CalcResult, DateTimeReport, UreqFetcher, WeatherFetcher, WeatherReport};
use whandlr_policy::{
    sensitivity_of, validate_allowlist, Caller, Decision, Policy, Sensitivity, WriteClass,
};
use whandlr_store::{
    hash_token, AuditEntry, ClaimOutcome, RegisterOutcome, Store, StoreError, UnreadGroup,
};
use whandlr_wa::FakeHandle;

use actor::{lock, ActorHandle, Command};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterMode {
    Upstream,
    Fake,
}

#[derive(Clone, Debug)]
pub struct DaemonConfig {
    pub data_dir: PathBuf,
    pub media_root: PathBuf,
    pub max_sessions: usize,
    pub adapter_mode: AdapterMode,
    pub owner: OwnerConfig,
    /// A session that must exist for the start to proceed, checked
    /// after the daemon lock is acquired and before any
    /// initialization. `session owner-set` sets this to its target:
    /// the pre-check runs before the lock is held, so without the
    /// recheck a display probe holding the lock at pre-check time
    /// would let a missing target start the daemon first, backfill
    /// other sessions, and only then fail on the missing target.
    pub require_session: Option<SessionId>,
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("session not found")]
    NotFound,
    #[error("message not found")]
    MessageNotFound,
    #[error("chat not found")]
    ChatNotFound,
    #[error("session is not ready in state {state:?}")]
    NotReady { state: SessionState },
    #[error("session is logged out and needs human re-pairing")]
    LoggedOut,
    #[error("chat is not in the allowlist for this session")]
    NotInAllowlist,
    #[error("writes are disabled for this session")]
    WriteDisabled,
    #[error("this write needs explicit confirmation first")]
    ConfirmationRequired,
    #[error("rate limit reached for this session")]
    RateLimited,
    #[error("an operation with this id is already in progress")]
    OperationInProgress,
    #[error("the result of the operation is uncertain: {0}")]
    ResultUncertain(String),
    #[error("locked: {0}")]
    Locked(String),
    #[error("session limit reached")]
    LimitReached,
    #[error("validation error: {0}")]
    Validation(String),
    #[error("timed out waiting for the session actor")]
    Timeout,
    #[error("session already exists")]
    AlreadyExists,
    #[error("session needs repair by re-pairing")]
    NeedsRepair,
    #[error("no pairing attempt exists for this session")]
    NoPairingAttempt,
    #[error("caller may not access this session")]
    Forbidden,
    #[error("util error: {0}")]
    Util(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Wa(#[from] WaError),
}

impl SessionError {
    fn pair(&self) -> (&'static str, u16) {
        match self {
            Self::NotFound => ("SESSION_NOT_FOUND", 404),
            Self::MessageNotFound => ("MESSAGE_NOT_FOUND", 404),
            Self::ChatNotFound => ("CHAT_NOT_FOUND", 404),
            Self::NotReady { .. } => ("SESSION_NOT_READY", 409),
            Self::LoggedOut => ("SESSION_LOGGED_OUT", 409),
            Self::NotInAllowlist => ("NOT_IN_ALLOWLIST", 403),
            Self::WriteDisabled => ("WRITE_DISABLED", 403),
            Self::ConfirmationRequired => ("CONFIRMATION_REQUIRED", 428),
            Self::RateLimited => ("RATE_LIMITED", 429),
            Self::OperationInProgress => ("OPERATION_IN_PROGRESS", 409),
            Self::ResultUncertain(_) => ("RESULT_UNCERTAIN", 502),
            Self::Locked(_) => ("SESSION_LOCKED", 423),
            Self::LimitReached => ("SESSION_LIMIT_REACHED", 409),
            Self::Validation(_) => ("VALIDATION_ERROR", 400),
            Self::Timeout => ("TIMEOUT", 504),
            Self::AlreadyExists => ("SESSION_EXISTS", 409),
            Self::NeedsRepair => ("SESSION_NEEDS_REPAIR", 409),
            Self::NoPairingAttempt => ("PAIRING_NOT_FOUND", 404),
            Self::Forbidden => ("FORBIDDEN", 403),
            Self::Util(_) => ("UTIL_ERROR", 502),
            Self::Store(StoreError::TooBroad(_)) => ("VALIDATION_ERROR", 400),
            Self::Store(_) => ("STORE_ERROR", 500),
            Self::Wa(err) => match err {
                WaError::LoggedOut => ("SESSION_LOGGED_OUT", 409),
                WaError::TemporaryBan { .. } => ("SESSION_NOT_READY", 409),
                WaError::Validation(_) => ("VALIDATION_ERROR", 400),
                _ => ("UPSTREAM_ERROR", 502),
            },
        }
    }

    pub fn code(&self) -> &'static str {
        self.pair().0
    }

    pub fn http_status(&self) -> u16 {
        self.pair().1
    }
}

#[derive(Clone, Debug)]
pub struct SessionView {
    pub id: SessionId,
    pub state: SessionState,
    pub own_jid: Option<Jid>,
    /// The trusted owner principal bound at pairing time, in phone
    /// number form. `None` until pairing completes (or for a session
    /// paired before owner binding existed and not yet reconnected).
    /// The field itself carries the full principal for daemon logic;
    /// serialization masks it (see the `Serialize` impl below), so
    /// no serialized view on REST, MCP, or any other surface ever
    /// discloses the owner number in full.
    pub owner_jid: Option<Jid>,
    pub needs_repair: bool,
    pub unread_count: u32,
    pub writes_enabled: bool,
    pub autostart: bool,
}

impl Serialize for SessionView {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("SessionView", 8)?;
        state.serialize_field("id", &self.id)?;
        state.serialize_field("state", &self.state)?;
        state.serialize_field("own_jid", &self.own_jid)?;
        state.serialize_field(
            "owner_jid",
            &self.owner_jid.as_ref().map(|jid| jid.masked()),
        )?;
        state.serialize_field("needs_repair", &self.needs_repair)?;
        state.serialize_field("unread_count", &self.unread_count)?;
        state.serialize_field("writes_enabled", &self.writes_enabled)?;
        state.serialize_field("autostart", &self.autostart)?;
        state.end()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SendReceipt {
    pub operation_id: String,
    pub status: String,
    pub message_id: Option<String>,
    pub chat_jid: String,
    pub timestamp_unix: i64,
    /// For an edit send, the edit's ordering key in milliseconds
    /// when the adapter reported one. Receipts stored before this
    /// field existed deserialize with `None`.
    #[serde(default)]
    pub edit_timestamp_ms: Option<i64>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct PairingInfo {
    pub qr: Option<String>,
    pub code: Option<String>,
}

/// Result of starting a pairing flow. The pairing payload is handed
/// to local and admin callers only; a session scoped caller can never
/// start pairing and never sees a payload.
#[derive(Clone, Debug, Serialize)]
pub struct PairingStart {
    pub state: SessionState,
    pub pairing: Option<PairingInfo>,
}

pub const PAIRING_TTL_SECS: i64 = 120;
pub const PAIRING_WAIT_MAX_SECS: u64 = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingMethod {
    Code,
    Qr,
}

impl PairingMethod {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Qr => "qr",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingAttemptStatus {
    Pending,
    Linked,
    Expired,
    Failed,
}

impl PairingAttemptStatus {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Linked => "linked",
            Self::Expired => "expired",
            Self::Failed => "failed",
        }
    }

    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::Pending)
    }
}

/// One daemon held pairing attempt. The payload lives only in this
/// struct and in the start response: it is never logged, audited, or
/// included in a status view.
#[derive(Clone, Debug)]
struct PairingAttempt {
    generation: u64,
    /// The generation this attempt armed in the actor's pairing
    /// gate, captured when its start returned. The daemon's own
    /// `generation` above is a daemon wide counter for status
    /// views; this is the gate's counter, and it is the one a
    /// settle must veto. Gate generations are minted from a
    /// counter the daemon shares with every gate it spawns, so a
    /// generation is unique for the daemon's lifetime and never
    /// restarts on an actor respawn. The two are recorded side by
    /// side here so every settle targets exactly its own attempt:
    /// a veto scoped to a generation that is no longer live in the
    /// gate it is delivered to is a no-op, so a late settle can
    /// never kill a replacement attempt, not even one armed on a
    /// respawned actor after the settled attempt's actor died.
    /// Zero means no gate generation was live when the start
    /// returned (for example the session was already online)
    /// or none has been captured yet, and vetoing it is a no-op.
    gate_generation: u64,
    method: PairingMethod,
    payload: PairingInfo,
    status: PairingAttemptStatus,
    failure_reason: Option<String>,
    started_unix: i64,
    expires_unix: i64,
    /// True while the start that published this attempt is still in
    /// flight (a replacement placeholder). Status reads report the
    /// stored status for a starting attempt instead of deriving a
    /// terminal state from the previous connection state.
    starting: bool,
}

/// Settles a replacement placeholder if the start that published it
/// is cancelled before it can finish or fail on its own: without
/// this, a dropped start future (a client disconnect mid-start)
/// would leave the attempt pending in its starting state forever,
/// and status reads skip derivation for a starting attempt.
struct PairingStartGuard<'a> {
    daemon: &'a Daemon,
    id: &'a SessionId,
    armed: bool,
}

impl Drop for PairingStartGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.daemon
                .fail_pending_pairing_attempt(self.id, "pairing start failed");
        }
    }
}

/// Status of a pairing attempt, safe to hand to any caller that may
/// read the session: it carries no pairing payload.
#[derive(Clone, Debug, Serialize)]
pub struct PairingAttemptView {
    pub session: SessionId,
    pub generation: u64,
    pub method: PairingMethod,
    pub status: PairingAttemptStatus,
    pub failure_reason: Option<String>,
    pub started_unix: i64,
    pub expires_unix: i64,
}

fn attempt_view(id: &SessionId, attempt: &PairingAttempt) -> PairingAttemptView {
    PairingAttemptView {
        session: id.clone(),
        generation: attempt.generation,
        method: attempt.method,
        status: attempt.status,
        failure_reason: attempt.failure_reason.clone(),
        started_unix: attempt.started_unix,
        expires_unix: attempt.expires_unix,
    }
}

/// Result of `Daemon::start_pairing`: the attempt view plus the one
/// payload half the chosen method needs.
#[derive(Clone, Debug, Serialize)]
pub struct PairingAttemptStart {
    pub view: PairingAttemptView,
    pub code: Option<String>,
    pub qr: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DaemonStatus {
    pub version: String,
    pub uptime_secs: u64,
    pub sessions: usize,
    pub started_unix: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// The identity surface payload: the session own account info plus the
/// configured owner. `own_is_configured_owner` is null unless an owner
/// is configured, so callers never have to guess from a missing field.
#[derive(Clone, Debug, Serialize)]
pub struct IdentityContext {
    pub jid: Jid,
    pub lid: Option<Jid>,
    pub name: Option<String>,
    pub phone: Option<String>,
    pub configured_owner: OwnerConfig,
    pub own_is_configured_owner: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SessionHealth {
    pub session: SessionView,
    pub adapter_state: String,
    pub stored_messages: usize,
    pub stored_chats: usize,
}

fn state_from_name(name: &str) -> SessionState {
    match name {
        "pairing" => SessionState::Pairing,
        "connecting" => SessionState::Connecting,
        "online" => SessionState::Online,
        "backoff" => SessionState::Backoff {
            attempt: 1,
            reason: whandlr_core::BackoffReason::Network,
        },
        "logged_out" => SessionState::LoggedOut,
        "stopped" => SessionState::Stopped {
            reason: whandlr_core::StopReason::User,
        },
        _ => SessionState::Created,
    }
}

/// HMAC-SHA256 (hex) of `text` under the daemon's audit key. The
/// audit log and the idempotency table store this keyed hash instead
/// of the message content; because the key never leaves the data
/// dir, a reader of the audit log alone cannot confirm guessed
/// contents offline the way a plain SHA-256 would allow.
fn content_hash(key: &[u8; 32], text: &str) -> String {
    let mut ipad = Vec::with_capacity(64);
    let mut opad = Vec::with_capacity(64);
    for i in 0..64 {
        let byte = key.get(i).copied().unwrap_or(0);
        ipad.push(byte ^ 0x36);
        opad.push(byte ^ 0x5c);
    }
    ipad.extend_from_slice(text.as_bytes());
    let inner = Sha256::digest(&ipad);
    opad.extend_from_slice(&inner);
    let digest = Sha256::digest(&opad);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Keyed content hash for an audit row written outside the daemon
/// (for example by the CLI): the HMAC-SHA256 of `text` under the
/// data dir's audit key, exactly the value the daemon's audit
/// writers store. Loading the key creates it when no daemon has
/// run yet, the same file the daemon creates at start, mode 0600.
pub fn audit_content_hash(dir: &Path, text: &str) -> Result<String, SessionError> {
    let key = load_or_create_audit_key(dir)?;
    Ok(content_hash(&key, text))
}

/// The phone number (PN) form of a user JID: the bare digits before
/// any device suffix, on the phone number domain. Returns `None` for
/// non-user JIDs and for a user part with no digits. Owner binding
/// always stores this form, so the principal compares equal no
/// matter which device form the adapter reported.
pub(crate) fn pn_form(jid: &Jid) -> Option<Jid> {
    if jid.kind() != JidKind::User {
        return None;
    }
    let digits: String = jid
        .user_part()
        .split(':')
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    Jid::parse(&format!("{digits}@s.whatsapp.net")).ok()
}

/// Canonical content hash for an idempotent operation payload. The
/// action and every field are encoded as `{len}:{value}` (byte length)
/// and concatenated in order, so field boundaries are unambiguous:
/// unlike a plain `|` joined string, a field value containing the
/// separator can never shift the boundary and collide with a
/// different payload.
fn operation_hash(key: &[u8; 32], action: &str, fields: &[&str]) -> String {
    let mut encoded = String::new();
    for field in std::iter::once(action).chain(fields.iter().copied()) {
        encoded.push_str(&field.len().to_string());
        encoded.push(':');
        encoded.push_str(field);
    }
    content_hash(key, &encoded)
}

/// Load the daemon's audit key from `<data-dir>/audit.key`, creating
/// it (mode 0600) on first start. The key keys every content hash
/// the daemon stores, so hashes stay stable across restarts of the
/// same data dir while remaining unforgeable from the outside.
/// Reads the audit key file without ever blocking on or following
/// a plant, mirroring the guarded reads in the CLI: the metadata
/// check refuses links and non-regular files up front, the open
/// carries O_NOFOLLOW plus O_NONBLOCK so a FIFO swapped in after
/// the check fails instead of blocking, and the opened handle is
/// verified to be a regular file before any byte is read. A missing
/// file stays an ordinary NotFound error so the caller keeps its
/// create path.
#[cfg(unix)]
fn read_audit_key_guarded(path: &Path) -> std::io::Result<String> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.nlink() > 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the path is a link or not a regular file",
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options.open(path)?;
    let handle_meta = file.metadata()?;
    if !handle_meta.is_file() || handle_meta.nlink() > 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the opened file is not a regular file",
        ));
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    Ok(raw)
}

/// Open a lock file (daemon.lock, session.lock) with the guarded
/// discipline the CLI writer uses: an existing plant that is a
/// symlink, a non-regular file, or a hardlink is refused from the
/// path metadata before any open, the open itself carries
/// O_NOFOLLOW plus O_NONBLOCK so a FIFO swapped in after the check
/// fails instead of blocking the opener forever, and the opened
/// handle is verified regular with exactly one link before the
/// caller may flock it or set permissions on it. A missing file is
/// created by the open, exactly as the plain open did before.
#[cfg(unix)]
pub(crate) fn open_lock_file_guarded(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() || meta.nlink() > 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the path is a link or not a regular file",
            ));
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    // O_CLOEXEC is named even though std sets it on every open:
    // an execed child must never carry the daemon or session
    // lock descriptor, and the flag is the statement of that.
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = options.open(path)?;
    let handle_meta = file.metadata()?;
    if !handle_meta.is_file() || handle_meta.nlink() > 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the opened file is not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(not(unix))]
pub(crate) fn open_lock_file_guarded(path: &Path) -> std::io::Result<std::fs::File> {
    // The same discipline as the Unix open above: refuse a link
    // or other reparse point before opening, and verify the opened
    // handle is a regular file before the caller may lock it. The
    // link count is not exposed by std on Windows, so it is not
    // checked here.
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the path is a link or not a regular file",
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            // FILE_ATTRIBUTE_REPARSE_POINT: junctions and other
            // reparse points are links too.
            if meta.file_attributes() & 0x400 != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "the path is a reparse point",
                ));
            }
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: open the entry itself, not
        // its target, so a link swapped in after the check above
        // cannot redirect the lock to another file.
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(path)?;
    let handle_meta = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT: the opened entry is a link
        // or junction, not the daemon's lock file.
        if handle_meta.file_attributes() & 0x400 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the opened file is a link or not a regular file",
            ));
        }
    }
    if !handle_meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the opened file is not a regular file",
        ));
    }
    Ok(file)
}

/// Probe data dir writability for the doctor check without ever
/// writing through a plant: a probe path that already exists as a
/// symlink, a non-regular file, or a hardlink is refused up front
/// and left untouched, the probe bytes go through an exclusively
/// created handle verified regular with one link, and the cleanup
/// removes the path only when it still names the exact inode that
/// was just written. A leftover regular probe file from a crashed
/// doctor run is cleared and retried once, matching the old
/// overwrite behaviour for the daemon's own file.
#[cfg(unix)]
fn doctor_probe_writable(dir: &Path) -> bool {
    use std::io::Write as _;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let probe = dir.join(".doctor-probe");
    if let Ok(meta) = std::fs::symlink_metadata(&probe) {
        if meta.file_type().is_symlink() || !meta.is_file() || meta.nlink() > 1 {
            return false;
        }
        // A regular single-link leftover: clear it so the exclusive
        // create below can proceed; a plant swapped in afterwards
        // fails the create or the handle check instead of being
        // written through.
        let _ = std::fs::remove_file(&probe);
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    options.mode(0o600);
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = match options.open(&probe) {
        Ok(file) => file,
        Err(_) => return false,
    };
    let handle_meta = match file.metadata() {
        Ok(meta) => meta,
        Err(_) => return false,
    };
    if !handle_meta.is_file() || handle_meta.nlink() > 1 {
        return false;
    }
    if file.write_all(b"ok").is_err() {
        return false;
    }
    drop(file);
    if let Ok(meta) = std::fs::symlink_metadata(&probe) {
        if meta.is_file() && meta.nlink() == 1 && meta.ino() == handle_meta.ino() {
            let _ = std::fs::remove_file(&probe);
        }
    }
    true
}

#[cfg(not(unix))]
fn doctor_probe_writable(dir: &Path) -> bool {
    let probe = dir.join(".doctor-probe");
    match std::fs::write(&probe, b"ok") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

#[cfg(not(unix))]
fn read_audit_key_guarded(path: &Path) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

fn parse_audit_key(raw: &str) -> Result<[u8; 32], SessionError> {
    let parsed: Option<Vec<u8>> = raw
        .trim()
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|text| u8::from_str_radix(text, 16).ok())
        })
        .collect();
    match parsed {
        Some(bytes) => <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| SessionError::Locked("audit key file is malformed".to_owned())),
        None => Err(SessionError::Locked(
            "audit key file is malformed".to_owned(),
        )),
    }
}

fn load_or_create_audit_key(dir: &Path) -> Result<[u8; 32], SessionError> {
    let path = dir.join("audit.key");
    match read_audit_key_guarded(&path) {
        Ok(raw) => parse_audit_key(&raw),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            create_audit_key_locked(dir, &path)
        }
        Err(err) => Err(SessionError::Locked(format!(
            "reading the audit key: {err}"
        ))),
    }
}

/// Create the audit key under the creation lock: serialize first
/// loads across processes, recheck the destination once the lock
/// is held, then publish the complete key with an atomic rename.
/// The rename keeps audit.key a single-link regular file at every
/// moment, which the guarded reader requires; a publisher that
/// dies mid-write leaves only a stale temporary file behind, and
/// the next load retries the creation.
fn create_audit_key_locked(dir: &Path, path: &Path) -> Result<[u8; 32], SessionError> {
    let lock_file = open_lock_file_guarded(&dir.join(".audit.key.lock"))
        .map_err(|e| SessionError::Locked(format!("audit key lock file: {e}")))?;
    lock_file
        .lock_exclusive()
        .map_err(|e| SessionError::Locked(format!("audit key lock: {e}")))?;
    // Recheck under the lock: another creator may have published
    // while this process waited, and its key is the one to use.
    match read_audit_key_guarded(path) {
        Ok(raw) => return parse_audit_key(&raw),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SessionError::Locked(format!(
                "reading the audit key: {err}"
            )));
        }
    }
    let mut raw_key = uuid::Uuid::new_v4().as_bytes().to_vec();
    raw_key.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    let key = <[u8; 32]>::try_from(raw_key.as_slice())
        .map_err(|_| SessionError::Locked("audit key generation failed".to_owned()))?;
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_path = dir.join(format!(
        ".audit.key.tmp-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp_path)
        .map_err(|e| SessionError::Locked(format!("writing the audit key: {e}")))?;
    use std::io::Write;
    if let Err(err) = file.write_all(hex.as_bytes()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(SessionError::Locked(format!(
            "writing the audit key: {err}"
        )));
    }
    drop(file);
    std::fs::rename(&tmp_path, path)
        .map_err(|e| SessionError::Locked(format!("writing the audit key: {e}")))?;
    Ok(key)
}

fn kind_from_extension(path: &Path) -> MessageKind {
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase());
    match ext.as_deref() {
        Some("png" | "jpg" | "jpeg" | "gif" | "webp") => MessageKind::Image,
        Some("mp4" | "mov") => MessageKind::Video,
        Some("ogg" | "mp3" | "m4a" | "wav") => MessageKind::Audio,
        _ => MessageKind::Document,
    }
}

fn clamp_limit(limit: usize) -> usize {
    clamp_page_limit(limit, whandlr_core::DEFAULT_PAGE_SIZE)
}

fn clamp_per_chat_limit(limit: usize) -> usize {
    clamp_page_limit(limit, whandlr_core::DEFAULT_PER_CHAT_LIMIT)
}

pub struct Daemon {
    cfg: DaemonConfig,
    store: Arc<Store>,
    policies: Mutex<HashMap<SessionId, Policy>>,
    actors: Mutex<HashMap<SessionId, ActorHandle>>,
    /// Serializes the session lifecycle: start, pair, stop, logout,
    /// remove, and shutdown. stop_actor vacates the actors map before
    /// it finishes joining the actor task, so without this lock a
    /// concurrent start or pair for the same session could observe
    /// the empty map mid-stop, respawn a fresh actor, and have its
    /// session directory and store rows deleted underneath it by an
    /// in-flight remove, leaving an orphaned live actor behind. One
    /// daemon-wide lock is enough: lifecycle operations are rare and
    /// human paced, and a single lock cannot deadlock by lock
    /// ordering. The public entry points acquire it and delegate to
    /// `*_locked` helpers that assume it is held; nothing under the
    /// lock calls a public entry point, because a tokio Mutex is not
    /// re-entrant.
    lifecycle: tokio::sync::Mutex<()>,
    /// Serializes the synchronous registry mutation segments that the
    /// async lifecycle lock cannot cover: session creation is a
    /// synchronous entry point (register row, create directory, create
    /// hub entry), while removal deletes the same directory, row, and
    /// map entries from inside its lifecycle-locked body. Holding this
    /// plain mutex across both segments makes create and remove
    /// atomic against each other, so neither can leave an orphaned
    /// directory or hub entry behind. Lock order is always lifecycle
    /// first, then registry; no path takes them in the other order,
    /// and the registry lock is never held across an await.
    registry_lock: Mutex<()>,
    hub: Mutex<HashMap<SessionId, broadcast::Sender<NormalizedEvent>>>,
    pairing_attempts: Mutex<HashMap<SessionId, PairingAttempt>>,
    pairing_generation: Mutex<u64>,
    /// Source of pairing gate generations for every actor this
    /// daemon spawns. Shared across respawns, so a gate generation
    /// is unique for the daemon's lifetime: a veto captured from an
    /// attempt on a dead actor can never alias the live generation
    /// of an attempt armed on a respawned actor.
    pairing_gate_counter: Arc<std::sync::atomic::AtomicU64>,
    fake_handles: Arc<Mutex<HashMap<SessionId, FakeHandle>>>,
    seq_high_water: Arc<Mutex<HashMap<SessionId, u64>>>,
    daemon_lock_file: std::fs::File,
    /// Key for the content hashes stored in the audit log and the
    /// idempotency table; loaded from (or created in) the data dir
    /// at startup, never exposed over any API.
    audit_key: [u8; 32],
    weather_fetcher: Arc<dyn WeatherFetcher>,
    weather_cache: Mutex<util::WeatherCache>,
    started_instant: Instant,
    started_unix: i64,
}

/// Check a required session in a throwaway recovered copy of the
/// store, without touching the original: the copy is opened
/// read-write, so a hot journal or a WAL without its index is
/// recovered there, and the original keeps its journal when the
/// session turns out absent. The -shm index is process-shared
/// memory and is never copied; the copy rebuilds it from the WAL
/// on open. The copy lives in a fresh owner-only directory under
/// the system temp dir, created exclusively with an unpredictable
/// name, and is removed when the check returns; a snapshot left
/// behind by a killed process is swept by the next check, which
/// only removes directories whose owner pid is dead. It briefly
/// holds the same rows the data directory holds, for the same
/// local user only.
/// Returns `None` when the copy cannot be built or opened, so the
/// caller keeps refusing the start.
fn required_session_in_recovered_copy(data_dir: &Path, required: &SessionId) -> Option<bool> {
    let dir = create_recovery_dir()?;
    let db_path = data_dir.join("whandlr.db");
    if !is_regular_file_nonblocking(&db_path) {
        return None;
    }
    let copy_db = dir.0.join("whandlr.db");
    std::fs::copy(&db_path, &copy_db).ok()?;
    for suffix in ["db-journal", "db-wal"] {
        let sidecar = db_path.with_extension(suffix);
        if sidecar.exists() {
            if !is_regular_file_nonblocking(&sidecar) {
                return None;
            }
            if std::fs::copy(&sidecar, copy_db.with_extension(suffix)).is_err() {
                return None;
            }
        }
    }
    Store::open(&copy_db)
        .ok()
        .and_then(|store| store.session(required).ok())
        .map(|row| row.is_some())
}

/// A throwaway recovery directory, removed when it drops, so a
/// panic or an early return cannot leave the copied store behind.
struct RecoveryDir(std::path::PathBuf);

impl Drop for RecoveryDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Create a fresh recovery directory under the system temp dir:
/// an exclusive, owner-only directory with an unpredictable name.
/// A pre-existing path is never adopted or removed: creation
/// fails when the name is taken, and the caller tries another
/// name. The mode is set at creation and tightened right after,
/// so no umask can leave the directory readable by another
/// local user before the copy lands in it.
fn create_recovery_dir() -> Option<RecoveryDir> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    #[cfg(unix)]
    sweep_stale_recovery_dirs();
    for _ in 0..16 {
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "whandlr-required-session-{}-{n}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&dir)
        };
        #[cfg(not(unix))]
        let created = std::fs::create_dir(&dir);
        match created {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                        .is_err()
                    {
                        let _ = std::fs::remove_dir_all(&dir);
                        return None;
                    }
                }
                return Some(RecoveryDir(dir));
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
    }
    None
}

/// Remove recovery directories left behind by processes that are
/// no longer running: an abrupt kill cannot run the Drop cleanup,
/// so the next check sweeps snapshots whose owner pid is dead.
/// Only entries that parse as a recovery directory of a dead pid
/// and are real directories go: a live pid, an unparsable name,
/// or a symlink is always left alone.
#[cfg(unix)]
fn sweep_stale_recovery_dirs() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(rest) = name.strip_prefix("whandlr-required-session-") else {
            continue;
        };
        let Some(pid_str) = rest.split('-').next() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<libc::pid_t>() else {
            continue;
        };
        if pid <= 0 {
            continue;
        }
        // A process that exists, or one owned by another user
        // (EPERM), reads as alive: only a confirmed dead pid is
        // swept, so a live check never loses its directory.
        let dead = unsafe { libc::kill(pid, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM);
        if !dead {
            continue;
        }
        let path = entry.path();
        if !matches!(std::fs::symlink_metadata(&path), Ok(meta) if meta.is_dir()) {
            continue;
        }
        let _ = std::fs::remove_dir_all(&path);
    }
}

/// Whether `path` is a regular file, checked without blocking:
/// opening a FIFO for reading would block forever, so the open
/// uses O_NONBLOCK and the opened handle is verified regular,
/// the same guard the read-only probe in whandlr-store uses.
/// Anything else (missing, a symlink to a FIFO, a device, a
/// directory) reads as not regular, so the caller refuses
/// instead of hanging in a copy.
#[cfg(unix)]
fn is_regular_file_nonblocking(path: &Path) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
    else {
        return false;
    };
    file.metadata().map(|meta| meta.is_file()).unwrap_or(false)
}

#[cfg(not(unix))]
fn is_regular_file_nonblocking(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|meta| meta.is_file())
        .unwrap_or(false)
}

/// Record a keep-dir retention in the kept directory itself:
/// the session id, the reason, and the time, so a later full
/// deletion can find the orphaned directory and know which
/// removed session it belonged to. A directory that was swapped
/// for a symlink is never written through: the marker goes only
/// into a real directory. The marker itself is created
/// exclusively: a pre-planted entry at its path, including a
/// symlink, is never opened or followed, and when one already
/// exists the record stands as-is. Best effort throughout: a
/// directory that cannot take the record still has its row
/// dropped, so the marker is promised only when the directory
/// accepts it.
fn leave_retained_marker(dir: &Path, id: &SessionId) {
    let is_real_dir = matches!(std::fs::symlink_metadata(dir), Ok(meta) if meta.is_dir());
    if !is_real_dir {
        return;
    }
    let retained_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let content = format!(
        "session: {}\nretained_by: session_remove_keep_dir\nretained_unix: {retained_unix}\n",
        id.as_str()
    );
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    if let Ok(mut file) = options.open(dir.join(".whandlr-retained")) {
        let _ = std::io::Write::write_all(&mut file, content.as_bytes());
    }
}

/// Record a failed retained-directory purge in the directory
/// that remains: creation refuses a directory carrying this
/// marker, so a partly cleaned credential directory cannot be
/// adopted by a new session before cleanup finishes. Same
/// discipline as the retained marker: only into a real
/// directory, created exclusively, best effort.
fn leave_purge_failed_marker(dir: &Path, id: &SessionId) {
    let is_real_dir = matches!(std::fs::symlink_metadata(dir), Ok(meta) if meta.is_dir());
    if !is_real_dir {
        return;
    }
    let content = format!(
        "session: {}\npurge_failed_by: session_remove_retained_dir\n",
        id.as_str()
    );
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    if let Ok(mut file) = options.open(dir.join(".whandlr-purge-failed")) {
        let _ = std::io::Write::write_all(&mut file, content.as_bytes());
    }
}

/// Where a retained purge in progress is recorded, outside the
/// session directory itself: a directory that became
/// non-writable can refuse the in-directory marker, and the
/// record must exist before deletion begins so a failed or
/// interrupted purge keeps the id out of session creation until
/// cleanup finishes.
fn retained_purge_record_path(data_dir: &Path, id: &SessionId) -> PathBuf {
    data_dir.join("retained-purges").join(id.as_str())
}

/// Open an existing lock file read-only with the same guarded
/// discipline as `open_lock_file_guarded`, for a retained
/// directory that denies write opens. The exclusive lock can
/// still be taken on the read handle.
fn open_lock_file_readonly_guarded(path: &Path) -> std::io::Result<std::fs::File> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => {}
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the path is a link or not a regular file",
            ))
        }
        Err(err) => return Err(err),
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the opened file is not a regular file",
        ));
    }
    Ok(file)
}

/// Find a mount point at or under `canonical` in mountinfo
/// content, returning the first one found. Parsed as bytes:
/// the kernel separates fields with ASCII space and escapes
/// only ASCII space, tab, newline, and backslash in paths, so
/// other whitespace (for example U+00A0) and non-UTF-8 bytes
/// stay literal in the mount-point field and must not split
/// or reject it.
#[cfg(all(unix, any(target_os = "linux", test)))]
fn mount_point_under(mountinfo: &[u8], canonical: &Path) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    for line in mountinfo.split(|byte| *byte == b'\n') {
        let Some(field) = line
            .split(|byte| *byte == b' ')
            .filter(|field| !field.is_empty())
            .nth(4)
        else {
            continue;
        };
        let mut decoded = Vec::with_capacity(field.len());
        let mut rest = field;
        while let Some((&first, tail)) = rest.split_first() {
            let escaped = match rest {
                [b'\\', b'0', b'4', b'0', tail @ ..] => Some((b' ', tail)),
                [b'\\', b'0', b'1', b'1', tail @ ..] => Some((b'\t', tail)),
                [b'\\', b'0', b'1', b'2', tail @ ..] => Some((b'\n', tail)),
                [b'\\', b'1', b'3', b'4', tail @ ..] => Some((b'\\', tail)),
                _ => None,
            };
            match escaped {
                Some((byte, tail)) => {
                    decoded.push(byte);
                    rest = tail;
                }
                None => {
                    decoded.push(first);
                    rest = tail;
                }
            }
        }
        let mount_point = PathBuf::from(std::ffi::OsStr::from_bytes(&decoded));
        if mount_point.starts_with(canonical) {
            return Some(mount_point);
        }
    }
    None
}

/// Refuse recursive deletion of a directory that is, or
/// contains, a mount point: remove_dir_all would cross into the
/// mounted filesystem, including a same-filesystem bind mount
/// that device checks cannot see. Linux reads the mount table;
/// other platforms have no equivalent unprivileged check here.
fn reject_mount_points(dir: &Path) -> Result<(), SessionError> {
    #[cfg(target_os = "linux")]
    {
        let canonical = match std::fs::canonicalize(dir) {
            Ok(path) => path,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(SessionError::Validation(format!(
                    "session directory {}: {err}",
                    dir.display()
                )))
            }
        };
        let mountinfo = std::fs::read("/proc/self/mountinfo")
            .map_err(|err| SessionError::Validation(format!("mount table lookup: {err}")))?;
        if let Some(mount_point) = mount_point_under(&mountinfo, &canonical) {
            return Err(SessionError::Validation(format!(
                "session directory {} contains a mount point at {}; refusing recursive deletion across it",
                dir.display(),
                mount_point.display()
            )));
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Sync a directory entry to stable storage, so a purge record
/// or a directory removal survives power loss in the order the
/// purge flow establishes.
fn sync_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(path)?.sync_all()?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_BACKUP_SEMANTICS lets the open return a
        // directory handle, and sync_all flushes it, so the
        // purge durability ordering holds on Windows too.
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        // FlushFileBuffers requires write access on the handle.
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?
            .sync_all()?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
    Ok(())
}

/// Validate a purge record path before acting on it: its parent
/// must be a real directory and the record itself a regular
/// file, never a link or a special file a local planter could
/// use to redirect or block the purge flow.
fn validate_purge_record_path(record: &Path) -> Result<(), SessionError> {
    if let Some(parent) = record.parent() {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(SessionError::Validation(format!(
                    "retained purge record directory {} is not a real directory; refusing to act through it",
                    parent.display()
                )))
            }
            Err(err) => {
                return Err(SessionError::Validation(format!(
                    "retained purge record directory {}: {err}",
                    parent.display()
                )))
            }
        }
    }
    match std::fs::symlink_metadata(record) {
        Ok(meta) if meta.is_file() => Ok(()),
        Ok(_) => Err(SessionError::Validation(format!(
            "retained purge record {} is not a regular file; refusing to act on it",
            record.display()
        ))),
        Err(err) => Err(SessionError::Validation(format!(
            "retained purge record {}: {err}",
            record.display()
        ))),
    }
}

/// Write the purge record for `id`, creating its directory, and
/// report whether this call created it. An existing record is a
/// retry of an earlier failed purge and stands; only a record
/// this call created may be cleared by a purge that never
/// started. Any other failure aborts the purge before deletion.
fn write_retained_purge_record(
    data_dir: &Path,
    id: &SessionId,
) -> Result<(PathBuf, bool), SessionError> {
    let record = retained_purge_record_path(data_dir, id);
    if let Some(parent) = record.parent() {
        // Inspect the raw path before anything can follow a
        // link: the purge records must live in a real directory
        // inside the data directory, never through a planted
        // symlink to somewhere else.
        let parent_error = |err: std::io::Error| {
            SessionError::Validation(format!(
                "retained purge record directory {}: {err}",
                parent.display()
            ))
        };
        match std::fs::symlink_metadata(parent) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(SessionError::Validation(format!(
                    "retained purge record directory {} is not a real directory; refusing to write through it",
                    parent.display()
                )))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(parent) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        match std::fs::symlink_metadata(parent) {
                            Ok(meta) if meta.is_dir() => {}
                            Ok(_) => {
                                return Err(SessionError::Validation(format!(
                                    "retained purge record directory {} is not a real directory; refusing to write through it",
                                    parent.display()
                                )))
                            }
                            Err(err) => return Err(parent_error(err)),
                        }
                    }
                    Err(err) => return Err(parent_error(err)),
                }
            }
            Err(err) => return Err(parent_error(err)),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
        // Persist the retained-purges directory entry itself
        // before any deletion relies on the record inside it.
        sync_dir(data_dir).map_err(|err| {
            SessionError::Validation(format!(
                "retained purge record directory {}: {err}",
                parent.display()
            ))
        })?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&record) {
        Ok(mut file) => {
            let content = format!("session: {}\n", id.as_str());
            // The record must reach stable storage before
            // deletion begins, or power loss could persist a
            // partly deleted directory without its quarantine.
            // A write or sync failure removes the new file: the
            // purge never started, so the untouched directory
            // must not stay blocked.
            let written = std::io::Write::write_all(&mut file, content.as_bytes())
                .and_then(|()| file.sync_all())
                .and_then(|()| match record.parent() {
                    Some(parent) => sync_dir(parent),
                    None => Ok(()),
                });
            if let Err(err) = written {
                drop(file);
                // Release durably, like a finished purge: an
                // unlink lost to power loss would resurrect the
                // record over an untouched directory.
                if let Err(clear_err) = clear_retained_purge_record(&record) {
                    return Err(SessionError::Validation(format!(
                        "retained purge record {}: {err}; releasing it also failed ({clear_err})",
                        record.display()
                    )));
                }
                return Err(SessionError::Validation(format!(
                    "retained purge record {}: {err}",
                    record.display()
                )));
            }
            Ok((record, true))
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            // A record from an earlier attempt may never have
            // reached stable storage: sync it and its directory
            // before this retry deletes anything. It stays a
            // pre-existing record either way, so an audit failure
            // cannot clear it.
            validate_purge_record_path(&record)?;
            let mut open_options = std::fs::OpenOptions::new();
            open_options.write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // Never block on a special file swapped in after
                // validation.
                open_options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let synced = open_options
                .open(&record)
                .and_then(|file| file.sync_all())
                .and_then(|()| match record.parent() {
                    Some(parent) => sync_dir(parent),
                    None => Ok(()),
                });
            synced.map_err(|err| {
                SessionError::Validation(format!(
                    "retained purge record {}: {err}",
                    record.display()
                ))
            })?;
            Ok((record, false))
        }
        Err(err) => Err(SessionError::Validation(format!(
            "retained purge record {}: {err}",
            record.display()
        ))),
    }
}

/// Clear a purge record and sync its parent directory, so the
/// release of the quarantine is durable before the id can be
/// reused: an unlink lost to power loss would resurrect the
/// record over a healthy successor session.
fn clear_retained_purge_record(record: &Path) -> Result<(), SessionError> {
    validate_purge_record_path(record)?;
    std::fs::remove_file(record).map_err(|err| {
        SessionError::Validation(format!(
            "retained purge record {}: {err}; retry the retained directory deletion to finish cleanup",
            record.display()
        ))
    })?;
    if let Some(parent) = record.parent() {
        if let Err(err) = sync_dir(parent) {
            // The unlink is not durable and the record is gone,
            // so a retry would find nothing to clear and the id
            // would be reusable over a record that power loss
            // can resurrect. Restore the record so the
            // quarantine stands until a retry releases it
            // durably.
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(record);
            return Err(SessionError::Validation(format!(
                "retained purge record {} removal sync: {err}; retry the retained directory deletion to finish cleanup",
                record.display()
            )));
        }
    }
    Ok(())
}

impl Daemon {
    pub async fn new_fake(data_dir: &Path) -> Result<Arc<Self>, SessionError> {
        Self::start(DaemonConfig {
            media_root: data_dir.join("media"),
            data_dir: data_dir.to_path_buf(),
            max_sessions: whandlr_core::DEFAULT_MAX_SESSIONS,
            adapter_mode: AdapterMode::Fake,
            owner: OwnerConfig::NotConfigured,
            require_session: None,
        })
        .await
    }

    pub async fn start(cfg: DaemonConfig) -> Result<Arc<Self>, SessionError> {
        Self::start_with_fetcher(cfg, Arc::new(UreqFetcher)).await
    }

    pub async fn start_with_fetcher(
        cfg: DaemonConfig,
        fetcher: Arc<dyn WeatherFetcher>,
    ) -> Result<Arc<Self>, SessionError> {
        std::fs::create_dir_all(&cfg.data_dir)
            .map_err(|e| SessionError::Locked(format!("daemon data dir: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&cfg.data_dir, std::fs::Permissions::from_mode(0o700));
        }
        let lock_path = cfg.data_dir.join("daemon.lock");
        let lock_file = open_lock_file_guarded(&lock_path)
            .map_err(|e| SessionError::Locked(format!("daemon lock file: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = lock_file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        // Display probes such as `session owner` briefly take this
        // lock to tell a running daemon from a stopped one, so one
        // attempt can fail on transient contention even though no
        // daemon owns the directory. Retry briefly: a genuinely
        // running daemon still holds the lock when the attempts run
        // out, and the start is refused as before.
        let mut acquired = false;
        for _ in 0..20 {
            if lock_file.try_lock_exclusive().is_ok() {
                acquired = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        if !acquired {
            return Err(SessionError::Locked("daemon".to_owned()));
        }
        // A rejected owner-set must not reach the store's
        // initialization: a read-only existence check runs first,
        // and only a conclusive absence refuses here. When the
        // check cannot tell, a rollback-mode database with a hot
        // journal or an unreadable WAL, the session is checked in
        // a throwaway recovered copy instead: a confirmed target
        // stays usable, while an absent target is still refused
        // without the original store ever being opened. A corrupt
        // file, which no copy can open either, is refused as
        // before. A normal start, with no required session, still
        // recovers the store.
        if let Some(required) = &cfg.require_session {
            match Store::session_exists_read_only(&cfg.data_dir.join("whandlr.db"), required) {
                Some(false) => return Err(SessionError::NotFound),
                Some(true) => {}
                None => match required_session_in_recovered_copy(&cfg.data_dir, required) {
                    Some(true) => {}
                    Some(false) => return Err(SessionError::NotFound),
                    None => {
                        return Err(SessionError::Store(StoreError::InvalidPath(
                            "the store could not be read before the required-session check"
                                .to_owned(),
                        )));
                    }
                },
            }
        }
        let store = Arc::new(Store::open(&cfg.data_dir.join("whandlr.db"))?);
        // A required session is rechecked here, after the lock is
        // held: the read-only probe above is the check that runs
        // before any initialization, and this recheck confirms it
        // after the open, so a missing target still fails before
        // reconciliation, owner backfill, or autostart.
        if let Some(required) = &cfg.require_session {
            if store.session(required)?.is_none() {
                return Err(SessionError::NotFound);
            }
        }
        let audit_key = load_or_create_audit_key(&cfg.data_dir)?;
        // No actor can be running yet at daemon start: the daemon
        // lock above guarantees a single daemon, and actors are only
        // spawned by this process after this point. A persisted
        // transient state is therefore always stale, left behind by
        // a previous process that died without a clean stop (for
        // example a SIGKILL or power loss), so rewrite it to created
        // before anything reads it or autostart runs. The terminal
        // states logged_out and stopped are preserved as-is.
        for record in store.list_sessions()? {
            if matches!(
                record.state.as_str(),
                "online" | "connecting" | "pairing" | "backoff"
            ) {
                store.set_session_state(&record.id, "created", None)?;
            }
        }
        // Operations a previous daemon process left in progress may or
        // may not have been delivered; mark them uncertain so their
        // operation ids can never be replayed as fresh sends.
        if let Err(err) = store.sweep_in_progress_to_uncertain() {
            tracing::error!(
                "sweeping leftover in-progress operations to uncertain failed: {err}; starting anyway, stale operations may still read as in progress"
            );
        }
        let daemon = Arc::new(Self {
            cfg,
            store,
            policies: Mutex::new(HashMap::new()),
            actors: Mutex::new(HashMap::new()),
            lifecycle: tokio::sync::Mutex::new(()),
            registry_lock: Mutex::new(()),
            hub: Mutex::new(HashMap::new()),
            pairing_attempts: Mutex::new(HashMap::new()),
            pairing_generation: Mutex::new(0),
            pairing_gate_counter: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            fake_handles: Arc::new(Mutex::new(HashMap::new())),
            seq_high_water: Arc::new(Mutex::new(HashMap::new())),
            daemon_lock_file: lock_file,
            audit_key,
            weather_fetcher: fetcher,
            weather_cache: Mutex::new(util::WeatherCache::default()),
            started_instant: Instant::now(),
            started_unix: now_unix(),
        });
        tracing::info!("whandlr daemon started");
        // Bind the trusted owner principal for sessions that were
        // paired before owner binding existed: their own JID is
        // already stored, so the bind can be completed here without
        // waiting for a reconnect. Sessions paired from now on bind
        // in the actor when pairing completes; the store bind is
        // first-bind-wins, so the two paths never fight.
        for record in daemon.store.list_sessions()? {
            let Some(own) = &record.own_jid else {
                continue;
            };
            let (pn, lid) = match own.kind() {
                JidKind::User => (
                    pn_form(own),
                    // History may hold a retired LID next to the
                    // current one, so only an unambiguous mapping may
                    // be derived here; the live link path remains the
                    // only rotation authority.
                    daemon
                        .store
                        .lid_for_pn_unambiguous(&record.id, own)
                        .ok()
                        .flatten(),
                ),
                JidKind::Lid => (
                    daemon.store.pn_for_lid(&record.id, own).ok().flatten(),
                    Some(own.clone()),
                ),
                _ => (None, None),
            };
            if let Some(pn) = pn {
                // The backfill and its audit row commit in one
                // transaction, so a failed audit write rolls the
                // backfill back and the next daemon start retries
                // it instead of leaving a bound owner with no row.
                let entry = AuditEntry {
                    id: 0,
                    ts_unix: now_unix(),
                    caller: Caller::Local.label(),
                    session: record.id.as_str().to_owned(),
                    action: "owner_bind".to_owned(),
                    target: pn.masked(),
                    content_hash: content_hash(&daemon.audit_key, "owner_bind"),
                    decision: "allow".to_owned(),
                    result: "bound".to_owned(),
                    operation_id: None,
                };
                if let Err(err) =
                    daemon
                        .store
                        .backfill_owner_audited(&record.id, &pn, lid.as_ref(), &entry)
                {
                    tracing::warn!(
                        session = %record.id,
                        "backfilling the owner principal failed: {err}"
                    );
                }
            }
        }
        // Restore the persisted per-session allowlists into the
        // in-memory policies; set_allowlist writes them through to
        // the store, and a restart must bring them back.
        for record in daemon.store.list_sessions()? {
            if let Some(raw) = daemon.store.get_meta(&record.id, "allowlist")? {
                if let Ok(entries) = serde_json::from_str::<Vec<String>>(&raw) {
                    let mut policies = lock(&daemon.policies);
                    let policy = policies.entry(record.id.clone()).or_default();
                    policy.set_allowlist(&record.id, entries);
                }
            }
        }
        let autostart: Vec<SessionId> = daemon
            .store
            .list_sessions()?
            .into_iter()
            .filter(|record| record.autostart)
            .map(|record| record.id)
            .collect();
        for id in autostart {
            let _ = daemon.start_session(&Caller::Local, &id).await;
        }
        Ok(daemon)
    }

    pub fn store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    fn session_dir(&self, id: &SessionId) -> PathBuf {
        self.cfg.data_dir.join("sessions").join(id.as_str())
    }

    pub fn fake_handle(&self, id: &SessionId) -> Option<FakeHandle> {
        lock(&self.fake_handles).get(id).cloned()
    }

    pub fn authenticate(&self, raw: &str) -> Option<Caller> {
        let record = self.store.find_token(&hash_token(raw)).ok()??;
        match record.caller.as_str() {
            "admin" => Some(Caller::Admin),
            "session" => record.session.map(Caller::Session),
            _ => None,
        }
    }

    pub fn create_token(
        &self,
        caller: &Caller,
        scope: &str,
        session: Option<&SessionId>,
    ) -> Result<String, SessionError> {
        if !matches!(caller, Caller::Admin | Caller::Local) {
            // A session scoped denial is audited on the scoped
            // session; with no scoped session, a session caller is
            // audited on its own session.
            if let Some(id) = session {
                return Err(self.forbidden(caller, id, "token_create", ""));
            }
            if let Caller::Session(own) = caller {
                return Err(self.forbidden(caller, own, "token_create", ""));
            }
            return Err(SessionError::Forbidden);
        }
        let (stored_caller, stored_session) = match scope {
            "admin" => ("admin", None),
            "session" => {
                let id = session.ok_or_else(|| {
                    SessionError::Validation("session scope needs a session id".to_owned())
                })?;
                ("session", Some(id))
            }
            other => {
                return Err(SessionError::Validation(format!(
                    "unknown token scope: {other}"
                )))
            }
        };
        let raw = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        // A successful mint is a credential event: audit it with
        // the caller principal and the scope as the target, in the
        // same transaction as the token write. The raw token and
        // its hash never enter the audit log. A failed audit write
        // rolls the token back and surfaces an error, so the raw
        // token is returned only when both committed and no usable
        // credential exists with no audit row.
        let entry = AuditEntry {
            id: 0,
            ts_unix: now_unix(),
            caller: caller.label(),
            session: stored_session
                .map(|id| id.as_str().to_owned())
                .unwrap_or_default(),
            action: "token_create".to_owned(),
            target: stored_caller.to_owned(),
            content_hash: content_hash(&self.audit_key, "token_create"),
            decision: "allow".to_owned(),
            result: "done".to_owned(),
            operation_id: None,
        };
        self.store
            .save_token_audited(&hash_token(&raw), stored_caller, stored_session, &entry)?;
        Ok(raw)
    }

    fn session_record(&self, id: &SessionId) -> Result<whandlr_store::SessionRecord, SessionError> {
        self.store.session(id)?.ok_or(SessionError::NotFound)
    }

    /// Whether a session record exists for `id`. A plain store
    /// lookup with no audit writes and no other side effects, for
    /// outer layers that must only record a denial when the target
    /// session actually exists.
    pub fn session_exists(&self, id: &SessionId) -> bool {
        matches!(self.store.session(id), Ok(Some(_)))
    }

    fn session_view(&self, id: &SessionId) -> Result<SessionView, SessionError> {
        let record = self.session_record(id)?;
        let state = match lock(&self.actors).get(id) {
            Some(handle) => *lock(&handle.state),
            // With no live actor, a persisted transient state can
            // never be trusted: map it the same way a respawned actor
            // maps it, so only logged_out and stopped survive and
            // everything else reads as Created. A stale row written
            // after daemon start can therefore never present as
            // Online without a live actor behind it.
            None => actor::initial_state_from_persisted(Some(&record.state)),
        };
        Ok(SessionView {
            id: record.id.clone(),
            state,
            own_jid: record.own_jid.clone(),
            owner_jid: self.store.owner_jid(id).unwrap_or(None),
            needs_repair: state == SessionState::LoggedOut,
            unread_count: self.store.unread_count(id)?,
            writes_enabled: record.writes_enabled,
            autostart: record.autostart,
        })
    }

    fn ensure_session_dir(&self, id: &SessionId) -> Result<PathBuf, SessionError> {
        let dir = self.session_dir(id);
        // A retained purge in progress or failed partway is
        // recorded outside the directory, and a failed purge also
        // marks the directory itself: adopting either would
        // register a session over partly cleaned credentials and
        // close the retained deletion recovery path, so creation
        // and actor spawn refuse until the purge finishes. A
        // lookup failure other than absence also refuses, rather
        // than adopting a directory whose state cannot be read.
        for quarantine in [
            retained_purge_record_path(&self.cfg.data_dir, id),
            dir.join(".whandlr-purge-failed"),
        ] {
            match std::fs::symlink_metadata(&quarantine) {
                Ok(_) => {
                    return Err(SessionError::Validation(format!(
                        "session dir {} is a retained directory whose purge has not finished; finish the retained directory deletion before reusing the id",
                        dir.display()
                    )))
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(SessionError::Validation(format!(
                        "retained purge state {}: {err}",
                        quarantine.display()
                    )))
                }
            }
        }
        // A session dir planted as a symlink would move every state
        // file in it (the session database, the fake adapter state)
        // outside the sessions tree, where remove_session cannot
        // reach what was written. create_dir_all reports success on
        // an existing link, so the refusal has to come first.
        if let Ok(meta) = std::fs::symlink_metadata(&dir) {
            if meta.file_type().is_symlink() {
                return Err(SessionError::Validation(format!(
                    "session dir {} is a symlink; refusing to use it",
                    dir.display()
                )));
            }
        }
        // The sessions directory itself is held to the same rule: a
        // link there would move every session outside the data dir,
        // and the mode tightening below would land on the link
        // target's directory instead.
        if let Some(parent) = dir.parent() {
            if let Ok(meta) = std::fs::symlink_metadata(parent) {
                if meta.file_type().is_symlink() {
                    return Err(SessionError::Validation(format!(
                        "sessions dir {} is a symlink; refusing to use it",
                        parent.display()
                    )));
                }
            }
        }
        std::fs::create_dir_all(&dir)
            .map_err(|e| SessionError::Validation(format!("session dir: {e}")))?;
        // Re-verify after the create, before the mode tightening
        // below lands on whatever the path now names.
        for candidate in std::iter::once(dir.as_path()).chain(dir.parent()) {
            if let Ok(meta) = std::fs::symlink_metadata(candidate) {
                if meta.file_type().is_symlink() {
                    return Err(SessionError::Validation(format!(
                        "session dir {} is a symlink; refusing to use it",
                        candidate.display()
                    )));
                }
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            // create_dir_all also creates the shared sessions parent
            // with default permissions; tighten it to the same mode so
            // the runtime tree is uniformly private.
            if let Some(parent) = dir.parent() {
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        Ok(dir)
    }

    pub fn create_session(
        &self,
        caller: &Caller,
        id: SessionId,
        autostart: bool,
    ) -> Result<SessionView, SessionError> {
        if !matches!(caller, Caller::Admin | Caller::Local) {
            return Err(self.forbidden(caller, &id, "session_create", ""));
        }
        let _registry = lock(&self.registry_lock);
        // The directory is ensured before the row is registered: a
        // refusal here (a symlinked session dir) must not leave a
        // registered session behind with no directory, while a stray
        // directory with no row is inert and reused by a later create.
        self.ensure_session_dir(&id)?;
        // The cap check and the insert are one locked store
        // operation: an existing id is idempotent even at the cap
        // (no new row is inserted for it), while a new id past the
        // cap is refused atomically, with no race window between a
        // separate count check and the insert.
        match self
            .store
            .register_session_with_limit(&id, autostart, self.cfg.max_sessions)?
        {
            RegisterOutcome::Inserted | RegisterOutcome::AlreadyExists => {}
            RegisterOutcome::LimitReached => return Err(SessionError::LimitReached),
        }
        self.hub_sender(&id);
        self.session_view(&id)
    }

    /// Strict session creation for interactive flows such as the setup
    /// wizard: registering an id that already exists is an error
    /// (SESSION_EXISTS) instead of an idempotent success.
    pub fn create_session_strict(
        &self,
        caller: &Caller,
        id: SessionId,
        autostart: bool,
    ) -> Result<SessionView, SessionError> {
        if !matches!(caller, Caller::Admin | Caller::Local) {
            return Err(self.forbidden(caller, &id, "session_create", ""));
        }
        let _registry = lock(&self.registry_lock);
        // The directory is ensured before the row is registered, for
        // the same reason as in create_session: a refusal must not
        // leave a ghost row behind.
        self.ensure_session_dir(&id)?;
        // The existence check, the cap check, and the insert are one
        // locked store operation, so two racing strict creates yield
        // exactly one success: a racing create of the same id maps to
        // AlreadyExists, and racing creates of different ids at the
        // cap cannot both pass a separate count check and land past
        // the limit.
        match self
            .store
            .register_session_with_limit(&id, autostart, self.cfg.max_sessions)?
        {
            RegisterOutcome::Inserted => {}
            RegisterOutcome::AlreadyExists => return Err(SessionError::AlreadyExists),
            RegisterOutcome::LimitReached => return Err(SessionError::LimitReached),
        }
        self.hub_sender(&id);
        self.session_view(&id)
    }

    /// Validate the confirmation supplied for a destructive action.
    /// The action name is mapped through the policy sensitivity table:
    /// only L4 actions reach the checks below. InteractiveLocal is a
    /// physical terminal step and is accepted only from local callers;
    /// ElicitedDouble attests that the calling layer already performed
    /// its two elicitations for a token caller; TypedExact must equal
    /// the target identifier exactly. Takes no daemon state, so the
    /// offline owner change can reuse it without a daemon.
    fn validate_confirmation(
        caller: &Caller,
        action: &str,
        confirmation: &Confirmation,
        target: &str,
    ) -> Result<(), SessionError> {
        if sensitivity_of(action) != Sensitivity::L4Destructive {
            return Ok(());
        }
        match confirmation {
            Confirmation::InteractiveLocal => {
                if matches!(caller, Caller::Local) {
                    Ok(())
                } else {
                    Err(SessionError::ConfirmationRequired)
                }
            }
            Confirmation::ElicitedDouble => Ok(()),
            Confirmation::TypedExact(typed) => {
                if typed == target {
                    Ok(())
                } else {
                    Err(SessionError::ConfirmationRequired)
                }
            }
        }
    }

    /// `validate_confirmation` plus a deny audit row for a rejected
    /// L4 confirmation. `audit_target` is the already masked (or
    /// session local) target string stored in the audit log. The
    /// original error is returned unchanged.
    #[allow(clippy::too_many_arguments)]
    fn check_confirmation(
        &self,
        caller: &Caller,
        id: &SessionId,
        action: &str,
        confirmation: &Confirmation,
        target: &str,
        audit_target: &str,
    ) -> Result<(), SessionError> {
        match Self::validate_confirmation(caller, action, confirmation, target) {
            Ok(()) => Ok(()),
            Err(err) => {
                self.audit_deny(caller, id, action, audit_target, err.code());
                Err(err)
            }
        }
    }

    fn hub_sender(&self, id: &SessionId) -> broadcast::Sender<NormalizedEvent> {
        let mut hub = lock(&self.hub);
        hub.entry(id.clone())
            .or_insert_with(|| broadcast::channel(256).0)
            .clone()
    }

    pub fn subscribe(&self, id: &SessionId) -> Option<broadcast::Receiver<NormalizedEvent>> {
        self.store.session(id).ok()?.as_ref()?;
        Some(self.hub_sender(id).subscribe())
    }

    fn actor_handle(&self, id: &SessionId) -> Option<ActorHandle> {
        lock(&self.actors).get(id).cloned()
    }

    fn fallback_state(&self, id: &SessionId) -> SessionState {
        match self.store.session(id) {
            Ok(Some(record)) => state_from_name(&record.state),
            _ => SessionState::Created,
        }
    }

    async fn send_command<T>(
        &self,
        id: &SessionId,
        build: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> Result<T, SessionError> {
        let handle = self
            .actor_handle(id)
            .ok_or_else(|| SessionError::NotReady {
                state: self.fallback_state(id),
            })?;
        let (reply_tx, reply_rx) = oneshot::channel();
        let exchange = async {
            handle
                .cmd_tx
                .send(build(reply_tx))
                .await
                .map_err(|_| SessionError::NotReady {
                    state: self.fallback_state(id),
                })?;
            reply_rx.await.map_err(|_| SessionError::NotReady {
                state: self.fallback_state(id),
            })
        };
        match tokio::time::timeout(std::time::Duration::from_secs(30), exchange).await {
            Ok(result) => result,
            Err(_) => Err(SessionError::Timeout),
        }
    }

    fn ensure_ready(&self, id: &SessionId) -> Result<(), SessionError> {
        match self.actor_handle(id) {
            None => Err(SessionError::NotReady {
                state: self.fallback_state(id),
            }),
            Some(handle) => {
                let state = *lock(&handle.state);
                match state {
                    SessionState::Online => Ok(()),
                    SessionState::LoggedOut => Err(SessionError::LoggedOut),
                    other => Err(SessionError::NotReady { state: other }),
                }
            }
        }
    }

    /// Spawn the session actor when none is running yet. Holds the
    /// actors lock across the existence check, the spawn, and the
    /// insert so two racing callers cannot spawn two actors for the
    /// same session. Callers must hold the lifecycle lock: this
    /// helper never acquires it itself.
    fn ensure_actor(&self, id: &SessionId) -> Result<(), SessionError> {
        let mut actors = lock(&self.actors);
        if !actors.contains_key(id) {
            let session_dir = self.ensure_session_dir(id)?;
            let handle = actor::SessionActor::spawn(
                id.clone(),
                self.cfg.adapter_mode,
                session_dir,
                Arc::clone(&self.store),
                self.hub_sender(id),
                Arc::clone(&self.fake_handles),
                Arc::clone(&self.seq_high_water),
                self.audit_key,
                Arc::clone(&self.pairing_gate_counter),
            );
            actors.insert(id.clone(), handle);
        }
        Ok(())
    }

    /// Send a lifecycle command (Start or Pair) to a spawned actor,
    /// dropping a dead handle so a later call can retry.
    async fn lifecycle_command(&self, id: &SessionId, pair: bool) -> Result<(), SessionError> {
        self.lifecycle_command_mode(id, pair, false, None, None)
            .await
    }

    async fn lifecycle_command_mode(
        &self,
        id: &SessionId,
        pair: bool,
        restart: bool,
        phone: Option<String>,
        started_unix: Option<i64>,
    ) -> Result<(), SessionError> {
        let sent = if pair && restart {
            self.send_command(id, |reply| Command::PairRestart {
                phone,
                started_unix,
                reply,
            })
            .await
        } else if pair {
            self.send_command(id, |reply| Command::Pair {
                phone,
                started_unix,
                reply,
            })
            .await
        } else {
            self.send_command(id, |reply| Command::Start { reply })
                .await
        };
        let result = match sent {
            Ok(result) => result.map_err(SessionError::from),
            Err(err) => {
                // The actor died before answering, for example because
                // another process holds the per session file lock.
                // Drop the dead handle so a later start can retry.
                let dead = match self.actor_handle(id) {
                    Some(handle) => handle.is_finished(),
                    None => false,
                };
                if dead {
                    lock(&self.actors).remove(id);
                    lock(&self.fake_handles).remove(id);
                }
                Err(err)
            }
        };
        if let Err(SessionError::Wa(WaError::LoggedOut)) = &result {
            // Surface the dedicated logged out variant: the session view
            // flags this state as needs_repair for re-pairing.
            return Err(SessionError::LoggedOut);
        }
        result
    }

    pub async fn start_session(&self, caller: &Caller, id: &SessionId) -> Result<(), SessionError> {
        let _guard = self.lifecycle.lock().await;
        self.start_session_locked(caller, id).await
    }

    /// Body of `start_session`; the caller must hold the lifecycle
    /// lock. The existence check runs under the lock, so a start that
    /// waited behind a remove of the same session observes the
    /// session as gone instead of respawning its actor.
    async fn start_session_locked(
        &self,
        caller: &Caller,
        id: &SessionId,
    ) -> Result<(), SessionError> {
        if !caller.can_access(id) {
            return Err(self.forbidden(caller, id, "session_start", ""));
        }
        self.session_record(id)?;
        self.ensure_actor(id)?;
        self.lifecycle_command(id, false).await
    }

    /// Stop and join one actor. Callers must hold the lifecycle
    /// lock: this helper removes the handle from the actors map
    /// before the join completes, and only the lifecycle lock keeps
    /// a concurrent spawn from slipping into that window.
    async fn stop_actor(&self, id: &SessionId, logout: bool) -> Result<(), SessionError> {
        let handle = match self.actor_handle(id) {
            Some(handle) => handle,
            None => return Ok(()),
        };
        let result = if logout {
            self.send_command(id, |reply| Command::Logout { reply })
                .await
        } else {
            self.send_command(id, |reply| Command::Stop { reply }).await
        };
        lock(&self.actors).remove(id);
        lock(&self.fake_handles).remove(id);
        // Wait briefly for the actor task to wind down; abort it when
        // it does not finish in time so its session lock is released.
        let join = lock(&handle.join).take();
        if let Some(mut join) = join {
            if tokio::time::timeout(std::time::Duration::from_secs(5), &mut join)
                .await
                .is_err()
            {
                join.abort();
                // Await the aborted task to completion with a short
                // grace period, so the actor has actually released its
                // session lock by the time stop returns.
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), &mut join).await;
            }
        }
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(SessionError::from(err)),
            Err(_) => Ok(()),
        }
    }

    pub async fn stop_session(&self, caller: &Caller, id: &SessionId) -> Result<(), SessionError> {
        let _guard = self.lifecycle.lock().await;
        self.stop_session_locked(caller, id).await
    }

    /// Body of `stop_session`; the caller must hold the lifecycle
    /// lock. Stop takes the lock for the same reason remove does: it
    /// drives stop_actor, whose map removal and join must not
    /// interleave with a concurrent spawn for the same session.
    async fn stop_session_locked(
        &self,
        caller: &Caller,
        id: &SessionId,
    ) -> Result<(), SessionError> {
        if !caller.can_access(id) {
            return Err(self.forbidden(caller, id, "session_stop", ""));
        }
        self.session_record(id)?;
        let result = self.stop_actor(id, false).await;
        if result.is_ok() {
            self.fail_pending_pairing_attempt(id, "session stopped during pairing");
        }
        result
    }

    pub async fn logout_session(
        &self,
        caller: &Caller,
        id: &SessionId,
        confirmation: Confirmation,
    ) -> Result<(), SessionError> {
        let _guard = self.lifecycle.lock().await;
        self.logout_session_locked(caller, id, confirmation).await
    }

    /// Body of `logout_session`; the caller must hold the lifecycle
    /// lock (it drives stop_actor, like stop and remove).
    async fn logout_session_locked(
        &self,
        caller: &Caller,
        id: &SessionId,
        confirmation: Confirmation,
    ) -> Result<(), SessionError> {
        if !caller.can_access(id) {
            return Err(self.forbidden(caller, id, "session_logout", ""));
        }
        if !matches!(caller, Caller::Admin | Caller::Local) {
            return Err(self.forbidden(caller, id, "session_logout", ""));
        }
        self.session_record(id)?;
        self.check_confirmation(
            caller,
            id,
            "session_logout",
            &confirmation,
            id.as_str(),
            id.as_str(),
        )?;
        let was_created = match self.actor_handle(id) {
            Some(handle) => *lock(&handle.state) == SessionState::Created,
            None => self.fallback_state(id) == SessionState::Created,
        };
        let result = self.stop_actor(id, true).await;
        if result.is_ok() {
            self.fail_pending_pairing_attempt(
                id,
                "session is logged out and needs human re-pairing",
            );
        }
        // A logout from Created is a plain stop at the actor, so the
        // stored state follows the actor outcome.
        if was_created {
            let _ = self.store.set_session_state(id, "stopped", None);
        } else {
            let _ = self.store.set_session_state(id, "logged_out", None);
        }
        result
    }

    /// Remove a session and its directory. A retained directory
    /// left by `remove_session_keep_dir` is deleted only through
    /// `remove_retained_session_dir`, never as a side effect of a
    /// plain removal of an id whose row is already gone: a stale
    /// plain cleanup must not erase a newer session's retained
    /// credentials after the id was reused.
    pub async fn remove_session(
        &self,
        caller: &Caller,
        id: &SessionId,
        confirmation: Confirmation,
    ) -> Result<(), SessionError> {
        let _guard = self.lifecycle.lock().await;
        self.remove_session_locked(caller, id, confirmation, false)
            .await
    }

    /// Delete a retained session directory whose registry row is
    /// already gone. Refuses while the session still exists, so
    /// this path can never delete a live session directory; a live
    /// session goes through `remove_session`. The directory must
    /// be a real directory directly under `<data-dir>/sessions`:
    /// a symlinked sessions parent or session directory is refused
    /// rather than followed, and the session id charset already
    /// rules out path traversal in the id itself. An audit row is
    /// written before the deletion and a failed audit write leaves
    /// the directory in place, so retained credentials are never
    /// deleted with no record of who authorized it.
    pub async fn remove_retained_session_dir(
        &self,
        caller: &Caller,
        id: &SessionId,
        confirmation: Confirmation,
    ) -> Result<(), SessionError> {
        let _guard = self.lifecycle.lock().await;
        self.remove_retained_session_dir_locked(caller, id, confirmation)
    }

    /// Body of `remove_retained_session_dir`; the caller must hold
    /// the lifecycle lock, and the registry lock below covers the
    /// existence check and the deletion against a concurrent
    /// create of the same id.
    fn remove_retained_session_dir_locked(
        &self,
        caller: &Caller,
        id: &SessionId,
        confirmation: Confirmation,
    ) -> Result<(), SessionError> {
        if !matches!(caller, Caller::Admin | Caller::Local) {
            return Err(self.forbidden(caller, id, "session_remove", ""));
        }
        self.check_confirmation(
            caller,
            id,
            "session_remove",
            &confirmation,
            id.as_str(),
            id.as_str(),
        )?;
        let _registry = lock(&self.registry_lock);
        if self.store.session(id)?.is_some() {
            return Err(SessionError::Validation(format!(
                "session {} still exists; remove the session itself instead of its retained directory",
                id.as_str()
            )));
        }
        let sessions_dir = self.cfg.data_dir.join("sessions");
        let dir = sessions_dir.join(id.as_str());
        // The audit row for this deletion, keyed to a
        // retained-dir pseudo session naming the removed id,
        // never to the id itself and never to the empty
        // daemon-level key: a successor session reusing the id
        // purges every audit row keyed to it on removal, and that
        // must not erase the predecessor's cleanup record, while
        // an older daemon rolled back onto this data directory
        // includes empty-key rows in every scoped listing and
        // must not disclose this one to unrelated session tokens.
        // The store audit query shows the row only to admin and
        // local callers and to the removed id's own scoped
        // listing.
        let audit_entry = |caller: &Caller| {
            let mut entry = Self::allow_audit_entry(
                caller,
                id,
                "session_remove_retained_dir",
                id.as_str(),
                &content_hash(&self.audit_key, "session_remove_retained_dir"),
                "retained_dir_delete",
                None,
            );
            entry.session = format!("retained-dir:{}", id.as_str());
            entry
        };
        // A purge that removed the directory but could not clear
        // its record leaves the record behind: a retry clears it
        // and finishes, instead of reporting not found forever.
        let purge_record = retained_purge_record_path(&self.cfg.data_dir, id);
        let sessions_parent_ok = match std::fs::symlink_metadata(&sessions_dir) {
            Ok(meta) => meta.is_dir(),
            Err(err) => err.kind() == std::io::ErrorKind::NotFound,
        };
        // A record lookup failure other than absence is not
        // absence: report it, since creation refuses reuse on
        // the same error and the operator must restore access
        // before retrying.
        let purge_record_exists = match std::fs::symlink_metadata(&purge_record) {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(SessionError::Validation(format!(
                    "retained purge record {}: {err}",
                    purge_record.display()
                )))
            }
        };
        if sessions_parent_ok
            && matches!(
                std::fs::symlink_metadata(&dir),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound
            )
            && purge_record_exists
        {
            self.store.append_audit(&audit_entry(caller))?;
            // Persist the directory removal before clearing the
            // record, or power loss could resurrect the directory
            // without its quarantine.
            let sync_target = match std::fs::symlink_metadata(&sessions_dir) {
                Ok(_) => &sessions_dir,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => &self.cfg.data_dir,
                Err(err) => {
                    return Err(SessionError::Validation(format!(
                        "retained session directory removal sync {}: {err}; retry the retained directory deletion",
                        sessions_dir.display()
                    )))
                }
            };
            sync_dir(sync_target).map_err(|err| {
                SessionError::Validation(format!(
                    "retained session directory removal sync {}: {err}; retry the retained directory deletion",
                    sync_target.display()
                ))
            })?;
            clear_retained_purge_record(&purge_record)?;
            return Ok(());
        }
        for (path, what) in [
            (&sessions_dir, "sessions directory"),
            (&dir, "session directory"),
        ] {
            match std::fs::symlink_metadata(path) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => {
                    return Err(SessionError::Validation(format!(
                        "retained {what} {} is not a real directory; refusing to delete through it",
                        path.display()
                    )))
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Err(SessionError::NotFound)
                }
                Err(err) => {
                    return Err(SessionError::Validation(format!(
                        "retained {what} {}: {err}",
                        path.display()
                    )))
                }
            }
        }
        // Canonical containment, on top of the symlink checks
        // above: the directory deleted must be exactly
        // <data-dir>/sessions/<id> once every link in the data
        // directory path itself is resolved.
        let canonical = |path: &Path| {
            std::fs::canonicalize(path).map_err(|err| {
                SessionError::Validation(format!(
                    "retained session directory {}: {err}",
                    path.display()
                ))
            })
        };
        let expected = canonical(&self.cfg.data_dir)?
            .join("sessions")
            .join(id.as_str());
        if canonical(&dir)? != expected {
            return Err(SessionError::Validation(format!(
                "retained session directory {} does not resolve inside the daemon data directory; refusing to delete it",
                dir.display()
            )));
        }
        reject_mount_points(&dir)?;
        // Record the purge outside the directory before probing
        // the lock or deleting anything, and abort if the record
        // cannot be written: actors acquiring the lock after the
        // probe then observe the quarantine, and a failed or
        // interrupted purge keeps the id out of session creation
        // until cleanup finishes.
        let (purge_record, purge_record_created) =
            write_retained_purge_record(&self.cfg.data_dir, id)?;
        // Verified release of the previous actor's directory
        // lock: a keep-dir removal can drop the row after a
        // bounded stop wait even if the actor has not joined, and
        // deleting the directory under a still-running actor
        // would unlink its lock pathname while it owns the
        // original lock, letting a later actor take a replacement
        // lock independently. Probe the lock and hold it across
        // the deletion; a held lock refuses.
        let lock_path = dir.join("session.lock");
        // A missing lock is not proof the previous actor is
        // done: it can be stalled in synchronous startup before
        // creating the file. Create and hold the lock ourselves
        // in that case, so the stalled actor fails its own lock
        // attempt instead of recreating the directory after the
        // purge reports success.
        let lock_probe = || -> Result<Option<std::fs::File>, SessionError> {
            // A retained directory can be non-writable, which
            // denies the write open of an existing lock file:
            // fall back to a guarded read-only open, which can
            // still take the exclusive lock. A missing lock
            // keeps the create path above.
            let file = match open_lock_file_guarded(&lock_path) {
                Ok(file) => Some(file),
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    match open_lock_file_readonly_guarded(&lock_path) {
                        Ok(file) => Some(file),
                        // No lock file and the directory denies
                        // creating one: a stalled actor cannot
                        // create it either, and the directory is
                        // still removable through its parent, so
                        // the purge proceeds without the lock.
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                        Err(err) => {
                            return Err(SessionError::Validation(format!(
                                "retained session directory lock {}: {err}",
                                lock_path.display()
                            )))
                        }
                    }
                }
                Err(err) => {
                    return Err(SessionError::Validation(format!(
                        "retained session directory lock {}: {err}",
                        lock_path.display()
                    )))
                }
            };
            if let Some(file) = &file {
                file.try_lock_exclusive().map_err(|_| {
                    SessionError::Validation(format!(
                        "retained session directory {} is still locked by its previous actor; retry once it has stopped",
                        dir.display()
                    ))
                })?;
            }
            Ok(file)
        };
        let _dir_lock = match lock_probe() {
            Ok(lock) => lock,
            Err(err) => {
                // The purge never started: release a record this
                // attempt created, keep a pre-existing one.
                if purge_record_created {
                    if let Err(clear_err) = clear_retained_purge_record(&purge_record) {
                        return Err(SessionError::Validation(format!(
                            "{err}; releasing its purge record also failed ({clear_err})"
                        )));
                    }
                }
                return Err(err);
            }
        };
        if let Err(err) = self.store.append_audit(&audit_entry(caller)) {
            // Nothing was deleted and no audit row exists: clear
            // a record this attempt created so the id is not
            // quarantined by a purge that never started, but keep
            // a pre-existing record from an earlier failed purge
            // until cleanup succeeds.
            if purge_record_created {
                if let Err(clear_err) = clear_retained_purge_record(&purge_record) {
                    return Err(SessionError::Validation(format!(
                        "retained purge audit failed ({err}) and its purge record could not be released durably ({clear_err})"
                    )));
                }
            }
            return Err(err.into());
        }
        // Windows cannot delete a directory tree while a file
        // inside it is open: release the lock handle there. The
        // purge record still quarantines the id, and a retry can
        // finish if removal fails.
        #[cfg(windows)]
        drop(_dir_lock);
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                // A partly cleaned directory must not be adopted
                // by a later create: mark it so creation refuses
                // until the retained deletion is retried and
                // finishes.
                leave_purge_failed_marker(&dir, id);
                let guidance = if err.kind() == std::io::ErrorKind::PermissionDenied {
                    "; restore the daemon's write access to the retained directory and its subdirectories, then retry"
                } else {
                    ""
                };
                return Err(SessionError::Validation(format!(
                    "retained session dir removal: {err}{guidance}; retry the retained directory deletion to finish cleanup"
                )));
            }
        }
        // Persist the directory removal before clearing the
        // record, or power loss could resurrect a partly deleted
        // directory without its quarantine.
        sync_dir(&sessions_dir).map_err(|err| {
            SessionError::Validation(format!(
                "retained session directory removal sync {}: {err}; retry the retained directory deletion to finish cleanup",
                sessions_dir.display()
            ))
        })?;
        // The directory is gone: clear the purge record. A
        // failure here leaves the record behind, and a retry of
        // the retained deletion clears it through the
        // missing-directory recovery above.
        clear_retained_purge_record(&purge_record)?;
        lock(&self.pairing_attempts).remove(id);
        lock(&self.policies).remove(id);
        lock(&self.hub).remove(id);
        lock(&self.fake_handles).remove(id);
        lock(&self.seq_high_water).remove(id);
        Ok(())
    }

    /// Remove a session but leave its directory on disk. This is
    /// the failed-add cleanup for a session directory that
    /// pre-existed the run: only the registry row and in-memory
    /// state go, so a directory that may hold another session's
    /// credentials survives. A `.whandlr-retained` record is left
    /// in the kept directory when the directory accepts it, naming
    /// the removed session, so the leftover credentials can be
    /// found again for a full deletion retry. A caller that
    /// created the directory itself must use `remove_session`
    /// instead.
    pub async fn remove_session_keep_dir(
        &self,
        caller: &Caller,
        id: &SessionId,
        confirmation: Confirmation,
    ) -> Result<(), SessionError> {
        let _guard = self.lifecycle.lock().await;
        self.remove_session_locked(caller, id, confirmation, true)
            .await
    }

    /// Body of `remove_session`; the caller must hold the lifecycle
    /// lock for the whole stop, directory deletion, and store
    /// deletion sequence, so no start or pair can respawn the actor
    /// (or recreate the session directory) in between. With
    /// `keep_dir` the directory deletion is skipped and only the
    /// registry row and in-memory state are removed.
    async fn remove_session_locked(
        &self,
        caller: &Caller,
        id: &SessionId,
        confirmation: Confirmation,
        keep_dir: bool,
    ) -> Result<(), SessionError> {
        if !matches!(caller, Caller::Admin | Caller::Local) {
            return Err(self.forbidden(caller, id, "session_remove", ""));
        }
        self.session_record(id)?;
        self.check_confirmation(
            caller,
            id,
            "session_remove",
            &confirmation,
            id.as_str(),
            id.as_str(),
        )?;
        // Mount prerequisite before disconnecting the actor: a
        // refusal here leaves the session running untouched. The
        // deletion-time check below still applies.
        if !keep_dir {
            let session_dir = self.session_dir(id);
            if !matches!(
                std::fs::symlink_metadata(&session_dir),
                Ok(meta) if meta.file_type().is_symlink()
            ) {
                reject_mount_points(&session_dir)?;
            }
        }
        let _ = self.stop_actor(id, false).await;
        // The registry lock covers the synchronous deletion segment
        // below (directory, store rows, map entries) against a
        // concurrent create of the same id; see the field comment.
        let _registry = lock(&self.registry_lock);
        // Delete the session directory first: it holds the upstream
        // credentials, which must not remain on disk after removal.
        // Removing it before any store rows are touched means a
        // directory failure aborts the removal while the session
        // still fully exists, so the removal stays retryable instead
        // of erroring on a session that is already gone and leaving
        // the credential directory behind.
        // A session dir that was swapped for a symlink is unlinked
        // itself, never followed: remove_dir_all would leave the
        // link target's contents in place either way, and stating
        // the rule keeps removal from ever recursing through a link.
        // A keep-dir removal skips this whole segment: the
        // directory pre-existed the caller and stays on disk.
        if !keep_dir {
            let session_dir = self.session_dir(id);
            let removal = match std::fs::symlink_metadata(&session_dir) {
                Ok(meta) if meta.file_type().is_symlink() => std::fs::remove_file(&session_dir),
                _ => match reject_mount_points(&session_dir) {
                    Ok(()) => std::fs::remove_dir_all(&session_dir),
                    Err(err) => return Err(err),
                },
            };
            match removal {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(SessionError::Validation(format!(
                        "session dir removal: {err}"
                    )))
                }
            }
        }
        self.store.remove_session(id)?;
        // A keep-dir removal leaves the directory on disk with no
        // registry row behind: record the retention in the
        // directory itself, so the leftover credentials can be
        // found again for a full deletion retry instead of sitting
        // orphaned with no trace of which session they belonged
        // to. Best effort: an unwritable directory must not fail
        // a removal that already dropped the row.
        if keep_dir {
            leave_retained_marker(&self.session_dir(id), id);
        }
        lock(&self.pairing_attempts).remove(id);
        lock(&self.policies).remove(id);
        lock(&self.hub).remove(id);
        lock(&self.fake_handles).remove(id);
        // Keep the high-water map bounded by live sessions. The store
        // row holding the persisted seq is deleted above as well, so a
        // re-created session with the same id restarts its sequence
        // from the store value when its actor next spawns.
        lock(&self.seq_high_water).remove(id);
        Ok(())
    }

    pub async fn pair_session(
        &self,
        caller: &Caller,
        id: &SessionId,
    ) -> Result<PairingStart, SessionError> {
        let _guard = self.lifecycle.lock().await;
        self.pair_session_locked(caller, id).await
    }

    /// Body of `pair_session`; the caller must hold the lifecycle
    /// lock, including across the pairing poll loop below, so a
    /// remove cannot delete the session while pairing is in flight
    /// (and a pair cannot respawn an actor a remove is deleting).
    async fn pair_session_locked(
        &self,
        caller: &Caller,
        id: &SessionId,
    ) -> Result<PairingStart, SessionError> {
        self.pair_session_locked_mode(caller, id, false, None, None)
            .await
    }

    async fn pair_session_locked_mode(
        &self,
        caller: &Caller,
        id: &SessionId,
        restart: bool,
        phone: Option<String>,
        started_unix: Option<i64>,
    ) -> Result<PairingStart, SessionError> {
        // Starting a pairing flow needs a local or admin caller, and
        // only those caller classes ever receive the pairing payload.
        if !matches!(caller, Caller::Admin | Caller::Local) {
            return Err(self.forbidden(caller, id, "session_pair", ""));
        }
        self.check_read(caller, id)?;
        // An online session is already paired: pairing is a no-op
        // success for every caller class, with no payload, instead of
        // polling a pairing slot that can only hold a stale QR or code.
        if self.session_view(id)?.state == SessionState::Online {
            return Ok(PairingStart {
                state: SessionState::Online,
                pairing: None,
            });
        }
        // Pairing goes through Command::Pair, not Start: Start refuses
        // a logged out session, while Pair is the legal re-pair path
        // out of LoggedOut.
        self.ensure_actor(id)?;
        self.lifecycle_command_mode(id, true, restart, phone, started_unix)
            .await?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        // The first moment the poll loop observes the session Online
        // with an empty pairing slot. The no-payload return below
        // requires the state to stay Online with an empty slot
        // continuously for a grace window from this moment.
        let mut online_since: Option<std::time::Instant> = None;
        // The first moment the poll loop observes the pairing slot
        // only partially filled. The actor fills the qr and code
        // halves from two separate events, so a poll can observe one
        // half milliseconds before the other lands; returning the
        // partial payload at that point makes the caller fail on the
        // missing half. A partial slot is therefore only returned
        // once it has stayed partial for the settle window below.
        let mut partial_since: Option<std::time::Instant> = None;
        loop {
            if let Some(handle) = self.actor_handle(id) {
                // The pairing slot is checked first in every
                // iteration: a fully populated slot returns its
                // payload immediately. The actor clears the slot on a
                // genuine transition into Online, so a payload left
                // over from a completed flow is never served. The
                // slot can still be empty while the state already
                // reads Online, though: the actor sets the shared
                // state synchronously during connect, before the
                // queued pairing events are drained into the slot, so
                // the grace window below covers events that are
                // still queued at that point.
                let pairing = lock(&handle.pairing).clone();
                if pairing.qr.is_some() && pairing.code.is_some() {
                    return Ok(PairingStart {
                        state: self.session_view(id)?.state,
                        pairing: Some(pairing),
                    });
                }
                if pairing.qr.is_some() || pairing.code.is_some() {
                    // Partially filled: keep polling for the other
                    // half for a bounded settle window, on the same
                    // 500 ms scale as the Online grace below. An
                    // adapter that only ever provides one half still
                    // returns that half once the window elapses,
                    // instead of spinning until the pairing deadline.
                    let since = *partial_since.get_or_insert_with(std::time::Instant::now);
                    if since.elapsed() >= std::time::Duration::from_millis(500) {
                        return Ok(PairingStart {
                            state: self.session_view(id)?.state,
                            pairing: Some(pairing),
                        });
                    }
                } else {
                    partial_since = None;
                }
                // A session that reconnects with stored credentials
                // never produces a pairing event: it goes straight
                // to Online. That is the same no-op success the entry
                // check above returns, not a timeout. It is only
                // returned once the state has been Online with an
                // empty slot continuously for the grace window, so a
                // payload whose events are still queued when the
                // state first reads Online is not lost.
                if pairing.qr.is_none()
                    && pairing.code.is_none()
                    && *lock(&handle.state) == SessionState::Online
                {
                    let since = *online_since.get_or_insert_with(std::time::Instant::now);
                    if since.elapsed() >= std::time::Duration::from_millis(500) {
                        return Ok(PairingStart {
                            state: SessionState::Online,
                            pairing: None,
                        });
                    }
                } else {
                    online_since = None;
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err(SessionError::NotReady {
                    state: self.fallback_state(id),
                });
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// Start a daemon held pairing attempt for an existing session.
    /// Admin and local callers only. Starting an attempt replaces any
    /// previous attempt for the session at once, so the old payload
    /// stops being the live one immediately. The phone number is only
    /// used to validate the code method request; it is never stored,
    /// logged, or audited.
    pub async fn start_pairing(
        &self,
        caller: &Caller,
        id: &SessionId,
        method: PairingMethod,
        phone: Option<&str>,
    ) -> Result<PairingAttemptStart, SessionError> {
        if !matches!(caller, Caller::Admin | Caller::Local) {
            return Err(self.forbidden(caller, id, "session_pair", ""));
        }
        self.session_record(id)?;
        if method == PairingMethod::Code {
            let phone = phone.ok_or_else(|| {
                SessionError::Validation("the code pairing method needs a phone number".to_owned())
            })?;
            let digits: String = phone.chars().filter(|c| c.is_ascii_digit()).collect();
            let shape_ok = phone
                .chars()
                .all(|c| c.is_ascii_digit() || c == '+' || c == ' ' || c == '-')
                && (7..=15).contains(&digits.len());
            if !shape_ok {
                return Err(SessionError::Validation(
                    "phone number must be 7 to 15 digits in international format".to_owned(),
                ));
            }
        }
        {
            let mut policies = lock(&self.policies);
            let policy = policies.entry(id.clone()).or_default();
            if !policy.allow_pairing_start(now_unix()) {
                let err = SessionError::RateLimited;
                self.audit_deny(caller, id, "session_pair", "", err.code());
                return Err(err);
            }
        }
        // Invalidate the previous attempt before the new flow starts,
        // so its payload can never be read as current again. A still
        // pending attempt also restarts the actor connect, which is
        // what makes the old code stop working upstream.
        let _guard = self.lifecycle.lock().await;
        let previous = lock(&self.pairing_attempts).remove(id);
        // Restart when a previous attempt is being replaced, and also
        // when an unpaired connect is already in flight without an
        // attempt (a plain session start): a plain Pair command
        // returns at once while Connecting, so the phone would never
        // reach the in-flight connect.
        let restart = match &previous {
            Some(previous) => previous.status != PairingAttemptStatus::Linked,
            None => matches!(
                self.session_view(id)?.state,
                SessionState::Connecting | SessionState::Backoff { .. } | SessionState::Pairing
            ),
        };
        // One generation and start time for the whole replacement:
        // the placeholder below and the finished attempt share them,
        // so a status caller never sees the attempt identity change
        // mid-start.
        let generation = {
            let mut counter = lock(&self.pairing_generation);
            *counter += 1;
            *counter
        };
        let started = now_unix();
        if let Some(mut previous) = previous {
            // Keep payload-free metadata for the previous attempt
            // while the replacement starts, so status and wait
            // callers keep seeing a pending attempt instead of a
            // spurious missing one. The new attempt overwrites it
            // below; a failed start marks it failed instead. The
            // starting flag keeps status reads from deriving a
            // terminal state out of the previous connection state
            // while this start is still in flight.
            previous.payload = PairingInfo::default();
            previous.status = PairingAttemptStatus::Pending;
            previous.failure_reason = None;
            previous.method = method;
            previous.generation = generation;
            // The replacement has not armed its gate generation yet;
            // a settle of this placeholder must not veto the previous
            // attempt's generation a second time under the new
            // attempt's identity. The finished attempt below records
            // the real gate generation.
            previous.gate_generation = 0;
            previous.started_unix = started;
            previous.expires_unix = started + PAIRING_TTL_SECS;
            previous.starting = true;
            lock(&self.pairing_attempts).insert(id.clone(), previous);
        }
        // From here the placeholder is published: if this future is
        // cancelled before the finished attempt replaces it, the
        // guard settles the placeholder as failed instead of leaving
        // it starting forever.
        let mut start_guard = PairingStartGuard {
            daemon: self,
            id,
            armed: lock(&self.pairing_attempts)
                .get(id)
                .is_some_and(|attempt| attempt.starting),
        };
        if let Some(handle) = self.actor_handle(id) {
            *lock(&handle.pairing) = PairingInfo::default();
        }
        let pair_phone = if method == PairingMethod::Code {
            phone.map(|raw| {
                raw.chars()
                    .filter(|c| c.is_ascii_digit())
                    .collect::<String>()
            })
        } else {
            None
        };
        let start = match self
            .pair_session_locked_mode(caller, id, restart, pair_phone, Some(started))
            .await
        {
            Ok(start) => start,
            Err(err) => {
                self.sync_attempt_gate_generation(id);
                self.fail_pending_pairing_attempt(id, "pairing start failed");
                return Err(err);
            }
        };
        let (code, qr) = match (method, &start.pairing) {
            (PairingMethod::Code, Some(info)) => (info.code.clone(), None),
            (PairingMethod::Qr, Some(info)) => (None, info.qr.clone()),
            _ => (None, None),
        };
        if start.pairing.is_some() && code.is_none() && qr.is_none() {
            self.sync_attempt_gate_generation(id);
            self.fail_pending_pairing_attempt(id, "pairing start failed");
            return Err(SessionError::Wa(WaError::Upstream(format!(
                "the adapter did not provide a {} pairing payload",
                method.name()
            ))));
        }
        let linked = start.state == SessionState::Online && start.pairing.is_none();
        // The actor armed this attempt in its pairing gate before
        // answering the start command, so the gate's live generation
        // now is this attempt's. Record it on the attempt: every
        // later settle vetoes exactly this generation. A session
        // that was already online armed nothing (or consumed its
        // generation at the link), so this reads 0 there, which a
        // veto treats as a no-op.
        let gate_generation = self
            .actor_handle(id)
            .map(|handle| handle.pairing_gate.live_generation())
            .unwrap_or(0);
        let attempt = PairingAttempt {
            generation,
            gate_generation,
            method,
            payload: start.pairing.clone().unwrap_or_default(),
            status: if linked {
                PairingAttemptStatus::Linked
            } else {
                PairingAttemptStatus::Pending
            },
            failure_reason: None,
            started_unix: started,
            expires_unix: started + PAIRING_TTL_SECS,
            starting: false,
        };
        let view = attempt_view(id, &attempt);
        lock(&self.pairing_attempts).insert(id.clone(), attempt);
        start_guard.armed = false;
        Ok(PairingAttemptStart { view, code, qr })
    }

    /// Settle a still pending pairing attempt as failed, with its
    /// payload cleared. Used when the session leaves the pairing
    /// flow (stop, logout, a failed replacement start) so the
    /// reported attempt result never depends on when a status poll
    /// happens to run. Terminal attempts are left untouched.
    /// Record the gate generation currently live in the actor on
    /// the pending attempt for the session, if any. Used on the
    /// failed start paths of `start_pairing`: the placeholder those
    /// paths settle carries no gate generation of its own, but the
    /// start it belongs to may already have armed one in the actor,
    /// and that is the generation its settle must veto.
    fn sync_attempt_gate_generation(&self, id: &SessionId) {
        let Some(handle) = self.actor_handle(id) else {
            return;
        };
        let live = handle.pairing_gate.live_generation();
        if let Some(attempt) = lock(&self.pairing_attempts).get_mut(id) {
            if attempt.status == PairingAttemptStatus::Pending {
                attempt.gate_generation = live;
            }
        }
    }

    fn fail_pending_pairing_attempt(&self, id: &SessionId, reason: &str) {
        let mut settled_generation = None;
        if let Some(attempt) = lock(&self.pairing_attempts).get_mut(id) {
            if attempt.status == PairingAttemptStatus::Pending {
                attempt.status = PairingAttemptStatus::Failed;
                attempt.failure_reason = Some(reason.to_owned());
                attempt.payload = PairingInfo::default();
                settled_generation = Some(attempt.gate_generation);
            }
        }
        if let Some(generation) = settled_generation {
            // The attempt is dead: veto its own gate generation in
            // the actor so a link that still arrives cannot fire
            // pairing_success for it. The veto is scoped to that
            // generation, and gate generations are unique for the
            // daemon's lifetime, so if the handle re-resolved here
            // belongs to a replacement attempt, or even to a
            // respawned actor after the settled attempt's actor
            // died, this is a no-op instead of killing the fresh
            // attempt.
            if let Some(handle) = self.actor_handle(id) {
                handle.pairing_gate.veto(generation);
            }
        }
    }

    pub fn pairing_status(
        &self,
        caller: &Caller,
        id: &SessionId,
    ) -> Result<PairingAttemptView, SessionError> {
        self.pairing_status_at(caller, id, now_unix())
    }

    fn pairing_status_at(
        &self,
        caller: &Caller,
        id: &SessionId,
        now: i64,
    ) -> Result<PairingAttemptView, SessionError> {
        self.check_read(caller, id)?;
        let mut attempts = lock(&self.pairing_attempts);
        let attempt = attempts.get_mut(id).ok_or(SessionError::NoPairingAttempt)?;
        let mut settled_dead = false;
        let mut settled_gate_generation = 0;
        if attempt.status == PairingAttemptStatus::Pending && !attempt.starting {
            let failure = self
                .fake_handle(id)
                .and_then(|handle| handle.pairing_failure());
            if let Some(reason) = failure {
                attempt.status = PairingAttemptStatus::Failed;
                attempt.failure_reason = Some(reason);
                attempt.payload = PairingInfo::default();
            } else if self.session_view(id)?.state == SessionState::Online {
                attempt.status = PairingAttemptStatus::Linked;
                attempt.payload = PairingInfo::default();
            } else if now >= attempt.expires_unix {
                attempt.status = PairingAttemptStatus::Expired;
                attempt.payload = PairingInfo::default();
            } else {
                match self.session_view(id)?.state {
                    SessionState::LoggedOut => {
                        attempt.status = PairingAttemptStatus::Failed;
                        attempt.failure_reason =
                            Some("session is logged out and needs human re-pairing".to_owned());
                        attempt.payload = PairingInfo::default();
                    }
                    SessionState::Stopped { .. } => {
                        attempt.status = PairingAttemptStatus::Failed;
                        attempt.failure_reason = Some("session stopped during pairing".to_owned());
                        attempt.payload = PairingInfo::default();
                    }
                    _ => {}
                }
            }
            settled_dead = matches!(
                attempt.status,
                PairingAttemptStatus::Failed | PairingAttemptStatus::Expired
            );
            if settled_dead {
                // Capture the settled attempt's gate generation
                // while the attempts lock is still held, before any
                // replacement can overwrite the attempt.
                settled_gate_generation = attempt.gate_generation;
            }
        }
        let view = attempt_view(id, attempt);
        drop(attempts);
        if settled_dead {
            // The attempt is dead: a link that still arrives later
            // must not publish pairing_success for it. This read
            // holds no lifecycle lock, so a replacement start can
            // complete between the settle above and this veto, and
            // the settled attempt's actor can even be gone and
            // respawned in that window; the veto is scoped to the
            // settled attempt's own gate generation, and gate
            // generations are unique for the daemon's lifetime, so
            // in either interleaving it finds a different live
            // generation and is a no-op instead of killing the
            // fresh attempt.
            if let Some(handle) = self.actor_handle(id) {
                handle.pairing_gate.veto(settled_gate_generation);
            }
        }
        Ok(view)
    }

    /// Long poll form of `pairing_status`: blocks until the attempt
    /// reaches a terminal status or the bounded timeout passes, then
    /// returns the current view either way.
    pub async fn wait_pairing(
        &self,
        caller: &Caller,
        id: &SessionId,
        timeout_secs: u64,
    ) -> Result<PairingAttemptView, SessionError> {
        if timeout_secs == 0 || timeout_secs > PAIRING_WAIT_MAX_SECS {
            return Err(SessionError::Validation(format!(
                "timeout_secs must be between 1 and {PAIRING_WAIT_MAX_SECS}"
            )));
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
        loop {
            let view = self.pairing_status(caller, id)?;
            if view.status.is_terminal() || std::time::Instant::now() >= deadline {
                return Ok(view);
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    pub async fn shutdown(&self) {
        // Hold the lifecycle lock for the whole sweep, calling the
        // stop helper directly (never a public entry point), so a
        // concurrent start cannot respawn an actor mid-shutdown.
        let _guard = self.lifecycle.lock().await;
        let ids: Vec<SessionId> = lock(&self.actors).keys().cloned().collect();
        for id in ids {
            let _ = self.stop_actor(&id, false).await;
        }
        let _ = self.daemon_lock_file.unlock();
        tracing::info!("whandlr daemon stopped");
    }
}

impl Daemon {
    fn check_read(&self, caller: &Caller, id: &SessionId) -> Result<(), SessionError> {
        self.session_record(id)?;
        let decision = {
            let mut policies = lock(&self.policies);
            let policy = policies.entry(id.clone()).or_default();
            policy.check_read(caller, id)
        };
        match decision {
            Decision::Allow => Ok(()),
            Decision::Deny { code, .. } => {
                // A foreign session probing this id still gets the
                // plain NotFound below; the denial is only recorded.
                self.audit_deny(caller, id, "read", "", code);
                Err(SessionError::NotFound)
            }
            Decision::NeedsConfirmation => Err(SessionError::ConfirmationRequired),
        }
    }

    fn check_read_and_rate(&self, caller: &Caller, id: &SessionId) -> Result<(), SessionError> {
        self.check_read(caller, id)?;
        let mut policies = lock(&self.policies);
        let policy = policies.entry(id.clone()).or_default();
        if policy.allow_rate(id, false, now_unix()) {
            Ok(())
        } else {
            let err = SessionError::RateLimited;
            self.audit_deny(caller, id, "read", "", err.code());
            Err(err)
        }
    }

    fn map_write_decision(decision: Decision) -> Result<(), SessionError> {
        match decision {
            Decision::Allow => Ok(()),
            Decision::NeedsConfirmation => Err(SessionError::ConfirmationRequired),
            Decision::Deny { code, .. } => match code {
                "SESSION_NOT_FOUND" => Err(SessionError::NotFound),
                "WRITE_DISABLED" => Err(SessionError::WriteDisabled),
                "NOT_IN_ALLOWLIST" => Err(SessionError::NotInAllowlist),
                _ => Err(SessionError::Forbidden),
            },
        }
    }

    fn check_write_only(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        class: WriteClass,
        confirmed: bool,
    ) -> Result<(), SessionError> {
        let record = self.session_record(id)?;
        let result = {
            let mut policies = lock(&self.policies);
            let policy = policies.entry(id.clone()).or_default();
            Self::map_write_decision(policy.check_write(
                caller,
                id,
                record.writes_enabled,
                chat,
                class,
                confirmed,
            ))
        };
        if let Err(err) = &result {
            self.audit_deny_chat(caller, id, "write", chat, err.code());
        }
        result
    }

    fn check_write_and_rate(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        class: WriteClass,
        confirmed: bool,
    ) -> Result<(), SessionError> {
        let record = self.session_record(id)?;
        let mut policies = lock(&self.policies);
        let policy = policies.entry(id.clone()).or_default();
        let result = Self::map_write_decision(policy.check_write(
            caller,
            id,
            record.writes_enabled,
            chat,
            class,
            confirmed,
        ));
        if let Err(err) = &result {
            // The denial is recorded exactly once, here at the
            // gate, and the original error is returned unchanged.
            // Writing the audit row only touches the store lock,
            // never the policies lock held here.
            self.audit_deny_chat(caller, id, "write", chat, err.code());
            return result;
        }
        if policy.allow_rate(id, true, now_unix()) {
            Ok(())
        } else {
            let err = SessionError::RateLimited;
            self.audit_deny_chat(caller, id, "write", chat, err.code());
            Err(err)
        }
    }

    /// Stored receipt replay for an idempotent write, without any policy
    /// checks. Returns the receipt when this operation already completed.
    /// The presented content hash is bound to the operation: a stored
    /// row whose hash differs is a payload mismatch, never a replay.
    fn replay_receipt(
        &self,
        id: &SessionId,
        op: &OperationId,
        content_hash: &str,
    ) -> Result<Option<SendReceipt>, SessionError> {
        if let Some((status, result_json, stored_hash)) = self.store.operation_with_hash(op, id)? {
            if !stored_hash.is_empty() && stored_hash != content_hash {
                return Err(SessionError::Validation(
                    "operation id was already used with a different payload".to_owned(),
                ));
            }
            if stored_hash.is_empty() && matches!(status.as_str(), "sent" | "done") {
                // A legacy row with no bound payload cannot be verified
                // against the presented payload, mirroring the store
                // claim rule for empty hashes.
                return Err(SessionError::ResultUncertain(
                    "a previous attempt with this operation id has an unverifiable payload"
                        .to_owned(),
                ));
            }
            match status.as_str() {
                "sent" => {
                    let receipt: SendReceipt =
                        serde_json::from_str(&result_json).map_err(|_| {
                            SessionError::ResultUncertain("stored receipt is unreadable".to_owned())
                        })?;
                    return Ok(Some(receipt));
                }
                "in_progress" => return Err(SessionError::OperationInProgress),
                "uncertain" => {
                    return Err(SessionError::ResultUncertain(
                        "a previous attempt with this operation id has an uncertain result"
                            .to_owned(),
                    ))
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// Atomically claim an operation id for a send, binding the payload
    /// hash to it. Returns the stored receipt when the operation already
    /// completed with the same payload; the caller proceeds with the
    /// send only when this returns None.
    fn claim_send_operation(
        &self,
        id: &SessionId,
        op: &OperationId,
        content_hash: &str,
    ) -> Result<Option<SendReceipt>, SessionError> {
        match self.store.claim_operation(op, id, content_hash)? {
            ClaimOutcome::Claimed => Ok(None),
            ClaimOutcome::AlreadySent(result_json) => {
                let receipt: SendReceipt = serde_json::from_str(&result_json).map_err(|_| {
                    SessionError::ResultUncertain("stored receipt is unreadable".to_owned())
                })?;
                Ok(Some(receipt))
            }
            ClaimOutcome::InProgress => Err(SessionError::OperationInProgress),
            ClaimOutcome::Uncertain => Err(SessionError::ResultUncertain(
                "a previous attempt with this operation id has an uncertain result".to_owned(),
            )),
            ClaimOutcome::PayloadMismatch => Err(SessionError::Validation(
                "operation id was already used with a different payload".to_owned(),
            )),
            ClaimOutcome::Failed => {
                // A cleanly failed attempt may be retried under the same
                // operation id; retake the claim for this attempt.
                if self.store.reset_operation_in_progress(op, id)? {
                    Ok(None)
                } else {
                    Err(SessionError::OperationInProgress)
                }
            }
        }
    }

    /// Release a claimed operation after a pre-send failure (policy,
    /// readiness, or validation) so the operation id can be retried.
    fn fail_claimed_operation(&self, id: &SessionId, op: &OperationId) {
        let _ = self.store.save_operation(op, id, "failed", "{}");
    }

    /// Record a claimed operation as uncertain after the actor channel
    /// itself failed: the command may or may not have reached the
    /// adapter, so the send must never be replayed as a fresh attempt.
    #[allow(clippy::too_many_arguments)]
    fn uncertain_claimed_operation(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        action: &str,
        chat: &Jid,
        hash: &str,
    ) {
        let _ = self.store.save_operation(op, id, "uncertain", "{}");
        self.audit(caller, id, action, chat, hash, "failed", Some(op));
    }

    /// Write gate for operations that have no target chat (presence,
    /// quick replies, labels, status posts): scope, writes enabled,
    /// confirmation for the Confirmed class, and the write rate limit.
    fn check_global_write(
        &self,
        caller: &Caller,
        id: &SessionId,
        class: WriteClass,
        confirmed: bool,
    ) -> Result<(), SessionError> {
        let record = self.session_record(id)?;
        if !caller.can_access(id) {
            return Err(self.disguised(caller, id, "write", ""));
        }
        if !record.writes_enabled {
            self.audit_deny(caller, id, "write", "", SessionError::WriteDisabled.code());
            return Err(SessionError::WriteDisabled);
        }
        if class == WriteClass::Confirmed && !confirmed {
            self.audit_deny(
                caller,
                id,
                "write",
                "",
                SessionError::ConfirmationRequired.code(),
            );
            return Err(SessionError::ConfirmationRequired);
        }
        let mut policies = lock(&self.policies);
        let policy = policies.entry(id.clone()).or_default();
        if policy.allow_rate(id, true, now_unix()) {
            Ok(())
        } else {
            let err = SessionError::RateLimited;
            self.audit_deny(caller, id, "write", "", err.code());
            Err(err)
        }
    }

    /// Validate a caller supplied media path the same way `send_media`
    /// does: relative to the media root, no parent traversal, and the
    /// canonical path must stay inside the canonical media root.
    fn validate_media_path(&self, path: &str) -> Result<PathBuf, SessionError> {
        let relative = Path::new(path);
        if path.contains("://")
            || relative.is_absolute()
            || relative
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(SessionError::Validation(
                "media path must be relative to the media root".to_owned(),
            ));
        }
        // The media root itself must not be a symlink at use time:
        // one swapped in after startup would otherwise be adopted
        // by the canonicalization below and silently relocate the
        // tree outside the data dir. Every directory on the way
        // down to the file is held to the same rule.
        let mut chain = self.cfg.media_root.clone();
        let mut chain_dirs = vec![chain.clone()];
        if let Some(parent) = relative.parent() {
            for component in parent.components() {
                if let Component::Normal(name) = component {
                    chain.push(name);
                    chain_dirs.push(chain.clone());
                }
            }
        }
        for dir_path in &chain_dirs {
            if let Ok(meta) = std::fs::symlink_metadata(dir_path) {
                if meta.file_type().is_symlink() {
                    return Err(SessionError::Validation(format!(
                        "media root {} is a symlink; refusing to use it",
                        dir_path.display()
                    )));
                }
            }
        }
        let media_root = std::fs::canonicalize(&self.cfg.media_root)
            .map_err(|e| SessionError::Validation(format!("media root is not accessible: {e}")))?;
        let canonical = std::fs::canonicalize(self.cfg.media_root.join(relative))
            .map_err(|e| SessionError::Validation(format!("media file not found: {e}")))?;
        if !canonical.starts_with(&media_root) {
            return Err(SessionError::Validation(
                "media path escapes the media root".to_owned(),
            ));
        }
        // Only a regular file may be sent: a directory, FIFO, or
        // device has no meaningful metadata size, so the size check
        // in send_media cannot bound what a read would consume.
        let metadata = std::fs::metadata(&canonical)
            .map_err(|e| SessionError::Validation(format!("media file not found: {e}")))?;
        if !metadata.is_file() {
            return Err(SessionError::Validation(
                "media path is not a regular file".to_owned(),
            ));
        }
        Ok(canonical)
    }

    async fn call_value<T>(
        &self,
        id: &SessionId,
        build: impl FnOnce(oneshot::Sender<Result<T, WaError>>) -> Command,
    ) -> Result<T, SessionError> {
        let result = self.send_command(id, build).await?;
        result.map_err(SessionError::from)
    }

    async fn call_unit(
        &self,
        id: &SessionId,
        build: impl FnOnce(oneshot::Sender<Result<(), WaError>>) -> Command,
    ) -> Result<(), SessionError> {
        self.call_value(id, build).await
    }

    /// Scope, atomic claim, policy, and rate for an idempotent write.
    /// The claim comes first: it binds the payload hash to the operation
    /// id and replays the stored receipt for a completed operation
    /// before any policy work. Returns the stored receipt when this
    /// operation already completed. When a later check fails, the claim
    /// is released as failed so the operation id can be retried.
    #[allow(clippy::too_many_arguments)]
    fn write_precheck(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        chat: &Jid,
        class: WriteClass,
        confirmed: bool,
        content_hash: &str,
    ) -> Result<Option<SendReceipt>, SessionError> {
        self.session_record(id)?;
        if !caller.can_access(id) {
            return Err(self.disguised_chat(caller, id, "write", chat));
        }
        if let Some(receipt) = self.claim_send_operation(id, op, content_hash)? {
            return Ok(Some(receipt));
        }
        if let Err(err) = self.check_write_and_rate(caller, id, chat, class, confirmed) {
            self.fail_claimed_operation(id, op);
            return Err(err);
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    fn audit(
        &self,
        caller: &Caller,
        id: &SessionId,
        action: &str,
        chat: &Jid,
        hash: &str,
        result: &str,
        op: Option<&OperationId>,
    ) {
        self.audit_target(caller, id, action, &chat.masked(), hash, result, op);
    }

    /// The allow audit row `audit_target` writes, built without
    /// writing it, for callers that commit the row in the same
    /// transaction as the change it records.
    #[allow(clippy::too_many_arguments)]
    fn allow_audit_entry(
        caller: &Caller,
        id: &SessionId,
        action: &str,
        target: &str,
        hash: &str,
        result: &str,
        op: Option<&OperationId>,
    ) -> AuditEntry {
        AuditEntry {
            id: 0,
            ts_unix: now_unix(),
            caller: caller.label(),
            session: id.as_str().to_owned(),
            action: action.to_owned(),
            target: target.to_owned(),
            content_hash: hash.to_owned(),
            decision: "allow".to_owned(),
            result: result.to_owned(),
            operation_id: op.map(|o| o.0.clone()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_target(
        &self,
        caller: &Caller,
        id: &SessionId,
        action: &str,
        target: &str,
        hash: &str,
        result: &str,
        op: Option<&OperationId>,
    ) {
        let entry = Self::allow_audit_entry(caller, id, action, target, hash, result, op);
        let _ = self.store.append_audit(&entry);
    }

    /// Record a denial for a caller that an outer layer (for
    /// example a REST or MCP pre-gate) rejected before the daemon
    /// was called, so the denial still lands in the audit log
    /// exactly once. `result` is the denial error code the outer
    /// layer returned to the caller. The target is empty because
    /// these pre-gate denials have no chat target. Like
    /// `audit_deny`, a failure to write the row is only logged and
    /// never changes the caller's error.
    pub fn record_denial_coded(&self, caller: &Caller, id: &SessionId, action: &str, result: &str) {
        self.audit_deny(caller, id, action, "", result);
    }

    /// Record a Forbidden denial: the `record_denial_coded` form
    /// with the Forbidden code, for pre-gates whose denial is a
    /// plain Forbidden.
    pub fn record_denial(&self, caller: &Caller, id: &SessionId, action: &str) {
        self.record_denial_coded(caller, id, action, SessionError::Forbidden.code());
    }

    /// Warn that an admin-scoped token is being used over MCP.
    /// Admin tokens are meant to stay local to the CLI: over MCP
    /// they give one leaked client config control of every session.
    /// The use is still allowed, but it leaves a log line and an
    /// audit row so the misuse is visible. The row is daemon-level
    /// (empty session, because the warning is about the token, not
    /// one session); `Store::list_audit` includes daemon-level rows
    /// in every per-session listing, which is the surface the REST
    /// audit endpoint and the CLI audit command expose, so an
    /// operator listing any session they operate sees the row. The
    /// row carries the token fingerprint in its content hash, so
    /// the exact token stays identifiable without storing it. The
    /// MCP layer calls this once per token per daemon lifetime. A
    /// failure to write the row is only logged, like `audit_deny`.
    /// Non-admin callers write nothing.
    pub fn record_mcp_admin_token_warning(&self, caller: &Caller, token_fingerprint: &str) {
        if !matches!(caller, Caller::Admin) {
            return;
        }
        tracing::warn!(
            "an admin-scoped token is being used over MCP; MCP clients should use a session-scoped token instead, admin tokens should stay local to the CLI"
        );
        let entry = AuditEntry {
            id: 0,
            ts_unix: now_unix(),
            caller: caller.label(),
            session: String::new(),
            action: "mcp_admin_token".to_owned(),
            target: String::new(),
            content_hash: token_fingerprint.to_owned(),
            decision: "allow".to_owned(),
            result: "admin_token_over_mcp".to_owned(),
            operation_id: None,
        };
        if let Err(err) = self.store.append_audit(&entry) {
            tracing::warn!("writing the admin token over MCP warning audit entry failed: {err}");
        }
    }

    /// Record a policy denial in the audit log, next to the allow
    /// rows written by `audit_target`. The gate helpers pass the
    /// generic action "write" (or "read" for a read probe) because
    /// they are the shared choke point and do not know the caller's
    /// operation name; L4 confirmation denials pass their real
    /// action from the call site. `target` must already be masked
    /// when it names a chat. There is no content and no operation
    /// for a denied call, so the hash stays empty and the operation
    /// id stays `None`; `result` carries the denial error code. A
    /// failure to write the row is only logged: it must never
    /// replace the original denial error returned to the caller.
    fn audit_deny(
        &self,
        caller: &Caller,
        id: &SessionId,
        action: &str,
        target: &str,
        result: &str,
    ) {
        let entry = deny_audit_entry(caller, id, action, target, result);
        if let Err(err) = self.store.append_audit(&entry) {
            tracing::warn!("writing a deny audit entry failed: {err}");
        }
    }

    fn audit_deny_chat(
        &self,
        caller: &Caller,
        id: &SessionId,
        action: &str,
        chat: &Jid,
        result: &str,
    ) {
        self.audit_deny(caller, id, action, &chat.masked(), result);
    }

    /// Record a scope denial at a `can_access` pre-check and return
    /// the plain Forbidden error for it. Pre-checks that run before
    /// any other gate use this helper so a foreign caller leaves
    /// exactly one deny row, matching the rows the gates write, and
    /// a caller that passes the pre-check writes nothing. `target`
    /// must already be masked when it names a chat; pass an empty
    /// target when the operation has no chat.
    fn forbidden(
        &self,
        caller: &Caller,
        id: &SessionId,
        action: &str,
        target: &str,
    ) -> SessionError {
        self.audit_deny(caller, id, action, target, SessionError::Forbidden.code());
        SessionError::Forbidden
    }

    /// Disguised form of `forbidden` for write paths that run after
    /// an existence check: a caller that cannot access the target
    /// session is presented as if the session did not exist, so the
    /// response cannot be used to probe which sessions exist.
    fn disguised(
        &self,
        caller: &Caller,
        id: &SessionId,
        action: &str,
        target: &str,
    ) -> SessionError {
        self.audit_deny(caller, id, action, target, SessionError::NotFound.code());
        SessionError::NotFound
    }

    /// Chat target form of `disguised`: the chat is masked here.
    fn disguised_chat(
        &self,
        caller: &Caller,
        id: &SessionId,
        action: &str,
        chat: &Jid,
    ) -> SessionError {
        self.audit_deny_chat(caller, id, action, chat, SessionError::NotFound.code());
        SessionError::NotFound
    }

    #[allow(clippy::too_many_arguments)]
    fn write_failed(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        action: &str,
        chat: &Jid,
        hash: &str,
        err: &WaError,
    ) {
        if matches!(err, WaError::Upstream(_)) {
            let _ = self.store.save_operation(op, id, "uncertain", "{}");
        } else {
            let _ = self.store.save_operation(op, id, "failed", "{}");
        }
        self.audit(caller, id, action, chat, hash, "failed", Some(op));
    }

    #[allow(clippy::too_many_arguments)]
    fn write_succeeded(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        action: &str,
        chat: &Jid,
        hash: &str,
        outcome: &whandlr_core::SendOutcome,
    ) -> Result<SendReceipt, SessionError> {
        let receipt = SendReceipt {
            operation_id: op.0.clone(),
            status: "sent".to_owned(),
            message_id: Some(outcome.message_id.0.clone()),
            chat_jid: chat.as_str().to_owned(),
            timestamp_unix: outcome.timestamp_unix,
            edit_timestamp_ms: outcome.edit_timestamp_ms,
        };
        let json =
            serde_json::to_string(&receipt).map_err(|e| SessionError::Validation(e.to_string()))?;
        self.store.save_operation(op, id, "sent", &json)?;
        self.audit(caller, id, action, chat, hash, "sent", Some(op));
        Ok(receipt)
    }

    pub fn list_sessions(&self, caller: &Caller) -> Result<Vec<SessionView>, SessionError> {
        Ok(self
            .list_sessions_page(caller, Some(MAX_PAGE_SIZE as i64), None)?
            .items)
    }

    /// Sessions are ordered by session id ascending. See
    /// docs/pagination.md for the shared limit and cursor rules.
    pub fn list_sessions_page(
        &self,
        caller: &Caller,
        limit: Option<i64>,
        cursor: Option<&str>,
    ) -> Result<Page<SessionView>, SessionError> {
        let limit = effective_limit(limit, PAGE_DEFAULT_SESSIONS);
        let mut views = Vec::new();
        for record in self.store.list_sessions()? {
            if !caller.can_access(&record.id) {
                continue;
            }
            if let Ok(view) = self.session_view(&record.id) {
                views.push(view);
            }
        }
        views.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
        Ok(paginate_by_key(views, limit, cursor, |view| {
            view.id.as_str().to_owned()
        }))
    }

    pub fn session_status(
        &self,
        caller: &Caller,
        id: &SessionId,
    ) -> Result<SessionView, SessionError> {
        self.check_read_and_rate(caller, id)?;
        self.session_view(id)
    }

    pub fn list_chats(
        &self,
        caller: &Caller,
        id: &SessionId,
        limit: usize,
        only_unread: bool,
        query: Option<&str>,
    ) -> Result<Vec<ChatSummary>, SessionError> {
        Ok(self
            .list_chats_page(caller, id, Some(limit as i64), None, only_unread, query)?
            .items)
    }

    /// Chats are ordered by last activity descending, chat JID ascending
    /// on ties. See docs/pagination.md.
    #[allow(clippy::too_many_arguments)]
    pub fn list_chats_page(
        &self,
        caller: &Caller,
        id: &SessionId,
        limit: Option<i64>,
        cursor: Option<&str>,
        only_unread: bool,
        query: Option<&str>,
    ) -> Result<Page<ChatSummary>, SessionError> {
        self.check_read_and_rate(caller, id)?;
        Ok(self.store.list_chats_page(
            id,
            effective_limit(limit, PAGE_DEFAULT_CHATS),
            only_unread,
            query,
            cursor,
        )?)
    }

    pub fn list_messages(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        limit: usize,
        before_id: Option<&str>,
    ) -> Result<Vec<NormalizedMessage>, SessionError> {
        Ok(self
            .list_messages_page(caller, id, chat, Some(limit as i64), before_id)?
            .items)
    }

    /// Messages are ordered by timestamp descending, message id ascending
    /// on ties. The cursor is the last message id of the previous page.
    /// See docs/pagination.md.
    pub fn list_messages_page(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        limit: Option<i64>,
        cursor: Option<&str>,
    ) -> Result<Page<NormalizedMessage>, SessionError> {
        self.check_read_and_rate(caller, id)?;
        Ok(self.store.list_messages_page(
            id,
            chat,
            effective_limit(limit, PAGE_DEFAULT_MESSAGES),
            cursor,
        )?)
    }

    pub fn unread(
        &self,
        caller: &Caller,
        id: &SessionId,
        limit: usize,
        per_chat: usize,
    ) -> Result<Vec<UnreadGroup>, SessionError> {
        self.check_read_and_rate(caller, id)?;
        Ok(self
            .store
            .unread(id, clamp_limit(limit), clamp_per_chat_limit(per_chat))?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn search(
        &self,
        caller: &Caller,
        id: &SessionId,
        query: &str,
        chat: Option<&Jid>,
        sender: Option<&Jid>,
        after: Option<i64>,
        before: Option<i64>,
        limit: usize,
    ) -> Result<Vec<NormalizedMessage>, SessionError> {
        self.check_read_and_rate(caller, id)?;
        Ok(self
            .search_page(
                caller,
                id,
                query,
                chat,
                sender,
                after,
                before,
                Some(limit as i64),
                None,
            )?
            .items)
    }

    /// Search results follow the message order: timestamp descending,
    /// message id ascending on ties. See docs/pagination.md.
    #[allow(clippy::too_many_arguments)]
    pub fn search_page(
        &self,
        caller: &Caller,
        id: &SessionId,
        query: &str,
        chat: Option<&Jid>,
        sender: Option<&Jid>,
        after: Option<i64>,
        before: Option<i64>,
        limit: Option<i64>,
        cursor: Option<&str>,
    ) -> Result<Page<NormalizedMessage>, SessionError> {
        self.check_read_and_rate(caller, id)?;
        Ok(self.store.search_page(
            id,
            query,
            chat,
            sender,
            after,
            before,
            effective_limit(limit, PAGE_DEFAULT_SEARCH),
            cursor,
        )?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_text(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        chat: &Jid,
        text: &str,
        confirmed: bool,
    ) -> Result<SendReceipt, SessionError> {
        let hash = operation_hash(&self.audit_key, "send_text", &[chat.as_str(), text]);
        self.send_text_claimed(caller, id, op, chat, text, confirmed, &hash, None)
            .await
    }

    /// Body of `send_text` with a caller supplied operation hash, so
    /// wrappers such as `send_reply` can bind their own fuller payload
    /// (action, chat, quoted id, text) to the operation id while the
    /// actual send stays identical.
    #[allow(clippy::too_many_arguments)]
    async fn send_text_claimed(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        chat: &Jid,
        text: &str,
        confirmed: bool,
        hash: &str,
        quote: Option<QuoteRef>,
    ) -> Result<SendReceipt, SessionError> {
        if text.is_empty() || text.chars().count() > MAX_TEXT_CHARS {
            return Err(SessionError::Validation(
                "text is empty or too long".to_owned(),
            ));
        }
        if let Some(receipt) =
            self.write_precheck(caller, id, op, chat, WriteClass::Confirmed, confirmed, hash)?
        {
            return Ok(receipt);
        }
        if let Err(err) = self.ensure_ready(id) {
            self.fail_claimed_operation(id, op);
            return Err(err);
        }
        let text_owned = text.to_owned();
        let chat_owned = chat.clone();
        let quote_owned = quote.clone();
        let result = match self
            .send_command(id, |reply| Command::SendText {
                chat: chat_owned,
                text: text_owned,
                quote: quote_owned,
                reply,
            })
            .await
        {
            Ok(result) => result,
            Err(err) => {
                self.uncertain_claimed_operation(caller, id, op, "send_text", chat, hash);
                return Err(err);
            }
        };
        match result {
            Ok(outcome) => {
                let receipt =
                    self.write_succeeded(caller, id, op, "send_text", chat, hash, &outcome)?;
                self.store_sent_text(id, chat, text, &outcome, quote.as_ref());
                Ok(receipt)
            }
            Err(err) => {
                self.write_failed(caller, id, op, "send_text", chat, hash, &err);
                Err(SessionError::from(err))
            }
        }
    }

    /// Persist a successfully sent text as an own message in the
    /// store, carrying the quoted message id for replies. A store
    /// failure here is only logged: the send already happened and
    /// its receipt is the result the caller sees.
    fn store_sent_text(
        &self,
        id: &SessionId,
        chat: &Jid,
        text: &str,
        outcome: &SendOutcome,
        quote: Option<&QuoteRef>,
    ) {
        // Without a known own JID there is no truthful sender for
        // the record: never store the chat as the sender of an own
        // message. The send receipt still records the operation.
        let sender = match self
            .session_record(id)
            .ok()
            .and_then(|record| record.own_jid)
        {
            Some(own_jid) => own_jid,
            None => {
                tracing::warn!("skipping the stored record of a sent message: own jid unknown");
                return;
            }
        };
        let message = NormalizedMessage {
            id: outcome.message_id.clone(),
            chat_jid: chat.clone(),
            sender_jid: sender,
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
        if let Err(err) = self.store.upsert_message(id, &message) {
            tracing::warn!("persisting a sent message failed: {err}");
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_media(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        chat: &Jid,
        path: &str,
        kind: Option<MessageKind>,
        caption: Option<&str>,
        confirmed: bool,
    ) -> Result<SendReceipt, SessionError> {
        self.session_record(id)?;
        if !caller.can_access(id) {
            return Err(self.disguised_chat(caller, id, "write", chat));
        }
        // Claim and replay come before any validation of the media file
        // itself, so a completed operation replays its receipt even when
        // the file has since been removed.
        let effective_kind = kind.unwrap_or_else(|| kind_from_extension(Path::new(path)));
        let kind_field = format!("{effective_kind:?}");
        let hash = operation_hash(
            &self.audit_key,
            "send_media",
            &[
                chat.as_str(),
                path,
                caption.unwrap_or(""),
                kind_field.as_str(),
            ],
        );
        if let Some(receipt) = self.claim_send_operation(id, op, &hash)? {
            return Ok(receipt);
        }
        let claimed = |this: &Self, err: SessionError| -> SessionError {
            this.fail_claimed_operation(id, op);
            err
        };
        let canonical = match self.validate_media_path(path) {
            Ok(canonical) => canonical,
            Err(err) => return Err(claimed(self, err)),
        };
        match std::fs::metadata(&canonical) {
            Ok(metadata) if metadata.len() > MAX_MEDIA_BYTES => {
                return Err(claimed(
                    self,
                    SessionError::Validation(format!(
                        "media file exceeds the {} byte limit",
                        MAX_MEDIA_BYTES
                    )),
                ));
            }
            Ok(_) => {}
            Err(err) => {
                return Err(claimed(
                    self,
                    SessionError::Validation(format!("media file not found: {err}")),
                ));
            }
        }
        let kind = kind.unwrap_or_else(|| kind_from_extension(&canonical));
        if let Err(err) =
            self.check_write_and_rate(caller, id, chat, WriteClass::Confirmed, confirmed)
        {
            return Err(claimed(self, err));
        }
        if let Err(err) = self.ensure_ready(id) {
            return Err(claimed(self, err));
        }
        let chat_owned = chat.clone();
        let caption_owned = caption.map(|c| c.to_owned());
        let result = match self
            .send_command(id, |reply| Command::SendMedia {
                chat: chat_owned,
                path: canonical,
                kind,
                caption: caption_owned,
                reply,
            })
            .await
        {
            Ok(result) => result,
            Err(err) => {
                self.uncertain_claimed_operation(caller, id, op, "send_media", chat, &hash);
                return Err(err);
            }
        };
        match result {
            Ok(outcome) => {
                self.write_succeeded(caller, id, op, "send_media", chat, &hash, &outcome)
            }
            Err(err) => {
                self.write_failed(caller, id, op, "send_media", chat, &hash, &err);
                Err(SessionError::from(err))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_reply(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        chat: &Jid,
        quoted_id: &MessageId,
        text: &str,
        confirmed: bool,
    ) -> Result<SendReceipt, SessionError> {
        self.session_record(id)?;
        if !caller.can_access(id) {
            return Err(self.disguised_chat(caller, id, "write", chat));
        }
        // Replay comes before the quoted message check, so a completed
        // operation replays its receipt even when the quoted message is
        // no longer in the store.
        let hash = operation_hash(
            &self.audit_key,
            "send_reply",
            &[chat.as_str(), quoted_id.0.as_str(), text],
        );
        if let Some(receipt) = self.replay_receipt(id, op, &hash)? {
            return Ok(receipt);
        }
        let quoted = self
            .store
            .get_message(id, chat, quoted_id)?
            .ok_or_else(|| {
                SessionError::Validation("quoted message not found in this chat".to_owned())
            })?;
        let quote = QuoteRef {
            message_id: quoted_id.clone(),
            sender: quoted.sender_jid.clone(),
            text: quoted.body.clone(),
        };
        self.send_text_claimed(caller, id, op, chat, text, confirmed, &hash, Some(quote))
            .await
    }

    /// Resolve the protocol target of a stored message. A message that is
    /// not in the store is an explicit MessageNotFound: guessing from_me
    /// or the group participant would address the wrong message on the
    /// wire.
    fn resolve_target(
        &self,
        id: &SessionId,
        chat: &Jid,
        message_id: &MessageId,
    ) -> Result<MessageTarget, SessionError> {
        let stored = self
            .store
            .get_message(id, chat, message_id)?
            .ok_or(SessionError::MessageNotFound)?;
        Ok(MessageTarget::from_message(&stored, chat))
    }

    /// Group the ids a mark read will cover by their stored sender. With
    /// no explicit ids the store unread set is used; an explicit id that
    /// is not stored is MessageNotFound, and own messages are never
    /// grouped because read receipts only address incoming messages.
    fn group_read_ids(
        &self,
        id: &SessionId,
        chat: &Jid,
        ids: &[MessageId],
    ) -> Result<Vec<ReadGroup>, SessionError> {
        let effective: Vec<MessageId> = if ids.is_empty() {
            self.store.mark_read_preview(id, chat)?
        } else {
            ids.to_vec()
        };
        let mut groups: Vec<ReadGroup> = Vec::new();
        for message_id in &effective {
            let stored = self
                .store
                .get_message(id, chat, message_id)?
                .ok_or(SessionError::MessageNotFound)?;
            if stored.is_from_me {
                continue;
            }
            let sender = if chat.is_group() || chat.kind() == JidKind::Broadcast {
                Some(stored.sender_jid.clone())
            } else {
                None
            };
            match groups.iter_mut().find(|group| group.sender == sender) {
                Some(group) => group.ids.push(message_id.clone()),
                None => groups.push(ReadGroup {
                    sender,
                    ids: vec![message_id.clone()],
                }),
            }
        }
        Ok(groups)
    }

    pub async fn send_reaction(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        message_id: &MessageId,
        emoji: &str,
    ) -> Result<(), SessionError> {
        self.check_write_and_rate(caller, id, chat, WriteClass::Light, false)?;
        self.ensure_ready(id)?;
        let target = self.resolve_target(id, chat, message_id)?;
        let chat_owned = chat.clone();
        let message_owned = message_id.clone();
        let emoji_owned = emoji.to_owned();
        let result = self
            .send_command(id, |reply| Command::SendReaction {
                chat: chat_owned,
                message_id: message_owned,
                target,
                emoji: emoji_owned,
                reply,
            })
            .await?;
        result.map_err(SessionError::from)
    }

    pub async fn mark_read(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        ids: &[MessageId],
    ) -> Result<Vec<MessageId>, SessionError> {
        self.check_write_only(caller, id, chat, WriteClass::Light, false)?;
        self.ensure_ready(id)?;
        let groups = self.group_read_ids(id, chat, ids)?;
        let chat_owned = chat.clone();
        let result = self
            .send_command(id, |reply| Command::MarkRead {
                chat: chat_owned,
                groups,
                reply,
            })
            .await?;
        result.map_err(SessionError::from)?;
        Ok(self.store.mark_read(id, chat, ids)?)
    }

    pub async fn send_typing(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        composing: bool,
    ) -> Result<(), SessionError> {
        self.check_write_only(caller, id, chat, WriteClass::Ephemeral, false)?;
        let chat_owned = chat.clone();
        let result = self
            .send_command(id, |reply| Command::Typing {
                chat: chat_owned,
                composing,
                reply,
            })
            .await?;
        result.map_err(SessionError::from)
    }

    pub async fn business_catalog(
        &self,
        caller: &Caller,
        id: &SessionId,
        business: &Jid,
    ) -> Result<Vec<CatalogProduct>, SessionError> {
        self.check_read_and_rate(caller, id)?;
        self.ensure_ready(id)?;
        let business_owned = business.clone();
        let result = self
            .send_command(id, |reply| Command::Catalog {
                business: business_owned,
                reply,
            })
            .await?;
        result.map_err(SessionError::from)
    }

    pub async fn business_profile(
        &self,
        caller: &Caller,
        id: &SessionId,
        business: &Jid,
    ) -> Result<BusinessProfile, SessionError> {
        self.check_read_and_rate(caller, id)?;
        self.ensure_ready(id)?;
        let business_owned = business.clone();
        let result = self
            .send_command(id, |reply| Command::Profile {
                business: business_owned,
                reply,
            })
            .await?;
        result.map_err(SessionError::from)
    }

    pub async fn labels(
        &self,
        caller: &Caller,
        id: &SessionId,
    ) -> Result<Vec<LabelInfo>, SessionError> {
        self.check_read_and_rate(caller, id)?;
        self.ensure_ready(id)?;
        let result = self
            .send_command(id, |reply| Command::Labels { reply })
            .await?;
        result.map_err(SessionError::from)
    }

    pub async fn quick_replies(
        &self,
        caller: &Caller,
        id: &SessionId,
    ) -> Result<Vec<QuickReplyInfo>, SessionError> {
        self.check_read_and_rate(caller, id)?;
        self.ensure_ready(id)?;
        let result = self
            .send_command(id, |reply| Command::QuickReplies { reply })
            .await?;
        result.map_err(SessionError::from)
    }

    pub async fn group_info(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
    ) -> Result<GroupInfo, SessionError> {
        self.check_read_and_rate(caller, id)?;
        if group.kind() != JidKind::Group {
            return Err(SessionError::Validation(
                "group_info needs a group jid".to_owned(),
            ));
        }
        self.ensure_ready(id)?;
        let group_owned = group.clone();
        let result = self
            .send_command(id, |reply| Command::GroupInfo {
                group: group_owned,
                reply,
            })
            .await?;
        let info = result.map_err(SessionError::from)?;
        // A successful fetch proves the group exists, but only
        // membership proves it belongs in this session's lists: record
        // it only when the account's own jid is among the participants,
        // so a read-only lookup of a foreign group does not list it.
        let own_jid = self
            .session_record(id)
            .ok()
            .and_then(|record| record.own_jid);
        if let Some(own) = own_jid {
            if info.participants.iter().any(|p| p.jid == own) {
                self.record_group_chat(id, &info);
            }
        }
        Ok(info)
    }

    /// Record a fetched or created group in the store, with its
    /// subject as the chat name when the fetch reported one.
    fn record_group_chat(&self, id: &SessionId, info: &GroupInfo) {
        let recorded = match &info.subject {
            Some(subject) => self.store.set_chat_name(id, &info.jid, subject),
            None => self.store.ensure_chat(id, &info.jid),
        };
        if let Err(err) = recorded {
            tracing::warn!("recording a group chat failed: {err}");
        }
    }

    pub fn audit_list(
        &self,
        caller: &Caller,
        session: Option<&SessionId>,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, SessionError> {
        let scoped: Option<SessionId> = match caller {
            Caller::Session(own) => {
                if let Some(requested) = session {
                    if requested != own {
                        return Err(self.forbidden(caller, requested, "audit_list", ""));
                    }
                }
                Some(own.clone())
            }
            Caller::Admin | Caller::Local => session.cloned(),
        };
        Ok(self.store.list_audit(scoped.as_ref(), clamp_limit(limit))?)
    }

    pub fn set_allowlist(
        &self,
        caller: &Caller,
        id: &SessionId,
        entries: Vec<String>,
    ) -> Result<(), SessionError> {
        if !matches!(caller, Caller::Admin | Caller::Local) {
            return Err(self.forbidden(caller, id, "set_allowlist", ""));
        }
        self.session_record(id)?;
        let validated =
            validate_allowlist(&entries).map_err(|e| SessionError::Validation(e.to_string()))?;
        // Persist before the in-memory update: the allowlist is
        // durable session policy, like writes_enabled. Keeping it
        // only in memory meant a daemon restart silently dropped it
        // while writes stayed enabled, refusing every send.
        let stored = serde_json::to_string(&validated)
            .map_err(|e| SessionError::Validation(format!("storing the allowlist: {e}")))?;
        // The persisted allowlist and its audit row commit in one
        // transaction, so a failed audit write rolls the change
        // back and surfaces an error instead of leaving a changed
        // allowlist with no row. The policies lock is held across
        // the commit and the in-memory update (the same lock order
        // the write gate uses when it audits a denial), so no
        // write check can pass against the prior list after the
        // row is durable, and the live policy never diverges from
        // the store on failure.
        let hash = content_hash(&self.audit_key, "set_allowlist");
        let entry = Self::allow_audit_entry(caller, id, "set_allowlist", "", &hash, "done", None);
        let mut policies = lock(&self.policies);
        self.store.set_allowlist_audited(id, &stored, &entry)?;
        let policy = policies.entry(id.clone()).or_default();
        policy.set_allowlist(id, validated);
        Ok(())
    }

    pub fn allowlist(&self, id: &SessionId) -> Vec<String> {
        let mut policies = lock(&self.policies);
        match policies.get_mut(id) {
            Some(policy) => policy.allowlist(id),
            None => Vec::new(),
        }
    }

    pub fn set_writes_enabled(
        &self,
        caller: &Caller,
        id: &SessionId,
        enabled: bool,
    ) -> Result<(), SessionError> {
        if !matches!(caller, Caller::Admin | Caller::Local) {
            return Err(self.forbidden(caller, id, "set_writes_enabled", ""));
        }
        self.session_record(id)?;
        // The setting and its audit row commit in one transaction,
        // so a failed audit write rolls the change back and
        // surfaces an error instead of leaving writes toggled with
        // no row.
        let hash = content_hash(
            &self.audit_key,
            if enabled {
                "set_writes_enabled:true"
            } else {
                "set_writes_enabled:false"
            },
        );
        let entry =
            Self::allow_audit_entry(caller, id, "set_writes_enabled", "", &hash, "done", None);
        self.store.set_writes_enabled_audited(id, enabled, &entry)?;
        Ok(())
    }

    /// The trusted owner principal bound to this session at pairing
    /// time, in phone number form, with its LID form alongside.
    pub fn owner_principal(
        &self,
        id: &SessionId,
    ) -> Result<(Option<Jid>, Option<Jid>), SessionError> {
        self.session_record(id)?;
        Ok((self.store.owner_jid(id)?, self.store.owner_lid(id)?))
    }

    /// True when `jid` names this session's bound owner principal,
    /// in either its phone number or its LID form. Device suffixes
    /// are ignored, matching `OwnerConfig::is_owner`.
    pub fn owner_matches(&self, id: &SessionId, jid: &Jid) -> bool {
        let (owner, lid) = match self.owner_principal(id) {
            Ok(pair) => pair,
            Err(_) => return false,
        };
        let same = |a: &Jid, b: &Jid| {
            a.kind() == b.kind()
                && a.user_part().split(':').next() == b.user_part().split(':').next()
                && a.as_str().split('@').nth(1) == b.as_str().split('@').nth(1)
        };
        owner.as_ref().is_some_and(|owner| same(owner, jid))
            || lid.as_ref().is_some_and(|lid| {
                // The LID half matches only when both sides are
                // genuine LIDs, so a wrong kind value stored in
                // owner_lid by an older build can never match.
                lid.kind() == JidKind::Lid && jid.kind() == JidKind::Lid && same(lid, jid)
            })
    }

    /// Change the trusted owner principal of a session. This is an
    /// L4 class, local-only operation: only a `Local` caller may
    /// change the owner, and only with an L4 confirmation (the local
    /// interactive step, or the new owner's exact JID typed back).
    /// Token callers are refused and the refusal is audited, so a
    /// leaked token can never re-point approvals at another number.
    pub fn set_owner(
        &self,
        caller: &Caller,
        id: &SessionId,
        new_owner: &Jid,
        confirmation: &Confirmation,
    ) -> Result<(), SessionError> {
        if !matches!(caller, Caller::Local) {
            return Err(self.forbidden(caller, id, "owner_change", &new_owner.masked()));
        }
        self.session_record(id)?;
        let pn = pn_form(new_owner).ok_or_else(|| {
            SessionError::Validation(
                "the trusted owner must be a phone number (user) JID".to_owned(),
            )
        })?;
        self.check_confirmation(
            caller,
            id,
            "owner_change",
            confirmation,
            pn.as_str(),
            &pn.masked(),
        )?;
        // The LID is derived from history inside the store
        // transaction that writes the owner, so a live bind cannot
        // rotate it between a lookup and the write and have the
        // stale value written back over it. An unambiguous history
        // adopts its one LID; an ambiguous one keeps the stored
        // LID when the requested owner is already bound and stores
        // none for a different owner. The success audit row is
        // written in that same transaction, with its target naming
        // both owners masked, old first: when the audit write
        // fails, the change rolls back and the error surfaces, so
        // a changed owner always has its row and a retry can still
        // reconstruct the transition.
        let entry = owner_change_audit_entry(caller, id, &self.audit_key);
        self.store.set_owner_deriving_lid_audited(id, &pn, &entry)?;
        Ok(())
    }
}

/// A trusted owner change performed straight against the local
/// store, without starting a daemon.
///
/// `session owner-set` used to start an in-process daemon and then
/// call `Daemon::set_owner`, but daemon start backfills owners for
/// every stored session and starts every autostart actor before the
/// change runs, so a valid-target owner change for one session
/// permanently bound other sessions' owners (and connected their
/// autostart actors) as a side effect. The offline change does the
/// same owner write `Daemon::set_owner` does, for one session only:
/// it takes the daemon lock for the whole change, so a running
/// daemon still refuses the command exactly as before, and it skips
/// the backfill, the autostart starts, the transient state reset,
/// and the in-progress sweep a daemon start performs.
pub struct OfflineOwnerChange {
    store: Store,
    audit_key: [u8; 32],
    daemon_lock_file: std::fs::File,
    target: SessionId,
}

impl OfflineOwnerChange {
    /// Take the daemon lock, confirm the target session exists,
    /// open the local store, and load (or create) the audit key,
    /// with the same guarded discipline `Daemon::start` uses, but
    /// without any of the start's per-session work. The target is
    /// confirmed under the lock before the store is opened for
    /// writing or the audit key is created: a read-only existence
    /// check decides first, so a missing
    /// target fails as not found with no writable store open and
    /// no audit key created. Only when that check cannot judge
    /// the store (an unrecovered journal, WAL content with no
    /// index, and the like) does the writable open decide, and
    /// even then the audit key waits until the target is
    /// confirmed in the opened store. Every other failure here is
    /// a `Daemon::start` failure, so the caller reports it as
    /// one. The lock is held until this value is dropped.
    pub fn begin(data_dir: &Path, target: &SessionId) -> Result<Self, SessionError> {
        std::fs::create_dir_all(data_dir)
            .map_err(|e| SessionError::Locked(format!("daemon data dir: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700));
        }
        let lock_path = data_dir.join("daemon.lock");
        let lock_file = open_lock_file_guarded(&lock_path)
            .map_err(|e| SessionError::Locked(format!("daemon lock file: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = lock_file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        lock_file
            .try_lock_exclusive()
            .map_err(|_| SessionError::Locked("daemon".to_owned()))?;
        let db_path = data_dir.join("whandlr.db");
        // Confirm the target before the writable open: opening
        // the store runs maintenance and creating the audit key
        // writes a file, and neither may happen for a session
        // that does not exist. The read-only check writes
        // nothing, and under the daemon lock no daemon can add or
        // remove the session between the check and the change. An
        // unjudgeable store defers to the writable open below,
        // which is the only way to decide there; the target is
        // then confirmed in the opened store before the audit
        // key is created, so a missing target still creates no
        // key.
        if Store::session_exists_read_only(&db_path, target) == Some(false) {
            return Err(SessionError::NotFound);
        }
        let store = Store::open(&db_path)?;
        if store.session(target)?.is_none() {
            return Err(SessionError::NotFound);
        }
        let audit_key = load_or_create_audit_key(data_dir)?;
        Ok(Self {
            store,
            audit_key,
            daemon_lock_file: lock_file,
            target: target.clone(),
        })
    }

    /// Change the trusted owner of the session `begin` confirmed,
    /// with the exact checks, LID derivation, store write, and
    /// audit row `Daemon::set_owner` performs for that session,
    /// and no write to any other session. The caller is always
    /// local: this runs in-process from the CLI, never over REST
    /// or MCP.
    pub fn set_owner(
        &self,
        new_owner: &Jid,
        confirmation: &Confirmation,
    ) -> Result<(), SessionError> {
        let id = &self.target;
        self.store.session(id)?.ok_or(SessionError::NotFound)?;
        let pn = pn_form(new_owner).ok_or_else(|| {
            SessionError::Validation(
                "the trusted owner must be a phone number (user) JID".to_owned(),
            )
        })?;
        if let Err(err) =
            Daemon::validate_confirmation(&Caller::Local, "owner_change", confirmation, pn.as_str())
        {
            let entry =
                deny_audit_entry(&Caller::Local, id, "owner_change", &pn.masked(), err.code());
            if let Err(write_err) = self.store.append_audit(&entry) {
                tracing::warn!("writing a deny audit entry failed: {write_err}");
            }
            return Err(err);
        }
        // The same audited store write the daemon gate performs:
        // the LID is derived from history inside the transaction
        // (an unambiguous mapping adopts its one LID; with several
        // historical LIDs a different new owner starts with no LID
        // and the next live bind presents the current one), and
        // the success audit row commits in that same transaction,
        // naming both owners masked, old first. When the audit
        // write fails, the change rolls back and the error
        // surfaces instead of reporting a changed owner with no
        // row.
        let entry = owner_change_audit_entry(&Caller::Local, id, &self.audit_key);
        self.store.set_owner_deriving_lid_audited(id, &pn, &entry)?;
        Ok(())
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // Unlock explicitly, not only by closing on drop: flock
        // rides the open file description, so a child forked
        // while the daemon ran inherits a duplicate descriptor
        // that would keep a close-only release locked until it
        // execs or exits, refusing a successor in between.
        // Shutdown already unlocked; unlocking again is a no-op.
        let _ = self.daemon_lock_file.unlock();
    }
}

impl Drop for OfflineOwnerChange {
    fn drop(&mut self) {
        let _ = self.daemon_lock_file.unlock();
    }
}

/// Build the success audit row for an owner change. The target is
/// left empty here: the store fills it inside the change
/// transaction from the previous owner it reads there, so the row
/// names the owner the change actually replaced.
fn owner_change_audit_entry(caller: &Caller, id: &SessionId, audit_key: &[u8; 32]) -> AuditEntry {
    AuditEntry {
        id: 0,
        ts_unix: now_unix(),
        caller: caller.label(),
        session: id.as_str().to_owned(),
        action: "owner_change".to_owned(),
        target: String::new(),
        content_hash: content_hash(audit_key, "owner_change"),
        decision: "allow".to_owned(),
        result: "done".to_owned(),
        operation_id: None,
    }
}

/// Build the deny audit row `Daemon::audit_deny` writes: `target`
/// must already be masked when it names a principal. There is no
/// content and no operation for a denied call, so the hash stays
/// empty and the operation id stays `None`; `result` carries the
/// denial error code.
fn deny_audit_entry(
    caller: &Caller,
    id: &SessionId,
    action: &str,
    target: &str,
    result: &str,
) -> AuditEntry {
    AuditEntry {
        id: 0,
        ts_unix: now_unix(),
        caller: caller.label(),
        session: id.as_str().to_owned(),
        action: action.to_owned(),
        target: target.to_owned(),
        content_hash: String::new(),
        decision: "deny".to_owned(),
        result: result.to_owned(),
        operation_id: None,
    }
}

impl Daemon {
    async fn read_value<T>(
        &self,
        caller: &Caller,
        id: &SessionId,
        build: impl FnOnce(oneshot::Sender<Result<T, WaError>>) -> Command,
    ) -> Result<T, SessionError> {
        self.check_read_and_rate(caller, id)?;
        self.ensure_ready(id)?;
        self.call_value(id, build).await
    }

    async fn light_unit(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        build: impl FnOnce(oneshot::Sender<Result<(), WaError>>) -> Command,
    ) -> Result<(), SessionError> {
        self.check_write_only(caller, id, chat, WriteClass::Light, false)?;
        self.ensure_ready(id)?;
        self.call_unit(id, build).await
    }

    async fn ephemeral_unit(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        build: impl FnOnce(oneshot::Sender<Result<(), WaError>>) -> Command,
    ) -> Result<(), SessionError> {
        self.check_write_only(caller, id, chat, WriteClass::Ephemeral, false)?;
        self.ensure_ready(id)?;
        self.call_unit(id, build).await
    }

    async fn global_light_unit(
        &self,
        caller: &Caller,
        id: &SessionId,
        build: impl FnOnce(oneshot::Sender<Result<(), WaError>>) -> Command,
    ) -> Result<(), SessionError> {
        self.check_global_write(caller, id, WriteClass::Light, false)?;
        self.ensure_ready(id)?;
        self.call_unit(id, build).await
    }

    async fn global_light_value<T>(
        &self,
        caller: &Caller,
        id: &SessionId,
        build: impl FnOnce(oneshot::Sender<Result<T, WaError>>) -> Command,
    ) -> Result<T, SessionError> {
        self.check_global_write(caller, id, WriteClass::Light, false)?;
        self.ensure_ready(id)?;
        self.call_value(id, build).await
    }

    async fn confirmed_unit(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        confirmed: bool,
        action: &str,
        build: impl FnOnce(oneshot::Sender<Result<(), WaError>>) -> Command,
    ) -> Result<(), SessionError> {
        self.check_write_only(caller, id, chat, WriteClass::Confirmed, confirmed)?;
        self.ensure_ready(id)?;
        let hash = content_hash(&self.audit_key, action);
        self.call_unit(id, build).await?;
        self.audit(caller, id, action, chat, &hash, "done", None);
        Ok(())
    }

    async fn confirmed_value<T>(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        confirmed: bool,
        action: &str,
        build: impl FnOnce(oneshot::Sender<Result<T, WaError>>) -> Command,
    ) -> Result<T, SessionError> {
        self.check_write_only(caller, id, chat, WriteClass::Confirmed, confirmed)?;
        self.ensure_ready(id)?;
        let hash = content_hash(&self.audit_key, action);
        let value = self.call_value(id, build).await?;
        self.audit(caller, id, action, chat, &hash, "done", None);
        Ok(value)
    }

    async fn global_confirmed_unit(
        &self,
        caller: &Caller,
        id: &SessionId,
        target: &str,
        confirmed: bool,
        action: &str,
        build: impl FnOnce(oneshot::Sender<Result<(), WaError>>) -> Command,
    ) -> Result<(), SessionError> {
        self.check_global_write(caller, id, WriteClass::Confirmed, confirmed)?;
        self.ensure_ready(id)?;
        let hash = content_hash(&self.audit_key, action);
        self.call_unit(id, build).await?;
        self.audit_target(caller, id, action, target, &hash, "done", None);
        Ok(())
    }

    /// Shared body for the confirmed, idempotent sends: replay, policy and
    /// rate for the policy chat (or the global gate when there is no chat),
    /// readiness, the actor call, then receipt storage and audit.
    #[allow(clippy::too_many_arguments)]
    async fn confirmed_send(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        policy_chat: Option<&Jid>,
        receipt_chat: &Jid,
        confirmed: bool,
        action: &str,
        hash: &str,
        build: impl FnOnce(oneshot::Sender<Result<SendOutcome, WaError>>) -> Command,
    ) -> Result<SendReceipt, SessionError> {
        self.session_record(id)?;
        if !caller.can_access(id) {
            return Err(self.disguised_chat(caller, id, action, receipt_chat));
        }
        if let Some(receipt) = self.claim_send_operation(id, op, hash)? {
            return Ok(receipt);
        }
        self.confirmed_send_claimed(
            caller,
            id,
            op,
            policy_chat,
            receipt_chat,
            confirmed,
            action,
            hash,
            build,
        )
        .await
    }

    /// Body of `confirmed_send` for an operation the caller has
    /// already claimed with `claim_send_operation`: policy and rate,
    /// readiness, the actor call, then receipt storage and audit.
    /// Callers that must validate something (for example a media
    /// file) after the claim but before the send use this entry
    /// point, releasing the claim themselves when that validation
    /// fails.
    #[allow(clippy::too_many_arguments)]
    async fn confirmed_send_claimed(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        policy_chat: Option<&Jid>,
        receipt_chat: &Jid,
        confirmed: bool,
        action: &str,
        hash: &str,
        build: impl FnOnce(oneshot::Sender<Result<SendOutcome, WaError>>) -> Command,
    ) -> Result<SendReceipt, SessionError> {
        let policy_result = match policy_chat {
            Some(chat) => {
                self.check_write_and_rate(caller, id, chat, WriteClass::Confirmed, confirmed)
            }
            None => self.check_global_write(caller, id, WriteClass::Confirmed, confirmed),
        };
        if let Err(err) = policy_result {
            self.fail_claimed_operation(id, op);
            return Err(err);
        }
        if let Err(err) = self.ensure_ready(id) {
            self.fail_claimed_operation(id, op);
            return Err(err);
        }
        let result = match self.send_command(id, build).await {
            Ok(result) => result,
            Err(err) => {
                self.uncertain_claimed_operation(caller, id, op, action, receipt_chat, hash);
                return Err(err);
            }
        };
        match result {
            Ok(outcome) => {
                self.write_succeeded(caller, id, op, action, receipt_chat, hash, &outcome)
            }
            Err(err) => {
                self.write_failed(caller, id, op, action, receipt_chat, hash, &err);
                Err(SessionError::from(err))
            }
        }
    }

    fn status_chat() -> Result<Jid, SessionError> {
        Jid::parse("status@broadcast")
            .map_err(|e| SessionError::Validation(format!("status chat: {e}")))
    }

    // ---- Reads -------------------------------------------------------

    pub async fn own_info(&self, caller: &Caller, id: &SessionId) -> Result<OwnInfo, SessionError> {
        self.read_value(caller, id, |reply| Command::OwnInfo { reply })
            .await
    }

    pub fn configured_owner(&self) -> &OwnerConfig {
        &self.cfg.owner
    }

    pub async fn identity_context(
        &self,
        caller: &Caller,
        id: &SessionId,
    ) -> Result<IdentityContext, SessionError> {
        let own = self.own_info(caller, id).await?;
        let owner = self.cfg.owner.clone();
        let own_is_configured_owner = owner.jid().map(|_| {
            owner.is_owner(&own.jid) || own.lid.as_ref().is_some_and(|lid| owner.is_owner(lid))
        });
        Ok(IdentityContext {
            jid: own.jid,
            lid: own.lid,
            name: own.name,
            phone: own.phone,
            configured_owner: owner,
            own_is_configured_owner,
        })
    }

    pub async fn contact_check(
        &self,
        caller: &Caller,
        id: &SessionId,
        phone: &str,
    ) -> Result<RegisteredCheck, SessionError> {
        if phone.trim().is_empty() {
            return Err(SessionError::Validation(
                "phone must not be empty".to_owned(),
            ));
        }
        let phone_owned = phone.to_owned();
        self.read_value(caller, id, |reply| Command::ContactCheck {
            phone: phone_owned,
            reply,
        })
        .await
    }

    pub async fn contact_info(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
    ) -> Result<ContactInfo, SessionError> {
        let jid_owned = jid.clone();
        self.read_value(caller, id, |reply| Command::ContactInfo {
            jid: jid_owned,
            reply,
        })
        .await
    }

    pub async fn contact_about(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
    ) -> Result<Option<String>, SessionError> {
        let jid_owned = jid.clone();
        self.read_value(caller, id, |reply| Command::ContactAbout {
            jid: jid_owned,
            reply,
        })
        .await
    }

    pub async fn contact_picture(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
    ) -> Result<Option<String>, SessionError> {
        let jid_owned = jid.clone();
        self.read_value(caller, id, |reply| Command::ContactPicture {
            jid: jid_owned,
            reply,
        })
        .await
    }

    pub async fn contact_devices(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
    ) -> Result<Vec<Jid>, SessionError> {
        let jid_owned = jid.clone();
        self.read_value(caller, id, |reply| Command::ContactDevices {
            jid: jid_owned,
            reply,
        })
        .await
    }

    pub async fn download_media(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        message_id: &MessageId,
    ) -> Result<MediaDownload, SessionError> {
        let chat_owned = chat.clone();
        let message_owned = message_id.clone();
        self.read_value(caller, id, |reply| Command::DownloadMedia {
            chat: chat_owned,
            message_id: message_owned,
            reply,
        })
        .await
    }

    pub async fn catalog_product(
        &self,
        caller: &Caller,
        id: &SessionId,
        business: &Jid,
        product_id: &str,
    ) -> Result<CatalogProduct, SessionError> {
        let business_owned = business.clone();
        let product_owned = product_id.to_owned();
        self.read_value(caller, id, |reply| Command::CatalogProduct {
            business: business_owned,
            product_id: product_owned,
            reply,
        })
        .await
    }

    pub async fn newsletter_list(
        &self,
        caller: &Caller,
        id: &SessionId,
    ) -> Result<Vec<NewsletterInfo>, SessionError> {
        self.read_value(caller, id, |reply| Command::NewsletterList { reply })
            .await
    }

    pub async fn newsletter_info(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
    ) -> Result<NewsletterInfo, SessionError> {
        let jid_owned = jid.clone();
        self.read_value(caller, id, |reply| Command::NewsletterInfo {
            jid: jid_owned,
            reply,
        })
        .await
    }

    pub async fn group_invite_link(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
    ) -> Result<String, SessionError> {
        let group_owned = group.clone();
        self.read_value(caller, id, |reply| Command::GroupInviteLink {
            group: group_owned,
            revoke: false,
            reply,
        })
        .await
    }

    pub async fn group_participants(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
    ) -> Result<Vec<GroupParticipant>, SessionError> {
        Ok(self.group_info(caller, id, group).await?.participants)
    }

    pub async fn group_admins(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
    ) -> Result<Vec<GroupParticipant>, SessionError> {
        Ok(self
            .group_participants(caller, id, group)
            .await?
            .into_iter()
            .filter(|participant| participant.is_admin)
            .collect())
    }

    pub fn group_list(
        &self,
        caller: &Caller,
        id: &SessionId,
    ) -> Result<Vec<ChatSummary>, SessionError> {
        Ok(self
            .group_list_page(caller, id, Some(MAX_PAGE_SIZE as i64), None)?
            .items)
    }

    /// Groups are ordered by group JID ascending. See docs/pagination.md.
    pub fn group_list_page(
        &self,
        caller: &Caller,
        id: &SessionId,
        limit: Option<i64>,
        cursor: Option<&str>,
    ) -> Result<Page<ChatSummary>, SessionError> {
        self.check_read_and_rate(caller, id)?;
        let limit = effective_limit(limit, PAGE_DEFAULT_GROUPS);
        Ok(self
            .store
            .list_chats_by_jid_page(id, Some(true), None, limit, cursor)?)
    }

    /// Contacts are the direct chats a session knows, optionally filtered
    /// by a name or JID query, ordered by JID ascending. See
    /// docs/pagination.md.
    pub fn contact_search_page(
        &self,
        caller: &Caller,
        id: &SessionId,
        query: Option<&str>,
        limit: Option<i64>,
        cursor: Option<&str>,
    ) -> Result<Page<ChatSummary>, SessionError> {
        self.check_read_and_rate(caller, id)?;
        let limit = effective_limit(limit, PAGE_DEFAULT_CONTACTS);
        Ok(self
            .store
            .list_chats_by_jid_page(id, Some(false), query, limit, cursor)?)
    }

    pub fn chat_get(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
    ) -> Result<ChatSummary, SessionError> {
        self.check_read_and_rate(caller, id)?;
        // Page through every stored chat with the store cursor instead
        // of scanning only the first page.
        let mut cursor: Option<String> = None;
        loop {
            let page =
                self.store
                    .list_chats_page(id, MAX_PAGE_SIZE, false, None, cursor.as_deref())?;
            if let Some(found) = page.items.into_iter().find(|chat| &chat.jid == jid) {
                return Ok(found);
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => return Err(SessionError::ChatNotFound),
            }
        }
    }

    pub fn message_get(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        message_id: &MessageId,
    ) -> Result<NormalizedMessage, SessionError> {
        self.check_read_and_rate(caller, id)?;
        self.store
            .get_message(id, chat, message_id)?
            .ok_or(SessionError::MessageNotFound)
    }

    // ---- Light writes --------------------------------------------------

    pub async fn chat_archive(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
        archived: bool,
    ) -> Result<(), SessionError> {
        let jid_owned = jid.clone();
        self.light_unit(caller, id, jid, |reply| Command::ChatArchive {
            jid: jid_owned,
            archived,
            reply,
        })
        .await
    }

    pub async fn chat_pin(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
        pinned: bool,
    ) -> Result<(), SessionError> {
        let jid_owned = jid.clone();
        self.light_unit(caller, id, jid, |reply| Command::ChatPin {
            jid: jid_owned,
            pinned,
            reply,
        })
        .await
    }

    pub async fn chat_mute(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
        muted: bool,
        until_ms: Option<i64>,
    ) -> Result<(), SessionError> {
        let jid_owned = jid.clone();
        self.light_unit(caller, id, jid, |reply| Command::ChatMute {
            jid: jid_owned,
            muted,
            until_ms,
            reply,
        })
        .await
    }

    pub async fn chat_lock(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
        locked: bool,
    ) -> Result<(), SessionError> {
        let jid_owned = jid.clone();
        self.light_unit(caller, id, jid, |reply| Command::ChatLock {
            jid: jid_owned,
            locked,
            reply,
        })
        .await
    }

    pub async fn chat_set_ephemeral(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
        seconds: u32,
    ) -> Result<(), SessionError> {
        let jid_owned = jid.clone();
        self.light_unit(caller, id, jid, |reply| Command::ChatSetEphemeral {
            jid: jid_owned,
            seconds,
            reply,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn pin_message(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        message_id: &MessageId,
        pinned: bool,
        duration_days: Option<u32>,
    ) -> Result<(), SessionError> {
        self.check_write_only(caller, id, chat, WriteClass::Light, false)?;
        self.ensure_ready(id)?;
        let target = self.resolve_target(id, chat, message_id)?;
        let chat_owned = chat.clone();
        let message_owned = message_id.clone();
        self.light_unit(caller, id, chat, |reply| Command::PinMessage {
            chat: chat_owned,
            message_id: message_owned,
            target,
            pinned,
            duration_days,
            reply,
        })
        .await
    }

    pub async fn star_message(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: &Jid,
        message_id: &MessageId,
        starred: bool,
    ) -> Result<(), SessionError> {
        self.check_write_only(caller, id, chat, WriteClass::Light, false)?;
        self.ensure_ready(id)?;
        let target = self.resolve_target(id, chat, message_id)?;
        let chat_owned = chat.clone();
        let message_owned = message_id.clone();
        self.light_unit(caller, id, chat, |reply| Command::StarMessage {
            chat: chat_owned,
            message_id: message_owned,
            target,
            starred,
            reply,
        })
        .await
    }

    pub async fn group_add_participants(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
        participants: &[Jid],
        confirmed: bool,
    ) -> Result<(), SessionError> {
        let group_owned = group.clone();
        let participants_owned = participants.to_vec();
        self.confirmed_unit(
            caller,
            id,
            group,
            confirmed,
            "group_add_participants",
            |reply| Command::GroupAddParticipants {
                group: group_owned,
                participants: participants_owned,
                reply,
            },
        )
        .await
    }

    pub async fn group_set_admin(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
        participants: &[Jid],
        admin: bool,
        confirmed: bool,
    ) -> Result<(), SessionError> {
        let action = if admin {
            "group_promote_participants"
        } else {
            "group_demote_participants"
        };
        let group_owned = group.clone();
        let participants_owned = participants.to_vec();
        self.confirmed_unit(caller, id, group, confirmed, action, |reply| {
            Command::GroupSetAdmin {
                group: group_owned,
                participants: participants_owned,
                admin,
                reply,
            }
        })
        .await
    }

    pub async fn group_set_subject(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
        subject: &str,
    ) -> Result<(), SessionError> {
        if subject.trim().is_empty() {
            return Err(SessionError::Validation(
                "group subject must not be empty".to_owned(),
            ));
        }
        let group_owned = group.clone();
        let subject_owned = subject.to_owned();
        self.light_unit(caller, id, group, |reply| Command::GroupSetSubject {
            group: group_owned,
            subject: subject_owned,
            reply,
        })
        .await
    }

    pub async fn group_set_description(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
        description: &str,
    ) -> Result<(), SessionError> {
        let group_owned = group.clone();
        let description_owned = description.to_owned();
        self.light_unit(caller, id, group, |reply| Command::GroupSetDescription {
            group: group_owned,
            description: description_owned,
            reply,
        })
        .await
    }

    pub async fn group_set_announce(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
        announce: bool,
        confirmed: bool,
    ) -> Result<(), SessionError> {
        let group_owned = group.clone();
        self.confirmed_unit(
            caller,
            id,
            group,
            confirmed,
            "group_set_announce",
            |reply| Command::GroupSetAnnounce {
                group: group_owned,
                announce,
                reply,
            },
        )
        .await
    }

    pub async fn group_set_locked(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
        locked: bool,
        confirmed: bool,
    ) -> Result<(), SessionError> {
        let group_owned = group.clone();
        self.confirmed_unit(caller, id, group, confirmed, "group_set_locked", |reply| {
            Command::GroupSetLocked {
                group: group_owned,
                locked,
                reply,
            }
        })
        .await
    }

    pub async fn group_revoke_invite_link(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
        confirmed: bool,
    ) -> Result<String, SessionError> {
        let group_owned = group.clone();
        self.confirmed_value(
            caller,
            id,
            group,
            confirmed,
            "group_revoke_invite_link",
            |reply| Command::GroupInviteLink {
                group: group_owned,
                revoke: true,
                reply,
            },
        )
        .await
    }

    pub async fn group_join(
        &self,
        caller: &Caller,
        id: &SessionId,
        target: &str,
        confirmed: bool,
    ) -> Result<GroupJoinOutcome, SessionError> {
        if target.trim().is_empty() {
            return Err(SessionError::Validation(
                "group join target must not be empty".to_owned(),
            ));
        }
        match Jid::parse(target) {
            Ok(parsed) => {
                self.check_write_only(caller, id, &parsed, WriteClass::Confirmed, confirmed)?;
            }
            Err(_) => {
                self.check_global_write(caller, id, WriteClass::Confirmed, confirmed)?;
            }
        }
        self.ensure_ready(id)?;
        let target_owned = target.to_owned();
        let outcome = self
            .call_value(id, |reply| Command::GroupJoin {
                target: target_owned,
                reply,
            })
            .await?;
        // Membership is the listing source: a joined group is
        // recorded at join time, before any message exists in it.
        // A join still waiting for admin approval is not membership
        // yet, so it is only recorded once a later fetch or message
        // proves it.
        if !outcome.pending_approval {
            if let Err(err) = self.store.ensure_chat(id, &outcome.group) {
                tracing::warn!("recording a joined group failed: {err}");
            }
        }
        let hash = content_hash(&self.audit_key, "group_join");
        self.audit(
            caller,
            id,
            "group_join",
            &outcome.group,
            &hash,
            "done",
            None,
        );
        Ok(outcome)
    }

    pub async fn presence_set(
        &self,
        caller: &Caller,
        id: &SessionId,
        available: bool,
    ) -> Result<(), SessionError> {
        self.global_light_unit(caller, id, |reply| Command::PresenceSet {
            available,
            reply,
        })
        .await
    }

    pub async fn quick_reply_save(
        &self,
        caller: &Caller,
        id: &SessionId,
        reply_id: Option<&str>,
        shortcut: &str,
        text: &str,
    ) -> Result<QuickReplyInfo, SessionError> {
        if shortcut.trim().is_empty() || text.is_empty() {
            return Err(SessionError::Validation(
                "quick reply shortcut and text must not be empty".to_owned(),
            ));
        }
        let id_owned = reply_id.map(|value| value.to_owned());
        let shortcut_owned = shortcut.to_owned();
        let text_owned = text.to_owned();
        self.global_light_value(caller, id, |reply| Command::QuickReplySave {
            id: id_owned,
            shortcut: shortcut_owned,
            text: text_owned,
            reply,
        })
        .await
    }

    pub async fn label_save(
        &self,
        caller: &Caller,
        id: &SessionId,
        label_id: Option<&str>,
        name: &str,
        color: Option<i64>,
    ) -> Result<LabelInfo, SessionError> {
        if name.trim().is_empty() {
            return Err(SessionError::Validation(
                "label name must not be empty".to_owned(),
            ));
        }
        let id_owned = label_id.map(|value| value.to_owned());
        let name_owned = name.to_owned();
        self.global_light_value(caller, id, |reply| Command::LabelSave {
            id: id_owned,
            name: name_owned,
            color,
            reply,
        })
        .await
    }

    pub async fn label_assign(
        &self,
        caller: &Caller,
        id: &SessionId,
        label_id: &str,
        chat: &Jid,
        assigned: bool,
    ) -> Result<(), SessionError> {
        let label_owned = label_id.to_owned();
        let chat_owned = chat.clone();
        self.light_unit(caller, id, chat, |reply| Command::LabelAssign {
            label_id: label_owned,
            chat: chat_owned,
            assigned,
            reply,
        })
        .await
    }

    pub async fn newsletter_subscribe(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
    ) -> Result<(), SessionError> {
        let jid_owned = jid.clone();
        self.light_unit(caller, id, jid, |reply| Command::NewsletterSubscribe {
            jid: jid_owned,
            reply,
        })
        .await
    }

    pub async fn newsletter_unsubscribe(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
    ) -> Result<(), SessionError> {
        let jid_owned = jid.clone();
        self.light_unit(caller, id, jid, |reply| Command::NewsletterUnsubscribe {
            jid: jid_owned,
            reply,
        })
        .await
    }

    // ---- Ephemeral writes ----------------------------------------------

    pub async fn presence_subscribe(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
    ) -> Result<(), SessionError> {
        let jid_owned = jid.clone();
        self.ephemeral_unit(caller, id, jid, |reply| Command::PresenceSubscribe {
            jid: jid_owned,
            reply,
        })
        .await
    }

    pub async fn send_recording(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
        recording: bool,
    ) -> Result<(), SessionError> {
        let jid_owned = jid.clone();
        self.ephemeral_unit(caller, id, jid, |reply| Command::SendRecording {
            jid: jid_owned,
            recording,
            reply,
        })
        .await
    }

    pub async fn chat_mark_unread(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
    ) -> Result<usize, SessionError> {
        self.check_write_only(caller, id, jid, WriteClass::Light, false)?;
        self.ensure_ready(id)?;
        let jid_owned = jid.clone();
        self.call_unit(id, |reply| Command::ChatSetReadState {
            jid: jid_owned,
            read: false,
            reply,
        })
        .await?;
        Ok(self.store.mark_chat_unread(id, jid)?)
    }

    // ---- Confirmed writes ------------------------------------------------

    pub async fn chat_delete(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
        confirmation: Confirmation,
    ) -> Result<(), SessionError> {
        self.session_record(id)?;
        if !caller.can_access(id) {
            return Err(self.disguised_chat(caller, id, "write", jid));
        }
        self.check_confirmation(
            caller,
            id,
            "chat_delete",
            &confirmation,
            jid.as_str(),
            &jid.masked(),
        )?;
        let jid_owned = jid.clone();
        self.confirmed_unit(caller, id, jid, true, "chat_delete", |reply| {
            Command::ChatDelete {
                jid: jid_owned,
                reply,
            }
        })
        .await?;
        self.store.delete_chat(id, jid)?;
        Ok(())
    }

    pub async fn chat_clear(
        &self,
        caller: &Caller,
        id: &SessionId,
        jid: &Jid,
        confirmation: Confirmation,
    ) -> Result<usize, SessionError> {
        self.session_record(id)?;
        if !caller.can_access(id) {
            return Err(self.disguised_chat(caller, id, "write", jid));
        }
        self.check_confirmation(
            caller,
            id,
            "chat_clear",
            &confirmation,
            jid.as_str(),
            &jid.masked(),
        )?;
        let jid_owned = jid.clone();
        self.confirmed_unit(caller, id, jid, true, "chat_clear", |reply| {
            Command::ChatClear {
                jid: jid_owned,
                reply,
            }
        })
        .await?;
        Ok(self.store.clear_chat(id, jid)?)
    }

    pub async fn group_remove_participants(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
        participants: &[Jid],
        confirmation: Confirmation,
    ) -> Result<(), SessionError> {
        self.session_record(id)?;
        if !caller.can_access(id) {
            return Err(self.disguised_chat(caller, id, "write", group));
        }
        self.check_confirmation(
            caller,
            id,
            "group_remove_participants",
            &confirmation,
            group.as_str(),
            &group.masked(),
        )?;
        let group_owned = group.clone();
        let participants_owned = participants.to_vec();
        self.confirmed_unit(
            caller,
            id,
            group,
            true,
            "group_remove_participants",
            |reply| Command::GroupRemoveParticipants {
                group: group_owned,
                participants: participants_owned,
                reply,
            },
        )
        .await
    }

    pub async fn group_leave(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
        confirmation: Confirmation,
    ) -> Result<(), SessionError> {
        self.session_record(id)?;
        if !caller.can_access(id) {
            return Err(self.disguised_chat(caller, id, "write", group));
        }
        self.check_confirmation(
            caller,
            id,
            "group_leave",
            &confirmation,
            group.as_str(),
            &group.masked(),
        )?;
        let group_owned = group.clone();
        self.confirmed_unit(caller, id, group, true, "group_leave", |reply| {
            Command::GroupLeave {
                group: group_owned,
                reply,
            }
        })
        .await?;
        // A successful leave ends membership, so the recorded chat
        // row that listed the group must go as well. Only the listing
        // row goes: leaving a group does not delete its stored
        // message history, unlike the separate chat_delete operation.
        self.store.remove_chat_listing(id, group)?;
        Ok(())
    }

    pub async fn group_set_picture(
        &self,
        caller: &Caller,
        id: &SessionId,
        group: &Jid,
        path: &str,
        confirmed: bool,
    ) -> Result<(), SessionError> {
        self.session_record(id)?;
        if !caller.can_access(id) {
            return Err(self.disguised_chat(caller, id, "write", group));
        }
        let canonical = self.validate_media_path(path)?;
        let group_owned = group.clone();
        self.confirmed_unit(caller, id, group, confirmed, "group_set_picture", |reply| {
            Command::GroupSetPicture {
                group: group_owned,
                path: canonical,
                reply,
            }
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn business_update_profile(
        &self,
        caller: &Caller,
        id: &SessionId,
        business: &Jid,
        name: Option<String>,
        description: Option<String>,
        email: Option<String>,
        websites: Vec<String>,
        confirmed: bool,
    ) -> Result<(), SessionError> {
        let business_owned = business.clone();
        self.confirmed_unit(
            caller,
            id,
            business,
            confirmed,
            "business_update_profile",
            |reply| Command::BusinessUpdateProfile {
                jid: business_owned,
                name,
                description,
                email,
                websites,
                reply,
            },
        )
        .await
    }

    pub async fn quick_reply_delete(
        &self,
        caller: &Caller,
        id: &SessionId,
        reply_id: &str,
        confirmed: bool,
    ) -> Result<(), SessionError> {
        let id_owned = reply_id.to_owned();
        self.global_confirmed_unit(
            caller,
            id,
            reply_id,
            confirmed,
            "quick_reply_delete",
            |reply| Command::QuickReplyDelete {
                id: id_owned,
                reply,
            },
        )
        .await
    }

    pub async fn label_delete(
        &self,
        caller: &Caller,
        id: &SessionId,
        label_id: &str,
        confirmed: bool,
    ) -> Result<(), SessionError> {
        let id_owned = label_id.to_owned();
        self.global_confirmed_unit(caller, id, label_id, confirmed, "label_delete", |reply| {
            Command::LabelDelete {
                id: id_owned,
                reply,
            }
        })
        .await
    }

    pub async fn group_create(
        &self,
        caller: &Caller,
        id: &SessionId,
        subject: &str,
        participants: &[Jid],
        confirmed: bool,
    ) -> Result<GroupInfo, SessionError> {
        if subject.trim().is_empty() {
            return Err(SessionError::Validation(
                "group subject must not be empty".to_owned(),
            ));
        }
        self.check_global_write(caller, id, WriteClass::Confirmed, confirmed)?;
        self.ensure_ready(id)?;
        let subject_owned = subject.to_owned();
        let participants_owned = participants.to_vec();
        let info = self
            .call_value(id, |reply| Command::GroupCreate {
                subject: subject_owned,
                participants: participants_owned,
                reply,
            })
            .await?;
        let hash = content_hash(&self.audit_key, "group_create");
        self.audit_target(
            caller,
            id,
            "group_create",
            &info.jid.masked(),
            &hash,
            "done",
            None,
        );
        self.record_group_chat(id, &info);
        Ok(info)
    }

    // ---- Confirmed sends -------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub async fn send_location(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        chat: &Jid,
        lat: f64,
        lon: f64,
        name: Option<&str>,
        confirmed: bool,
    ) -> Result<SendReceipt, SessionError> {
        if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
            return Err(SessionError::Validation(
                "latitude or longitude out of range".to_owned(),
            ));
        }
        let lat_field = lat.to_string();
        let lon_field = lon.to_string();
        let hash = operation_hash(
            &self.audit_key,
            "send_location",
            &[
                chat.as_str(),
                lat_field.as_str(),
                lon_field.as_str(),
                name.unwrap_or(""),
            ],
        );
        let chat_owned = chat.clone();
        let name_owned = name.map(|value| value.to_owned());
        self.confirmed_send(
            caller,
            id,
            op,
            Some(chat),
            chat,
            confirmed,
            "send_location",
            &hash,
            |reply| Command::SendLocation {
                chat: chat_owned,
                lat,
                lon,
                name: name_owned,
                reply,
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_contact_card(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        chat: &Jid,
        display_name: &str,
        phone: &str,
        confirmed: bool,
    ) -> Result<SendReceipt, SessionError> {
        if display_name.trim().is_empty() || phone.trim().is_empty() {
            return Err(SessionError::Validation(
                "contact card name and phone must not be empty".to_owned(),
            ));
        }
        let hash = operation_hash(
            &self.audit_key,
            "send_contact_card",
            &[chat.as_str(), display_name, phone],
        );
        let chat_owned = chat.clone();
        let name_owned = display_name.to_owned();
        let phone_owned = phone.to_owned();
        self.confirmed_send(
            caller,
            id,
            op,
            Some(chat),
            chat,
            confirmed,
            "send_contact_card",
            &hash,
            |reply| Command::SendContactCard {
                chat: chat_owned,
                name: name_owned,
                phone: phone_owned,
                reply,
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn edit_message(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        chat: &Jid,
        message_id: &MessageId,
        text: &str,
        confirmed: bool,
    ) -> Result<SendReceipt, SessionError> {
        if text.is_empty() || text.chars().count() > MAX_TEXT_CHARS {
            return Err(SessionError::Validation(
                "text is empty or too long".to_owned(),
            ));
        }
        let hash = operation_hash(
            &self.audit_key,
            "edit_message",
            &[chat.as_str(), message_id.0.as_str(), text],
        );
        let chat_owned = chat.clone();
        let message_owned = message_id.clone();
        let text_owned = text.to_owned();
        let receipt = self
            .confirmed_send(
                caller,
                id,
                op,
                Some(chat),
                chat,
                confirmed,
                "edit_message",
                &hash,
                |reply| Command::EditMessage {
                    chat: chat_owned,
                    message_id: message_owned,
                    text: text_owned,
                    reply,
                },
            )
            .await?;
        // Reflect the edit in the store: without this the stored
        // message kept its pre-edit body forever and the id the edit
        // returned fetched nothing. A replayed receipt re-applies the
        // same edit, which is a no-op the second time.
        let edit_id = receipt
            .message_id
            .as_ref()
            .map(|raw| MessageId(raw.clone()));
        // The receipt carries the edit's own ordering key when
        // the adapter reported one (the protocol timestamp the
        // send pipeline stamped on the outgoing edit); record it
        // so a delayed inbound edit made before this local edit
        // cannot revert it, while a genuinely newer inbound edit
        // still supersedes it. Without a reported key, the send
        // time is ordered at the start of its second: a receipt
        // with no finer key (including one stored before the key
        // existed, replayed after an upgrade) must not block an
        // inbound edit made later in that same second.
        let order_key = receipt
            .edit_timestamp_ms
            .unwrap_or_else(|| receipt.timestamp_unix.saturating_mul(1000));
        if let Err(err) = self.store.apply_edit_at(
            id,
            chat,
            message_id,
            text,
            edit_id.as_ref(),
            Some(order_key),
        ) {
            tracing::warn!("persisting a message edit failed: {err}");
        }
        Ok(receipt)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn forward_message(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        from_chat: &Jid,
        message_id: &MessageId,
        to_chat: &Jid,
        confirmed: bool,
    ) -> Result<SendReceipt, SessionError> {
        let hash = operation_hash(
            &self.audit_key,
            "forward_message",
            &[from_chat.as_str(), to_chat.as_str(), message_id.0.as_str()],
        );
        let from_owned = from_chat.clone();
        let message_owned = message_id.clone();
        let to_owned = to_chat.clone();
        self.confirmed_send(
            caller,
            id,
            op,
            Some(to_chat),
            to_chat,
            confirmed,
            "forward_message",
            &hash,
            |reply| Command::ForwardMessage {
                from_chat: from_owned,
                message_id: message_owned,
                to_chat: to_owned,
                reply,
            },
        )
        .await
    }

    pub async fn status_post_text(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        text: &str,
        confirmed: bool,
    ) -> Result<SendReceipt, SessionError> {
        if text.is_empty() || text.chars().count() > MAX_TEXT_CHARS {
            return Err(SessionError::Validation(
                "text is empty or too long".to_owned(),
            ));
        }
        let status = Self::status_chat()?;
        let hash = operation_hash(
            &self.audit_key,
            "status_post_text",
            &[status.as_str(), text],
        );
        let text_owned = text.to_owned();
        self.confirmed_send(
            caller,
            id,
            op,
            None,
            &status,
            confirmed,
            "status_post_text",
            &hash,
            |reply| Command::StatusPostText {
                text: text_owned,
                reply,
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn status_post_media(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        path: &str,
        caption: Option<&str>,
        confirmed: bool,
    ) -> Result<SendReceipt, SessionError> {
        self.session_record(id)?;
        if !caller.can_access(id) {
            return Err(self.disguised(caller, id, "write", ""));
        }
        // Claim and replay come before any validation of the media
        // file itself, matching send_media: a completed operation
        // replays its stored receipt even when the file has since
        // been removed.
        let status = Self::status_chat()?;
        let hash = operation_hash(
            &self.audit_key,
            "status_post_media",
            &[status.as_str(), path, caption.unwrap_or("")],
        );
        if let Some(receipt) = self.claim_send_operation(id, op, &hash)? {
            return Ok(receipt);
        }
        let claimed = |this: &Self, err: SessionError| -> SessionError {
            this.fail_claimed_operation(id, op);
            err
        };
        let canonical = match self.validate_media_path(path) {
            Ok(canonical) => canonical,
            Err(err) => return Err(claimed(self, err)),
        };
        match std::fs::metadata(&canonical) {
            Ok(metadata) if metadata.len() > MAX_MEDIA_BYTES => {
                return Err(claimed(
                    self,
                    SessionError::Validation(format!(
                        "media file exceeds the {} byte limit",
                        MAX_MEDIA_BYTES
                    )),
                ));
            }
            Ok(_) => {}
            Err(err) => {
                return Err(claimed(
                    self,
                    SessionError::Validation(format!("media file not found: {err}")),
                ));
            }
        }
        let caption_owned = caption.map(|value| value.to_owned());
        self.confirmed_send_claimed(
            caller,
            id,
            op,
            None,
            &status,
            confirmed,
            "status_post_media",
            &hash,
            |reply| Command::StatusPostMedia {
                path: canonical,
                caption: caption_owned,
                reply,
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn revoke_message(
        &self,
        caller: &Caller,
        id: &SessionId,
        op: &OperationId,
        chat: &Jid,
        message_id: &MessageId,
        confirmation: Confirmation,
    ) -> Result<(), SessionError> {
        self.session_record(id)?;
        if !caller.can_access(id) {
            return Err(self.disguised_chat(caller, id, "write", chat));
        }
        self.check_confirmation(
            caller,
            id,
            "message_revoke",
            &confirmation,
            chat.as_str(),
            &chat.masked(),
        )?;
        let hash = operation_hash(
            &self.audit_key,
            "revoke_message",
            &[chat.as_str(), message_id.0.as_str()],
        );
        match self.store.claim_operation(op, id, &hash)? {
            ClaimOutcome::Claimed => {}
            ClaimOutcome::AlreadySent(_) => return Ok(()),
            ClaimOutcome::InProgress => return Err(SessionError::OperationInProgress),
            ClaimOutcome::Uncertain => {
                return Err(SessionError::ResultUncertain(
                    "a previous attempt with this operation id has an uncertain result".to_owned(),
                ))
            }
            ClaimOutcome::PayloadMismatch => {
                return Err(SessionError::Validation(
                    "operation id was already used with a different payload".to_owned(),
                ))
            }
            ClaimOutcome::Failed => {
                if !self.store.reset_operation_in_progress(op, id)? {
                    return Err(SessionError::OperationInProgress);
                }
            }
        }
        if let Err(err) = self.check_write_and_rate(caller, id, chat, WriteClass::Confirmed, true) {
            self.fail_claimed_operation(id, op);
            return Err(err);
        }
        if let Err(err) = self.ensure_ready(id) {
            self.fail_claimed_operation(id, op);
            return Err(err);
        }
        let chat_owned = chat.clone();
        let message_owned = message_id.clone();
        let result = match self
            .send_command(id, |reply| Command::RevokeMessage {
                chat: chat_owned,
                message_id: message_owned,
                reply,
            })
            .await
        {
            Ok(result) => result,
            Err(err) => {
                self.uncertain_claimed_operation(caller, id, op, "revoke_message", chat, &hash);
                return Err(err);
            }
        };
        match result {
            Ok(()) => {
                self.store
                    .save_operation(op, id, "sent", "{\"revoked\":true}")?;
                self.audit(caller, id, "revoke_message", chat, &hash, "sent", Some(op));
                Ok(())
            }
            Err(err) => {
                self.write_failed(caller, id, op, "revoke_message", chat, &hash, &err);
                Err(SessionError::from(err))
            }
        }
    }

    // ---- Wait for new messages ------------------------------------------

    pub async fn wait_new_message(
        &self,
        caller: &Caller,
        id: &SessionId,
        chat: Option<&Jid>,
        timeout_secs: u64,
    ) -> Result<Option<NormalizedMessage>, SessionError> {
        self.check_read(caller, id)?;
        if timeout_secs == 0 || timeout_secs > 300 {
            return Err(SessionError::Validation(
                "timeout_secs must be between 1 and 300".to_owned(),
            ));
        }
        let mut receiver = self.subscribe(id).ok_or_else(|| SessionError::NotReady {
            state: self.fallback_state(id),
        })?;
        let wait = async {
            loop {
                match receiver.recv().await {
                    Ok(event) => {
                        if event.kind != EventKind::MessageNew {
                            continue;
                        }
                        if let Some(message) = event.message {
                            let matches = match chat {
                                Some(want) => {
                                    // The published event names the
                                    // canonical chat, so a filter
                                    // given in the pre-merge form
                                    // must be compared by canonical
                                    // identity, not literally: a
                                    // waiter on the linked id would
                                    // otherwise time out on a
                                    // delivery that matched before
                                    // the pairing was learned. The
                                    // comparison judges both sides
                                    // under one store view, so a
                                    // pairing learned mid-compare
                                    // cannot split an exact match,
                                    // and a wait that started before
                                    // the pairing was learned
                                    // matches once the pairing
                                    // exists.
                                    self.store.same_canonical_chat(id, want, &message.chat_jid)
                                }
                                None => true,
                            };
                            if matches {
                                return Some(message);
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        };
        match tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), wait).await {
            Ok(found) => Ok(found),
            Err(_) => Ok(None),
        }
    }

    // ---- Daemon status, doctor, session health ---------------------------

    pub fn daemon_status(&self, caller: &Caller) -> Result<DaemonStatus, SessionError> {
        // The count is scoped to the caller, like list_sessions_page:
        // a session caller must not learn how many foreign sessions
        // exist by watching the total change.
        let sessions = self
            .store
            .list_sessions()?
            .iter()
            .filter(|record| caller.can_access(&record.id))
            .count();
        Ok(DaemonStatus {
            version: whandlr_core::VERSION.to_owned(),
            uptime_secs: self.started_instant.elapsed().as_secs(),
            sessions,
            started_unix: self.started_unix,
        })
    }

    pub fn daemon_doctor(&self, caller: &Caller) -> Result<Vec<DoctorCheck>, SessionError> {
        if !matches!(caller, Caller::Admin | Caller::Local) {
            // A session caller is scoped to its own session, so its
            // denial is audited on that session through `forbidden`,
            // matching the other admin gates. This also covers MCP
            // and direct daemon callers: the REST doctor route
            // records its own pre-gate denial and never reaches this
            // call on failure, so the row is written exactly once.
            // A caller class with no session key stays a plain
            // Forbidden with no row.
            if let Caller::Session(own) = caller {
                return Err(self.forbidden(caller, own, "daemon_doctor", ""));
            }
            return Err(SessionError::Forbidden);
        }
        let mut checks = Vec::new();
        let writable = doctor_probe_writable(&self.cfg.data_dir);
        checks.push(DoctorCheck {
            name: "data_dir_writable".to_owned(),
            ok: writable,
            detail: format!("probe file under {}", self.cfg.data_dir.display()),
        });
        let records = self.store.list_sessions()?;
        let mut total_chats: usize = 0;
        let mut store_ok = true;
        for record in &records {
            match self.store.count_chats(&record.id) {
                Ok(count) => total_chats += count,
                Err(_) => store_ok = false,
            }
        }
        checks.push(DoctorCheck {
            name: "store_open".to_owned(),
            ok: store_ok,
            detail: format!("{total_chats} chats across {} sessions", records.len()),
        });
        checks.push(DoctorCheck {
            name: "daemon_lock".to_owned(),
            ok: true,
            detail: "daemon lock held by this process".to_owned(),
        });
        let summary = records
            .iter()
            .map(|record| format!("{}={}", record.id.as_str(), record.state))
            .collect::<Vec<String>>()
            .join(", ");
        checks.push(DoctorCheck {
            name: "sessions_state".to_owned(),
            ok: true,
            detail: if summary.is_empty() {
                "no sessions".to_owned()
            } else {
                summary
            },
        });
        Ok(checks)
    }

    pub fn session_health(
        &self,
        caller: &Caller,
        id: &SessionId,
    ) -> Result<SessionHealth, SessionError> {
        self.check_read(caller, id)?;
        let view = self.session_view(id)?;
        Ok(SessionHealth {
            adapter_state: view.state.name().to_owned(),
            stored_messages: self.store.count_messages(id)?,
            stored_chats: self.store.count_chats(id)?,
            session: view,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use whandlr_core::{PresenceKind, ReceiptKind};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const DM_JID: &str = "15550100002@s.whatsapp.net";
    const GROUP_JID: &str = "120207000000000001@g.us";
    const GROUP_SENDER_JID: &str = "15550100003@s.whatsapp.net";

    fn test_cfg(tag: &str) -> DaemonConfig {
        let dir = std::env::temp_dir().join(format!(
            "whandlr-session-{tag}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        DaemonConfig {
            media_root: dir.join("media"),
            data_dir: dir,
            max_sessions: 20,
            adapter_mode: AdapterMode::Fake,
            owner: OwnerConfig::NotConfigured,
            require_session: None,
        }
    }

    fn sid(raw: &str) -> Result<SessionId, Box<dyn std::error::Error>> {
        Ok(SessionId::new(raw)?)
    }

    #[cfg(unix)]
    fn mountinfo_line(mount_point: &[u8]) -> Vec<u8> {
        let mut line = b"36 25 8:1 / ".to_vec();
        line.extend_from_slice(mount_point);
        line.extend_from_slice(b" rw,relatime shared:1 - ext4 /dev/sda1 rw\n");
        line
    }

    #[cfg(unix)]
    #[test]
    fn mount_point_with_non_breaking_space_under_target_is_detected() {
        let canonical = PathBuf::from("/data\u{00a0}dir/sessions/alpha");
        let mountinfo = mountinfo_line("/data\u{00a0}dir/sessions/alpha/inner".as_bytes());
        assert_eq!(
            mount_point_under(&mountinfo, &canonical),
            Some(PathBuf::from("/data\u{00a0}dir/sessions/alpha/inner"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn mount_point_with_em_space_under_target_is_detected() {
        let canonical = PathBuf::from("/data\u{2003}dir/sessions/alpha");
        let mountinfo = mountinfo_line("/data\u{2003}dir/sessions/alpha".as_bytes());
        assert_eq!(
            mount_point_under(&mountinfo, &canonical),
            Some(PathBuf::from("/data\u{2003}dir/sessions/alpha"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_mount_elsewhere_does_not_hide_mount_under_target() {
        let canonical = PathBuf::from("/data/sessions/alpha");
        let mut mountinfo = mountinfo_line(b"/mnt/\xffunrelated");
        assert_eq!(mount_point_under(&mountinfo, &canonical), None);
        mountinfo.extend_from_slice(&mountinfo_line(b"/data/sessions/alpha/inner"));
        assert_eq!(
            mount_point_under(&mountinfo, &canonical),
            Some(PathBuf::from("/data/sessions/alpha/inner"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn kernel_escaped_ascii_whitespace_in_mount_point_is_detected() {
        let canonical = PathBuf::from("/data dir/sessions/alpha");
        let mountinfo = mountinfo_line(b"/data\\040dir/sessions/alpha/inner");
        assert_eq!(
            mount_point_under(&mountinfo, &canonical),
            Some(PathBuf::from("/data dir/sessions/alpha/inner"))
        );
        let canonical = PathBuf::from("/data\tdir\\back/sessions/alpha");
        let mountinfo = mountinfo_line(b"/data\\011dir\\134back/sessions/alpha/inner");
        assert_eq!(
            mount_point_under(&mountinfo, &canonical),
            Some(PathBuf::from("/data\tdir\\back/sessions/alpha/inner"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_target_path_mount_is_detected() {
        use std::os::unix::ffi::OsStrExt;
        let canonical = PathBuf::from(std::ffi::OsStr::from_bytes(b"/data/\xffdir/sessions/alpha"));
        let mountinfo = mountinfo_line(b"/data/\xffdir/sessions/alpha/inner");
        let expected = PathBuf::from(std::ffi::OsStr::from_bytes(
            b"/data/\xffdir/sessions/alpha/inner",
        ));
        assert_eq!(mount_point_under(&mountinfo, &canonical), Some(expected));
    }

    #[cfg(unix)]
    #[test]
    fn mount_outside_target_is_not_reported() {
        let canonical = PathBuf::from("/data/sessions/alpha");
        let mut mountinfo = mountinfo_line(b"/data/sessions/alpha-two/inner");
        mountinfo.extend_from_slice(&mountinfo_line(b"/data/sessions"));
        mountinfo.extend_from_slice(&mountinfo_line(b"/"));
        assert_eq!(mount_point_under(&mountinfo, &canonical), None);
    }

    fn audit_key_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "whandlr-audit-key-{tag}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn audit_key_regular_file_loads_exactly() {
        let dir = audit_key_dir("regular");
        let hex: String = [7u8; 32].iter().map(|b| format!("{b:02x}")).collect();
        std::fs::write(dir.join("audit.key"), &hex).unwrap();
        let key = load_or_create_audit_key(&dir).unwrap();
        assert_eq!(key, [7u8; 32]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_key_missing_file_is_created_and_reloaded() {
        let dir = audit_key_dir("create");
        let key = load_or_create_audit_key(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("audit.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let reloaded = load_or_create_audit_key(&dir).unwrap();
        assert_eq!(key, reloaded);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_content_hash_is_stable_and_keyed_per_data_dir() {
        let dir = audit_key_dir("content-hash");
        let first = audit_content_hash(&dir, "token_create").unwrap();
        assert!(!first.is_empty());
        assert_eq!(first, audit_content_hash(&dir, "token_create").unwrap());
        assert_eq!(
            first,
            content_hash(&load_or_create_audit_key(&dir).unwrap(), "token_create"),
            "the helper must match the daemon's own hash for the same key"
        );
        let other = audit_key_dir("content-hash-other");
        assert_ne!(
            first,
            audit_content_hash(&other, "token_create").unwrap(),
            "different data dirs must hash under different keys"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other);
    }

    #[test]
    fn audit_key_concurrent_first_loads_agree_on_one_key() {
        // A CLI mint and a daemon start can create the key at the
        // same time; every concurrent first load must return the
        // same key, never an error from the losing create. The
        // handles are collected before any join, and a barrier
        // releases all workers together, so the loads really
        // compete instead of running one after another.
        let dir = std::sync::Arc::new(audit_key_dir("concurrent"));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let handles: Vec<std::thread::JoinHandle<Result<[u8; 32], SessionError>>> = (0..8)
            .map(|_| {
                let dir = std::sync::Arc::clone(&dir);
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    load_or_create_audit_key(&dir)
                })
            })
            .collect();
        let keys: Vec<[u8; 32]> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap().unwrap())
            .collect();
        let first = keys[0];
        assert!(
            keys.iter().all(|key| *key == first),
            "concurrent first loads must agree on one key: {keys:?}"
        );
        assert_eq!(load_or_create_audit_key(&dir).unwrap(), first);
        let _ = std::fs::remove_dir_all(&*dir);
    }

    #[cfg(unix)]
    #[test]
    fn audit_key_symlink_is_refused() {
        let dir = audit_key_dir("symlink");
        let foreign = dir.join("foreign.key");
        std::fs::write(&foreign, "aa".repeat(32)).unwrap();
        std::os::unix::fs::symlink(&foreign, dir.join("audit.key")).unwrap();
        let result = load_or_create_audit_key(&dir);
        assert!(
            result.is_err(),
            "a symlinked audit key must be refused, not adopted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn audit_key_fifo_is_refused_without_blocking() {
        let dir = audit_key_dir("fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(dir.join("audit.key"))
            .status()
            .unwrap();
        assert!(status.success());
        let result = load_or_create_audit_key(&dir);
        assert!(result.is_err(), "a FIFO audit key must be refused promptly");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn audit_key_hardlink_is_refused() {
        let dir = audit_key_dir("hardlink");
        let foreign = dir.join("foreign.key");
        std::fs::write(&foreign, "ab".repeat(32)).unwrap();
        std::fs::hard_link(&foreign, dir.join("audit.key")).unwrap();
        let result = load_or_create_audit_key(&dir);
        assert!(
            result.is_err(),
            "a hardlinked audit key must be refused, not adopted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Run `f` on a helper thread and return its result, or `None`
    /// when it does not finish within the bound. A planted FIFO makes
    /// the unguarded lock opens block forever, so the refusal tests
    /// must observe the attempt from another thread instead of
    /// blocking the test itself.
    #[cfg(unix)]
    fn run_bounded<T, F>(f: F) -> Option<T>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(20)).ok()
    }

    #[cfg(unix)]
    fn start_daemon_bounded(cfg: DaemonConfig) -> Option<Result<Arc<Daemon>, SessionError>> {
        run_bounded(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(Daemon::start(cfg))
        })
    }

    #[cfg(unix)]
    #[test]
    fn daemon_lock_fifo_is_refused_without_blocking() {
        let cfg = test_cfg("lock-fifo");
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(cfg.data_dir.join("daemon.lock"))
            .status()
            .unwrap();
        assert!(status.success());
        let outcome = start_daemon_bounded(cfg.clone());
        assert!(
            matches!(outcome, Some(Err(_))),
            "a FIFO daemon.lock must refuse the start promptly"
        );
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
    }

    #[cfg(unix)]
    #[test]
    fn daemon_lock_symlink_is_refused_and_victim_untouched() {
        use std::os::unix::fs::PermissionsExt;
        let cfg = test_cfg("lock-symlink");
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let victim = cfg.data_dir.join("victim");
        std::fs::write(&victim, "LOCKVICTIM").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&victim, cfg.data_dir.join("daemon.lock")).unwrap();
        let outcome = start_daemon_bounded(cfg.clone());
        assert!(
            matches!(outcome, Some(Err(_))),
            "a symlinked daemon.lock must refuse the start"
        );
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "LOCKVICTIM");
        let mode = std::fs::metadata(&victim).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644, "the victim mode must not change");
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
    }

    #[cfg(unix)]
    #[test]
    fn daemon_lock_hardlink_is_refused_and_victim_untouched() {
        use std::os::unix::fs::PermissionsExt;
        let cfg = test_cfg("lock-hardlink");
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let victim = cfg.data_dir.join("victim");
        std::fs::write(&victim, "LOCKVICTIM").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::hard_link(&victim, cfg.data_dir.join("daemon.lock")).unwrap();
        let outcome = start_daemon_bounded(cfg.clone());
        assert!(
            matches!(outcome, Some(Err(_))),
            "a hardlinked daemon.lock must refuse the start"
        );
        let mode = std::fs::metadata(&victim).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644, "the victim mode must not change");
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
    }

    #[cfg(unix)]
    #[test]
    fn daemon_start_retries_a_transiently_held_lock() {
        let cfg = test_cfg("lock-transient");
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(cfg.data_dir.join("daemon.lock"))
            .unwrap();
        lock_file.try_lock_exclusive().unwrap();
        // Let go of the lock shortly after the start begins: without
        // the retry the first attempt fails at once, with it the
        // start lands once the holder lets go. The release is
        // anchored to the startup worker itself, not to the test's
        // own clock: the worker signals when it starts, the release
        // thread then waits 50 ms, which covers runtime setup (a few
        // milliseconds) while staying inside the retry window (20
        // attempts 5 ms apart), so the first attempt certainly
        // meets the held lock and a later attempt lands after the
        // release. A fixed delay from the test start would do
        // neither: a slow runtime setup could let the first attempt
        // succeed with no contention at all, and a late release
        // could let the attempts run out first.
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let release = std::thread::spawn(move || {
            let _ = started_rx.recv();
            std::thread::sleep(std::time::Duration::from_millis(50));
            drop(lock_file);
        });
        let data_dir = cfg.data_dir.clone();
        let outcome = run_bounded(move || {
            let _ = started_tx.send(());
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let daemon = Daemon::start(cfg.clone()).await;
                if let Ok(daemon) = &daemon {
                    daemon.shutdown().await;
                }
                daemon.map(|_| ())
            })
        });
        let _ = release.join();
        assert!(
            matches!(outcome, Some(Ok(()))),
            "a daemon start must survive a lock held only briefly"
        );
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    /// Build a rollback-mode database with a hot journal left by
    /// an exited writer subprocess, and return the daemon config
    /// for its data directory, the journal path, and the committed
    /// session id. A copy of the fixture is opened writable first,
    /// to prove the fixture is a recoverable hot journal and not a
    /// corrupt database: the committed row reads back there. The
    /// hot journal is made by a writer subprocess, this test binary
    /// re-run with the database path in its environment, that writes
    /// enough to spill its page cache and then exits without closing
    /// the connection: a small write would stay in cache and leave
    /// the database file clean, and a writer that is still alive
    /// would leave the probe failing on its lock instead of on the
    /// journal.
    #[cfg(unix)]
    fn hot_journal_cfg(
        tag: &str,
    ) -> Result<(DaemonConfig, PathBuf, SessionId), Box<dyn std::error::Error>> {
        let cfg = test_cfg(tag);
        std::fs::create_dir_all(&cfg.data_dir)?;
        let data_dir = cfg.data_dir.clone();
        let db_path = data_dir.join("whandlr.db");
        let sid = SessionId::new("require-hot-journal")?;
        {
            let conn = rusqlite::Connection::open(&db_path)?;
            conn.execute_batch(
                "CREATE TABLE sessions (id TEXT PRIMARY KEY, own_jid TEXT, \
                 state TEXT NOT NULL DEFAULT 'created', autostart INTEGER NOT NULL DEFAULT 0, \
                 writes_enabled INTEGER NOT NULL DEFAULT 0, created_unix INTEGER NOT NULL DEFAULT 0); \
                 INSERT INTO sessions (id) VALUES ('require-hot-journal');",
            )?;
        }
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "tests::hot_journal_writer"])
            .env("WHANDLR_HOT_JOURNAL_DB", &db_path)
            .output()?;
        assert_eq!(
            output.status.code(),
            Some(1),
            "the writer must die uncommitted"
        );
        let journal_path = db_path.with_extension("db-journal");
        assert!(journal_path.exists(), "the writer must leave a hot journal");
        let copy_dir = data_dir.join("copy");
        std::fs::create_dir_all(&copy_dir)?;
        let copy_db = copy_dir.join("whandlr.db");
        std::fs::copy(&db_path, &copy_db)?;
        std::fs::copy(&journal_path, copy_db.with_extension("db-journal"))?;
        {
            let store = Store::open(&copy_db)?;
            assert!(
                store.session(&sid)?.is_some(),
                "a writable open must recover the journal and read the committed row"
            );
        }
        assert_eq!(
            Store::session_exists_read_only(&db_path, &sid),
            None,
            "a hot journal must leave the probe undecided"
        );
        Ok((cfg, journal_path, sid))
    }

    #[cfg(unix)]
    #[test]
    fn daemon_start_with_a_recoverable_required_store_starts() -> TestResult {
        // A rollback-mode database with a hot journal cannot be
        // read through a read-only connection, so the probe cannot
        // tell whether the required session is there. The session
        // is checked in a throwaway recovered copy instead: the
        // committed row reads back there, so the start proceeds
        // and the original store is recovered by the real open.
        // The journal file being gone afterwards proves the
        // recovery ran on the original once the session was
        // confirmed present.
        let (mut cfg, journal_path, sid) = hot_journal_cfg("require-hot-journal")?;
        let data_dir = cfg.data_dir.clone();
        cfg.require_session = Some(sid.clone());
        let daemon = start_daemon_bounded(cfg)
            .ok_or("a recoverable required store must start: no outcome")?
            .map_err(|e| format!("a recoverable required store must start: {e}"))?;
        assert!(
            daemon.store().session(&sid)?.is_some(),
            "the required session must read back after the start"
        );
        assert!(
            !journal_path.exists(),
            "the start must recover the original journal once the session is confirmed"
        );
        drop(daemon);
        let _ = std::fs::remove_dir_all(&data_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn daemon_start_with_a_missing_required_session_in_a_hot_journal_refuses_without_recovery(
    ) -> TestResult {
        // The same undecidable store, but the required session is
        // not the committed row: the recovered copy says absent,
        // so the start refuses with NotFound and the original
        // journal is left untouched, the same refusal a missing
        // target gets on a readable store.
        let (mut cfg, journal_path, _) = hot_journal_cfg("require-hot-journal-missing")?;
        let data_dir = cfg.data_dir.clone();
        cfg.require_session = Some(SessionId::new("require-missing-typo")?);
        let outcome = start_daemon_bounded(cfg);
        assert!(
            matches!(outcome, Some(Err(SessionError::NotFound))),
            "an absent session in an undecidable store must refuse as not found"
        );
        assert!(
            journal_path.exists(),
            "the refused start must not roll back the journal"
        );
        let _ = std::fs::remove_dir_all(&data_dir);
        Ok(())
    }

    /// Helper for the hot-journal test above, run only as a
    /// subprocess: when `WHANDLR_HOT_JOURNAL_DB` is set, it opens
    /// that database, spills its page cache inside a transaction,
    /// and exits without closing the connection, leaving a hot
    /// journal behind. Without the variable it does nothing, so
    /// the ordinary test run passes it by.
    #[cfg(unix)]
    #[test]
    fn hot_journal_writer() {
        let Ok(db) = std::env::var("WHANDLR_HOT_JOURNAL_DB") else {
            return;
        };
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("PRAGMA cache_size=1; BEGIN IMMEDIATE;")
            .unwrap();
        for i in 0..2000 {
            let id = format!("beta-{i:04}{}", "x".repeat(200));
            conn.execute(
                "INSERT INTO sessions (id) VALUES (?1)",
                rusqlite::params![id],
            )
            .unwrap();
        }
        std::process::exit(1);
    }

    #[cfg(unix)]
    #[test]
    fn daemon_start_with_a_missing_required_session_creates_no_store() -> TestResult {
        // A rejected owner-set must not reach the store at all:
        // refusing a target that was never stored must leave no
        // database behind, not even a freshly migrated one.
        let mut cfg = test_cfg("require-missing-no-store");
        std::fs::create_dir_all(&cfg.data_dir)?;
        let data_dir = cfg.data_dir.clone();
        cfg.require_session = Some(SessionId::new("require-missing-typo")?);
        let outcome = start_daemon_bounded(cfg);
        assert!(
            matches!(outcome, Some(Err(SessionError::NotFound))),
            "a missing required session must fail the start"
        );
        assert!(
            !data_dir.join("whandlr.db").exists(),
            "the refused start must not create the store"
        );
        let _ = std::fs::remove_dir_all(&data_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn daemon_start_with_a_missing_required_session_fails_before_side_effects() -> TestResult {
        // The owner-set pre-check runs before the daemon lock is
        // held, so it defers when a display probe holds the lock.
        // The start must recheck its required target after
        // acquiring the lock and before any initialization, or a
        // mistyped target would backfill other sessions first and
        // only then fail.
        let mut cfg = test_cfg("require-missing");
        std::fs::create_dir_all(&cfg.data_dir)?;
        let data_dir = cfg.data_dir.clone();
        let other = SessionId::new("require-missing-other")?;
        let own_pn = Jid::parse("15550100007@s.whatsapp.net")?;
        let own_lid = Jid::parse("27170734866655@lid")?;
        {
            let store = Store::open(&cfg.data_dir.join("whandlr.db"))?;
            store.register_session(&other, false)?;
            store.set_session_state(&other, "created", Some(&own_pn))?;
            store.record_lid_pn_pair(&other, &own_lid, &own_pn)?;
            assert_eq!(
                store.owner_jid(&other)?,
                None,
                "the other session must start with no owner bound"
            );
        }
        cfg.require_session = Some(SessionId::new("require-missing-typo")?);
        let outcome = start_daemon_bounded(cfg);
        assert!(
            matches!(outcome, Some(Err(SessionError::NotFound))),
            "a missing required session must fail the start"
        );
        let store = Store::open(&data_dir.join("whandlr.db"))?;
        assert_eq!(
            store.owner_jid(&other)?,
            None,
            "the failed start must not bind the other session's owner"
        );
        let _ = std::fs::remove_dir_all(&data_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn daemon_start_with_an_existing_required_session_starts() -> TestResult {
        let mut cfg = test_cfg("require-existing");
        std::fs::create_dir_all(&cfg.data_dir)?;
        let data_dir = cfg.data_dir.clone();
        let other = SessionId::new("require-existing-other")?;
        {
            let store = Store::open(&cfg.data_dir.join("whandlr.db"))?;
            store.register_session(&other, false)?;
        }
        cfg.require_session = Some(other);
        let outcome = run_bounded(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let daemon = Daemon::start(cfg).await;
                if let Ok(daemon) = &daemon {
                    daemon.shutdown().await;
                }
                daemon.map(|_| ())
            })
        });
        assert!(
            matches!(outcome, Some(Ok(()))),
            "an existing required session must not block the start"
        );
        let _ = std::fs::remove_dir_all(&data_dir);
        Ok(())
    }

    /// Squatted recovery paths must not be adopted: pre-create the
    /// predictable temp names this check used to use, directories
    /// holding a sentinel and symlinks to a victim directory, and
    /// the check must still find the session while leaving every
    /// squatted path untouched. The old code removed the squatted
    /// path and recreated it, so the sentinel vanished and the
    /// copy landed in a directory another local user could have
    /// pre-created. One test holds both squats so the two cannot
    /// race each other through the shared per-process temp names.
    #[cfg(unix)]
    #[test]
    fn recovered_copy_ignores_squatted_temp_paths() {
        let cfg = test_cfg("require-squat");
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let data_dir = cfg.data_dir.clone();
        let id = SessionId::new("require-squat-session").unwrap();
        {
            let store = Store::open(&data_dir.join("whandlr.db")).unwrap();
            store.register_session(&id, false).unwrap();
        }
        let pid = std::process::id();
        let mut squatted_dirs = Vec::new();
        for n in 0..64u64 {
            let dir = std::env::temp_dir().join(format!("whandlr-required-session-{pid}-{n}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("sentinel.txt"), "squatted").unwrap();
            squatted_dirs.push(dir);
        }
        let victim = std::env::temp_dir().join(format!(
            "whandlr-squat-victim-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("sentinel.txt"), "victim").unwrap();
        let mut squatted_links = Vec::new();
        for n in 64..80u64 {
            let link = std::env::temp_dir().join(format!("whandlr-required-session-{pid}-{n}"));
            let _ = std::fs::remove_file(&link);
            let _ = std::fs::remove_dir_all(&link);
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            squatted_links.push(link);
        }
        let found = required_session_in_recovered_copy(&data_dir, &id);
        assert_eq!(
            found,
            Some(true),
            "the check must still find the session despite the squat"
        );
        for dir in &squatted_dirs {
            assert!(
                dir.join("sentinel.txt").exists(),
                "a squatted recovery path must be left alone: {}",
                dir.display()
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        for link in &squatted_links {
            assert!(
                link.is_symlink(),
                "a squatted recovery symlink must be left alone: {}",
                link.display()
            );
            let _ = std::fs::remove_file(link);
        }
        assert!(
            victim.join("sentinel.txt").exists(),
            "the squat target must be untouched"
        );
        assert!(
            !victim.join("whandlr.db").exists(),
            "nothing may be copied through the squatted link"
        );
        let _ = std::fs::remove_dir_all(&victim);
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    /// A recovery directory left behind by a dead process is swept
    /// when the next check creates its own: the stale snapshot
    /// must be gone afterwards, and the check must still find the
    /// session.
    #[cfg(unix)]
    #[test]
    fn recovered_copy_sweeps_a_stale_snapshot_from_a_dead_process() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let dead_pid = child.id();
        child.wait().unwrap();
        let stale = std::env::temp_dir().join(format!(
            "whandlr-required-session-{dead_pid}-0-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&stale).unwrap();
        std::fs::write(stale.join("whandlr.db"), "stale").unwrap();
        let cfg = test_cfg("require-sweep");
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let data_dir = cfg.data_dir.clone();
        let id = SessionId::new("require-sweep-session").unwrap();
        {
            let store = Store::open(&data_dir.join("whandlr.db")).unwrap();
            store.register_session(&id, false).unwrap();
        }
        let found = required_session_in_recovered_copy(&data_dir, &id);
        assert_eq!(found, Some(true), "the check must still find the session");
        assert!(
            !stale.exists(),
            "a stale snapshot from a dead process must be swept"
        );
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    /// A FIFO at the store path must be refused without blocking:
    /// copying it would open the FIFO for reading and hang forever.
    #[cfg(unix)]
    #[test]
    fn recovered_copy_refuses_a_fifo_store_without_blocking() {
        let cfg = test_cfg("require-fifo");
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let data_dir = cfg.data_dir.clone();
        let db_path = data_dir.join("whandlr.db");
        let status = std::process::Command::new("mkfifo")
            .arg(&db_path)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo must succeed");
        let id = SessionId::new("require-fifo-missing").unwrap();
        let outcome = run_bounded(move || required_session_in_recovered_copy(&data_dir, &id));
        assert_eq!(
            outcome,
            Some(None),
            "a FIFO store must be refused without blocking"
        );
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
    }

    /// The same refusal for a FIFO sidecar: the journal and WAL
    /// copies hang the same way the main copy does.
    #[cfg(unix)]
    #[test]
    fn recovered_copy_refuses_a_fifo_sidecar_without_blocking() {
        let cfg = test_cfg("require-fifo-wal");
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let data_dir = cfg.data_dir.clone();
        let id = SessionId::new("require-fifo-wal-session").unwrap();
        {
            let store = Store::open(&data_dir.join("whandlr.db")).unwrap();
            store.register_session(&id, false).unwrap();
        }
        let wal_path = data_dir.join("whandlr.db-wal");
        let status = std::process::Command::new("mkfifo")
            .arg(&wal_path)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo must succeed");
        let outcome = run_bounded(move || required_session_in_recovered_copy(&data_dir, &id));
        assert_eq!(
            outcome,
            Some(None),
            "a FIFO sidecar must be refused without blocking"
        );
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
    }

    #[cfg(unix)]
    #[test]
    fn session_lock_fifo_is_refused_without_blocking() {
        let cfg = test_cfg("session-lock-fifo");
        let data_dir = cfg.data_dir.clone();
        let outcome = run_bounded(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let daemon = Daemon::start(cfg.clone()).await.unwrap();
                let id = SessionId::new("s1").unwrap();
                daemon
                    .create_session(&Caller::Local, id.clone(), false)
                    .unwrap();
                let dir = cfg.data_dir.join("sessions").join("s1");
                std::fs::create_dir_all(&dir).unwrap();
                let status = std::process::Command::new("mkfifo")
                    .arg(dir.join("session.lock"))
                    .status()
                    .unwrap();
                assert!(status.success());
                let started = daemon.start_session(&Caller::Local, &id).await;
                daemon.shutdown().await;
                started
            })
        });
        assert!(
            matches!(outcome, Some(Err(_))),
            "a FIFO session.lock must fail the start promptly, got {outcome:?}"
        );
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[cfg(unix)]
    #[test]
    fn session_lock_symlink_does_not_lock_a_victim() {
        let cfg = test_cfg("session-lock-symlink");
        let data_dir = cfg.data_dir.clone();
        let outcome = run_bounded(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let daemon = Daemon::start(cfg.clone()).await.unwrap();
                let id = SessionId::new("s1").unwrap();
                daemon
                    .create_session(&Caller::Local, id.clone(), false)
                    .unwrap();
                let dir = cfg.data_dir.join("sessions").join("s1");
                std::fs::create_dir_all(&dir).unwrap();
                let victim = cfg.data_dir.join("victim");
                std::fs::write(&victim, "LOCKVICTIM").unwrap();
                std::os::unix::fs::symlink(&victim, dir.join("session.lock")).unwrap();
                let started = daemon.start_session(&Caller::Local, &id).await;
                // While the actor would be running, an exclusive lock
                // on the victim must still be available: the actor
                // must never hold its session lock on a foreign inode.
                let victim_file = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&victim)
                    .unwrap();
                let victim_free = victim_file.try_lock_exclusive().is_ok();
                if victim_free {
                    let _ = victim_file.unlock();
                }
                daemon.shutdown().await;
                (started, victim_free)
            })
        });
        assert!(
            matches!(outcome, Some((Err(_), true))),
            "a symlinked session.lock must fail the start promptly and leave the victim unlocked"
        );
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn doctor_probe_symlink_does_not_touch_the_victim() -> TestResult {
        let cfg = test_cfg("doctor-symlink");
        let daemon = Daemon::start(cfg.clone()).await?;
        let victim = cfg.data_dir.join("victim");
        std::fs::write(&victim, "VICTIM-DOCTOR")?;
        std::os::unix::fs::symlink(&victim, cfg.data_dir.join(".doctor-probe"))?;
        let checks = daemon.daemon_doctor(&Caller::Local)?;
        assert_eq!(std::fs::read_to_string(&victim)?, "VICTIM-DOCTOR");
        assert!(
            std::fs::symlink_metadata(cfg.data_dir.join(".doctor-probe"))
                .map(|meta| meta.file_type().is_symlink())
                .unwrap_or(false),
            "the planted probe link must be left in place"
        );
        let writable = checks
            .iter()
            .find(|check| check.name == "data_dir_writable")
            .map(|check| check.ok);
        assert_eq!(
            writable,
            Some(false),
            "a planted probe path must report not writable"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn doctor_probe_hardlink_does_not_touch_the_victim() -> TestResult {
        let cfg = test_cfg("doctor-hardlink");
        let daemon = Daemon::start(cfg.clone()).await?;
        let victim = cfg.data_dir.join("victim");
        std::fs::write(&victim, "VICTIM-DOCTOR")?;
        std::fs::hard_link(&victim, cfg.data_dir.join(".doctor-probe"))?;
        let checks = daemon.daemon_doctor(&Caller::Local)?;
        assert_eq!(std::fs::read_to_string(&victim)?, "VICTIM-DOCTOR");
        assert!(
            cfg.data_dir.join(".doctor-probe").exists(),
            "the planted probe hardlink must be left in place"
        );
        let writable = checks
            .iter()
            .find(|check| check.name == "data_dir_writable")
            .map(|check| check.ok);
        assert_eq!(
            writable,
            Some(false),
            "a planted probe path must report not writable"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[test]
    fn wa_validation_maps_to_validation_error_400() {
        let err = SessionError::Wa(WaError::Validation("bad input".to_owned()));
        assert_eq!(err.code(), "VALIDATION_ERROR");
        assert_eq!(err.http_status(), 400);
        let upstream = SessionError::Wa(WaError::Upstream("boom".to_owned()));
        assert_eq!(upstream.code(), "UPSTREAM_ERROR");
        assert_eq!(upstream.http_status(), 502);
    }

    fn jid(raw: &str) -> Result<Jid, Box<dyn std::error::Error>> {
        Ok(Jid::parse(raw)?)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn create_session_refuses_a_symlinked_session_dir(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cfg = test_cfg("symlink-dir");
        let daemon = Daemon::start(cfg.clone()).await?;
        let id = sid("victim")?;
        let outside = cfg.data_dir.join("outside");
        std::fs::create_dir_all(&outside)?;
        let sessions = cfg.data_dir.join("sessions");
        std::fs::create_dir_all(&sessions)?;
        std::os::unix::fs::symlink(&outside, sessions.join(id.as_str()))?;
        let result = daemon.create_session(&Caller::Local, id.clone(), false);
        assert!(result.is_err(), "a symlinked session dir must be refused");
        assert_eq!(
            std::fs::read_dir(&outside)?.count(),
            0,
            "nothing may be written through the session dir link"
        );
        // The refusal must not leave a ghost row behind: the id
        // stays unknown, and once the link is removed the same
        // create succeeds instead of reporting the id as existing.
        assert!(
            !daemon.session_exists(&id),
            "a refused create must not register the session"
        );
        std::fs::remove_file(sessions.join(id.as_str()))?;
        daemon.create_session(&Caller::Local, id.clone(), false)?;
        assert!(daemon.session_exists(&id));
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn create_session_refuses_a_symlinked_sessions_root(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cfg = test_cfg("symlink-root");
        let outside = cfg.data_dir.join("outside-sessions");
        std::fs::create_dir_all(&outside)?;
        std::os::unix::fs::symlink(&outside, cfg.data_dir.join("sessions"))?;
        let daemon = Daemon::start(cfg.clone()).await?;
        let id = sid("rootlink")?;
        let result = daemon.create_session(&Caller::Local, id.clone(), false);
        assert!(result.is_err(), "a symlinked sessions root must be refused");
        assert!(
            !daemon.session_exists(&id),
            "a refused create must not register the session"
        );
        assert_eq!(
            std::fs::read_dir(&outside)?.count(),
            0,
            "nothing may be written through the sessions root link"
        );
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    async fn daemon_with_session(
        tag: &str,
    ) -> Result<(Arc<Daemon>, DaemonConfig, SessionId), Box<dyn std::error::Error>> {
        let cfg = test_cfg(tag);
        let daemon = Daemon::start(cfg.clone()).await?;
        let id = sid("alpha")?;
        daemon.create_session(&Caller::Local, id.clone(), false)?;
        Ok((daemon, cfg, id))
    }

    async fn wait_unread(
        daemon: &Daemon,
        id: &SessionId,
        want: u32,
    ) -> Result<u32, Box<dyn std::error::Error>> {
        let mut last = 0;
        for _ in 0..100 {
            last = daemon.session_status(&Caller::Local, id)?.unread_count;
            if last == want {
                return Ok(last);
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        Ok(last)
    }

    async fn prepare_writable(
        daemon: &Daemon,
        id: &SessionId,
    ) -> Result<Jid, Box<dyn std::error::Error>> {
        let dm = jid(DM_JID)?;
        daemon.set_allowlist(
            &Caller::Local,
            id,
            vec![DM_JID.to_owned(), GROUP_JID.to_owned()],
        )?;
        daemon.set_writes_enabled(&Caller::Local, id, true)?;
        Ok(dm)
    }

    #[tokio::test]
    async fn session_daemon_start_and_create_session() -> TestResult {
        let cfg = test_cfg("create");
        let daemon = Daemon::start(cfg.clone()).await?;
        let id = sid("alpha")?;
        let view = daemon.create_session(&Caller::Local, id.clone(), true)?;
        assert_eq!(view.id, id);
        assert!(view.autostart);
        assert!(!view.writes_enabled);
        let listed = daemon.list_sessions(&Caller::Local)?;
        assert_eq!(listed.len(), 1);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    fn seed_message(
        daemon: &Daemon,
        session: &SessionId,
        id: &str,
        chat: &Jid,
        sender: &Jid,
        ts: i64,
    ) -> TestResult {
        daemon.store().upsert_message(
            session,
            &NormalizedMessage {
                id: MessageId(id.to_owned()),
                chat_jid: chat.clone(),
                sender_jid: sender.clone(),
                timestamp_unix: ts,
                kind: MessageKind::Text,
                body: Some(format!("seeded {id}")),
                media: None,
                is_from_me: false,
                quoted_id: None,
                sender_alt: None,
                recipient_alt: None,
                edit_of: None,
                edit_timestamp_ms: None,
            },
        )?;
        Ok(())
    }

    #[tokio::test]
    async fn session_pagination_chats_messages_and_clamp() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pagination").await?;
        let sender = jid(DM_JID)?;
        // Five chats with distinct last activity, newest first expected.
        let chat_raws = [
            "6281500000001@s.whatsapp.net",
            "6281500000002@s.whatsapp.net",
            "6281500000003@s.whatsapp.net",
            "6281500000004@s.whatsapp.net",
            "6281500000005@s.whatsapp.net",
        ];
        for (index, raw) in chat_raws.iter().enumerate() {
            let chat = jid(raw)?;
            seed_message(
                &daemon,
                &id,
                &format!("seed-{index}"),
                &chat,
                &sender,
                500 - (index as i64) * 100,
            )?;
        }
        let mut seen: Vec<String> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = daemon.list_chats_page(
                &Caller::Local,
                &id,
                Some(2),
                cursor.as_deref(),
                false,
                None,
            )?;
            for chat in &page.items {
                seen.push(chat.jid.as_str().to_owned());
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(seen.len(), 5, "every chat exactly once: {seen:?}");
        assert_eq!(seen.first().map(String::as_str), Some(chat_raws[0]));
        assert_eq!(seen.last().map(String::as_str), Some(chat_raws[4]));
        // A limit above the maximum is clamped, never an error.
        let clamped = daemon.list_chats_page(&Caller::Local, &id, Some(9999), None, false, None)?;
        assert_eq!(clamped.items.len(), 5);
        assert_eq!(clamped.next_cursor, None);
        // Limit zero falls back to the surface default.
        let defaulted = daemon.list_chats_page(&Caller::Local, &id, Some(0), None, false, None)?;
        assert_eq!(defaulted.items.len(), 5);
        // Messages in the first chat page through in documented order.
        let first_chat = jid(chat_raws[0])?;
        for n in 0..6 {
            seed_message(
                &daemon,
                &id,
                &format!("extra-{n}"),
                &first_chat,
                &sender,
                600 + i64::from(n),
            )?;
        }
        let mut ids: Vec<String> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = daemon.list_messages_page(
                &Caller::Local,
                &id,
                &first_chat,
                Some(3),
                cursor.as_deref(),
            )?;
            for message in &page.items {
                ids.push(message.id.0.clone());
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(
            ids,
            vec!["extra-5", "extra-4", "extra-3", "extra-2", "extra-1", "extra-0", "seed-0"],
            "timestamp descending, every message exactly once"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pagination_sessions_groups_contacts() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pagination-surfaces").await?;
        let beta = sid("beta")?;
        let gamma = sid("gamma")?;
        daemon.create_session(&Caller::Local, beta, false)?;
        daemon.create_session(&Caller::Local, gamma, false)?;
        let first = daemon.list_sessions_page(&Caller::Local, Some(2), None)?;
        let first_ids: Vec<String> = first
            .items
            .iter()
            .map(|view| view.id.as_str().to_owned())
            .collect();
        assert_eq!(first_ids, vec!["alpha", "beta"], "session id ascending");
        let second =
            daemon.list_sessions_page(&Caller::Local, Some(2), first.next_cursor.as_deref())?;
        assert_eq!(second.items.len(), 1);
        assert_eq!(second.next_cursor, None);
        // Groups and contacts derive from stored chats.
        let sender = jid(DM_JID)?;
        let group = jid(GROUP_JID)?;
        seed_message(&daemon, &id, "g-1", &group, &sender, 700)?;
        let dm = jid(DM_JID)?;
        seed_message(&daemon, &id, "c-1", &dm, &sender, 800)?;
        let groups = daemon.group_list_page(&Caller::Local, &id, Some(10), None)?;
        assert_eq!(groups.items.len(), 1);
        assert_eq!(groups.items[0].jid.as_str(), GROUP_JID);
        assert_eq!(groups.next_cursor, None);
        let contacts = daemon.contact_search_page(&Caller::Local, &id, None, Some(10), None)?;
        assert_eq!(contacts.items.len(), 1);
        assert_eq!(contacts.items[0].jid.as_str(), DM_JID);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_created_group_is_listed_without_any_messages() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("group-listing").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        prepare_writable(&daemon, &id).await?;
        let member = jid(DM_JID)?;
        let info = daemon
            .group_create(&Caller::Local, &id, "Quiet Group", &[member], true)
            .await?;
        // No message was ever stored in the new group, yet membership
        // alone must list it as a group and as a chat.
        let groups = daemon.group_list(&Caller::Local, &id)?;
        assert!(
            groups.iter().any(|group| group.jid == info.jid),
            "created group missing from group_list: {groups:?}"
        );
        let named = groups
            .iter()
            .find(|group| group.jid == info.jid)
            .expect("created group listed");
        assert_eq!(named.name.as_deref(), Some("Quiet Group"));
        let chats = daemon.list_chats(&Caller::Local, &id, 50, false, None)?;
        assert!(
            chats.iter().any(|chat| chat.jid == info.jid),
            "created group missing from chat list"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_joined_group_is_listed_without_any_messages() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("group-join-listing").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let joined = jid("120207000000000099@g.us")?;
        daemon.set_allowlist(&Caller::Local, &id, vec![joined.as_str().to_owned()])?;
        daemon.set_writes_enabled(&Caller::Local, &id, true)?;
        daemon
            .group_join(&Caller::Local, &id, joined.as_str(), true)
            .await?;
        let groups = daemon.group_list(&Caller::Local, &id)?;
        assert!(
            groups.iter().any(|group| group.jid == joined),
            "joined group missing from group_list: {groups:?}"
        );
        let messages = daemon.list_messages(&Caller::Local, &id, &joined, 10, None)?;
        assert!(messages.is_empty());
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_group_add_participants_requires_confirmation() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("group-add-confirm").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let member = prepare_writable(&daemon, &id).await?;
        let info = daemon
            .group_create(&Caller::Local, &id, "Confirm Add Group", &[member], true)
            .await?;
        daemon.set_allowlist(
            &Caller::Local,
            &id,
            vec![
                DM_JID.to_owned(),
                GROUP_JID.to_owned(),
                info.jid.as_str().to_owned(),
            ],
        )?;
        let extra = jid(GROUP_SENDER_JID)?;
        let extra_slice = std::slice::from_ref(&extra);
        let denied = daemon
            .group_add_participants(&Caller::Local, &id, &info.jid, extra_slice, false)
            .await;
        assert!(
            matches!(denied, Err(SessionError::ConfirmationRequired)),
            "add without confirmation must be refused: {denied:?}"
        );
        daemon
            .group_add_participants(&Caller::Local, &id, &info.jid, extra_slice, true)
            .await?;
        // The other membership changing group writes share the class:
        // promote, demote, announce, locked, and revoke invite link
        // each refuse without confirmation and succeed with it.
        let denied = daemon
            .group_set_admin(&Caller::Local, &id, &info.jid, extra_slice, true, false)
            .await;
        assert!(
            matches!(denied, Err(SessionError::ConfirmationRequired)),
            "promote without confirmation must be refused: {denied:?}"
        );
        daemon
            .group_set_admin(&Caller::Local, &id, &info.jid, extra_slice, true, true)
            .await?;
        let denied = daemon
            .group_set_admin(&Caller::Local, &id, &info.jid, extra_slice, false, false)
            .await;
        assert!(
            matches!(denied, Err(SessionError::ConfirmationRequired)),
            "demote without confirmation must be refused: {denied:?}"
        );
        daemon
            .group_set_admin(&Caller::Local, &id, &info.jid, extra_slice, false, true)
            .await?;
        let denied = daemon
            .group_set_announce(&Caller::Local, &id, &info.jid, true, false)
            .await;
        assert!(
            matches!(denied, Err(SessionError::ConfirmationRequired)),
            "set announce without confirmation must be refused: {denied:?}"
        );
        daemon
            .group_set_announce(&Caller::Local, &id, &info.jid, true, true)
            .await?;
        let denied = daemon
            .group_set_locked(&Caller::Local, &id, &info.jid, true, false)
            .await;
        assert!(
            matches!(denied, Err(SessionError::ConfirmationRequired)),
            "set locked without confirmation must be refused: {denied:?}"
        );
        daemon
            .group_set_locked(&Caller::Local, &id, &info.jid, true, true)
            .await?;
        let denied = daemon
            .group_revoke_invite_link(&Caller::Local, &id, &info.jid, false)
            .await;
        assert!(
            matches!(denied, Err(SessionError::ConfirmationRequired)),
            "revoke invite link without confirmation must be refused: {denied:?}"
        );
        let link = daemon
            .group_revoke_invite_link(&Caller::Local, &id, &info.jid, true)
            .await?;
        assert!(!link.is_empty(), "revoke returns the new invite link");
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_group_join_requires_confirmation() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("group-join-confirm").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let joined = jid("120207000000000077@g.us")?;
        daemon.set_allowlist(&Caller::Local, &id, vec![joined.as_str().to_owned()])?;
        daemon.set_writes_enabled(&Caller::Local, &id, true)?;
        let denied = daemon
            .group_join(&Caller::Local, &id, joined.as_str(), false)
            .await;
        assert!(
            matches!(denied, Err(SessionError::ConfirmationRequired)),
            "join without confirmation must be refused: {denied:?}"
        );
        daemon
            .group_join(&Caller::Local, &id, joined.as_str(), true)
            .await?;
        let groups = daemon.group_list(&Caller::Local, &id)?;
        assert!(
            groups.iter().any(|group| group.jid == joined),
            "confirmed join must list the group: {groups:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_left_group_is_not_listed() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("group-leave-listing").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let member = prepare_writable(&daemon, &id).await?;
        let info = daemon
            .group_create(&Caller::Local, &id, "Leave Me Group", &[member], true)
            .await?;
        let groups = daemon.group_list(&Caller::Local, &id)?;
        assert!(
            groups.iter().any(|group| group.jid == info.jid),
            "created group missing from group_list before leave: {groups:?}"
        );
        daemon.set_allowlist(
            &Caller::Local,
            &id,
            vec![
                DM_JID.to_owned(),
                GROUP_JID.to_owned(),
                info.jid.as_str().to_owned(),
            ],
        )?;
        daemon
            .group_leave(
                &Caller::Local,
                &id,
                &info.jid,
                Confirmation::InteractiveLocal,
            )
            .await?;
        let groups = daemon.group_list(&Caller::Local, &id)?;
        assert!(
            !groups.iter().any(|group| group.jid == info.jid),
            "left group still in group_list: {groups:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_left_group_keeps_message_history() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("group-leave-history").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let member = prepare_writable(&daemon, &id).await?;
        let info = daemon
            .group_create(&Caller::Local, &id, "Leave History Group", &[member], true)
            .await?;
        daemon.set_allowlist(
            &Caller::Local,
            &id,
            vec![
                DM_JID.to_owned(),
                GROUP_JID.to_owned(),
                info.jid.as_str().to_owned(),
            ],
        )?;
        daemon
            .send_text(
                &Caller::Local,
                &id,
                &OperationId::new_random(),
                &info.jid,
                "history must survive leaving",
                true,
            )
            .await?;
        let groups = daemon.group_list(&Caller::Local, &id)?;
        assert!(
            groups.iter().any(|group| group.jid == info.jid),
            "created group missing from group_list before leave: {groups:?}"
        );
        let messages = daemon.list_messages(&Caller::Local, &id, &info.jid, 10, None)?;
        assert_eq!(
            messages.len(),
            1,
            "sent message must be stored: {messages:?}"
        );
        daemon
            .group_leave(
                &Caller::Local,
                &id,
                &info.jid,
                Confirmation::InteractiveLocal,
            )
            .await?;
        let groups = daemon.group_list(&Caller::Local, &id)?;
        assert!(
            !groups.iter().any(|group| group.jid == info.jid),
            "left group still in group_list: {groups:?}"
        );
        let messages = daemon.list_messages(&Caller::Local, &id, &info.jid, 10, None)?;
        assert_eq!(
            messages.len(),
            1,
            "leaving a group must not delete its stored messages: {messages:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_group_info_for_non_member_group_does_not_list_it() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("group-info-non-member").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let member = prepare_writable(&daemon, &id).await?;
        let info = daemon
            .group_create(&Caller::Local, &id, "Foreign Group", &[member], true)
            .await?;
        daemon.set_allowlist(
            &Caller::Local,
            &id,
            vec![
                DM_JID.to_owned(),
                GROUP_JID.to_owned(),
                info.jid.as_str().to_owned(),
            ],
        )?;
        // Remove the account itself, so the group is no longer one it
        // belongs to, then clear the recorded row so only the info
        // fetch below could bring it back.
        let own = jid("15550100001@s.whatsapp.net")?;
        daemon
            .group_remove_participants(
                &Caller::Local,
                &id,
                &info.jid,
                std::slice::from_ref(&own),
                Confirmation::InteractiveLocal,
            )
            .await?;
        daemon
            .chat_delete(
                &Caller::Local,
                &id,
                &info.jid,
                Confirmation::InteractiveLocal,
            )
            .await?;
        assert!(!daemon
            .group_list(&Caller::Local, &id)?
            .iter()
            .any(|group| group.jid == info.jid));
        let fetched = daemon.group_info(&Caller::Local, &id, &info.jid).await?;
        assert!(
            !fetched.participants.iter().any(|p| p.jid == own),
            "test setup must yield a non-member group: {fetched:?}"
        );
        let groups = daemon.group_list(&Caller::Local, &id)?;
        assert!(
            !groups.iter().any(|group| group.jid == info.jid),
            "non-member group listed after group_info: {groups:?}"
        );
        let chats = daemon.list_chats(&Caller::Local, &id, 50, false, None)?;
        assert!(
            !chats.iter().any(|chat| chat.jid == info.jid),
            "non-member group listed as a chat after group_info"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_group_info_for_member_group_lists_it() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("group-info-member").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let member = prepare_writable(&daemon, &id).await?;
        let info = daemon
            .group_create(&Caller::Local, &id, "Member Group", &[member], true)
            .await?;
        daemon.set_allowlist(
            &Caller::Local,
            &id,
            vec![
                DM_JID.to_owned(),
                GROUP_JID.to_owned(),
                info.jid.as_str().to_owned(),
            ],
        )?;
        daemon
            .chat_delete(
                &Caller::Local,
                &id,
                &info.jid,
                Confirmation::InteractiveLocal,
            )
            .await?;
        assert!(!daemon
            .group_list(&Caller::Local, &id)?
            .iter()
            .any(|group| group.jid == info.jid));
        daemon.group_info(&Caller::Local, &id, &info.jid).await?;
        let groups = daemon.group_list(&Caller::Local, &id)?;
        assert!(
            groups.iter().any(|group| group.jid == info.jid),
            "member group missing from group_list after group_info: {groups:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_fake_pairing_info_available() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pairing").await?;
        let start = daemon.pair_session(&Caller::Local, &id).await?;
        let pairing = match start.pairing {
            Some(pairing) => pairing,
            None => unreachable!("local callers receive the pairing payload"),
        };
        assert_eq!(pairing.qr.as_deref(), Some("FAKE-QR-PAYLOAD"));
        assert_eq!(pairing.code.as_deref(), Some("FAKE1234"));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn pairing_completion_binds_the_owner_to_the_paired_account() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("owner-bind").await?;
        // Before the session comes online no owner is bound.
        let (owner, _lid) = daemon.owner_principal(&id)?;
        assert_eq!(owner, None);
        daemon.start_session(&Caller::Local, &id).await?;
        // The fake adapter account JID (FAKE_OWN_JID in whandlr-wa):
        // the default trusted owner is the paired account itself, in
        // phone number form.
        let paired = jid("15550100001@s.whatsapp.net")?;
        let (owner, lid) = daemon.owner_principal(&id)?;
        assert_eq!(owner, Some(paired.clone()));
        assert_eq!(lid, None, "the fake adapter reports no lid");
        let view = daemon.session_status(&Caller::Local, &id)?;
        assert_eq!(view.owner_jid, Some(paired.clone()));
        assert!(daemon.owner_matches(&id, &paired));
        // The bind is audited with the principal and the result.
        let rows = daemon.audit_list(&Caller::Local, Some(&id), 100)?;
        let bind_row = rows
            .iter()
            .find(|row| row.action == "owner_bind")
            .ok_or("an owner_bind audit row must exist")?;
        assert_eq!(bind_row.caller, "local");
        assert_eq!(bind_row.decision, "allow");
        assert_eq!(bind_row.result, "bound");
        assert!(
            !bind_row.target.contains("15550100001"),
            "the audit target must be masked, got {}",
            bind_row.target
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn owner_change_is_local_only_l4_and_audited() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("owner-change").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let next = jid("15550100009@s.whatsapp.net")?;
        // A token caller can never change the owner, whatever
        // confirmation it presents; the refusal is audited.
        for caller in [Caller::Admin, Caller::Session(id.clone())] {
            let refused = daemon.set_owner(
                &caller,
                &id,
                &next,
                &Confirmation::TypedExact(next.as_str().to_owned()),
            );
            assert!(
                matches!(refused, Err(SessionError::Forbidden)),
                "a non-local owner change must be refused: {refused:?}"
            );
        }
        let (owner, _) = daemon.owner_principal(&id)?;
        assert_eq!(owner, Some(jid("15550100001@s.whatsapp.net")?));
        // A local caller still needs the L4 confirmation: a wrong
        // typed value is refused and the owner does not move.
        let refused = daemon.set_owner(
            &Caller::Local,
            &id,
            &next,
            &Confirmation::TypedExact("15550100001@s.whatsapp.net".to_owned()),
        );
        assert!(matches!(refused, Err(SessionError::ConfirmationRequired)));
        // A non-user JID is a validation error, not a principal.
        let refused = daemon.set_owner(
            &Caller::Local,
            &id,
            &jid(GROUP_JID)?,
            &Confirmation::InteractiveLocal,
        );
        assert!(matches!(refused, Err(SessionError::Validation(_))));
        // The local interactive step changes the owner.
        daemon.set_owner(&Caller::Local, &id, &next, &Confirmation::InteractiveLocal)?;
        let (owner, _) = daemon.owner_principal(&id)?;
        assert_eq!(owner, Some(next.clone()));
        assert!(daemon.owner_matches(&id, &next));
        // A reconnect does not move the changed owner back to the
        // paired account: the bind is first-bind-wins.
        daemon.stop_session(&Caller::Local, &id).await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let (owner, _) = daemon.owner_principal(&id)?;
        assert_eq!(owner, Some(next.clone()));
        // The change and the non-local refusals are all audited.
        let rows = daemon.audit_list(&Caller::Local, Some(&id), 100)?;
        assert!(
            rows.iter().any(|row| row.action == "owner_change"
                && row.decision == "allow"
                && row.result == "done"
                && row.caller == "local"),
            "the owner change must write an allow audit row: {rows:?}"
        );
        // The success row alone must let an operator reconstruct the
        // change: both the old and the new owner appear in it, in
        // masked form only.
        let change_row = rows
            .iter()
            .find(|row| {
                row.action == "owner_change" && row.decision == "allow" && row.result == "done"
            })
            .ok_or("the owner change allow row must exist")?;
        let old_masked = jid("15550100001@s.whatsapp.net")?.masked();
        assert!(
            change_row.target.contains(&old_masked),
            "the success row must record the old owner masked ({old_masked}): {}",
            change_row.target
        );
        assert!(
            change_row.target.contains(&next.masked()),
            "the success row must record the new owner masked ({}): {}",
            next.masked(),
            change_row.target
        );
        assert!(
            !change_row.target.contains("15550100001")
                && !change_row.target.contains("15550100009"),
            "the success row must not contain a full owner number: {}",
            change_row.target
        );
        assert!(
            rows.iter()
                .any(|row| row.action == "owner_change" && row.decision == "deny"),
            "the non-local owner change refusals must be audited: {rows:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    /// Install (or drop) a trigger that aborts every audit insert,
    /// so a test can fail the audit write of an owner change
    /// deterministically, mirroring the store bind tests.
    fn set_audit_insert_failure(db_path: &Path, fail: bool) -> TestResult {
        let conn = rusqlite::Connection::open(db_path)?;
        if fail {
            conn.execute_batch(
                "CREATE TRIGGER fail_audit_insert \
                 BEFORE INSERT ON audit \
                 BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END",
            )?;
        } else {
            conn.execute_batch("DROP TRIGGER fail_audit_insert")?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn owner_change_rolls_back_when_the_audit_insert_fails() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("owner-change-audit-failure").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let old = jid("15550100001@s.whatsapp.net")?;
        let next = jid("15550100009@s.whatsapp.net")?;
        let db_path = cfg.data_dir.join("whandlr.db");
        set_audit_insert_failure(&db_path, true)?;
        // The audit insert fails, so the change must roll back with
        // it and surface an error: a changed owner with no audit row
        // could never be reconstructed or repaired by a retry.
        let result = daemon.set_owner(&Caller::Local, &id, &next, &Confirmation::InteractiveLocal);
        assert!(
            result.is_err(),
            "a failed audit write must surface as an error: {result:?}"
        );
        let (owner, _) = daemon.owner_principal(&id)?;
        assert_eq!(
            owner,
            Some(old.clone()),
            "a failed owner change must not persist the new owner"
        );
        assert!(
            daemon
                .audit_list(&Caller::Local, Some(&id), 100)?
                .iter()
                .all(|row| !(row.action == "owner_change" && row.decision == "allow")),
            "a failed owner change must leave no allow audit row"
        );
        // Once the audit table accepts rows again the retry changes
        // the owner and writes exactly one allow row naming both
        // owners masked, old first.
        set_audit_insert_failure(&db_path, false)?;
        daemon.set_owner(&Caller::Local, &id, &next, &Confirmation::InteractiveLocal)?;
        let (owner, _) = daemon.owner_principal(&id)?;
        assert_eq!(owner, Some(next.clone()));
        let rows = daemon.audit_list(&Caller::Local, Some(&id), 100)?;
        let allow_rows: Vec<_> = rows
            .iter()
            .filter(|row| row.action == "owner_change" && row.decision == "allow")
            .collect();
        assert_eq!(allow_rows.len(), 1, "the retry must write one allow row");
        assert_eq!(
            allow_rows[0].target,
            format!("{} -> {}", old.masked(), next.masked())
        );
        assert_eq!(allow_rows[0].caller, "local");
        assert_eq!(allow_rows[0].result, "done");
        assert!(!allow_rows[0].content_hash.is_empty());
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn offline_owner_change_rolls_back_when_the_audit_insert_fails() -> TestResult {
        let cfg = test_cfg("owner-set-offline-audit-failure");
        std::fs::create_dir_all(&cfg.data_dir)?;
        let alpha = sid("alpha")?;
        let old = jid("15550100001@s.whatsapp.net")?;
        let next = jid("15550100009@s.whatsapp.net")?;
        let db_path = cfg.data_dir.join("whandlr.db");
        {
            let store = Store::open(&db_path)?;
            store.register_session(&alpha, false)?;
            store.set_owner(&alpha, &old, None)?;
        }
        set_audit_insert_failure(&db_path, true)?;
        let change = OfflineOwnerChange::begin(&cfg.data_dir, &alpha)?;
        let result = change.set_owner(&next, &Confirmation::InteractiveLocal);
        assert!(
            result.is_err(),
            "a failed audit write must surface as an error: {result:?}"
        );
        drop(change);
        {
            let store = Store::open(&db_path)?;
            assert_eq!(
                store.owner_jid(&alpha)?,
                Some(old.clone()),
                "a failed offline owner change must not persist the new owner"
            );
            assert!(
                store
                    .list_audit(Some(&alpha), 100)?
                    .iter()
                    .all(|row| !(row.action == "owner_change" && row.decision == "allow")),
                "a failed offline owner change must leave no allow audit row"
            );
        }
        set_audit_insert_failure(&db_path, false)?;
        let change = OfflineOwnerChange::begin(&cfg.data_dir, &alpha)?;
        change.set_owner(&next, &Confirmation::InteractiveLocal)?;
        drop(change);
        let store = Store::open(&db_path)?;
        assert_eq!(store.owner_jid(&alpha)?, Some(next.clone()));
        let rows = store.list_audit(Some(&alpha), 100)?;
        let allow_rows: Vec<_> = rows
            .iter()
            .filter(|row| row.action == "owner_change" && row.decision == "allow")
            .collect();
        assert_eq!(allow_rows.len(), 1, "the retry must write one allow row");
        assert_eq!(
            allow_rows[0].target,
            format!("{} -> {}", old.masked(), next.masked())
        );
        assert_eq!(allow_rows[0].caller, "local");
        assert_eq!(allow_rows[0].result, "done");
        assert!(!allow_rows[0].content_hash.is_empty());
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn token_create_rolls_back_when_the_audit_insert_fails() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("token-create-audit-failure").await?;
        let db_path = cfg.data_dir.join("whandlr.db");
        set_audit_insert_failure(&db_path, true)?;
        // The audit insert fails, so both mints must roll back with
        // it and surface an error instead of returning a raw token:
        // a minted credential with no audit row must not exist.
        let admin = daemon.create_token(&Caller::Local, "admin", None);
        assert!(
            admin.is_err(),
            "a failed audit write must surface as an error and return no raw admin token"
        );
        let session = daemon.create_token(&Caller::Local, "session", Some(&id));
        assert!(
            session.is_err(),
            "a failed audit write must surface as an error and return no raw session token"
        );
        let token_rows: i64 = rusqlite::Connection::open(&db_path)?.query_row(
            "SELECT COUNT(*) FROM tokens",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(token_rows, 0, "a failed mint must persist no token row");
        assert!(
            daemon
                .audit_list(&Caller::Local, Some(&id), 100)?
                .iter()
                .all(|row| row.action != "token_create"),
            "a failed mint must leave no token_create audit row"
        );
        // Once the audit table accepts rows again the retries mint
        // usable tokens and write exactly one allow row per mint, in
        // the established shape.
        set_audit_insert_failure(&db_path, false)?;
        let admin_raw = daemon.create_token(&Caller::Local, "admin", None)?;
        assert_eq!(daemon.authenticate(&admin_raw), Some(Caller::Admin));
        let session_raw = daemon.create_token(&Caller::Local, "session", Some(&id))?;
        assert_eq!(
            daemon.authenticate(&session_raw),
            Some(Caller::Session(id.clone()))
        );
        let rows = daemon.audit_list(&Caller::Local, Some(&id), 100)?;
        let mint_rows: Vec<_> = rows
            .iter()
            .filter(|row| row.action == "token_create" && row.decision == "allow")
            .collect();
        assert_eq!(mint_rows.len(), 2, "each retry must write one allow row");
        let admin_row = mint_rows
            .iter()
            .find(|row| row.target == "admin")
            .ok_or("the admin mint allow row must exist")?;
        assert_eq!(admin_row.session, "");
        assert_eq!(admin_row.caller, "local");
        assert_eq!(admin_row.result, "done");
        assert!(!admin_row.content_hash.is_empty());
        assert!(admin_row.operation_id.is_none());
        let session_row = mint_rows
            .iter()
            .find(|row| row.target == "session")
            .ok_or("the session mint allow row must exist")?;
        assert_eq!(session_row.session, id.as_str());
        assert_eq!(session_row.caller, "local");
        assert_eq!(session_row.result, "done");
        assert!(!session_row.content_hash.is_empty());
        assert!(session_row.operation_id.is_none());
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn set_allowlist_rolls_back_when_the_audit_insert_fails() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("allowlist-audit-failure").await?;
        let db_path = cfg.data_dir.join("whandlr.db");
        set_audit_insert_failure(&db_path, true)?;
        // The audit insert fails, so the allowlist change must roll
        // back with it and surface an error: a changed allowlist
        // with no audit row must not persist.
        let result = daemon.set_allowlist(&Caller::Local, &id, vec![DM_JID.to_owned()]);
        assert!(
            result.is_err(),
            "a failed audit write must surface as an error: {result:?}"
        );
        assert!(
            daemon.allowlist(&id).is_empty(),
            "a failed allowlist change must not update the in-memory policy"
        );
        assert_eq!(
            daemon.store.get_meta(&id, "allowlist")?,
            None,
            "a failed allowlist change must not persist"
        );
        assert!(
            daemon
                .audit_list(&Caller::Local, Some(&id), 100)?
                .iter()
                .all(|row| row.action != "set_allowlist"),
            "a failed allowlist change must leave no audit row"
        );
        set_audit_insert_failure(&db_path, false)?;
        daemon.set_allowlist(&Caller::Local, &id, vec![DM_JID.to_owned()])?;
        assert_eq!(daemon.allowlist(&id), vec![DM_JID.to_owned()]);
        let rows = daemon.audit_list(&Caller::Local, Some(&id), 100)?;
        let allow_rows: Vec<_> = rows
            .iter()
            .filter(|row| row.action == "set_allowlist" && row.decision == "allow")
            .collect();
        assert_eq!(allow_rows.len(), 1, "the retry must write one allow row");
        assert_eq!(allow_rows[0].session, id.as_str());
        assert_eq!(allow_rows[0].caller, "local");
        assert_eq!(allow_rows[0].target, "");
        assert_eq!(allow_rows[0].result, "done");
        assert!(!allow_rows[0].content_hash.is_empty());
        assert!(allow_rows[0].operation_id.is_none());
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn set_writes_enabled_rolls_back_when_the_audit_insert_fails() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("writes-enabled-audit-failure").await?;
        let db_path = cfg.data_dir.join("whandlr.db");
        set_audit_insert_failure(&db_path, true)?;
        // The audit insert fails, so enabling writes must roll back
        // with it and surface an error: writes must not turn on
        // with no audit row.
        let result = daemon.set_writes_enabled(&Caller::Local, &id, true);
        assert!(
            result.is_err(),
            "a failed audit write must surface as an error: {result:?}"
        );
        assert!(
            !daemon
                .store
                .session(&id)?
                .ok_or("the session must exist")?
                .writes_enabled,
            "a failed writes_enabled change must not persist"
        );
        assert!(
            daemon
                .audit_list(&Caller::Local, Some(&id), 100)?
                .iter()
                .all(|row| row.action != "set_writes_enabled"),
            "a failed writes_enabled change must leave no audit row"
        );
        set_audit_insert_failure(&db_path, false)?;
        daemon.set_writes_enabled(&Caller::Local, &id, true)?;
        assert!(
            daemon
                .store
                .session(&id)?
                .ok_or("the session must exist")?
                .writes_enabled
        );
        let rows = daemon.audit_list(&Caller::Local, Some(&id), 100)?;
        let allow_rows: Vec<_> = rows
            .iter()
            .filter(|row| row.action == "set_writes_enabled" && row.decision == "allow")
            .collect();
        assert_eq!(allow_rows.len(), 1, "the retry must write one allow row");
        assert_eq!(allow_rows[0].session, id.as_str());
        assert_eq!(allow_rows[0].caller, "local");
        assert_eq!(allow_rows[0].target, "");
        assert_eq!(allow_rows[0].result, "done");
        assert!(!allow_rows[0].content_hash.is_empty());
        assert!(allow_rows[0].operation_id.is_none());
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn owner_change_survives_a_reconnect_bind_with_the_paired_lid() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("owner-change-rebind").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let paired = jid("15550100001@s.whatsapp.net")?;
        let paired_lid = jid("27170734866654@lid")?;
        let next = jid("15550100009@s.whatsapp.net")?;
        daemon.set_owner(&Caller::Local, &id, &next, &Confirmation::InteractiveLocal)?;
        let (owner, lid) = daemon.owner_principal(&id)?;
        assert_eq!(owner, Some(next.clone()));
        assert_eq!(lid, None);
        // A reconnect or restart binds again from the paired account,
        // and an adapter that reports a LID supplies it this time.
        // That bind must not refill the previous owner's LID.
        daemon.store().bind_owner(&id, &paired, Some(&paired_lid))?;
        let (owner, lid) = daemon.owner_principal(&id)?;
        assert_eq!(owner, Some(next.clone()));
        assert_eq!(lid, None, "the previous owner's lid must stay cleared");
        assert!(daemon.owner_matches(&id, &next));
        assert!(!daemon.owner_matches(&id, &paired));
        assert!(!daemon.owner_matches(&id, &paired_lid));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn owner_lid_rotates_when_the_bound_owner_rebinds_with_a_new_lid() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("owner-lid-rotation").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let paired = jid("15550100001@s.whatsapp.net")?;
        let lid1 = jid("27170734866654@lid")?;
        let lid2 = jid("19998887776655@lid")?;
        let other = jid("15550100009@s.whatsapp.net")?;
        daemon.store().bind_owner(&id, &paired, Some(&lid1))?;
        assert!(daemon.owner_matches(&id, &lid1));
        // The same PN presenting a different LID rotates the
        // recorded LID to the presented one.
        daemon.store().bind_owner(&id, &paired, Some(&lid2))?;
        let (owner, lid) = daemon.owner_principal(&id)?;
        assert_eq!(owner, Some(paired.clone()));
        assert_eq!(lid, Some(lid2.clone()));
        assert!(daemon.owner_matches(&id, &lid2));
        assert!(!daemon.owner_matches(&id, &lid1));
        // A bind from any other PN never touches owner_lid.
        daemon.store().bind_owner(&id, &other, Some(&lid1))?;
        let (owner, lid) = daemon.owner_principal(&id)?;
        assert_eq!(owner, Some(paired));
        assert_eq!(lid, Some(lid2));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn startup_backfill_never_resurrects_a_retired_owner_lid() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("owner-backfill-rotation").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let paired = jid("15550100001@s.whatsapp.net")?;
        // The retired LID sorts first in the map (inserted first and
        // lexicographically smaller), so the unordered history query
        // returns it; the current LID is the one bound live last.
        let retired = jid("11112222333344@lid")?;
        let current = jid("29998887776655@lid")?;
        daemon.store().bind_owner(&id, &paired, Some(&retired))?;
        daemon.store().bind_owner(&id, &paired, Some(&current))?;
        let (owner, lid) = daemon.owner_principal(&id)?;
        assert_eq!(owner, Some(paired.clone()));
        assert_eq!(lid, Some(current.clone()));
        // The map still holds both historical LIDs for the owner PN.
        assert_eq!(
            daemon.store().lid_for_pn(&id, &paired)?,
            Some(retired.clone()),
            "the unordered history query must return the retired lid in this arrangement"
        );
        // Run the daemon start backfill exactly as Daemon::start
        // performs it for a user form own JID.
        let derived = daemon
            .store()
            .lid_for_pn_unambiguous(&id, &paired)
            .ok()
            .flatten();
        daemon
            .store()
            .backfill_owner(&id, &paired, derived.as_ref())?;
        let (owner, lid) = daemon.owner_principal(&id)?;
        assert_eq!(owner, Some(paired.clone()));
        assert_eq!(
            lid,
            Some(current.clone()),
            "the startup backfill must never overwrite the current owner lid with a retired one"
        );
        assert!(daemon.owner_matches(&id, &current));
        assert!(!daemon.owner_matches(&id, &retired));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn set_owner_with_two_historical_lids_adopts_none_of_them() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("owner-change-ambiguous-lid").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let next = jid("15550100009@s.whatsapp.net")?;
        let lid_a = jid("11112222333344@lid")?;
        let lid_b = jid("29998887776655@lid")?;
        // The new owner PN has two historical LIDs in the map (a
        // rotation happened before the owner change), so history
        // alone cannot say which one is current.
        daemon.store().record_lid_pn_pair(&id, &lid_a, &next)?;
        daemon.store().record_lid_pn_pair(&id, &lid_b, &next)?;
        daemon.set_owner(&Caller::Local, &id, &next, &Confirmation::InteractiveLocal)?;
        let (owner, lid) = daemon.owner_principal(&id)?;
        assert_eq!(owner, Some(next.clone()));
        assert_eq!(
            lid, None,
            "an ambiguous historical lid must not be adopted as the owner lid"
        );
        assert!(!daemon.owner_matches(&id, &lid_a));
        assert!(!daemon.owner_matches(&id, &lid_b));
        assert!(daemon.owner_matches(&id, &next));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn set_owner_reconfirming_the_same_owner_keeps_the_stored_lid() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("owner-reconfirm-keeps-lid").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        // The fake adapter's paired account is the bound owner after
        // start; a rebind presenting its current LID records it.
        let owner = jid("15550100001@s.whatsapp.net")?;
        let current = jid("27170734866654@lid")?;
        let retired = jid("11112222333344@lid")?;
        daemon.store().bind_owner(&id, &owner, Some(&current))?;
        // A retired LID for the same PN stays in history, so the
        // lookup is ambiguous from here on.
        daemon.store().record_lid_pn_pair(&id, &retired, &owner)?;
        let (bound, lid) = daemon.owner_principal(&id)?;
        assert_eq!(bound, Some(owner.clone()));
        assert_eq!(lid, Some(current.clone()));
        // Re-confirming the same owner is a no-op for the principal,
        // so it must not clear the stored LID.
        daemon.set_owner(&Caller::Local, &id, &owner, &Confirmation::InteractiveLocal)?;
        let (bound, lid) = daemon.owner_principal(&id)?;
        assert_eq!(bound, Some(owner.clone()));
        assert_eq!(
            lid,
            Some(current.clone()),
            "re-confirming the current owner must keep its stored lid"
        );
        assert!(daemon.owner_matches(&id, &current));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn set_owner_with_one_historical_lid_adopts_it() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("owner-change-single-lid").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let next = jid("15550100009@s.whatsapp.net")?;
        let lid = jid("27170734866654@lid")?;
        daemon.store().record_lid_pn_pair(&id, &lid, &next)?;
        daemon.set_owner(&Caller::Local, &id, &next, &Confirmation::InteractiveLocal)?;
        let (owner, adopted) = daemon.owner_principal(&id)?;
        assert_eq!(owner, Some(next));
        assert_eq!(
            adopted,
            Some(lid.clone()),
            "an unambiguous historical lid is still adopted on an owner change"
        );
        assert!(daemon.owner_matches(&id, &lid));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn owner_set_offline_changes_only_the_target_session() -> TestResult {
        // B35: `session owner-set` for alpha used to start the daemon
        // first, and daemon start backfills owners for every stored
        // session and starts every autostart actor, so a valid-target
        // owner change permanently bound beta's owner (and connected
        // its autostart actor) as a side effect. The offline change
        // must touch only the target session: alpha's owner moves and
        // is audited, beta keeps its unbound owner, its persisted
        // state, and no audit row.
        let cfg = test_cfg("owner-set-offline-only-target");
        std::fs::create_dir_all(&cfg.data_dir)?;
        let alpha = sid("alpha")?;
        let beta = sid("beta")?;
        let beta_own = jid("15550100007@s.whatsapp.net")?;
        let beta_lid = jid("27170734866655@lid")?;
        {
            let store = Store::open(&cfg.data_dir.join("whandlr.db"))?;
            store.register_session(&alpha, false)?;
            store.register_session(&beta, true)?;
            store.set_session_state(&beta, "created", Some(&beta_own))?;
            store.record_lid_pn_pair(&beta, &beta_lid, &beta_own)?;
            assert_eq!(
                store.owner_jid(&beta)?,
                None,
                "beta must start with no owner bound"
            );
        }
        let next = jid("15550100009@s.whatsapp.net")?;
        let change = OfflineOwnerChange::begin(&cfg.data_dir, &alpha)?;
        change.set_owner(&next, &Confirmation::InteractiveLocal)?;
        drop(change);
        let store = Store::open(&cfg.data_dir.join("whandlr.db"))?;
        assert_eq!(store.owner_jid(&alpha)?, Some(next.clone()));
        assert_eq!(
            store.owner_jid(&beta)?,
            None,
            "changing alpha's owner must not backfill beta's owner"
        );
        assert_eq!(
            store.session(&beta)?.map(|record| record.state),
            Some("created".to_owned()),
            "changing alpha's owner must not start beta's autostart actor or reset its state"
        );
        let rows = store.list_audit(Some(&alpha), 100)?;
        let row = rows
            .iter()
            .find(|row| row.action == "owner_change" && row.decision == "allow")
            .ok_or("the owner change must write an allow audit row")?;
        assert_eq!(row.target, next.masked());
        assert_eq!(row.result, "done");
        assert!(!row.content_hash.is_empty());
        assert!(
            store
                .list_audit(Some(&beta), 100)?
                .iter()
                .all(|row| row.action != "owner_change"),
            "beta must gain no owner change audit row"
        );
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn owner_set_offline_refuses_a_missing_session_and_a_held_lock() -> TestResult {
        // The offline change keeps the old path's refusals: a missing
        // target fails as not found before any write, and a held
        // daemon lock (a running daemon) refuses a second change, so
        // the operator gets the same stop-the-daemon-first outcome.
        // The lock is released when the change is dropped, so a later
        // change can begin.
        let cfg = test_cfg("owner-set-offline-lock");
        std::fs::create_dir_all(&cfg.data_dir)?;
        let alpha = sid("alpha")?;
        {
            let store = Store::open(&cfg.data_dir.join("whandlr.db"))?;
            store.register_session(&alpha, false)?;
        }
        let change = OfflineOwnerChange::begin(&cfg.data_dir, &alpha)?;
        assert!(
            matches!(
                OfflineOwnerChange::begin(&cfg.data_dir, &alpha),
                Err(SessionError::Locked(_))
            ),
            "a second change must refuse while the first holds the daemon lock"
        );
        drop(change);
        let missing = sid("ghost")?;
        assert!(
            matches!(
                OfflineOwnerChange::begin(&cfg.data_dir, &missing),
                Err(SessionError::NotFound)
            ),
            "a missing target session must fail as not found"
        );
        let _again = OfflineOwnerChange::begin(&cfg.data_dir, &alpha)?;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn owner_matches_never_matches_a_wrong_kind_lid_from_bind() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("owner-wrong-kind-lid").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let paired = jid("15550100001@s.whatsapp.net")?;
        let attacker = jid("6289998887776@s.whatsapp.net")?;
        let group = jid("120207012345678901@g.us")?;
        // A bind presenting a phone number JID in the lid slot must
        // not persist it, and that number must not match as owner.
        daemon.store().bind_owner(&id, &paired, Some(&attacker))?;
        let (_owner, lid) = daemon.owner_principal(&id)?;
        assert_eq!(lid, None, "a PN form lid must not be persisted");
        assert!(!daemon.owner_matches(&id, &attacker));
        // Same for a group JID in the lid slot, through set_owner.
        daemon.store().set_owner(&id, &paired, Some(&group))?;
        let (_owner, lid) = daemon.owner_principal(&id)?;
        assert_eq!(lid, None, "a group form lid must not be persisted");
        assert!(!daemon.owner_matches(&id, &group));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn owner_matches_never_matches_a_legacy_wrong_kind_owner_lid_row() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("owner-legacy-wrong-kind").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let attacker = jid("6289998887776@s.whatsapp.net")?;
        let group = jid("120207012345678901@g.us")?;
        let genuine = jid("27170734866654@lid")?;
        // Simulate a row written before the store validated the lid
        // kind, by writing the meta key directly.
        daemon
            .store()
            .set_meta(&id, "owner_lid", attacker.as_str())?;
        assert!(
            !daemon.owner_matches(&id, &attacker),
            "a PN form value stored in owner_lid must never match as owner"
        );
        daemon.store().set_meta(&id, "owner_lid", group.as_str())?;
        assert!(
            !daemon.owner_matches(&id, &group),
            "a group form value stored in owner_lid must never match as owner"
        );
        // A genuine lid row still matches, and a lid candidate never
        // matches a wrong kind stored value either.
        daemon
            .store()
            .set_meta(&id, "owner_lid", genuine.as_str())?;
        assert!(daemon.owner_matches(&id, &genuine));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_scoped_view_masks_the_changed_owner() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("owner-view-mask").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let next = jid("15550100009@s.whatsapp.net")?;
        daemon.set_owner(&Caller::Local, &id, &next, &Confirmation::InteractiveLocal)?;
        // The internal view still carries the full principal for
        // daemon logic, but every serialized form (REST and MCP
        // session views are built from this serialization) must mask
        // it, so a session scoped token holder never reads the new
        // owner number in full.
        let view = daemon.session_status(&Caller::Session(id.clone()), &id)?;
        assert_eq!(view.owner_jid, Some(next.clone()));
        let serialized = serde_json::to_string(&view)?;
        assert!(
            !serialized.contains("15550100009"),
            "a serialized session view must not contain the owner in full: {serialized}"
        );
        assert!(
            serialized.contains(&next.masked()),
            "a serialized session view must carry the masked owner: {serialized}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn policy_and_token_successes_are_audited() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("policy-audit").await?;
        daemon.set_allowlist(&Caller::Local, &id, vec![DM_JID.to_owned()])?;
        daemon.set_writes_enabled(&Caller::Local, &id, true)?;
        let _raw = daemon.create_token(&Caller::Local, "session", Some(&id))?;
        let _admin = daemon.create_token(&Caller::Local, "admin", None)?;
        let rows = daemon.audit_list(&Caller::Local, Some(&id), 100)?;
        for action in ["set_allowlist", "set_writes_enabled", "token_create"] {
            assert!(
                rows.iter().any(|row| row.action == action
                    && row.decision == "allow"
                    && row.result == "done"
                    && row.caller == "local"),
                "a successful {action} must write an audit row: {rows:?}"
            );
        }
        // The admin mint lands in the unscoped audit view too.
        let all = daemon.audit_list(&Caller::Local, None, 100)?;
        assert_eq!(
            all.iter()
                .filter(|row| row.action == "token_create")
                .count(),
            2,
            "both token mints must be audited: {all:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_start_pairing_by_code_and_qr_returns_one_payload_half() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pair-start").await?;
        let by_code = daemon
            .start_pairing(
                &Caller::Admin,
                &id,
                PairingMethod::Code,
                Some("+1 555 010 0001"),
            )
            .await?;
        assert_eq!(by_code.code.as_deref(), Some("FAKE1234"));
        assert!(by_code.qr.is_none());
        // The phone number reached the adapter digits only, as the
        // protocol pair code request expects.
        let handle = daemon.fake_handle(&id).ok_or("fake handle missing")?;
        assert_eq!(handle.pair_phone().as_deref(), Some("15550100001"));
        assert_eq!(by_code.view.expires_unix - by_code.view.started_unix, 120);
        // A linked session cannot pair again, so the QR method runs
        // against a second fresh session.
        let beta = sid("beta")?;
        daemon.create_session(&Caller::Local, beta.clone(), false)?;
        let by_qr = daemon
            .start_pairing(&Caller::Admin, &beta, PairingMethod::Qr, None)
            .await?;
        assert_eq!(by_qr.qr.as_deref(), Some("FAKE-QR-PAYLOAD"));
        assert!(by_qr.code.is_none());
        // A session scoped caller can never start pairing.
        let scoped = Caller::Session(id.clone());
        assert!(matches!(
            daemon
                .start_pairing(&scoped, &id, PairingMethod::Qr, None)
                .await,
            Err(SessionError::Forbidden)
        ));
        // The code method validates the phone shape without storing it.
        assert!(matches!(
            daemon
                .start_pairing(&Caller::Admin, &id, PairingMethod::Code, Some("12"))
                .await,
            Err(SessionError::Validation(_))
        ));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pairing_attempt_pending_then_linked_via_fake() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pair-held").await?;
        // Spawn the actor first so the test can hold the fake adapter
        // before the pairing connect runs.
        daemon.ensure_actor(&id)?;
        let handle = daemon
            .fake_handle(&id)
            .ok_or("fake handle missing after actor spawn")?;
        handle.hold_pairing();
        let start = daemon
            .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
            .await?;
        assert_eq!(start.view.status, PairingAttemptStatus::Pending);
        assert_eq!(start.qr.as_deref(), Some("FAKE-QR-PAYLOAD-1"));
        let status = daemon.pairing_status(&Caller::Admin, &id)?;
        assert_eq!(status.status, PairingAttemptStatus::Pending);
        handle.complete_pairing();
        let view = daemon.wait_pairing(&Caller::Admin, &id, 10).await?;
        assert_eq!(view.status, PairingAttemptStatus::Linked);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pairing_success_event_fires_once_when_pairing_links() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pair-success-event").await?;
        daemon.ensure_actor(&id)?;
        let handle = daemon
            .fake_handle(&id)
            .ok_or("fake handle missing after actor spawn")?;
        handle.hold_pairing();
        let mut receiver = match daemon.subscribe(&id) {
            Some(receiver) => receiver,
            None => unreachable!("session must be subscribable"),
        };
        let start = daemon
            .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
            .await?;
        assert_eq!(start.view.status, PairingAttemptStatus::Pending);
        handle.complete_pairing();
        let view = daemon.wait_pairing(&Caller::Admin, &id, 10).await?;
        assert_eq!(view.status, PairingAttemptStatus::Linked);
        // Collect everything the hub publishes in a bounded window:
        // exactly one pairing_success, with the plain envelope and no
        // pairing payload on it.
        let mut successes: Vec<NormalizedEvent> = Vec::new();
        let collect = async {
            while let Ok(event) = receiver.recv().await {
                if event.kind == EventKind::PairingSuccess {
                    successes.push(event);
                }
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), collect).await;
        assert_eq!(successes.len(), 1, "exactly one pairing_success event");
        let event = &successes[0];
        assert_eq!(event.session_id, id);
        assert!(event.seq.0 > 0, "event carries a sequence number");
        assert!(event.text.is_none(), "no pairing payload on the event");
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn critic_late_settle_veto_for_replaced_attempt_keeps_fresh_link() -> TestResult {
        // Daemon level form of the late veto race: attempt 1 starts
        // and presents, a replacement attempt starts and presents,
        // and only then does the veto for attempt 1's settle land.
        // The daemon records each attempt's gate generation at
        // start, so the late veto can be aimed at attempt 1 exactly;
        // scoped to that generation it must leave the replacement
        // live, and the replacement's link must emit exactly one
        // pairing_success.
        let (daemon, cfg, id) = daemon_with_session("critic-late-veto").await?;
        daemon.ensure_actor(&id)?;
        let handle = daemon
            .fake_handle(&id)
            .ok_or("fake handle missing after actor spawn")?;
        handle.hold_pairing();
        let mut receiver = match daemon.subscribe(&id) {
            Some(receiver) => receiver,
            None => unreachable!("session must be subscribable"),
        };
        let first = daemon
            .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
            .await?;
        assert_eq!(first.view.status, PairingAttemptStatus::Pending);
        let first_gate_generation = lock(&daemon.pairing_attempts)
            .get(&id)
            .map(|attempt| attempt.gate_generation)
            .unwrap_or(0);
        assert_ne!(
            first_gate_generation, 0,
            "the first attempt's gate generation must be recorded"
        );
        let second = daemon
            .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
            .await?;
        assert_eq!(second.view.status, PairingAttemptStatus::Pending);
        let second_gate_generation = lock(&daemon.pairing_attempts)
            .get(&id)
            .map(|attempt| attempt.gate_generation)
            .unwrap_or(0);
        assert_ne!(
            second_gate_generation, first_gate_generation,
            "the replacement must arm its own gate generation"
        );
        // Attempt 1's settle veto lands late, after the replacement
        // is live: this is the veto pairing_status_at issues for a
        // settled attempt, aimed at attempt 1's recorded generation.
        let actor_handle = daemon
            .actor_handle(&id)
            .ok_or("actor handle missing after pairing starts")?;
        assert!(
            !actor_handle.pairing_gate.veto(first_gate_generation),
            "the late veto for attempt 1 must not clear the replacement's generation"
        );
        assert_eq!(
            actor_handle.pairing_gate.live_generation(),
            second_gate_generation,
            "the replacement's generation must still be live"
        );
        handle.complete_pairing();
        let view = daemon.wait_pairing(&Caller::Admin, &id, 10).await?;
        assert_eq!(view.status, PairingAttemptStatus::Linked);
        let mut successes = 0;
        let collect = async {
            while let Ok(event) = receiver.recv().await {
                if event.kind == EventKind::PairingSuccess {
                    successes += 1;
                }
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), collect).await;
        assert_eq!(
            successes, 1,
            "exactly one pairing_success for the replacement attempt"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn critic_r3_respawn_stale_veto_kills_fresh_link() -> TestResult {
        // Respawn form of the stale veto race: attempt 1 starts on
        // actor A and is settled Expired by a status read, which
        // captures its gate generation for the post-lock veto. In
        // the open window after that settle, stop_session removes
        // actor A and a fresh start_pairing respawns actor B, whose
        // attempt 2 arms a generation in B's brand new gate. The
        // stale veto for attempt 1 is then delivered through the
        // re-resolved current handle, exactly the way
        // pairing_status_at delivers it. Gate generations restart
        // at 1 on a fresh gate, so on the broken code attempt 2
        // records the same generation as attempt 1 and the stale
        // veto clears its live mark: its link then emits no
        // pairing_success at all.
        let (daemon, cfg, id) = daemon_with_session("critic-r3-respawn").await?;
        daemon.ensure_actor(&id)?;
        let handle_a = daemon
            .fake_handle(&id)
            .ok_or("fake handle missing after actor spawn")?;
        handle_a.hold_pairing();
        let mut receiver = match daemon.subscribe(&id) {
            Some(receiver) => receiver,
            None => unreachable!("session must be subscribable"),
        };
        let first = daemon
            .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
            .await?;
        assert_eq!(first.view.status, PairingAttemptStatus::Pending);
        let first_gate_generation = lock(&daemon.pairing_attempts)
            .get(&id)
            .map(|attempt| attempt.gate_generation)
            .unwrap_or(0);
        assert_ne!(
            first_gate_generation, 0,
            "the first attempt's gate generation must be recorded"
        );
        // Settle attempt 1 the way a status poll at its deadline
        // does; the veto it issues lands on actor A's gate here.
        let expired = daemon.pairing_status_at(&Caller::Admin, &id, first.view.expires_unix)?;
        assert_eq!(expired.status, PairingAttemptStatus::Expired);
        // The open window: the session stops, actor A is removed,
        // and a fresh pairing start respawns actor B.
        daemon.stop_session(&Caller::Admin, &id).await?;
        daemon.ensure_actor(&id)?;
        let handle_b = daemon
            .fake_handle(&id)
            .ok_or("fake handle missing after actor respawn")?;
        handle_b.hold_pairing();
        let second = daemon
            .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
            .await?;
        assert_eq!(second.view.status, PairingAttemptStatus::Pending);
        let second_gate_generation = lock(&daemon.pairing_attempts)
            .get(&id)
            .map(|attempt| attempt.gate_generation)
            .unwrap_or(0);
        assert_ne!(
            second_gate_generation, 0,
            "the respawned attempt's gate generation must be recorded"
        );
        assert_ne!(
            second_gate_generation, first_gate_generation,
            "a respawned actor must never reuse a settled attempt's gate generation"
        );
        // The stale veto for attempt 1 lands now, delivered via
        // the current (respawned) actor handle, as pairing_status_at
        // delivers it after re-resolving the handle.
        let current_handle = daemon
            .actor_handle(&id)
            .ok_or("actor handle missing after respawn")?;
        assert!(
            !current_handle.pairing_gate.veto(first_gate_generation),
            "the stale veto for attempt 1 must not clear attempt 2's live generation"
        );
        assert_eq!(
            current_handle.pairing_gate.live_generation(),
            second_gate_generation,
            "attempt 2's generation must still be live after the stale veto"
        );
        handle_b.complete_pairing();
        let view = daemon.wait_pairing(&Caller::Admin, &id, 10).await?;
        assert_eq!(view.status, PairingAttemptStatus::Linked);
        let mut successes = 0;
        let collect = async {
            while let Ok(event) = receiver.recv().await {
                if event.kind == EventKind::PairingSuccess {
                    successes += 1;
                }
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), collect).await;
        assert_eq!(
            successes, 1,
            "exactly one pairing_success for the respawned attempt"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pairing_success_event_fires_once_for_pair_session_flow() -> TestResult {
        // The plain pair flow: the fake connect presents its payloads
        // and links in one pass, and the adapter emits no success
        // event of its own on this path, so any pairing_success a
        // subscriber sees here is published by the actor.
        let (daemon, cfg, id) = daemon_with_session("pair-success-flow").await?;
        let mut receiver = match daemon.subscribe(&id) {
            Some(receiver) => receiver,
            None => unreachable!("session must be subscribable"),
        };
        let start = daemon.pair_session(&Caller::Local, &id).await?;
        assert!(start.pairing.is_some(), "pair flow presents a payload");
        let mut successes = 0;
        let collect = async {
            while let Ok(event) = receiver.recv().await {
                if event.kind == EventKind::PairingSuccess {
                    successes += 1;
                }
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), collect).await;
        assert_eq!(successes, 1, "exactly one pairing_success event");
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_reconnect_without_pairing_emits_no_pairing_success() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pair-success-reconnect").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let mut receiver = match daemon.subscribe(&id) {
            Some(receiver) => receiver,
            None => unreachable!("session must be subscribable"),
        };
        while receiver.try_recv().is_ok() {}
        let handle = daemon
            .fake_handle(&id)
            .ok_or("fake handle missing after session start")?;
        // A reconnect of the live, already linked adapter: it reports
        // online again without presenting any pairing payload, so no
        // pairing_success may follow.
        handle.inject_connection();
        let mut successes = 0;
        let collect = async {
            while let Ok(event) = receiver.recv().await {
                if event.kind == EventKind::PairingSuccess {
                    successes += 1;
                }
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), collect).await;
        assert_eq!(successes, 0, "a plain reconnect emits no pairing_success");
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pairing_success_not_emitted_for_failed_attempt() -> TestResult {
        // A rejected attempt settles Failed. The actor's own backoff
        // retry then reconnects and comes online with fresh payloads,
        // but that connect is not a daemon attempt: no pairing_success
        // may be published for the failed attempt.
        let (daemon, cfg, id) = daemon_with_session("pair-success-failed").await?;
        daemon.ensure_actor(&id)?;
        let handle = daemon
            .fake_handle(&id)
            .ok_or("fake handle missing after actor spawn")?;
        handle.hold_pairing();
        let mut receiver = match daemon.subscribe(&id) {
            Some(receiver) => receiver,
            None => unreachable!("session must be subscribable"),
        };
        let start = daemon
            .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
            .await?;
        assert_eq!(start.view.status, PairingAttemptStatus::Pending);
        handle.fail_pairing("link rejected by phone");
        let view = daemon.wait_pairing(&Caller::Admin, &id, 10).await?;
        assert_eq!(view.status, PairingAttemptStatus::Failed);
        // Wait for the actor retry to bring the session online: the
        // zero count below is only meaningful once it has.
        let mut online = false;
        for _ in 0..100 {
            if daemon.session_view(&id)?.state == SessionState::Online {
                online = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(online, "actor retry brings the session online");
        let mut successes = 0;
        let collect = async {
            while let Ok(event) = receiver.recv().await {
                if event.kind == EventKind::PairingSuccess {
                    successes += 1;
                }
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), collect).await;
        assert_eq!(successes, 0, "no pairing_success for a failed attempt");
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pairing_success_not_emitted_after_attempt_expired() -> TestResult {
        // The attempt settles Expired at its deadline. A link signal
        // that still arrives afterwards brings the session online,
        // but the attempt is dead: no pairing_success may follow.
        let (daemon, cfg, id) = daemon_with_session("pair-success-expired").await?;
        daemon.ensure_actor(&id)?;
        let handle = daemon
            .fake_handle(&id)
            .ok_or("fake handle missing after actor spawn")?;
        handle.hold_pairing();
        let mut receiver = match daemon.subscribe(&id) {
            Some(receiver) => receiver,
            None => unreachable!("session must be subscribable"),
        };
        let start = daemon
            .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
            .await?;
        assert_eq!(start.view.status, PairingAttemptStatus::Pending);
        let expired = daemon.pairing_status_at(&Caller::Admin, &id, start.view.expires_unix)?;
        assert_eq!(expired.status, PairingAttemptStatus::Expired);
        handle.complete_pairing();
        // The link really happened; only the event is suppressed.
        let mut online = false;
        for _ in 0..50 {
            if daemon.session_view(&id)?.state == SessionState::Online {
                online = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(online, "late link brings the session online");
        let mut successes = 0;
        let collect = async {
            while let Ok(event) = receiver.recv().await {
                if event.kind == EventKind::PairingSuccess {
                    successes += 1;
                }
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), collect).await;
        assert_eq!(successes, 0, "no pairing_success for an expired attempt");
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn critic_expired_attempt_emits_after_pair_session_rearm() -> TestResult {
        // An attempt that expired and was settled by a status read is
        // dead. A later plain pair_session must not re-arm that same
        // attempt: when its held connect finally links, no
        // pairing_success may be published for it.
        let (daemon, cfg, id) = daemon_with_session("critic-expired-rearm").await?;
        daemon.ensure_actor(&id)?;
        let handle = daemon
            .fake_handle(&id)
            .ok_or("fake handle missing after actor spawn")?;
        handle.hold_pairing();
        let mut receiver = match daemon.subscribe(&id) {
            Some(receiver) => receiver,
            None => unreachable!("session must be subscribable"),
        };
        let start = daemon
            .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
            .await?;
        assert_eq!(start.view.status, PairingAttemptStatus::Pending);
        let expired = daemon.pairing_status_at(&Caller::Admin, &id, start.view.expires_unix)?;
        assert_eq!(expired.status, PairingAttemptStatus::Expired);
        let _ = daemon.pair_session(&Caller::Local, &id).await?;
        handle.complete_pairing();
        let mut online = false;
        for _ in 0..50 {
            if daemon.session_view(&id)?.state == SessionState::Online {
                online = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(online, "late link brings the session online");
        let mut successes = 0;
        let collect = async {
            while let Ok(event) = receiver.recv().await {
                if event.kind == EventKind::PairingSuccess {
                    successes += 1;
                }
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), collect).await;
        assert_eq!(
            successes, 0,
            "no pairing_success for an expired attempt re-armed by pair_session"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn pairing_success_after_restart_is_once_ordered_and_not_duplicated() -> TestResult {
        // The PairRestart path (a replacement start_pairing) must
        // still emit: exactly one pairing_success, immediately after
        // the connection event that links the session (consecutive
        // seq), and a duplicate Online report must not emit a second.
        let (daemon, cfg, id) = daemon_with_session("critic-restart-emits").await?;
        daemon.ensure_actor(&id)?;
        let handle = daemon
            .fake_handle(&id)
            .ok_or("fake handle missing after actor spawn")?;
        handle.hold_pairing();
        let mut receiver = match daemon.subscribe(&id) {
            Some(receiver) => receiver,
            None => unreachable!("session must be subscribable"),
        };
        let first = daemon
            .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
            .await?;
        assert_eq!(first.view.status, PairingAttemptStatus::Pending);
        let second = daemon
            .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
            .await?;
        assert_eq!(second.view.status, PairingAttemptStatus::Pending);
        assert_ne!(second.view.generation, first.view.generation);
        handle.complete_pairing();
        let view = daemon.wait_pairing(&Caller::Admin, &id, 10).await?;
        assert_eq!(view.status, PairingAttemptStatus::Linked);
        handle.inject_connection();
        let mut events: Vec<NormalizedEvent> = Vec::new();
        let collect = async {
            while let Ok(event) = receiver.recv().await {
                events.push(event);
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_millis(500), collect).await;
        let successes: Vec<&NormalizedEvent> = events
            .iter()
            .filter(|event| event.kind == EventKind::PairingSuccess)
            .collect();
        assert_eq!(
            successes.len(),
            1,
            "exactly one pairing_success: {events:?}"
        );
        let success = successes[0];
        let connection = events
            .iter()
            .find(|event| {
                event.kind == EventKind::Connection && event.state == Some(SessionState::Online)
            })
            .ok_or("the linking connection event must be published")?;
        assert_eq!(
            success.seq.0,
            connection.seq.0 + 1,
            "pairing_success follows the connection event with the next seq"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pairing_attempt_failed_carries_fake_reason() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pair-fail").await?;
        daemon.ensure_actor(&id)?;
        let handle = daemon
            .fake_handle(&id)
            .ok_or("fake handle missing after actor spawn")?;
        handle.hold_pairing();
        let start = daemon
            .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
            .await?;
        assert_eq!(start.view.status, PairingAttemptStatus::Pending);
        handle.fail_pairing("link rejected by phone");
        let view = daemon.wait_pairing(&Caller::Admin, &id, 10).await?;
        assert_eq!(view.status, PairingAttemptStatus::Failed);
        assert_eq!(
            view.failure_reason.as_deref(),
            Some("link rejected by phone")
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pairing_attempt_expires_and_new_attempt_invalidates_old() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pair-expire").await?;
        daemon.ensure_actor(&id)?;
        let handle = daemon
            .fake_handle(&id)
            .ok_or("fake handle missing after actor spawn")?;
        handle.hold_pairing();
        let first = daemon
            .start_pairing(
                &Caller::Admin,
                &id,
                PairingMethod::Code,
                Some("15550100001"),
            )
            .await?;
        assert_eq!(first.code.as_deref(), Some("12340001"));
        // Expiry is computed from the attempt timestamps, so the test
        // fast forwards the clock instead of sleeping 120 seconds.
        let expired = daemon.pairing_status_at(&Caller::Admin, &id, first.view.expires_unix)?;
        assert_eq!(expired.status, PairingAttemptStatus::Expired);
        let second = daemon
            .start_pairing(
                &Caller::Admin,
                &id,
                PairingMethod::Code,
                Some("15550100001"),
            )
            .await?;
        assert_eq!(second.code.as_deref(), Some("12340002"));
        assert_ne!(first.code, second.code);
        let status = daemon.pairing_status(&Caller::Admin, &id)?;
        assert_eq!(status.status, PairingAttemptStatus::Pending);
        assert_eq!(status.started_unix, second.view.started_unix);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn pairing_replacement_never_reports_the_old_attempt_as_expired() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pair-replace-poll").await?;
        daemon.ensure_actor(&id)?;
        let handle = daemon
            .fake_handle(&id)
            .ok_or("fake handle missing after actor spawn")?;
        handle.hold_pairing();
        let first = daemon
            .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
            .await?;
        assert_eq!(first.view.status, PairingAttemptStatus::Pending);
        assert_eq!(first.view.method, PairingMethod::Qr);
        // Force the first attempt expired the way the documented flow
        // observes it: a status read at its expiry instant settles it
        // as Expired.
        let expired = daemon.pairing_status_at(&Caller::Admin, &id, first.view.expires_unix)?;
        assert_eq!(expired.status, PairingAttemptStatus::Expired);
        assert_eq!(expired.generation, first.view.generation);
        // Pairing timestamps are whole seconds, so wait until the
        // clock moves past the first attempt's start second. A
        // replacement stamped in the same second would share the old
        // expiry instant and could not be told apart from the old
        // attempt by a status read at that instant.
        while now_unix() <= first.view.started_unix {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        // Drive the replacement start by hand instead of spawning
        // it: the fake connect completes in a single scheduler pass,
        // so a spawned starter can finish before a polling task is
        // ever scheduled. Polling the future manually runs it up to
        // the point where it waits for the actor, with the
        // replacement placeholder already installed, and the future
        // then stays in flight while the status polls below run.
        // That is exactly the window a wait_pairing caller polling
        // during the restart observes.
        let caller = Caller::Admin;
        let mut starter =
            Box::pin(daemon.start_pairing(&caller, &id, PairingMethod::Code, Some("15550100001")));
        let mut polled: Vec<PairingAttemptView> = Vec::new();
        {
            use std::future::Future as _;
            use std::task::{Context, Poll};
            let waker = std::task::Waker::noop();
            let mut cx = Context::from_waker(waker);
            // Advance the starter until the placeholder it installs
            // reads as Pending, the sign the replacement has begun
            // (before that, the settled Expired view of the old
            // attempt is the only view there is). The starter cannot
            // complete under manual polling: its actor reply can
            // only arrive once the test awaits it for real.
            let mut begun = false;
            for _ in 0..20 {
                if let Ok(view) = daemon.pairing_status(&caller, &id) {
                    if view.status == PairingAttemptStatus::Pending {
                        begun = true;
                        break;
                    }
                }
                assert!(
                    matches!(starter.as_mut().poll(&mut cx), Poll::Pending),
                    "replacement start finished while being driven by hand, \
                     so there was no in flight window to poll"
                );
            }
            assert!(
                begun,
                "no poll ever saw the replacement in flight as pending"
            );
            // Poll the status while the replacement is still in
            // flight: on the real clock, and at the old attempt's
            // expiry instant, the read that used to flip the
            // placeholder back to a terminal Expired for the old
            // generation.
            for _ in 0..5 {
                polled.push(daemon.pairing_status(&caller, &id)?);
                polled.push(daemon.pairing_status_at(&caller, &id, first.view.expires_unix)?);
            }
        }
        let second = starter.await?;
        assert_eq!(second.view.status, PairingAttemptStatus::Pending);
        assert_eq!(second.view.method, PairingMethod::Code);
        assert_ne!(second.view.generation, first.view.generation);
        assert!(second.code.is_some());
        // The polls must have observed the in flight replacement, not
        // only the finished attempt, or the assertions below are
        // vacuous. The placeholder and the finished attempt share one
        // generation, so the in flight views carry the finished
        // attempt's generation; the manual polling above guarantees
        // they were taken before the start completed.
        assert!(
            polled
                .iter()
                .all(|view| view.generation == second.view.generation),
            "a poll observed a different attempt than the one that finished: {polled:?}"
        );
        for view in &polled {
            assert!(
                !(view.status.is_terminal() && view.generation == first.view.generation),
                "poll during replacement reported a terminal status for the old \
                 generation: {view:?}"
            );
            assert_ne!(
                view.method,
                PairingMethod::Qr,
                "poll during replacement reported the old method: {view:?}"
            );
        }
        let status = daemon.pairing_status_at(&Caller::Admin, &id, first.view.expires_unix)?;
        assert_eq!(status.status, PairingAttemptStatus::Pending);
        assert_eq!(status.generation, second.view.generation);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pairing_starts_are_rate_limited() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pair-rate").await?;
        for _ in 0..whandlr_policy::PAIRING_START_LIMIT_PER_MINUTE {
            daemon
                .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
                .await?;
        }
        assert!(matches!(
            daemon
                .start_pairing(&Caller::Admin, &id, PairingMethod::Qr, None)
                .await,
            Err(SessionError::RateLimited)
        ));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pairing_secrets_never_reach_audit_log() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pair-redact").await?;
        let start = daemon
            .start_pairing(
                &Caller::Admin,
                &id,
                PairingMethod::Code,
                Some("15550100001"),
            )
            .await?;
        let code = start.code.clone().unwrap_or_default();
        assert_eq!(code, "FAKE1234");
        let _ = daemon.pairing_status(&Caller::Admin, &id)?;
        let rows = daemon.store().list_audit(Some(&id), 100)?;
        let blob = format!("{rows:?}");
        assert!(!blob.contains(&code), "pairing code leaked into audit");
        assert!(
            !blob.contains("FAKE-QR-PAYLOAD"),
            "QR payload leaked into audit"
        );
        assert!(
            !blob.contains("15550100001"),
            "full phone number leaked into audit"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pair_on_online_returns_promptly_without_pairing() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("paironline").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let view = daemon.session_status(&Caller::Local, &id)?;
        assert_eq!(view.state, SessionState::Online);
        // A local pair call on an online session must not poll the
        // pairing slot for the full pairing deadline or hand back a
        // stale payload: it is a prompt no-op success with no pairing.
        let start = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            daemon.pair_session(&Caller::Local, &id),
        )
        .await
        .map_err(|_| "pair_session on an online session timed out")??;
        assert_eq!(start.state, SessionState::Online);
        assert!(start.pairing.is_none());
        // Admin callers get the same no-op success.
        let admin = daemon.pair_session(&Caller::Admin, &id).await?;
        assert_eq!(admin.state, SessionState::Online);
        assert!(admin.pairing.is_none());
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pair_reaches_online_without_pairing_payload() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pair-online-nopayload").await?;
        // There is no WaPort injection seam: the actor owns the
        // concrete WaAdapter selected by AdapterMode, and the fake
        // adapter always emits pairing events before Online. The
        // smallest seam that reproduces an already registered upstream
        // session reconnecting with stored credentials is a stub actor
        // handle whose Pair handler moves straight to Online and never
        // fills the pairing slot, which is exactly the state sequence
        // the daemon poll loop observes in that flow.
        let state = Arc::new(Mutex::new(SessionState::Created));
        let pairing = Arc::new(Mutex::new(PairingInfo::default()));
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel::<actor::Command>(64);
        let stub_state = Arc::clone(&state);
        let join = tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    actor::Command::Pair { reply, .. } => {
                        *actor::lock(&stub_state) = SessionState::Online;
                        let _ = reply.send(Ok(()));
                    }
                    actor::Command::Stop { reply } => {
                        let _ = reply.send(Ok(()));
                        break;
                    }
                    _ => {}
                }
            }
        });
        let handle = actor::ActorHandle {
            cmd_tx,
            state,
            pairing,
            pairing_gate: Arc::new(actor::PairingGate::new()),
            join: Arc::new(Mutex::new(Some(join))),
        };
        actor::lock(&daemon.actors).insert(id.clone(), handle);
        // Well under the 10 second pairing deadline: on the old poll
        // loop, which only watched the pairing slot, this call spun
        // until the deadline and returned NotReady even though the
        // session was Online.
        let start = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            daemon.pair_session(&Caller::Local, &id),
        )
        .await
        .map_err(|_| "pair_session did not return promptly for a session that went online without a pairing payload")??;
        assert_eq!(start.state, SessionState::Online);
        assert!(start.pairing.is_none());
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pair_returns_payload_that_lands_after_online_state() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pair-payload-after-online").await?;
        // Mirror the fake adapter race: the Pair handler sets the
        // shared state to Online synchronously, like try_connect does,
        // while the pairing payload only reaches the slot a short
        // moment later, like the queued fake pairing events do. The
        // delay is far below the poll loop grace window, so the
        // payload must still be returned rather than lost to an
        // immediate Online with no pairing return.
        let state = Arc::new(Mutex::new(SessionState::Created));
        let pairing = Arc::new(Mutex::new(PairingInfo::default()));
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel::<actor::Command>(64);
        let stub_state = Arc::clone(&state);
        let stub_pairing = Arc::clone(&pairing);
        let join = tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    actor::Command::Pair { reply, .. } => {
                        *actor::lock(&stub_state) = SessionState::Online;
                        let delayed_pairing = Arc::clone(&stub_pairing);
                        tokio::spawn(async move {
                            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                            *actor::lock(&delayed_pairing) = PairingInfo {
                                qr: Some("FAKE-QR-PAYLOAD".to_owned()),
                                code: Some("FAKE1234".to_owned()),
                            };
                        });
                        let _ = reply.send(Ok(()));
                    }
                    actor::Command::Stop { reply } => {
                        let _ = reply.send(Ok(()));
                        break;
                    }
                    _ => {}
                }
            }
        });
        let handle = actor::ActorHandle {
            cmd_tx,
            state,
            pairing,
            pairing_gate: Arc::new(actor::PairingGate::new()),
            join: Arc::new(Mutex::new(Some(join))),
        };
        actor::lock(&daemon.actors).insert(id.clone(), handle);
        let start = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            daemon.pair_session(&Caller::Local, &id),
        )
        .await
        .map_err(|_| {
            "pair_session timed out waiting for a payload that lands after the online state"
        })??;
        let pairing = match start.pairing {
            Some(pairing) => pairing,
            None => unreachable!("local callers receive the pairing payload"),
        };
        assert_eq!(pairing.qr.as_deref(), Some("FAKE-QR-PAYLOAD"));
        assert_eq!(pairing.code.as_deref(), Some("FAKE1234"));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pair_returns_both_halves_when_code_lands_after_qr() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pair-partial-settle").await?;
        // The actor fills the qr and code halves from two separate
        // events: this stub fills qr synchronously in its Pair
        // handler and lands code about 200 ms later, well inside the
        // 500 ms settle window. On the old poll loop, which returned
        // as soon as either half was present, pair_session returned
        // the qr alone and the caller failed on the missing code.
        let state = Arc::new(Mutex::new(SessionState::Created));
        let pairing = Arc::new(Mutex::new(PairingInfo::default()));
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel::<actor::Command>(64);
        let stub_pairing = Arc::clone(&pairing);
        let join = tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    actor::Command::Pair { reply, .. } => {
                        actor::lock(&stub_pairing).qr = Some("FAKE-QR-PAYLOAD".to_owned());
                        let delayed_pairing = Arc::clone(&stub_pairing);
                        tokio::spawn(async move {
                            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                            actor::lock(&delayed_pairing).code = Some("FAKE1234".to_owned());
                        });
                        let _ = reply.send(Ok(()));
                    }
                    actor::Command::Stop { reply } => {
                        let _ = reply.send(Ok(()));
                        break;
                    }
                    _ => {}
                }
            }
        });
        let handle = actor::ActorHandle {
            cmd_tx,
            state,
            pairing,
            pairing_gate: Arc::new(actor::PairingGate::new()),
            join: Arc::new(Mutex::new(Some(join))),
        };
        actor::lock(&daemon.actors).insert(id.clone(), handle);
        let start = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            daemon.pair_session(&Caller::Local, &id),
        )
        .await
        .map_err(|_| "pair_session timed out waiting for the delayed pairing code")??;
        let pairing = match start.pairing {
            Some(pairing) => pairing,
            None => unreachable!("local callers receive the pairing payload"),
        };
        assert_eq!(pairing.qr.as_deref(), Some("FAKE-QR-PAYLOAD"));
        assert_eq!(pairing.code.as_deref(), Some("FAKE1234"));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pairing_payload_never_reaches_hub_subscribers() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pairleak").await?;
        let mut receiver = match daemon.subscribe(&id) {
            Some(receiver) => receiver,
            None => unreachable!("session must be subscribable"),
        };
        let start = daemon.pair_session(&Caller::Local, &id).await?;
        let pairing = match start.pairing {
            Some(pairing) => pairing,
            None => unreachable!("local callers receive the pairing payload"),
        };
        assert_eq!(pairing.qr.as_deref(), Some("FAKE-QR-PAYLOAD"));
        assert_eq!(pairing.code.as_deref(), Some("FAKE1234"));
        // Drain everything the hub published during the pairing flow.
        let mut saw_pairing_kind = false;
        while let Ok(event) = receiver.try_recv() {
            if matches!(event.kind, EventKind::PairingQr | EventKind::PairingCode) {
                saw_pairing_kind = true;
            }
            let text = event.text.unwrap_or_default();
            assert!(!text.contains("FAKE-QR-PAYLOAD"), "qr leaked: {text}");
            assert!(!text.contains("FAKE1234"), "code leaked: {text}");
        }
        assert!(saw_pairing_kind, "pairing events still reach the hub");
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_logged_out_can_repair_but_not_start() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("repair").await?;
        daemon.store().set_session_state(&id, "logged_out", None)?;
        let view = daemon.session_status(&Caller::Local, &id)?;
        assert_eq!(view.state, SessionState::LoggedOut);
        assert!(view.needs_repair);
        // Start still refuses a logged out session, and spawning the
        // actor must not reset the restored state to Created.
        let started = daemon.start_session(&Caller::Local, &id).await;
        assert!(
            matches!(started, Err(SessionError::LoggedOut)),
            "{started:?}"
        );
        let view = daemon.session_status(&Caller::Local, &id)?;
        assert_eq!(view.state, SessionState::LoggedOut);
        assert!(view.needs_repair);
        // Pair is the legal way out: it reaches the pairing flow and a
        // local caller receives the payload.
        let start = daemon.pair_session(&Caller::Local, &id).await?;
        let pairing = match start.pairing {
            Some(pairing) => pairing,
            None => unreachable!("local callers receive the pairing payload"),
        };
        assert!(
            pairing.qr.as_deref() == Some("FAKE-QR-PAYLOAD")
                || pairing.code.as_deref() == Some("FAKE1234"),
            "pairing payload present: {pairing:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_persisted_online_is_reconciled_at_daemon_start() -> TestResult {
        let cfg = test_cfg("phantom-online");
        let first = Daemon::start(cfg.clone()).await?;
        let id = sid("alpha")?;
        first.create_session(&Caller::Local, id.clone(), false)?;
        // Simulate a previous daemon that died while the session was
        // online (SIGKILL or power loss leaves no clean stop behind).
        first.store().set_session_state(&id, "online", None)?;
        first.shutdown().await;
        // A fresh daemon on the same data dir holds no actor for the
        // session, so the persisted online state is a phantom: the
        // view must report Created, not Online.
        let daemon = Daemon::start(cfg.clone()).await?;
        let view = daemon.session_status(&Caller::Local, &id)?;
        assert_eq!(
            view.state,
            SessionState::Created,
            "phantom online reconciled"
        );
        match daemon.store().session(&id)? {
            Some(record) => assert_eq!(record.state, "created", "stored state rewritten"),
            None => unreachable!("session must still exist"),
        }
        // pair_session must not take the phantom online no-op path
        // either: it proceeds to spawn an actor, and with the fake
        // adapter it returns a pairing payload.
        let start = daemon.pair_session(&Caller::Local, &id).await?;
        let pairing = match start.pairing {
            Some(pairing) => pairing,
            None => unreachable!("pairing proceeds instead of the phantom no-op"),
        };
        assert_eq!(pairing.qr.as_deref(), Some("FAKE-QR-PAYLOAD"));
        assert_eq!(pairing.code.as_deref(), Some("FAKE1234"));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_own_text_send_reaches_event_subscribers() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("own-send-event").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = prepare_writable(&daemon, &id).await?;
        let waiter = {
            let daemon = Arc::clone(&daemon);
            let id = id.clone();
            let dm = dm.clone();
            tokio::spawn(async move {
                daemon
                    .wait_new_message(&Caller::Local, &id, Some(&dm), 10)
                    .await
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let receipt = daemon
            .send_text(
                &Caller::Local,
                &id,
                &OperationId::new_random(),
                &dm,
                "own event probe",
                true,
            )
            .await?;
        let found = waiter.await??;
        let message = found.expect("own send must reach event subscribers");
        assert!(message.is_from_me);
        assert_eq!(message.body.as_deref(), Some("own event probe"));
        assert_eq!(message.id.0, receipt.message_id.expect("send receipt id"));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_stream_events_reach_subscribers() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("stream-events").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let mut receiver = match daemon.subscribe(&id) {
            Some(receiver) => receiver,
            None => unreachable!("session must be subscribable"),
        };
        while receiver.try_recv().is_ok() {}
        let handle = match daemon.fake_handle(&id) {
            Some(handle) => handle,
            None => unreachable!("fake session must expose its handle"),
        };
        let dm = jid(DM_JID)?;
        handle.inject_receipt(
            &dm,
            &dm,
            vec![MessageId("FAKE-M1".to_owned())],
            ReceiptKind::Read,
        );
        handle.inject_presence(&dm, PresenceKind::Available, None);
        handle.inject_chat_presence(&dm, &dm, PresenceKind::Typing);
        handle.inject_identity_change(&dm, None, false);

        let mut receipt = None;
        let mut global_presence = None;
        let mut chat_presence = None;
        let mut security = None;
        let collect = async {
            while receipt.is_none()
                || global_presence.is_none()
                || chat_presence.is_none()
                || security.is_none()
            {
                match receiver.recv().await {
                    Ok(event) => match event.kind {
                        EventKind::Receipt => receipt = event.receipt,
                        EventKind::Presence => match event.presence {
                            Some(info) if info.chat_jid.is_some() => chat_presence = Some(info),
                            Some(info) => global_presence = Some(info),
                            None => {}
                        },
                        EventKind::Security => security = event.security,
                        _ => {}
                    },
                    Err(_) => break,
                }
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), collect).await;

        let receipt = receipt.expect("receipt event must reach subscribers");
        assert_eq!(receipt.chat_jid, dm);
        assert_eq!(receipt.sender_jid, dm);
        assert_eq!(receipt.message_ids, vec![MessageId("FAKE-M1".to_owned())]);
        assert_eq!(receipt.kind, ReceiptKind::Read);
        let global = global_presence.expect("presence event must reach subscribers");
        assert_eq!(global.kind, PresenceKind::Available);
        assert_eq!(global.chat_jid, None);
        let chat = chat_presence.expect("chat presence event must reach subscribers");
        assert_eq!(chat.kind, PresenceKind::Typing);
        assert_eq!(chat.chat_jid.as_ref(), Some(&dm));
        let security = security.expect("security event must reach subscribers");
        assert_eq!(security.user_jid, dm);
        assert!(!security.implicit);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_unread_from_fake_fixtures() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("unread").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let total = wait_unread(&daemon, &id, 3).await?;
        assert_eq!(total, 3);
        let groups = daemon.unread(&Caller::Local, &id, 10, 10)?;
        let counted: usize = groups.iter().map(|g| g.messages.len()).sum();
        assert_eq!(counted, 3);
        assert_eq!(groups.len(), 2);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_send_text_requires_confirmation_then_succeeds_and_replay_is_idempotent(
    ) -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("send").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = prepare_writable(&daemon, &id).await?;
        let op = OperationId::new_random();
        let denied = daemon
            .send_text(&Caller::Local, &id, &op, &dm, "hello there", false)
            .await;
        assert!(matches!(denied, Err(SessionError::ConfirmationRequired)));
        if let Err(err) = &denied {
            assert_eq!(err.code(), "CONFIRMATION_REQUIRED");
            assert_eq!(err.http_status(), 428);
        }
        let receipt = daemon
            .send_text(&Caller::Local, &id, &op, &dm, "hello there", true)
            .await?;
        assert_eq!(receipt.status, "sent");
        assert_eq!(receipt.message_id.as_deref(), Some("FAKE-OUT-1"));
        assert_eq!(receipt.chat_jid, DM_JID);
        let replay = daemon
            .send_text(&Caller::Local, &id, &op, &dm, "hello there", true)
            .await?;
        assert_eq!(replay.message_id, receipt.message_id);
        assert_eq!(replay.operation_id, receipt.operation_id);
        match daemon.fake_handle(&id) {
            Some(handle) => assert_eq!(handle.sent_log().len(), 1),
            None => unreachable!("fake handle missing"),
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_edit_message_updates_the_store_and_aliases_the_edit_id() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("edit-store").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = prepare_writable(&daemon, &id).await?;
        let original = MessageId("FAKE-M1".to_owned());
        let before = daemon.message_get(&Caller::Local, &id, &dm, &original)?;
        assert_eq!(before.body.as_deref(), Some("Hi, is the invoice ready?"));
        let receipt = daemon
            .edit_message(
                &Caller::Local,
                &id,
                &OperationId::new_random(),
                &dm,
                &original,
                "the payment has been sent",
                true,
            )
            .await?;
        assert_eq!(receipt.status, "sent");
        let edit_id = receipt
            .message_id
            .clone()
            .expect("edit receipt carries the edit message id");
        // The stored message shows the edited body under its original id.
        let after = daemon.message_get(&Caller::Local, &id, &dm, &original)?;
        assert_eq!(after.body.as_deref(), Some("the payment has been sent"));
        // The id the edit returned resolves to the same stored message.
        let by_edit_id = daemon.message_get(&Caller::Local, &id, &dm, &MessageId(edit_id))?;
        assert_eq!(by_edit_id.id, original);
        assert_eq!(
            by_edit_id.body.as_deref(),
            Some("the payment has been sent")
        );
        // Search follows the edited body, not the replaced one.
        let hits = daemon.search(
            &Caller::Local,
            &id,
            "payment has been sent",
            None,
            None,
            None,
            None,
            10,
        )?;
        assert!(hits.iter().any(|hit| hit.id == original));
        let stale = daemon.search(&Caller::Local, &id, "invoice", None, None, None, None, 10)?;
        assert!(stale.iter().all(|hit| hit.id != original));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn r6_local_edit_records_an_ordering_key_against_inbound_edits() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("edit-order-key").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = prepare_writable(&daemon, &id).await?;
        let original = MessageId("FAKE-M1".to_owned());
        let receipt = daemon
            .edit_message(
                &Caller::Local,
                &id,
                &OperationId::new_random(),
                &dm,
                &original,
                "local edit wording",
                true,
            )
            .await?;
        // An inbound edit keyed one minute before the local edit's
        // send time is older than the local edit: it must not
        // revert it.
        let older_key = (receipt.timestamp_unix - 60) * 1000;
        assert!(daemon.store().apply_edit_at(
            &id,
            &dm,
            &original,
            "stale inbound wording",
            Some(&MessageId("e-stale".to_owned())),
            Some(older_key),
        )?);
        let after = daemon.message_get(&Caller::Local, &id, &dm, &original)?;
        assert_eq!(
            after.body.as_deref(),
            Some("local edit wording"),
            "an inbound edit older than the local edit must not revert it"
        );
        // A genuinely newer inbound edit still supersedes it.
        let newer_key = (receipt.timestamp_unix + 60) * 1000;
        assert!(daemon.store().apply_edit_at(
            &id,
            &dm,
            &original,
            "newer inbound wording",
            Some(&MessageId("e-newer".to_owned())),
            Some(newer_key),
        )?);
        let after = daemon.message_get(&Caller::Local, &id, &dm, &original)?;
        assert_eq!(after.body.as_deref(), Some("newer inbound wording"));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn r8_receipt_without_a_finer_key_does_not_block_a_later_inbound_edit() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("edit-legacy-key").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = prepare_writable(&daemon, &id).await?;
        let original = MessageId("FAKE-M1".to_owned());
        // The fake adapter reports no millisecond key, so this
        // receipt is ordered at second precision like a legacy
        // receipt: it must not block an inbound edit made later
        // in the same second.
        let receipt = daemon
            .edit_message(
                &Caller::Local,
                &id,
                &OperationId::new_random(),
                &dm,
                &original,
                "local edit wording",
                true,
            )
            .await?;
        assert!(receipt.edit_timestamp_ms.is_none());
        let later_same_second = receipt.timestamp_unix * 1000 + 500;
        assert!(daemon.store().apply_edit_at(
            &id,
            &dm,
            &original,
            "later inbound wording",
            Some(&MessageId("e-later".to_owned())),
            Some(later_same_second),
        )?);
        let after = daemon.message_get(&Caller::Local, &id, &dm, &original)?;
        assert_eq!(
            after.body.as_deref(),
            Some("later inbound wording"),
            "an inbound edit made later in the receipt's second must apply"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_send_reply_carries_quote_to_adapter_and_store() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("send-reply-quote").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = prepare_writable(&daemon, &id).await?;
        let quoted = MessageId("FAKE-M1".to_owned());
        let receipt = daemon
            .send_reply(
                &Caller::Local,
                &id,
                &OperationId::new_random(),
                &dm,
                &quoted,
                "reply text",
                true,
            )
            .await?;
        assert_eq!(receipt.status, "sent");
        let handle = daemon.fake_handle(&id).expect("fake handle");
        assert!(
            handle
                .action_log()
                .iter()
                .any(|entry| entry.contains("quote=FAKE-M1")),
            "the fake action log must carry the quoted id: {:?}",
            handle.action_log()
        );
        let sent_id = MessageId(
            receipt
                .message_id
                .clone()
                .ok_or("the receipt must carry a message id")?,
        );
        let stored = daemon
            .store()
            .get_message(&id, &dm, &sent_id)?
            .ok_or("the sent reply must be stored")?;
        assert_eq!(stored.quoted_id, Some(quoted));
        assert_eq!(stored.body.as_deref(), Some("reply text"));
        assert!(stored.is_from_me);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_sent_text_is_stored_under_the_own_jid() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("sent-own-jid").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        // The fake adapter account JID (FAKE_OWN_JID in whandlr-wa).
        let own = jid("15550100001@s.whatsapp.net")?;
        let view = daemon.session_status(&Caller::Local, &id)?;
        assert_eq!(view.own_jid, Some(own.clone()));
        let dm = prepare_writable(&daemon, &id).await?;
        let receipt = daemon
            .send_text(
                &Caller::Local,
                &id,
                &OperationId::new_random(),
                &dm,
                "hello own",
                true,
            )
            .await?;
        let sent_id = MessageId(
            receipt
                .message_id
                .clone()
                .ok_or("the receipt must carry a message id")?,
        );
        let stored = daemon
            .store()
            .get_message(&id, &dm, &sent_id)?
            .ok_or("the sent message must be stored")?;
        assert_eq!(stored.sender_jid, own);
        assert!(stored.is_from_me);
        // A group send is stored under the own JID too, never the
        // group JID.
        let group = jid(GROUP_JID)?;
        let receipt = daemon
            .send_text(
                &Caller::Local,
                &id,
                &OperationId::new_random(),
                &group,
                "hello group",
                true,
            )
            .await?;
        let sent_id = MessageId(
            receipt
                .message_id
                .clone()
                .ok_or("the receipt must carry a message id")?,
        );
        let stored = daemon
            .store()
            .get_message(&id, &group, &sent_id)?
            .ok_or("the sent group message must be stored")?;
        assert_eq!(stored.sender_jid, own);
        assert!(stored.is_from_me);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_identity_context_reports_configured_owner() -> TestResult {
        let mut cfg = test_cfg("identity-owner");
        cfg.owner = OwnerConfig::from_env_value(Some("15550100001@s.whatsapp.net"));
        let daemon = Daemon::start(cfg.clone()).await?;
        let id = sid("alpha")?;
        daemon.create_session(&Caller::Local, id.clone(), false)?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let context = daemon.identity_context(&Caller::Local, &id).await?;
        assert_eq!(context.jid.as_str(), "15550100001@s.whatsapp.net");
        assert_eq!(context.configured_owner.status(), "configured");
        assert_eq!(context.own_is_configured_owner, Some(true));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_identity_context_without_owner_is_not_configured() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("identity-no-owner").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let context = daemon.identity_context(&Caller::Local, &id).await?;
        assert_eq!(context.configured_owner.status(), "not_configured");
        assert_eq!(context.configured_owner.jid(), None);
        assert_eq!(context.own_is_configured_owner, None);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_group_admins_filters_participants() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("group-admins").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let group = jid(GROUP_JID)?;
        let participants = daemon
            .group_participants(&Caller::Local, &id, &group)
            .await?;
        assert_eq!(participants.len(), 3);
        let admins = daemon.group_admins(&Caller::Local, &id, &group).await?;
        assert_eq!(admins.len(), 1);
        assert_eq!(admins[0].jid.as_str(), "15550100001@s.whatsapp.net");
        assert!(admins[0].is_admin && admins[0].is_super_admin);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_own_jid_follows_adapter_identity_change() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("own-jid-change").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        // The fake adapter account JID (FAKE_OWN_JID in whandlr-wa).
        let first = jid("15550100001@s.whatsapp.net")?;
        let view = daemon.session_status(&Caller::Local, &id)?;
        assert_eq!(view.own_jid, Some(first));
        // A re-pair to a different account changes the JID the
        // adapter reports. The connection event that follows must
        // overwrite the stored JID, not keep the previous account.
        let second = jid("15550100099@s.whatsapp.net")?;
        let handle = daemon.fake_handle(&id).expect("fake handle");
        handle.set_own_jid(&second);
        handle.inject_connection();
        let mut seen = None;
        for _ in 0..100 {
            seen = daemon.session_status(&Caller::Local, &id)?.own_jid;
            if seen.as_ref() == Some(&second) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(seen, Some(second.clone()));
        // Sent messages are now stored under the new account JID.
        let dm = prepare_writable(&daemon, &id).await?;
        let receipt = daemon
            .send_text(
                &Caller::Local,
                &id,
                &OperationId::new_random(),
                &dm,
                "hello new account",
                true,
            )
            .await?;
        let sent_id = MessageId(
            receipt
                .message_id
                .clone()
                .ok_or("the receipt must carry a message id")?,
        );
        let stored = daemon
            .store()
            .get_message(&id, &dm, &sent_id)?
            .ok_or("the sent message must be stored")?;
        assert_eq!(stored.sender_jid, second);
        assert!(stored.is_from_me);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_identity_change_reaches_business_profile_and_groups() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("own-jid-follows-fake").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let first = jid("15550100001@s.whatsapp.net")?;
        let second = jid("15550100099@s.whatsapp.net")?;
        let handle = daemon.fake_handle(&id).expect("fake handle");
        handle.set_own_jid(&second);
        handle.inject_connection();
        let mut seen = None;
        for _ in 0..100 {
            seen = daemon.session_status(&Caller::Local, &id)?.own_jid;
            if seen.as_ref() == Some(&second) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(seen, Some(second.clone()));

        // With the target omitted upstream, the daemon is called
        // with the stored own JID, which is now the second account:
        // updating its business profile must succeed against the fake.
        daemon.set_allowlist(&Caller::Local, &id, vec![second.as_str().to_owned()])?;
        daemon.set_writes_enabled(&Caller::Local, &id, true)?;
        daemon
            .business_update_profile(
                &Caller::Local,
                &id,
                &second,
                None,
                Some("new account description".to_owned()),
                None,
                Vec::new(),
                true,
            )
            .await?;

        // The fixture group now reports the new account as its
        // super admin, and the old account is no longer a member.
        let group = jid(GROUP_JID)?;
        let info = daemon.group_info(&Caller::Local, &id, &group).await?;
        let own_entry = info
            .participants
            .iter()
            .find(|participant| participant.jid == second)
            .ok_or("the new own jid must be a fixture group participant")?;
        assert!(own_entry.is_admin);
        assert!(own_entry.is_super_admin);
        assert!(
            !info
                .participants
                .iter()
                .any(|participant| participant.jid == first),
            "the old own jid must not stay in the fixture group: {info:?}"
        );

        // A group created after the change enrols the new account
        // as its owner and super admin.
        let created = daemon
            .group_create(&Caller::Local, &id, "New Account Group", &[], true)
            .await?;
        assert_eq!(created.participants.len(), 1);
        assert_eq!(created.participants[0].jid, second);
        assert!(created.participants[0].is_admin);
        assert!(created.participants[0].is_super_admin);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_seq_stays_monotonic_across_respawn_with_rewound_store() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("seqhw").await?;
        let mut receiver = match daemon.subscribe(&id) {
            Some(receiver) => receiver,
            None => unreachable!("session must be subscribable"),
        };
        let drain = |receiver: &mut tokio::sync::broadcast::Receiver<NormalizedEvent>| {
            let mut seqs = Vec::new();
            while let Ok(event) = receiver.try_recv() {
                seqs.push(event.seq.0);
            }
            seqs
        };
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        // Give the actor a moment to publish the remaining events.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let first_run = drain(&mut receiver);
        assert!(!first_run.is_empty());
        let first_max = first_run.iter().max().copied().unwrap_or(0);
        assert!(first_max > 0);
        daemon.stop_session(&Caller::Local, &id).await?;
        // Simulate a lost or rewound persisted seq.
        daemon.store().set_last_seq(&id, 0)?;
        daemon.start_session(&Caller::Local, &id).await?;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let second_run = drain(&mut receiver);
        assert!(!second_run.is_empty());
        assert!(
            second_run.iter().all(|seq| *seq > first_max),
            "second run {second_run:?} must continue past {first_max}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_operation_hash_binds_action_chat_and_payload() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("hashbind").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = prepare_writable(&daemon, &id).await?;
        let group = jid(GROUP_JID)?;
        let is_mismatch = |result: &Result<SendReceipt, SessionError>| {
            matches!(
                result,
                Err(SessionError::Validation(message))
                    if message.contains("different payload")
            )
        };
        // Same op id and same text, but a different chat: mismatch,
        // not a replay of the first send.
        let op = OperationId::new_random();
        let first = daemon
            .send_text(&Caller::Local, &id, &op, &dm, "same words", true)
            .await?;
        assert_eq!(first.status, "sent");
        let other_chat = daemon
            .send_text(&Caller::Local, &id, &op, &group, "same words", true)
            .await;
        assert!(is_mismatch(&other_chat), "different chat: {other_chat:?}");
        // Identical repeat still replays.
        let replay = daemon
            .send_text(&Caller::Local, &id, &op, &dm, "same words", true)
            .await?;
        assert_eq!(replay.message_id, first.message_id);
        // A send op id reused for a revoke is a different operation.
        let revoked = daemon
            .revoke_message(
                &Caller::Local,
                &id,
                &op,
                &dm,
                &MessageId("FAKE-OUT-1".to_owned()),
                Confirmation::InteractiveLocal,
            )
            .await;
        assert!(
            matches!(
                &revoked,
                Err(SessionError::Validation(message))
                    if message.contains("different payload")
            ),
            "send op reused for revoke: {revoked:?}"
        );
        // Forward: same op id to a different destination mismatches.
        let fwd_op = OperationId::new_random();
        let fwd_first = daemon
            .forward_message(
                &Caller::Local,
                &id,
                &fwd_op,
                &dm,
                &MessageId("seed-1".to_owned()),
                &group,
                true,
            )
            .await?;
        assert_eq!(fwd_first.status, "sent");
        let fwd_other = daemon
            .forward_message(
                &Caller::Local,
                &id,
                &fwd_op,
                &dm,
                &MessageId("seed-1".to_owned()),
                &dm,
                true,
            )
            .await;
        assert!(is_mismatch(&fwd_other), "forward dest: {fwd_other:?}");
        let fwd_replay = daemon
            .forward_message(
                &Caller::Local,
                &id,
                &fwd_op,
                &dm,
                &MessageId("seed-1".to_owned()),
                &group,
                true,
            )
            .await?;
        assert_eq!(fwd_replay.message_id, fwd_first.message_id);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_operation_hash_separator_in_field_does_not_collide() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("hashsep").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = prepare_writable(&daemon, &id).await?;
        // Under the old `|` joined encoding these two payloads hash
        // identically: name "a|b" with phone "c" and name "a" with
        // phone "b|c" both flatten to the same string. The canonical
        // length-prefixed encoding must keep them distinct, so the
        // second call is a payload mismatch, not a replay.
        let op = OperationId::new_random();
        let first = daemon
            .send_contact_card(&Caller::Local, &id, &op, &dm, "a|b", "c", true)
            .await?;
        assert_eq!(first.status, "sent");
        let second = daemon
            .send_contact_card(&Caller::Local, &id, &op, &dm, "a", "b|c", true)
            .await;
        assert!(
            matches!(
                &second,
                Err(SessionError::Validation(message))
                    if message.contains("different payload")
            ),
            "colliding payload must mismatch: {second:?}"
        );
        // Only the first payload was actually sent.
        match daemon.fake_handle(&id) {
            Some(handle) => assert_eq!(handle.sent_log().len(), 1),
            None => unreachable!("fake handle missing"),
        }
        // The identical first payload still replays its receipt.
        let replay = daemon
            .send_contact_card(&Caller::Local, &id, &op, &dm, "a|b", "c", true)
            .await?;
        assert_eq!(replay.message_id, first.message_id);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_send_to_non_allowlisted_is_denied() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("allowlist").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        daemon.set_allowlist(&Caller::Local, &id, vec![DM_JID.to_owned()])?;
        daemon.set_writes_enabled(&Caller::Local, &id, true)?;
        let group = jid(GROUP_JID)?;
        let op = OperationId::new_random();
        let denied = daemon
            .send_text(&Caller::Local, &id, &op, &group, "not allowed", true)
            .await;
        assert!(matches!(denied, Err(SessionError::NotInAllowlist)));
        if let Err(err) = &denied {
            assert_eq!(err.code(), "NOT_IN_ALLOWLIST");
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_denied_write_is_audited_deny_and_allowed_write_allow() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("audit-deny").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = prepare_writable(&daemon, &id).await?;
        // A chat outside the allowlist is denied by the write gate.
        let stranger = jid("6281999999999@s.whatsapp.net")?;
        let denied = daemon
            .send_text(
                &Caller::Local,
                &id,
                &OperationId::new_random(),
                &stranger,
                "not allowed",
                true,
            )
            .await;
        assert!(matches!(denied, Err(SessionError::NotInAllowlist)));
        let audit = daemon.audit_list(&Caller::Local, Some(&id), 100)?;
        let deny_rows: Vec<&AuditEntry> = audit
            .iter()
            .filter(|entry| entry.decision == "deny")
            .collect();
        assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
        if let Some(row) = deny_rows.first() {
            assert_eq!(row.result, "NOT_IN_ALLOWLIST");
            assert_eq!(row.target, stranger.masked());
            assert_eq!(row.caller, "local");
            assert_eq!(row.session, id.as_str());
            assert!(row.content_hash.is_empty());
            assert!(row.operation_id.is_none());
        }
        // A write that passes the gate keeps the existing allow row.
        let sent = daemon
            .send_text(
                &Caller::Local,
                &id,
                &OperationId::new_random(),
                &dm,
                "allowed",
                true,
            )
            .await?;
        assert_eq!(sent.chat_jid, DM_JID);
        let audit = daemon.audit_list(&Caller::Local, Some(&id), 100)?;
        assert_eq!(
            audit
                .iter()
                .filter(|entry| entry.decision == "deny")
                .count(),
            1,
            "the allowed write must not add a deny row: {audit:?}"
        );
        assert!(
            audit
                .iter()
                .any(|entry| entry.decision == "allow" && entry.action == "send_text"),
            "the allowed write must keep its allow row: {audit:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_foreign_caller_precheck_denials_are_audited_deny() -> TestResult {
        let cfg = test_cfg("audit-deny-precheck");
        let daemon = Daemon::start(cfg.clone()).await?;
        let alpha = sid("alpha")?;
        let beta = sid("beta")?;
        daemon.create_session(&Caller::Local, alpha.clone(), false)?;
        daemon.create_session(&Caller::Local, beta.clone(), false)?;
        let raw = daemon.create_token(&Caller::Admin, "session", Some(&alpha))?;
        let caller = daemon
            .authenticate(&raw)
            .ok_or("session token must authenticate")?;
        assert_eq!(caller, Caller::Session(alpha.clone()));
        // The pre-gate in write_precheck rejects the foreign send
        // before any other gate runs, so exactly one deny row lands.
        // The write path runs after the existence check, so the
        // scope denial is disguised as SESSION_NOT_FOUND.
        let dm = jid(DM_JID)?;
        let denied = daemon
            .send_text(
                &caller,
                &beta,
                &OperationId::new_random(),
                &dm,
                "foreign",
                true,
            )
            .await;
        assert!(matches!(denied, Err(SessionError::NotFound)));
        if let Err(err) = &denied {
            assert_eq!(err.code(), "SESSION_NOT_FOUND");
        }
        let audit = daemon.audit_list(&Caller::Local, Some(&beta), 100)?;
        let deny_rows: Vec<&AuditEntry> = audit
            .iter()
            .filter(|entry| entry.decision == "deny")
            .collect();
        assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
        if let Some(row) = deny_rows.first() {
            assert_eq!(row.result, "SESSION_NOT_FOUND");
            assert_eq!(row.action, "write");
            assert_eq!(row.target, dm.masked());
            assert_eq!(row.session, beta.as_str());
            assert!(row.content_hash.is_empty());
            assert!(row.operation_id.is_none());
        }
        // A foreign lifecycle call is denied at its pre-gate too and
        // adds exactly one more deny row, under its lifecycle action.
        let denied_start = daemon.start_session(&caller, &beta).await;
        assert!(matches!(denied_start, Err(SessionError::Forbidden)));
        let audit = daemon.audit_list(&Caller::Local, Some(&beta), 100)?;
        let deny_rows: Vec<&AuditEntry> = audit
            .iter()
            .filter(|entry| entry.decision == "deny")
            .collect();
        assert_eq!(deny_rows.len(), 2, "exactly two deny rows: {audit:?}");
        assert_eq!(
            deny_rows
                .iter()
                .filter(|row| row.action == "session_start" && row.result == "FORBIDDEN")
                .count(),
            1,
            "one session_start deny row: {audit:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_foreign_write_disguise_matches_nonexistent_session() -> TestResult {
        let cfg = test_cfg("audit-deny-write-disguise");
        let daemon = Daemon::start(cfg.clone()).await?;
        let alpha = sid("alpha")?;
        let beta = sid("beta")?;
        let gamma = sid("gamma")?;
        daemon.create_session(&Caller::Local, alpha.clone(), false)?;
        daemon.create_session(&Caller::Local, beta.clone(), false)?;
        let caller = Caller::Session(beta.clone());
        let dm = jid(DM_JID)?;
        let foreign = daemon.mark_read(&caller, &alpha, &dm, &[]).await;
        assert!(matches!(foreign, Err(SessionError::NotFound)));
        let foreign_code = match &foreign {
            Err(err) => err.code(),
            Ok(_) => "",
        };
        assert_eq!(foreign_code, "SESSION_NOT_FOUND");
        let audit = daemon.audit_list(&Caller::Local, Some(&alpha), 100)?;
        let deny_rows: Vec<&AuditEntry> = audit
            .iter()
            .filter(|entry| entry.decision == "deny")
            .collect();
        assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
        if let Some(row) = deny_rows.first() {
            assert_eq!(row.result, "SESSION_NOT_FOUND");
            assert_eq!(row.session, alpha.as_str());
        }
        let missing = daemon.mark_read(&caller, &gamma, &dm, &[]).await;
        assert!(matches!(missing, Err(SessionError::NotFound)));
        if let Err(err) = &missing {
            assert_eq!(err.code(), foreign_code);
        }
        let audit = daemon.audit_list(&Caller::Local, Some(&gamma), 100)?;
        assert!(
            audit.iter().all(|entry| entry.decision != "deny"),
            "a nonexistent session writes no deny row: {audit:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn mcp_admin_token_warning_is_visible_in_per_session_audit_list() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("mcp-admin-warning-visible").await?;
        daemon.record_mcp_admin_token_warning(&Caller::Admin, "0123456789abcdef");
        // The warning row exists globally.
        let global = daemon.audit_list(&Caller::Local, None, 100)?;
        assert!(
            global.iter().any(|entry| entry.action == "mcp_admin_token"),
            "the warning row must exist in the global audit list: {global:?}"
        );
        // And it must be visible through the shipped per-session
        // surface (Daemon::audit_list with a session, the path the
        // REST audit endpoint and the CLI audit command use), so an
        // operator listing the audit log for a session they operate
        // can see that an admin token was used over MCP.
        let scoped = daemon.audit_list(&Caller::Local, Some(&id), 100)?;
        let rows: Vec<&AuditEntry> = scoped
            .iter()
            .filter(|entry| entry.action == "mcp_admin_token")
            .collect();
        assert_eq!(
            rows.len(),
            1,
            "the warning row must appear in the per-session audit list: {scoped:?}"
        );
        if let Some(row) = rows.first() {
            assert_eq!(row.caller, "admin");
            assert_eq!(row.result, "admin_token_over_mcp");
            assert_eq!(
                row.content_hash, "0123456789abcdef",
                "the warning row must carry the token fingerprint"
            );
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_admin_gate_and_audit_list_denials_are_audited_deny() -> TestResult {
        let cfg = test_cfg("audit-deny-admin-gates");
        let daemon = Daemon::start(cfg.clone()).await?;
        let alpha = sid("alpha")?;
        let beta = sid("beta")?;
        daemon.create_session(&Caller::Local, alpha.clone(), false)?;
        daemon.create_session(&Caller::Local, beta.clone(), false)?;
        let raw = daemon.create_token(&Caller::Admin, "session", Some(&alpha))?;
        let caller = daemon
            .authenticate(&raw)
            .ok_or("session token must authenticate")?;
        assert_eq!(caller, Caller::Session(alpha.clone()));
        // A session caller asking for another session's audit rows
        // is denied, and the deny row lands on the requested session.
        let denied = daemon.audit_list(&caller, Some(&beta), 100);
        assert!(matches!(denied, Err(SessionError::Forbidden)));
        if let Err(err) = &denied {
            assert_eq!(err.code(), "FORBIDDEN");
        }
        let audit = daemon.audit_list(&Caller::Local, Some(&beta), 100)?;
        let deny_rows: Vec<&AuditEntry> = audit
            .iter()
            .filter(|entry| entry.decision == "deny")
            .collect();
        assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
        if let Some(row) = deny_rows.first() {
            assert_eq!(row.result, "FORBIDDEN");
            assert_eq!(row.action, "audit_list");
            assert_eq!(row.target, "");
            assert_eq!(row.session, beta.as_str());
            assert!(row.content_hash.is_empty());
            assert!(row.operation_id.is_none());
        }
        // A session caller is denied by the admin gates even for
        // its own session, and each denial adds exactly one row.
        let denied_allowlist = daemon.set_allowlist(&caller, &alpha, vec![DM_JID.to_owned()]);
        assert!(matches!(denied_allowlist, Err(SessionError::Forbidden)));
        let denied_writes = daemon.set_writes_enabled(&caller, &alpha, true);
        assert!(matches!(denied_writes, Err(SessionError::Forbidden)));
        let audit = daemon.audit_list(&Caller::Local, Some(&alpha), 100)?;
        let deny_rows: Vec<&AuditEntry> = audit
            .iter()
            .filter(|entry| entry.decision == "deny")
            .collect();
        assert_eq!(deny_rows.len(), 2, "exactly two deny rows: {audit:?}");
        assert_eq!(
            deny_rows
                .iter()
                .filter(|row| row.action == "set_allowlist"
                    && row.result == "FORBIDDEN"
                    && row.target.is_empty()
                    && row.session == alpha.as_str())
                .count(),
            1,
            "one set_allowlist deny row: {audit:?}"
        );
        assert_eq!(
            deny_rows
                .iter()
                .filter(|row| row.action == "set_writes_enabled"
                    && row.result == "FORBIDDEN"
                    && row.target.is_empty()
                    && row.session == alpha.as_str())
                .count(),
            1,
            "one set_writes_enabled deny row: {audit:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_create_and_token_create_denials_are_audited_deny() -> TestResult {
        let cfg = test_cfg("audit-deny-create-gates");
        let daemon = Daemon::start(cfg.clone()).await?;
        let alpha = sid("alpha")?;
        daemon.create_session(&Caller::Local, alpha.clone(), false)?;
        let raw = daemon.create_token(&Caller::Admin, "session", Some(&alpha))?;
        let caller = daemon
            .authenticate(&raw)
            .ok_or("session token must authenticate")?;
        assert_eq!(caller, Caller::Session(alpha.clone()));
        // A session caller creating a new session is denied at the
        // create gate, and the deny row lands on the id it tried to
        // create even though that session never exists.
        let gamma = sid("gamma")?;
        let denied = daemon.create_session(&caller, gamma.clone(), false);
        assert!(matches!(denied, Err(SessionError::Forbidden)));
        if let Err(err) = &denied {
            assert_eq!(err.code(), "FORBIDDEN");
        }
        let audit = daemon.audit_list(&Caller::Local, Some(&gamma), 100)?;
        let deny_rows: Vec<&AuditEntry> = audit
            .iter()
            .filter(|entry| entry.decision == "deny")
            .collect();
        assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
        if let Some(row) = deny_rows.first() {
            assert_eq!(row.result, "FORBIDDEN");
            assert_eq!(row.action, "session_create");
            assert_eq!(row.target, "");
            assert_eq!(row.session, gamma.as_str());
            assert!(row.content_hash.is_empty());
            assert!(row.operation_id.is_none());
        }
        // A session caller minting a token scoped to a session is
        // denied the same way, with the row on the scoped session.
        let beta = sid("beta")?;
        let denied_token = daemon.create_token(&caller, "session", Some(&beta));
        assert!(matches!(denied_token, Err(SessionError::Forbidden)));
        let audit = daemon.audit_list(&Caller::Local, Some(&beta), 100)?;
        let deny_rows: Vec<&AuditEntry> = audit
            .iter()
            .filter(|entry| entry.decision == "deny")
            .collect();
        assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
        if let Some(row) = deny_rows.first() {
            assert_eq!(row.result, "FORBIDDEN");
            assert_eq!(row.action, "token_create");
            assert_eq!(row.target, "");
            assert_eq!(row.session, beta.as_str());
        }
        // An admin scoped token request has no scoped session, so
        // a session caller is audited on its own session instead.
        let denied_admin = daemon.create_token(&caller, "admin", None);
        assert!(matches!(denied_admin, Err(SessionError::Forbidden)));
        if let Err(err) = &denied_admin {
            assert_eq!(err.code(), "FORBIDDEN");
        }
        let audit = daemon.audit_list(&Caller::Local, Some(&alpha), 100)?;
        let deny_rows: Vec<&AuditEntry> = audit
            .iter()
            .filter(|entry| entry.decision == "deny" && entry.action == "token_create")
            .collect();
        assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
        if let Some(row) = deny_rows.first() {
            assert_eq!(row.result, "FORBIDDEN");
            assert_eq!(row.action, "token_create");
            assert_eq!(row.target, "");
            assert_eq!(row.session, alpha.as_str());
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_rate_limited_calls_are_audited_deny() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("audit-rate-limit").await?;
        let dm = prepare_writable(&daemon, &id).await?;
        // Fill the write window through the chat gate, then the next
        // chat write and the next global write are both rate limited.
        for _ in 0..whandlr_policy::WRITE_LIMIT_PER_MINUTE {
            daemon.check_write_and_rate(&Caller::Local, &id, &dm, WriteClass::Light, false)?;
        }
        let chat_denied =
            daemon.check_write_and_rate(&Caller::Local, &id, &dm, WriteClass::Light, false);
        assert!(matches!(chat_denied, Err(SessionError::RateLimited)));
        let global_denied =
            daemon.check_global_write(&Caller::Local, &id, WriteClass::Light, false);
        assert!(matches!(global_denied, Err(SessionError::RateLimited)));
        // Fill the read window, then the next read is rate limited.
        for _ in 0..whandlr_policy::READ_LIMIT_PER_MINUTE {
            daemon.check_read_and_rate(&Caller::Local, &id)?;
        }
        let read_denied = daemon.check_read_and_rate(&Caller::Local, &id);
        assert!(matches!(read_denied, Err(SessionError::RateLimited)));
        let audit = daemon.audit_list(&Caller::Local, Some(&id), 100)?;
        let deny_rows: Vec<&AuditEntry> = audit
            .iter()
            .filter(|entry| entry.decision == "deny")
            .collect();
        assert_eq!(deny_rows.len(), 3, "exactly three deny rows: {audit:?}");
        assert!(
            deny_rows.iter().all(|row| row.result == "RATE_LIMITED"),
            "every rate limit denial carries the rate limit code: {audit:?}"
        );
        assert_eq!(
            deny_rows
                .iter()
                .filter(|row| row.action == "write" && row.target == dm.masked())
                .count(),
            1,
            "one chat write denial with the masked chat target: {audit:?}"
        );
        assert_eq!(
            deny_rows
                .iter()
                .filter(|row| row.action == "write" && row.target.is_empty())
                .count(),
            1,
            "one global write denial with an empty target: {audit:?}"
        );
        assert_eq!(
            deny_rows
                .iter()
                .filter(|row| row.action == "read" && row.target.is_empty())
                .count(),
            1,
            "one read denial with an empty target: {audit:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_session_token_cannot_access_other_session() -> TestResult {
        let cfg = test_cfg("scope");
        let daemon = Daemon::start(cfg.clone()).await?;
        let alpha = sid("alpha")?;
        let beta = sid("beta")?;
        daemon.create_session(&Caller::Local, alpha.clone(), false)?;
        daemon.create_session(&Caller::Local, beta.clone(), false)?;
        let raw = daemon.create_token(&Caller::Admin, "session", Some(&alpha))?;
        let caller = daemon.authenticate(&raw);
        assert_eq!(caller, Some(Caller::Session(alpha.clone())));
        if let Some(caller) = &caller {
            let status = daemon.session_status(caller, &beta);
            assert!(matches!(status, Err(SessionError::NotFound)));
            let listed = daemon.list_sessions(caller)?;
            assert_eq!(listed.len(), 1);
            if let Some(first) = listed.first() {
                assert_eq!(first.id, alpha);
            }
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_second_daemon_on_same_data_dir_is_locked() -> TestResult {
        let cfg = test_cfg("locked");
        let daemon = Daemon::start(cfg.clone()).await?;
        let second = Daemon::start(cfg.clone()).await;
        assert!(matches!(second, Err(SessionError::Locked(_))));
        if let Err(err) = &second {
            assert_eq!(err.code(), "SESSION_LOCKED");
            assert_eq!(err.http_status(), 423);
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_mark_read_clears_unread() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("markread").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = prepare_writable(&daemon, &id).await?;
        let group = jid(GROUP_JID)?;
        let marked_dm = daemon.mark_read(&Caller::Local, &id, &dm, &[]).await?;
        assert_eq!(marked_dm.len(), 2);
        assert_eq!(daemon.session_status(&Caller::Local, &id)?.unread_count, 1);
        let marked_group = daemon.mark_read(&Caller::Local, &id, &group, &[]).await?;
        assert_eq!(marked_group.len(), 1);
        assert_eq!(daemon.session_status(&Caller::Local, &id)?.unread_count, 0);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_reaction_group_uses_stored_sender() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("reaction-group").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        prepare_writable(&daemon, &id).await?;
        let group = jid(GROUP_JID)?;
        daemon
            .send_reaction(
                &Caller::Local,
                &id,
                &group,
                &MessageId("FAKE-M3".to_owned()),
                "ok",
            )
            .await?;
        let handle = daemon.fake_handle(&id).expect("fake handle");
        assert!(handle.action_log().iter().any(|entry| entry
            == &format!(
                "reaction:{GROUP_JID}:FAKE-M3:ok:from_me=false:sender={GROUP_SENDER_JID}"
            )));
        let missing = daemon
            .send_reaction(
                &Caller::Local,
                &id,
                &group,
                &MessageId("NOPE".to_owned()),
                "ok",
            )
            .await;
        assert!(matches!(missing, Err(SessionError::MessageNotFound)));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_mark_read_group_groups_by_sender() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("markread-group").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        prepare_writable(&daemon, &id).await?;
        let group = jid(GROUP_JID)?;
        let sender_a = jid(GROUP_SENDER_JID)?;
        let sender_b = jid(DM_JID)?;
        seed_message(&daemon, &id, "g-a2", &group, &sender_a, 2_000_000_000)?;
        seed_message(&daemon, &id, "g-b1", &group, &sender_b, 2_000_000_001)?;
        let marked = daemon.mark_read(&Caller::Local, &id, &group, &[]).await?;
        assert_eq!(marked.len(), 3);
        let handle = daemon.fake_handle(&id).expect("fake handle");
        let log = handle.action_log();
        assert!(log.iter().any(|entry| entry
            == &format!("mark_read:{GROUP_JID}:sender={GROUP_SENDER_JID}:FAKE-M3,g-a2")));
        assert!(log
            .iter()
            .any(|entry| entry == &format!("mark_read:{GROUP_JID}:sender={DM_JID}:g-b1")));
        let missing = daemon
            .mark_read(&Caller::Local, &id, &group, &[MessageId("NOPE".to_owned())])
            .await;
        assert!(matches!(missing, Err(SessionError::MessageNotFound)));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_pin_invalid_duration_is_rejected() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("pin-duration").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        prepare_writable(&daemon, &id).await?;
        let group = jid(GROUP_JID)?;
        let result = daemon
            .pin_message(
                &Caller::Local,
                &id,
                &group,
                &MessageId("FAKE-M3".to_owned()),
                true,
                Some(5),
            )
            .await;
        assert!(matches!(
            result,
            Err(SessionError::Wa(WaError::Validation(_)))
        ));
        daemon
            .pin_message(
                &Caller::Local,
                &id,
                &group,
                &MessageId("FAKE-M3".to_owned()),
                true,
                Some(30),
            )
            .await?;
        let handle = daemon.fake_handle(&id).expect("fake handle");
        let pin_entry =
            format!("pin_message:{GROUP_JID}:FAKE-M3:true:from_me=false:sender={GROUP_SENDER_JID}");
        assert!(handle.action_log().iter().any(|entry| entry == &pin_entry));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_label_save_color_overflow_is_rejected() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("label-overflow").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        prepare_writable(&daemon, &id).await?;
        let overflow = i64::from(i32::MAX) + 1;
        let result = daemon
            .label_save(&Caller::Local, &id, None, "big", Some(overflow))
            .await;
        assert!(matches!(
            result,
            Err(SessionError::Wa(WaError::Validation(_)))
        ));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_exp_wait_new_returns_on_injected_message() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("exp-wait-new").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = jid(DM_JID)?;
        let handle = match daemon.fake_handle(&id) {
            Some(handle) => handle,
            None => {
                daemon.shutdown().await;
                unreachable!("fake handle missing");
            }
        };
        let waiter = {
            let daemon_clone = Arc::clone(&daemon);
            let id_clone = id.clone();
            let chat_clone = dm.clone();
            tokio::spawn(async move {
                daemon_clone
                    .wait_new_message(&Caller::Local, &id_clone, Some(&chat_clone), 10)
                    .await
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        handle.inject_incoming(&dm, &dm, "hello wait");
        let found = waiter.await??;
        match found {
            Some(message) => {
                assert_eq!(message.body.as_deref(), Some("hello wait"));
                assert_eq!(message.chat_jid, dm);
            }
            None => unreachable!("wait_new_message timed out"),
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_exp_wait_new_matches_a_canonicalized_event_with_a_lid_filter() -> TestResult {
        // CodeRabbit review 6217891885 on PR #55: the actor
        // publishes events under the canonical chat, so a
        // delivery that teaches a pairing now publishes under
        // the phone number chat. A waiter filtering on the
        // linked id must still match it: the waiter compares
        // canonical chat identities on each arrival, which also
        // covers a wait that started before the pairing was
        // learned.
        let (daemon, cfg, id) = daemon_with_session("exp-wait-lid").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let pn = jid(DM_JID)?;
        let lid = jid("27170734866654@lid")?;
        let handle = match daemon.fake_handle(&id) {
            Some(handle) => handle,
            None => {
                daemon.shutdown().await;
                unreachable!("fake handle missing");
            }
        };
        // The wait starts before the pairing is learned.
        let waiter = {
            let daemon_clone = Arc::clone(&daemon);
            let id_clone = id.clone();
            let lid_clone = lid.clone();
            tokio::spawn(async move {
                daemon_clone
                    .wait_new_message(&Caller::Local, &id_clone, Some(&lid_clone), 10)
                    .await
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        // Teaching the pairing through the store merges the
        // threads: the linked id now names the phone number
        // thread.
        let trigger = NormalizedMessage {
            id: MessageId("FAKE-TRIGGER-1".to_owned()),
            chat_jid: lid.clone(),
            sender_jid: lid.clone(),
            timestamp_unix: 1_700_000_000,
            kind: MessageKind::Text,
            body: Some("trigger body".to_owned()),
            media: None,
            is_from_me: false,
            quoted_id: None,
            sender_alt: Some(pn.clone()),
            recipient_alt: None,
            edit_of: None,
            edit_timestamp_ms: None,
        };
        daemon.store().upsert_message(&id, &trigger)?;
        handle.inject_incoming(&pn, &pn, "hello pn");
        let found = waiter.await??;
        match found {
            Some(message) => {
                assert_eq!(message.body.as_deref(), Some("hello pn"));
                assert_eq!(message.chat_jid, pn);
            }
            None => unreachable!("a lid filtered wait must match the canonicalized event"),
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_exp_wait_new_timeout_returns_none() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("exp-wait-timeout").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let invalid = daemon.wait_new_message(&Caller::Local, &id, None, 0).await;
        assert!(matches!(invalid, Err(SessionError::Validation(_))));
        let invalid = daemon
            .wait_new_message(&Caller::Local, &id, None, 301)
            .await;
        assert!(matches!(invalid, Err(SessionError::Validation(_))));
        let found = daemon
            .wait_new_message(&Caller::Local, &id, None, 1)
            .await?;
        assert!(found.is_none());
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[test]
    fn session_exp_util_calculate_precedence_and_functions() {
        let cases = [
            ("2+3*4", 14.0),
            ("(2+3)*4", 20.0),
            ("2^3^2", 512.0),
            ("sqrt(16)", 4.0),
            ("min(3, 7)", 3.0),
            ("max(3, 7)", 7.0),
            ("abs(-5)", 5.0),
            ("-3 + 1", -2.0),
            ("-2^2", -4.0),
            ("(-2)^2", 4.0),
            ("2^-2", 0.25),
            ("-2^-2", -0.25),
            ("--2^2", 4.0),
            ("10 % 3", 1.0),
            ("pi", std::f64::consts::PI),
        ];
        for (expression, want) in cases {
            match crate::util::evaluate(expression) {
                Ok(value) => assert!((value - want).abs() < 1e-9, "{expression} = {value}"),
                Err(err) => unreachable!("{expression} failed: {err}"),
            }
        }
        assert!(crate::util::evaluate("10/0").is_err());
        assert!(crate::util::evaluate("2; rm").is_err());
        assert!(crate::util::evaluate("sqrt(-1)").is_err());
        assert!(crate::util::evaluate("").is_err());
    }

    #[tokio::test]
    async fn session_exp_util_calculate_via_daemon() -> TestResult {
        let (daemon, cfg, _id) = daemon_with_session("exp-util-calc").await?;
        let result = daemon.util_calculate("2 + 3 * 4")?;
        assert_eq!(result.expression, "2 + 3 * 4");
        assert!((result.result - 14.0).abs() < 1e-9);
        let denied = daemon.util_calculate("1/0");
        assert!(matches!(denied, Err(SessionError::Validation(_))));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_exp_util_datetime_default_tz() -> TestResult {
        let (daemon, cfg, _id) = daemon_with_session("exp-util-datetime").await?;
        let report = daemon.util_datetime(None)?;
        // The default zone is the daemon host's local zone, never a
        // hardcoded one: the reported name must parse as an IANA zone
        // and the ISO offset must be that zone's offset at the
        // reported instant.
        let zone: chrono_tz::Tz = match report.timezone.parse() {
            Ok(zone) => zone,
            Err(_) => {
                return Err(
                    format!("default timezone is not an IANA zone: {}", report.timezone).into(),
                );
            }
        };
        let moment = chrono::DateTime::from_timestamp(report.unix, 0)
            .ok_or("report unix timestamp out of range")?;
        let offset = moment.with_timezone(&zone).format("%:z").to_string();
        assert!(
            report.iso.contains(&offset),
            "iso: {} offset: {offset}",
            report.iso
        );
        assert!(!report.human.is_empty());
        assert!(report.unix > 0);
        let denied = daemon.util_datetime(Some("Not/AZone"));
        assert!(matches!(denied, Err(SessionError::Validation(_))));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    struct FakeFetcher {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl WeatherFetcher for FakeFetcher {
        fn get_json(&self, url: &str) -> Result<String, String> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if url.contains("geocoding") {
                Ok("{\"results\":[{\"latitude\":-0.5167,\"longitude\":117.15,\"name\":\"Balikpapan\"}]}".to_owned())
            } else if url.contains("forecast") {
                Ok("{\"current\":{\"temperature_2m\":30.5,\"relative_humidity_2m\":70.0,\"weather_code\":0,\"wind_speed_10m\":12.0},\"daily\":{\"temperature_2m_max\":[33.0],\"temperature_2m_min\":[25.0]}}".to_owned())
            } else {
                Err(format!("unexpected url: {url}"))
            }
        }
    }

    #[tokio::test]
    async fn session_exp_util_weather_with_fake_fetcher() -> TestResult {
        let cfg = test_cfg("exp-util-weather");
        let fake = Arc::new(FakeFetcher {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let fetcher: Arc<dyn WeatherFetcher> = fake.clone();
        let daemon = Daemon::start_with_fetcher(cfg.clone(), fetcher).await?;
        let report = daemon.util_weather(Some("Balikpapan"), None, None).await?;
        assert_eq!(report.location_name, "Balikpapan");
        assert_eq!(report.condition, "Clear sky");
        assert!((report.temperature_c - 30.5).abs() < 1e-9);
        assert!((report.today_max_c - 33.0).abs() < 1e-9);
        assert!((report.today_min_c - 25.0).abs() < 1e-9);
        assert_eq!(report.humidity_percent, Some(70.0));
        let calls_after_first = fake.calls.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(calls_after_first, 2);
        let cached = daemon.util_weather(Some("Balikpapan"), None, None).await?;
        assert_eq!(cached.condition, "Clear sky");
        assert_eq!(
            fake.calls.load(std::sync::atomic::Ordering::SeqCst),
            calls_after_first
        );
        let denied = daemon.util_weather(None, None, None).await;
        assert!(matches!(denied, Err(SessionError::Validation(_))));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_util_weather_rejects_invalid_coordinates() -> TestResult {
        let cfg = test_cfg("exp-util-weather-validate");
        let fake = Arc::new(FakeFetcher {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let fetcher: Arc<dyn WeatherFetcher> = fake.clone();
        let daemon = Daemon::start_with_fetcher(cfg.clone(), fetcher).await?;
        // Out-of-range, NaN, and infinite coordinates are validation
        // errors at this layer, never upstream provider errors.
        for (lat, lon) in [
            (999.0, 999.0),
            (-999.0, 0.0),
            (0.0, 181.0),
            (f64::NAN, 0.0),
            (0.0, f64::INFINITY),
        ] {
            let rejected = daemon.util_weather(None, Some(lat), Some(lon)).await;
            assert!(
                matches!(rejected, Err(SessionError::Validation(_))),
                "lat={lat} lon={lon}: {rejected:?}"
            );
        }
        // An empty or whitespace-only location is rejected locally
        // instead of being sent to the geocoder as an empty name.
        for name in ["", "   "] {
            let rejected = daemon.util_weather(Some(name), None, None).await;
            assert!(
                matches!(rejected, Err(SessionError::Validation(_))),
                "location={name:?}: {rejected:?}"
            );
        }
        // None of the rejected calls reached the fetcher.
        assert_eq!(fake.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_weather_coord_entry_keeps_coordinate_label() -> TestResult {
        let cfg = test_cfg("exp-util-weather-coordname");
        let fake = Arc::new(FakeFetcher {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let fetcher: Arc<dyn WeatherFetcher> = fake.clone();
        let daemon = Daemon::start_with_fetcher(cfg.clone(), fetcher).await?;
        // Name lookup first: the returned report carries the place
        // name, and the name is cached under loc:{name}.
        let by_name = daemon.util_weather(Some("Balikpapan"), None, None).await?;
        assert_eq!(by_name.location_name, "Balikpapan");
        // A coordinate lookup in the same rounded cell hits the coord
        // cache and must return the coordinate label, not the place
        // name stored by the earlier name lookup.
        let by_coords = daemon
            .util_weather(None, Some(-0.5167), Some(117.15))
            .await?;
        assert_eq!(by_coords.location_name, "-0.52,117.15");
        // And the name entry still serves the place name afterwards.
        let by_name_again = daemon.util_weather(Some("Balikpapan"), None, None).await?;
        assert_eq!(by_name_again.location_name, "Balikpapan");
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_exp_daemon_status_and_doctor() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("exp-status").await?;
        let status = daemon.daemon_status(&Caller::Local)?;
        assert_eq!(status.version, whandlr_core::VERSION);
        assert!(status.sessions >= 1);
        assert!(status.started_unix > 0);
        let checks = daemon.daemon_doctor(&Caller::Local)?;
        assert_eq!(checks.len(), 4);
        assert!(checks.iter().all(|check| check.ok), "{checks:?}");
        assert!(checks.iter().any(|check| check.name == "data_dir_writable"));
        let denied = daemon.daemon_doctor(&Caller::Session(id.clone()));
        assert!(matches!(denied, Err(SessionError::Forbidden)));
        if let Err(err) = &denied {
            assert_eq!(err.code(), "FORBIDDEN");
        }
        // The session caller denial is audited exactly once, on its
        // own session, under the daemon_doctor action.
        let audit = daemon.audit_list(&Caller::Local, Some(&id), 100)?;
        let deny_rows: Vec<&AuditEntry> = audit
            .iter()
            .filter(|entry| entry.decision == "deny" && entry.action == "daemon_doctor")
            .collect();
        assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
        if let Some(row) = deny_rows.first() {
            assert_eq!(row.result, "FORBIDDEN");
            assert_eq!(row.session, id.as_str());
            assert_eq!(row.target, "");
            assert!(row.content_hash.is_empty());
            assert!(row.operation_id.is_none());
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_daemon_status_counts_only_caller_sessions() -> TestResult {
        let cfg = test_cfg("status-scope");
        let daemon = Daemon::start(cfg.clone()).await?;
        let alpha = sid("alpha")?;
        let beta = sid("beta")?;
        daemon.create_session(&Caller::Local, alpha, false)?;
        daemon.create_session(&Caller::Local, beta.clone(), false)?;
        let scoped = daemon.daemon_status(&Caller::Session(beta.clone()))?;
        assert_eq!(
            scoped.sessions, 1,
            "a session caller sees only its own count"
        );
        let gamma = sid("gamma")?;
        daemon.create_session(&Caller::Local, gamma, false)?;
        let scoped = daemon.daemon_status(&Caller::Session(beta))?;
        assert_eq!(
            scoped.sessions, 1,
            "foreign creations must not move the scoped count"
        );
        let total = daemon.daemon_status(&Caller::Local)?;
        assert_eq!(total.sessions, 3, "a local caller sees the true total");
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_exp_session_health_counts() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("exp-health").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let health = daemon.session_health(&Caller::Local, &id)?;
        assert_eq!(health.session.id, id);
        assert_eq!(health.adapter_state, "online");
        assert!(health.stored_messages >= 3, "{}", health.stored_messages);
        assert!(health.stored_chats >= 2, "{}", health.stored_chats);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[test]
    fn session_util_calculate_rejects_non_finite_results() {
        assert!(crate::util::evaluate("0^-1").is_err(), "0^-1 is infinite");
        assert!(crate::util::evaluate("10^400").is_err(), "10^400 overflows");
        assert!(
            crate::util::evaluate("10^308").is_ok(),
            "large but finite is fine"
        );
    }

    #[tokio::test]
    async fn session_weather_coordinate_fetch_does_not_poison_name_key() -> TestResult {
        let cfg = test_cfg("exp-util-weather-keys");
        let fake = Arc::new(FakeFetcher {
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let fetcher: Arc<dyn WeatherFetcher> = fake.clone();
        let daemon = Daemon::start_with_fetcher(cfg.clone(), fetcher).await?;
        // Coordinate fetch that also carries a location label: the
        // label was not geocoded, so the report is named by its
        // coordinates and nothing is cached under the name.
        let by_coords = daemon
            .util_weather(Some("Balikpapan"), Some(-0.5167), Some(117.15))
            .await?;
        assert_eq!(by_coords.location_name, "-0.52,117.15");
        assert_eq!(
            fake.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "only the forecast call ran"
        );
        // A later name lookup must geocode for real (one more call),
        // then reuse the coordinate cached forecast, and only now the
        // name is bound to the report.
        let by_name = daemon.util_weather(Some("Balikpapan"), None, None).await?;
        assert_eq!(by_name.location_name, "Balikpapan");
        assert_eq!(
            fake.calls.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the name lookup geocoded instead of reading a poisoned entry"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_send_media_rejects_oversized_file() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("media-size").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = prepare_writable(&daemon, &id).await?;
        std::fs::create_dir_all(&cfg.media_root)?;
        let big = cfg.media_root.join("big.bin");
        let file = std::fs::File::create(&big)?;
        file.set_len(whandlr_core::MAX_MEDIA_BYTES + 1)?;
        drop(file);
        let op = OperationId::new_random();
        let denied = daemon
            .send_media(&Caller::Local, &id, &op, &dm, "big.bin", None, None, true)
            .await;
        assert!(
            matches!(denied, Err(SessionError::Validation(_))),
            "oversized media must be a validation error: {denied:?}"
        );
        match daemon.fake_handle(&id) {
            Some(handle) => assert!(handle.sent_log().is_empty()),
            None => unreachable!("fake handle missing"),
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn session_send_media_refuses_a_symlinked_media_root() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("media-root-link").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = prepare_writable(&daemon, &id).await?;
        // A regular media root sends normally.
        std::fs::create_dir_all(&cfg.media_root)?;
        std::fs::write(cfg.media_root.join("ok.png"), b"fake png bytes")?;
        let op = OperationId::new_random();
        let sent = daemon
            .send_media(&Caller::Local, &id, &op, &dm, "ok.png", None, None, true)
            .await;
        assert!(sent.is_ok(), "media in a regular root must send: {sent:?}");
        // Replace the root with a symlink to an outside directory
        // holding another file: validation must refuse instead of
        // adopting the swapped root.
        let outside = cfg.data_dir.join("outside");
        std::fs::create_dir_all(&outside)?;
        std::fs::write(outside.join("evil.png"), b"evil png bytes")?;
        std::fs::remove_dir_all(&cfg.media_root)?;
        std::os::unix::fs::symlink(&outside, &cfg.media_root)?;
        let op = OperationId::new_random();
        let denied = daemon
            .send_media(&Caller::Local, &id, &op, &dm, "evil.png", None, None, true)
            .await;
        assert!(
            matches!(denied, Err(SessionError::Validation(_))),
            "a symlinked media root must be a validation error: {denied:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_group_set_picture_checks_access_before_media_path() -> TestResult {
        let cfg = test_cfg("group-pic-order");
        let daemon = Daemon::start(cfg.clone()).await?;
        let alpha = sid("alpha")?;
        let beta = sid("beta")?;
        daemon.create_session(&Caller::Local, alpha.clone(), false)?;
        daemon.create_session(&Caller::Local, beta.clone(), false)?;
        let group = jid(GROUP_JID)?;
        let caller = Caller::Session(beta);
        // A foreign caller probing a missing path gets the disguised
        // not found, never the validation error that would reveal
        // whether the file exists.
        let missing = daemon
            .group_set_picture(&caller, &alpha, &group, "missing.png", true)
            .await;
        assert!(
            matches!(missing, Err(SessionError::NotFound)),
            "{missing:?}"
        );
        if let Err(err) = &missing {
            assert_eq!(err.code(), "SESSION_NOT_FOUND");
        }
        // Same for a path that does exist in the media root.
        std::fs::create_dir_all(&cfg.media_root)?;
        std::fs::write(cfg.media_root.join("pic.png"), b"fake png bytes")?;
        let existing = daemon
            .group_set_picture(&caller, &alpha, &group, "pic.png", true)
            .await;
        assert!(
            matches!(existing, Err(SessionError::NotFound)),
            "{existing:?}"
        );
        if let Err(err) = &existing {
            assert_eq!(err.code(), "SESSION_NOT_FOUND");
        }
        let audit = daemon.audit_list(&Caller::Local, Some(&alpha), 100)?;
        let deny_rows: Vec<&AuditEntry> = audit
            .iter()
            .filter(|entry| entry.decision == "deny")
            .collect();
        assert_eq!(
            deny_rows.len(),
            2,
            "one disguised deny row per probe: {audit:?}"
        );
        assert!(
            deny_rows
                .iter()
                .all(|row| row.result == "SESSION_NOT_FOUND" && row.session == alpha.as_str()),
            "every deny row is the disguised code on the target: {audit:?}"
        );
        // Legitimate callers still get media validation.
        let local_missing = daemon
            .group_set_picture(&Caller::Local, &alpha, &group, "missing.png", true)
            .await;
        assert!(
            matches!(local_missing, Err(SessionError::Validation(_))),
            "{local_missing:?}"
        );
        if let Err(err) = &local_missing {
            assert_eq!(err.code(), "VALIDATION_ERROR");
        }
        let own_missing = daemon
            .group_set_picture(
                &Caller::Session(alpha.clone()),
                &alpha,
                &group,
                "missing.png",
                true,
            )
            .await;
        assert!(
            matches!(own_missing, Err(SessionError::Validation(_))),
            "{own_missing:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_status_post_media_replay_survives_deleted_file() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("status-media-replay").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let _dm = prepare_writable(&daemon, &id).await?;
        std::fs::create_dir_all(&cfg.media_root)?;
        let media = cfg.media_root.join("status-pic.png");
        std::fs::write(&media, b"fake png bytes")?;
        let op = OperationId::new_random();
        let receipt = daemon
            .status_post_media(&Caller::Local, &id, &op, "status-pic.png", Some("hi"), true)
            .await?;
        assert_eq!(receipt.status, "sent");
        assert!(receipt.message_id.is_some());
        // Delete the media file, then retry the same operation id
        // with the identical payload: the stored receipt must be
        // replayed instead of failing media validation, matching
        // send_media. On the old order, which validated the file
        // before claiming, this retry was a validation error.
        std::fs::remove_file(&media)?;
        let replay = daemon
            .status_post_media(&Caller::Local, &id, &op, "status-pic.png", Some("hi"), true)
            .await?;
        assert_eq!(replay.message_id, receipt.message_id);
        assert_eq!(replay.operation_id, receipt.operation_id);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_remove_deletes_the_session_directory() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("remove-dir").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dir = cfg.data_dir.join("sessions").join(id.as_str());
        assert!(dir.is_dir(), "session dir exists while the session lives");
        daemon
            .remove_session(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        assert!(
            !dir.exists(),
            "session dir must be deleted with the session: {}",
            dir.display()
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_remove_keep_dir_keeps_a_pre_existing_directory() -> TestResult {
        // A failed add over a directory that pre-existed the run
        // must drop the registry row but leave the directory and
        // its contents on disk: the directory may hold another
        // session's credentials, and the cleanup must not delete
        // what it did not create.
        let (daemon, cfg, id) = daemon_with_session("remove-keep-dir").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let dir = cfg.data_dir.join("sessions").join(id.as_str());
        assert!(dir.is_dir(), "session dir exists while the session lives");
        std::fs::write(dir.join("keep.txt"), "pre-existing")?;
        daemon
            .remove_session_keep_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        assert!(
            dir.join("keep.txt").exists(),
            "a keep-dir removal must leave the directory and its contents"
        );
        assert!(
            daemon.store().session(&id)?.is_none(),
            "a keep-dir removal must still drop the registry row"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_remove_keep_dir_leaves_a_retry_record() -> TestResult {
        // Dropping the registry row while keeping the directory
        // must leave a record in the kept directory: without one
        // the retained credentials are orphaned, with no way to
        // find them again for a full deletion retry.
        let (daemon, cfg, id) = daemon_with_session("remove-keep-dir-record").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let dir = cfg.data_dir.join("sessions").join(id.as_str());
        std::fs::write(dir.join("keep.txt"), "pre-existing")?;
        daemon
            .remove_session_keep_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        let marker = dir.join(".whandlr-retained");
        assert!(
            marker.exists(),
            "a keep-dir removal must leave a record in the kept directory"
        );
        let text = std::fs::read_to_string(&marker)?;
        assert!(
            text.contains(id.as_str()),
            "the record must name the removed session"
        );
        assert!(
            dir.join("keep.txt").exists(),
            "the record must not disturb the kept contents"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn session_remove_keep_dir_never_writes_through_a_linked_marker() -> TestResult {
        // A pre-planted symlink at the marker path must survive a
        // keep-dir removal untouched: writing through it would
        // clobber whatever it points at.
        let (daemon, cfg, id) = daemon_with_session("remove-keep-dir-link").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let dir = cfg.data_dir.join("sessions").join(id.as_str());
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "victim")?;
        std::os::unix::fs::symlink(&victim, dir.join(".whandlr-retained"))?;
        daemon
            .remove_session_keep_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        assert_eq!(
            std::fs::read_to_string(&victim)?,
            "victim",
            "the removal must not write through a linked marker"
        );
        assert!(
            dir.join(".whandlr-retained").is_symlink(),
            "the linked marker must be left alone"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn retained_dir_deletion_after_keep_dir_deletes_the_directory() -> TestResult {
        // A keep-dir removal drops the registry row and keeps the
        // directory. The explicit retained-dir deletion is the
        // full deletion path for that directory: without it the
        // leftover credentials could only be removed by hand,
        // outside every supported surface. A plain removal of the
        // gone id must not do it as a side effect, so a stale
        // cleanup cannot erase a newer session's retained
        // credentials after the id was reused.
        let (daemon, cfg, id) = daemon_with_session("remove-retained-dir").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        let dir = cfg.data_dir.join("sessions").join(id.as_str());
        std::fs::write(dir.join("keep.txt"), "retained")?;
        daemon
            .remove_session_keep_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        assert!(dir.is_dir(), "the retained directory survives keep_dir");
        let plain = daemon
            .remove_session(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await;
        assert!(
            matches!(plain, Err(SessionError::NotFound)),
            "a plain removal of a gone session stays not found: {plain:?}"
        );
        assert!(
            dir.is_dir(),
            "a plain removal must not delete the retained directory"
        );
        daemon
            .remove_retained_session_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        assert!(
            !dir.exists(),
            "the explicit retained deletion must delete the retained directory"
        );
        let rows = daemon.store().list_audit(Some(&id), 100)?;
        assert!(
            rows.iter().any(|row| {
                row.action == "session_remove_retained_dir"
                    && row.decision == "allow"
                    && row.session == format!("retained-dir:{}", id.as_str())
                    && row.target == id.as_str()
            }),
            "the retained directory deletion must leave its audit row: {rows:?}"
        );
        // A successor session reusing the id purges audit rows
        // keyed to the id when it is removed; the daemon-level
        // cleanup record must survive that.
        daemon.create_session(&Caller::Local, id.clone(), false)?;
        daemon
            .remove_session(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        let rows = daemon.store().list_audit(Some(&id), 100)?;
        assert!(
            rows.iter().any(|row| {
                row.action == "session_remove_retained_dir" && row.target == id.as_str()
            }),
            "the cleanup record must survive a successor removal: {rows:?}"
        );
        // The daemon-level row must not leak to an unrelated
        // session scoped listing.
        let beta = sid("beta")?;
        daemon.create_session(&Caller::Local, beta.clone(), false)?;
        let beta_rows = daemon.audit_list(&Caller::Session(beta), None, 100)?;
        assert!(
            beta_rows
                .iter()
                .all(|row| row.action != "session_remove_retained_dir"),
            "an unrelated session must not read the cleanup record: {beta_rows:?}"
        );
        let alpha_rows = daemon.audit_list(&Caller::Session(id.clone()), None, 100)?;
        assert!(
            alpha_rows.iter().any(|row| {
                row.action == "session_remove_retained_dir" && row.target == id.as_str()
            }),
            "the removed id's own listing must keep the cleanup record: {alpha_rows:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn retained_dir_deletion_refuses_a_live_session() -> TestResult {
        // The retained path must never delete the directory of a
        // session that still exists; that session goes through a
        // plain removal instead.
        let (daemon, cfg, id) = daemon_with_session("remove-retained-live").await?;
        let dir = cfg.data_dir.join("sessions").join(id.as_str());
        let denied = daemon
            .remove_retained_session_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await;
        assert!(
            matches!(denied, Err(SessionError::Validation(_))),
            "retained deletion of a live session must refuse: {denied:?}"
        );
        assert!(dir.is_dir(), "the live session directory must survive");
        assert!(
            daemon.store().session(&id)?.is_some(),
            "the live session row must survive"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn retained_dir_deletion_of_a_missing_directory_is_not_found() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("remove-retained-missing").await?;
        daemon
            .remove_session(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        let again = daemon
            .remove_session(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await;
        assert!(
            matches!(again, Err(SessionError::NotFound)),
            "removing a session with no row and no retained directory stays not found: {again:?}"
        );
        let retained = daemon
            .remove_retained_session_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await;
        assert!(
            matches!(retained, Err(SessionError::NotFound)),
            "deleting a retained directory that is not there is not found: {retained:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retained_dir_deletion_never_follows_a_linked_directory() -> TestResult {
        // A retained path swapped for a symlink must be refused,
        // never recursed through: the link target may hold data
        // that was never a session directory.
        let (daemon, cfg, id) = daemon_with_session("remove-retained-link").await?;
        daemon
            .remove_session_keep_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        let dir = cfg.data_dir.join("sessions").join(id.as_str());
        std::fs::remove_dir_all(&dir)?;
        let outside = cfg.data_dir.join("outside");
        std::fs::create_dir_all(&outside)?;
        std::fs::write(outside.join("victim.txt"), "victim")?;
        std::os::unix::fs::symlink(&outside, &dir)?;
        let denied = daemon
            .remove_retained_session_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await;
        assert!(
            matches!(denied, Err(SessionError::Validation(_))),
            "a linked retained directory must be refused: {denied:?}"
        );
        assert_eq!(
            std::fs::read_to_string(outside.join("victim.txt"))?,
            "victim",
            "the link target must survive untouched"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn retained_dir_deletion_keeps_inner_link_targets() -> TestResult {
        // Links inside a real retained directory are removed as
        // links; their targets outside the directory survive.
        let (daemon, cfg, id) = daemon_with_session("remove-retained-inner-link").await?;
        let dir = cfg.data_dir.join("sessions").join(id.as_str());
        let outside = cfg.data_dir.join("outside.txt");
        std::fs::write(&outside, "outside")?;
        std::os::unix::fs::symlink(&outside, dir.join("linked.txt"))?;
        daemon
            .remove_session_keep_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        daemon
            .remove_retained_session_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        assert!(!dir.exists(), "the retained directory must be deleted");
        assert_eq!(
            std::fs::read_to_string(&outside)?,
            "outside",
            "an inner link target must survive the deletion"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn retained_dir_deletion_refuses_a_still_locked_directory() -> TestResult {
        // A keep-dir removal can drop the row while the previous
        // actor still owns the session directory lock. Deleting
        // the directory then would unlink the lock pathname under
        // the running actor, so the deletion must refuse until
        // the lock is released.
        let (daemon, cfg, id) = daemon_with_session("remove-retained-locked").await?;
        let dir = cfg.data_dir.join("sessions").join(id.as_str());
        daemon
            .remove_session_keep_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        let lock_file = open_lock_file_guarded(&dir.join("session.lock"))?;
        lock_file.try_lock_exclusive()?;
        let denied = daemon
            .remove_retained_session_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await;
        assert!(
            matches!(denied, Err(SessionError::Validation(_))),
            "a still locked retained directory must refuse deletion: {denied:?}"
        );
        assert!(dir.is_dir(), "the locked retained directory must survive");
        drop(lock_file);
        daemon
            .remove_retained_session_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        assert!(
            !dir.exists(),
            "the retained directory deletes once the lock is released"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn create_refuses_a_directory_whose_purge_failed() -> TestResult {
        // A partly cleaned retained directory carries a
        // purge-failed marker: creation must refuse to adopt it,
        // and the retained deletion stays available to finish
        // cleanup.
        let (daemon, cfg, id) = daemon_with_session("create-purge-failed").await?;
        let dir = cfg.data_dir.join("sessions").join(id.as_str());
        daemon
            .remove_session_keep_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        // Each quarantine guard on its own: first the external
        // purge record with no in-directory marker, then the
        // in-directory marker with no external record, so neither
        // can mask removal of the other guard.
        let (record, _) = write_retained_purge_record(&cfg.data_dir, &id)?;
        assert!(record.exists(), "the purge record must exist");
        assert!(
            !dir.join(".whandlr-purge-failed").exists(),
            "no in-directory marker in the external-record case"
        );
        let denied = daemon.create_session(&Caller::Local, id.clone(), false);
        assert!(
            matches!(denied, Err(SessionError::Validation(_))),
            "an external purge record alone must refuse creation: {denied:?}"
        );
        clear_retained_purge_record(&record)?;
        leave_purge_failed_marker(&dir, &id);
        assert!(
            dir.join(".whandlr-purge-failed").exists(),
            "the purge-failed marker must be left in the directory"
        );
        let denied = daemon.create_session(&Caller::Local, id.clone(), false);
        assert!(
            matches!(denied, Err(SessionError::Validation(_))),
            "creating over a purge-failed directory must refuse: {denied:?}"
        );
        assert!(
            daemon.store().session(&id)?.is_none(),
            "the refused create must not register a row"
        );
        daemon
            .remove_retained_session_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        assert!(
            !dir.exists(),
            "the retained deletion must still finish the cleanup"
        );
        assert!(!record.exists(), "a finished purge must clear its record");
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn retained_dir_deletion_needs_admin_and_typed_confirmation() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("remove-retained-auth").await?;
        let dir = cfg.data_dir.join("sessions").join(id.as_str());
        daemon
            .remove_session_keep_dir(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        let scoped = daemon
            .remove_retained_session_dir(
                &Caller::Session(id.clone()),
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await;
        assert!(
            matches!(scoped, Err(SessionError::Forbidden)),
            "a session scoped caller must not delete a retained directory: {scoped:?}"
        );
        let unconfirmed = daemon
            .remove_retained_session_dir(
                &Caller::Admin,
                &id,
                Confirmation::TypedExact("wrong".to_owned()),
            )
            .await;
        assert!(
            unconfirmed.is_err(),
            "a wrong typed confirmation must refuse: {unconfirmed:?}"
        );
        assert!(
            dir.is_dir(),
            "refused retained deletions must leave the directory"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn session_create_and_remove_race_leaves_consistent_state() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("race-create-remove").await?;
        let dir = cfg.data_dir.join("sessions").join(id.as_str());
        for round in 0..100 {
            // Race a remove against a create of the same id. Either
            // operation may legitimately win or fail; what must never
            // happen is a split outcome (a session row without its
            // directory, or a directory without its session row).
            let remove_daemon = Arc::clone(&daemon);
            let remove_id = id.clone();
            let remover = tokio::spawn(async move {
                remove_daemon
                    .remove_session(
                        &Caller::Local,
                        &remove_id,
                        Confirmation::TypedExact(remove_id.as_str().to_owned()),
                    )
                    .await
            });
            let create_daemon = Arc::clone(&daemon);
            let create_id = id.clone();
            let creator = tokio::task::spawn_blocking(move || {
                create_daemon.create_session(&Caller::Local, create_id, false)
            });
            let _ = remover.await;
            let _ = creator.await;
            let exists = daemon
                .list_sessions(&Caller::Local)?
                .iter()
                .any(|view| view.id == id);
            assert_eq!(
                exists,
                dir.is_dir(),
                "round {round}: session exists = {exists} but dir exists = {}",
                dir.is_dir()
            );
            // Reset for the next round: end with the session present.
            if !exists {
                daemon.create_session(&Caller::Local, id.clone(), false)?;
            }
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_remove_dir_failure_keeps_session_and_retry_succeeds() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("remove-dir-failure").await?;
        let dir = cfg.data_dir.join("sessions").join(id.as_str());
        assert!(dir.is_dir(), "session dir exists while the session lives");
        // Portable obstruction: replace the session directory with a
        // regular file at the same path. remove_dir_all on a file
        // fails deterministically for any test user (including root,
        // where a read-only directory would not fail), and the error
        // kind is not NotFound, so the removal must abort.
        std::fs::remove_dir_all(&dir)?;
        std::fs::write(&dir, b"not a directory")?;
        let denied = daemon
            .remove_session(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await;
        assert!(
            matches!(denied, Err(SessionError::Validation(_))),
            "directory failure must abort the removal: {denied:?}"
        );
        // No store rows were touched: the session still exists and
        // the removal is retryable.
        let ids: Vec<String> = daemon
            .list_sessions(&Caller::Local)?
            .iter()
            .map(|view| view.id.as_str().to_owned())
            .collect();
        assert_eq!(ids, vec![id.as_str().to_owned()], "session survives");
        // Clear the obstruction and retry: the removal now succeeds
        // fully.
        std::fs::remove_file(&dir)?;
        daemon
            .remove_session(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        assert!(daemon.list_sessions(&Caller::Local)?.is_empty());
        assert!(!dir.exists(), "session dir gone after the retry");
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_remove_racing_start_cannot_leave_orphan_actor() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("remove-start-race").await?;
        // Stub actor whose Stop handler replies at once but whose
        // task then stays alive until the test releases it. That
        // holds remove_session inside stop_actor's join phase, with
        // the actors map already vacated, for as long as the test
        // wants: exactly the window in which a concurrent start used
        // to respawn a fresh actor that the remove then orphaned by
        // deleting the session directory and store rows under it.
        let state = Arc::new(Mutex::new(SessionState::Online));
        let pairing = Arc::new(Mutex::new(PairingInfo::default()));
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel::<actor::Command>(64);
        let stop_seen = Arc::new(tokio::sync::Notify::new());
        let release_stop = Arc::new(tokio::sync::Notify::new());
        let stub_stop_seen = Arc::clone(&stop_seen);
        let stub_release = Arc::clone(&release_stop);
        let join = tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    actor::Command::Stop { reply } => {
                        let _ = reply.send(Ok(()));
                        stub_stop_seen.notify_one();
                        stub_release.notified().await;
                        break;
                    }
                    actor::Command::Start { reply } => {
                        let _ = reply.send(Ok(()));
                    }
                    actor::Command::Pair { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    _ => {}
                }
            }
        });
        let handle = actor::ActorHandle {
            cmd_tx,
            state,
            pairing,
            pairing_gate: Arc::new(actor::PairingGate::new()),
            join: Arc::new(Mutex::new(Some(join))),
        };
        actor::lock(&daemon.actors).insert(id.clone(), handle);
        let remove_daemon = Arc::clone(&daemon);
        let remove_id = id.clone();
        let remove_task = tokio::spawn(async move {
            remove_daemon
                .remove_session(
                    &Caller::Local,
                    &remove_id,
                    Confirmation::TypedExact(remove_id.as_str().to_owned()),
                )
                .await
        });
        // Wait until the remove is inside the stub's stop handling,
        // then until stop_actor has vacated the actors map and is
        // blocked joining the still alive stub task.
        tokio::time::timeout(std::time::Duration::from_secs(3), stop_seen.notified())
            .await
            .map_err(|_| "remove did not reach the stub stop handler")?;
        for _ in 0..100 {
            if daemon.actor_handle(&id).is_none() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            daemon.actor_handle(&id).is_none(),
            "stop_actor must vacate the actors map before its join phase"
        );
        // Start the same session while the remove is held in its
        // join phase. With the lifecycle lock the start cannot run
        // until the remove has finished; without it, the start would
        // observe the empty map, respawn a live fake actor, and
        // complete successfully within the window below.
        let start_daemon = Arc::clone(&daemon);
        let start_id = id.clone();
        let start_task =
            tokio::spawn(
                async move { start_daemon.start_session(&Caller::Local, &start_id).await },
            );
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(
            !start_task.is_finished(),
            "start completed while remove was still in its stop phase"
        );
        assert!(
            daemon.actor_handle(&id).is_none(),
            "start respawned an actor while remove was in flight"
        );
        // Let the stub actor finish: the remove now completes, and
        // only then may the racing start run, at which point the
        // session no longer exists.
        release_stop.notify_one();
        remove_task
            .await
            .map_err(|_| "remove task did not join")??;
        let started = start_task.await.map_err(|_| "start task did not join")?;
        assert!(
            matches!(started, Err(SessionError::NotFound)),
            "start racing remove must fail once the session is gone: {started:?}"
        );
        assert!(daemon.actor_handle(&id).is_none());
        assert!(daemon.fake_handle(&id).is_none());
        assert!(daemon.list_sessions(&Caller::Local)?.is_empty());
        let restarted = daemon.start_session(&Caller::Local, &id).await;
        assert!(matches!(restarted, Err(SessionError::NotFound)));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_l4_confirmation_rules() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("l4-confirmation").await?;
        let dm = jid(DM_JID)?;
        // TypedExact must equal the target identifier exactly.
        let wrong = daemon
            .chat_delete(
                &Caller::Local,
                &id,
                &dm,
                Confirmation::TypedExact("someone-else".to_owned()),
            )
            .await;
        assert!(matches!(wrong, Err(SessionError::ConfirmationRequired)));
        // InteractiveLocal is not accepted from token callers.
        let token = daemon
            .chat_delete(&Caller::Admin, &id, &dm, Confirmation::InteractiveLocal)
            .await;
        assert!(matches!(token, Err(SessionError::ConfirmationRequired)));
        // remove_session additionally requires an admin or local caller
        // even with a correct typed confirmation.
        let scoped = Caller::Session(id.clone());
        let denied = daemon
            .remove_session(
                &scoped,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await;
        assert!(matches!(denied, Err(SessionError::Forbidden)));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_logout_requires_admin_or_local_caller() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("logout-gate").await?;
        // logout_session requires an admin or local caller even with
        // a correct typed confirmation: a session-scoped token must
        // not log out its own session and destroy its WhatsApp
        // identity.
        let scoped = Caller::Session(id.clone());
        let denied = daemon
            .logout_session(
                &scoped,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await;
        assert!(
            matches!(denied, Err(SessionError::Forbidden)),
            "session caller must be refused logout: {denied:?}"
        );
        // The refused logout left the session in place.
        assert_eq!(daemon.list_sessions(&Caller::Local)?.len(), 1);
        // Admin and local callers still succeed.
        daemon
            .logout_session(
                &Caller::Admin,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        daemon
            .logout_session(
                &Caller::Local,
                &id,
                Confirmation::TypedExact(id.as_str().to_owned()),
            )
            .await?;
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_destructive_writes_check_access_before_confirmation() -> TestResult {
        let cfg = test_cfg("destructive-order");
        let daemon = Daemon::start(cfg.clone()).await?;
        let alpha = sid("alpha")?;
        let beta = sid("beta")?;
        let gamma = sid("gamma")?;
        daemon.create_session(&Caller::Local, alpha.clone(), false)?;
        daemon.create_session(&Caller::Local, beta.clone(), false)?;
        let caller = Caller::Session(beta);
        let dm = jid(DM_JID)?;
        let group = jid(GROUP_JID)?;
        let wrong = || Confirmation::TypedExact("wrong".to_owned());
        // Nonexistent target: the disguised not found is presented and
        // no deny row is keyed to the missing session, even though the
        // confirmation would have failed on its own.
        let results = [
            daemon
                .chat_delete(&caller, &gamma, &dm, wrong())
                .await
                .map(|_| ()),
            daemon
                .chat_clear(&caller, &gamma, &dm, wrong())
                .await
                .map(|_| ()),
            daemon
                .group_remove_participants(&caller, &gamma, &group, &[], wrong())
                .await,
            daemon.group_leave(&caller, &gamma, &group, wrong()).await,
        ];
        for result in &results {
            assert!(matches!(result, Err(SessionError::NotFound)), "{result:?}");
            if let Err(err) = result {
                assert_eq!(err.code(), "SESSION_NOT_FOUND");
            }
        }
        let audit = daemon.audit_list(&Caller::Local, Some(&gamma), 100)?;
        assert!(
            audit.iter().all(|entry| entry.decision != "deny"),
            "a nonexistent session writes no deny row: {audit:?}"
        );
        // Foreign existing target: same presented code, and exactly
        // one disguised deny row per method keyed to the target.
        let results = [
            daemon
                .chat_delete(&caller, &alpha, &dm, wrong())
                .await
                .map(|_| ()),
            daemon
                .chat_clear(&caller, &alpha, &dm, wrong())
                .await
                .map(|_| ()),
            daemon
                .group_remove_participants(&caller, &alpha, &group, &[], wrong())
                .await,
            daemon.group_leave(&caller, &alpha, &group, wrong()).await,
        ];
        for result in &results {
            assert!(matches!(result, Err(SessionError::NotFound)), "{result:?}");
            if let Err(err) = result {
                assert_eq!(err.code(), "SESSION_NOT_FOUND");
            }
        }
        let audit = daemon.audit_list(&Caller::Local, Some(&alpha), 100)?;
        let deny_rows: Vec<&AuditEntry> = audit
            .iter()
            .filter(|entry| entry.decision == "deny")
            .collect();
        assert_eq!(
            deny_rows.len(),
            4,
            "one disguised deny row per method: {audit:?}"
        );
        assert!(
            deny_rows
                .iter()
                .all(|row| row.result == "SESSION_NOT_FOUND" && row.session == alpha.as_str()),
            "every deny row is the disguised code on the target: {audit:?}"
        );
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_create_strict_rejects_existing_id() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("create-strict").await?;
        let again = daemon.create_session_strict(&Caller::Local, id.clone(), false);
        assert!(matches!(again, Err(SessionError::AlreadyExists)));
        if let Err(err) = &again {
            assert_eq!(err.code(), "SESSION_EXISTS");
        }
        // The plain create stays idempotent for REST callers.
        assert!(daemon
            .create_session(&Caller::Local, id.clone(), false)
            .is_ok());
        let beta = sid("beta")?;
        assert!(daemon
            .create_session_strict(&Caller::Local, beta, false)
            .is_ok());
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_create_strict_concurrent_same_id_has_exactly_one_winner() -> TestResult {
        let cfg = test_cfg("create-strict-race");
        let daemon = Daemon::start(cfg.clone()).await?;
        // Loop the race so a check-then-insert window cannot slip
        // through by luck: every round must produce exactly one Ok
        // and one AlreadyExists.
        for round in 0..25 {
            let id = sid(&format!("race{round}"))?;
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let mut handles = Vec::new();
            for _ in 0..2 {
                let daemon = Arc::clone(&daemon);
                let barrier = Arc::clone(&barrier);
                let id = id.clone();
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    daemon.create_session_strict(&Caller::Local, id, false)
                }));
            }
            let mut ok = 0;
            let mut already_exists = 0;
            for handle in handles {
                match handle.join() {
                    Ok(Ok(_view)) => ok += 1,
                    Ok(Err(SessionError::AlreadyExists)) => already_exists += 1,
                    Ok(Err(err)) => {
                        return Err(format!("unexpected strict create error: {err}").into())
                    }
                    Err(_) => return Err("strict create thread panicked".into()),
                }
            }
            assert_eq!(ok, 1, "round {round}");
            assert_eq!(already_exists, 1, "round {round}");
            // Remove the winner so the next round starts from an
            // empty registry and the session cap is never approached.
            daemon
                .remove_session(
                    &Caller::Local,
                    &id,
                    Confirmation::TypedExact(id.as_str().to_owned()),
                )
                .await?;
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_create_strict_cap_race_admits_exactly_one() -> TestResult {
        let mut cfg = test_cfg("create-cap-race");
        cfg.max_sessions = 2;
        let daemon = Daemon::start(cfg.clone()).await?;
        daemon.create_session(&Caller::Local, sid("alpha")?, false)?;
        // One slot remains under the cap. Two barrier synchronized
        // strict creates of different new ids race for it: exactly
        // one may land, the other must get the limit error, and the
        // registry must hold exactly the cap afterwards. Looped so a
        // check-then-insert window cannot slip through by luck.
        for round in 0..10 {
            let ids = [sid(&format!("cap{round}a"))?, sid(&format!("cap{round}b"))?];
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let mut handles = Vec::new();
            for id in &ids {
                let daemon = Arc::clone(&daemon);
                let barrier = Arc::clone(&barrier);
                let id = id.clone();
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    let result = daemon.create_session_strict(&Caller::Local, id.clone(), false);
                    (id, result)
                }));
            }
            let mut winners: Vec<SessionId> = Vec::new();
            let mut limited = 0;
            for handle in handles {
                match handle.join() {
                    Ok((id, Ok(_view))) => winners.push(id),
                    Ok((_id, Err(SessionError::LimitReached))) => limited += 1,
                    Ok((_id, Err(err))) => {
                        return Err(format!("unexpected cap race error: {err}").into())
                    }
                    Err(_) => return Err("cap race thread panicked".into()),
                }
            }
            assert_eq!(winners.len(), 1, "round {round}");
            assert_eq!(limited, 1, "round {round}");
            assert_eq!(
                daemon.list_sessions(&Caller::Local)?.len(),
                2,
                "round {round}"
            );
            // Remove the winner so the next round races for the same
            // single free slot.
            for winner in &winners {
                daemon
                    .remove_session(
                        &Caller::Local,
                        winner,
                        Confirmation::TypedExact(winner.as_str().to_owned()),
                    )
                    .await?;
            }
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_create_at_cap_existing_id_stays_idempotent() -> TestResult {
        let mut cfg = test_cfg("create-at-cap");
        cfg.max_sessions = 1;
        let daemon = Daemon::start(cfg.clone()).await?;
        let alpha = sid("alpha")?;
        let beta = sid("beta")?;
        daemon.create_session(&Caller::Local, alpha.clone(), false)?;
        // At the cap, the plain create of an existing id inserts no
        // new row and stays an idempotent success, while a new id is
        // refused. The strict create keeps its own mapping: existing
        // id is AlreadyExists, new id is LimitReached.
        assert!(daemon
            .create_session(&Caller::Local, alpha.clone(), false)
            .is_ok());
        let refused = daemon.create_session(&Caller::Local, beta.clone(), false);
        assert!(matches!(refused, Err(SessionError::LimitReached)));
        let strict_existing = daemon.create_session_strict(&Caller::Local, alpha.clone(), false);
        assert!(matches!(strict_existing, Err(SessionError::AlreadyExists)));
        let strict_new = daemon.create_session_strict(&Caller::Local, beta, false);
        assert!(matches!(strict_new, Err(SessionError::LimitReached)));
        if let Err(err) = &strict_new {
            assert_eq!(err.code(), "SESSION_LIMIT_REACHED");
        }
        assert_eq!(daemon.list_sessions(&Caller::Local)?.len(), 1);
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_group_info_validates_jid_kind() -> TestResult {
        let (daemon, cfg, id) = daemon_with_session("groupinfo").await?;
        daemon.start_session(&Caller::Local, &id).await?;
        assert_eq!(wait_unread(&daemon, &id, 3).await?, 3);
        let dm = jid(DM_JID)?;
        let denied = daemon.group_info(&Caller::Local, &id, &dm).await;
        assert!(matches!(denied, Err(SessionError::Validation(_))));
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }

    #[tokio::test]
    async fn missing_message_and_chat_report_their_own_not_found_codes() -> TestResult {
        let cfg = test_cfg("entity-not-found");
        let daemon = Daemon::start(cfg.clone()).await?;
        let alpha = sid("alpha")?;
        daemon.create_session(&Caller::Local, alpha.clone(), false)?;
        let chat = jid("15550109999@s.whatsapp.net")?;
        // The session exists; the entities under it do not. Each miss
        // must name the entity that is actually missing, so an API
        // caller can tell a bad message or chat id apart from a bad
        // session id.
        let message = daemon.message_get(
            &Caller::Local,
            &alpha,
            &chat,
            &MessageId("NOPE-1".to_owned()),
        );
        assert!(
            matches!(message, Err(SessionError::MessageNotFound)),
            "missing message: {message:?}"
        );
        if let Err(err) = &message {
            assert_eq!(err.code(), "MESSAGE_NOT_FOUND");
            assert_eq!(err.http_status(), 404);
        }
        let chat_lookup = daemon.chat_get(&Caller::Local, &alpha, &chat);
        assert!(
            matches!(chat_lookup, Err(SessionError::ChatNotFound)),
            "missing chat: {chat_lookup:?}"
        );
        if let Err(err) = &chat_lookup {
            assert_eq!(err.code(), "CHAT_NOT_FOUND");
        }
        daemon.shutdown().await;
        let _ = std::fs::remove_dir_all(&cfg.data_dir);
        Ok(())
    }
}
