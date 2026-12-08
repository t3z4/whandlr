//! Domain types for whandlr. Pure types only: no I/O, no async runtime.

#![cfg_attr(
    test,
    allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)
)]

use serde::{Deserialize, Serialize};
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::sync::Arc;

pub const VERSION: &str = "0.6.1";
/// Feature flag a daemon advertises in the `GET /v1/health`
/// response when its session removal honours `?keep_dir=true`.
/// A daemon without it is older than the preservation option:
/// it deletes the whole session directory for any removal, so
/// a client must not send it a keep-dir request.
pub const SESSION_REMOVE_KEEP_DIR_FEATURE: &str = "session_remove_keep_dir";
/// Feature flag a daemon advertises in the `GET /v1/health`
/// response when its session removal honours
/// `?retained_dir=true`, deleting a retained session directory
/// whose registry row is already gone. A daemon without it is
/// older than the option: it ignores the parameter, so the same
/// request would remove a live session instead, and a client
/// must not send it a retained-dir request.
pub const SESSION_REMOVE_RETAINED_DIR_FEATURE: &str = "session_remove_retained_dir";
pub const DEFAULT_MAX_SESSIONS: usize = 20;
pub const DEFAULT_PAGE_SIZE: usize = 50;
pub const MAX_PAGE_SIZE: usize = 500;
/// Default page sizes per paginated surface. See docs/pagination.md.
pub const PAGE_DEFAULT_CHATS: usize = 50;
pub const PAGE_DEFAULT_MESSAGES: usize = 50;
pub const PAGE_DEFAULT_SEARCH: usize = 50;
pub const PAGE_DEFAULT_CONTACTS: usize = 100;
pub const PAGE_DEFAULT_GROUPS: usize = 50;
pub const PAGE_DEFAULT_SESSIONS: usize = 100;
/// Default per chat cap for the unread grouping, on every surface. The
/// overall unread limit keeps the usual page default (50); only the
/// per chat cap is smaller.
pub const DEFAULT_PER_CHAT_LIMIT: usize = 20;

/// One page of a cursor paginated list. `next_cursor` is null (None) when
/// there are no more pages. Cursors are opaque: pass one back unchanged.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// The single limit rule for every paginated surface: a missing limit, a
/// limit of zero, or a negative limit falls back to the surface default,
/// and a limit above MAX_PAGE_SIZE is clamped to MAX_PAGE_SIZE. Applying a
/// limit is never an error.
pub fn effective_limit(requested: Option<i64>, default: usize) -> usize {
    match requested {
        Some(value) if value > 0 => usize::try_from(value)
            .unwrap_or(MAX_PAGE_SIZE)
            .min(MAX_PAGE_SIZE),
        _ => default,
    }
}

/// The usize form of the limit rule, for layers that already parsed the
/// request into a non-negative integer.
pub fn clamp_page_limit(requested: usize, default: usize) -> usize {
    if requested == 0 {
        default
    } else {
        requested.min(MAX_PAGE_SIZE)
    }
}

/// Slice one page out of a list that is already sorted in the surface
/// documented order. `key` extracts the stable, unique sort key of an item;
/// the cursor is the key of the last item of the previous page. A cursor
/// that matches no item yields an empty page with no next cursor, so a
/// stale cursor never restarts a listing and never repeats items.
pub fn paginate_by_key<T>(
    sorted: Vec<T>,
    limit: usize,
    cursor: Option<&str>,
    key: impl Fn(&T) -> String,
) -> Page<T> {
    let start = match cursor {
        None => 0,
        Some(cursor) => match sorted.iter().position(|item| key(item) == cursor) {
            Some(index) => index + 1,
            None => {
                return Page {
                    items: Vec::new(),
                    next_cursor: None,
                }
            }
        },
    };
    let limit = limit.max(1);
    let mut items: Vec<T> = sorted.into_iter().skip(start).take(limit + 1).collect();
    let next_cursor = if items.len() > limit {
        items.truncate(limit);
        items.last().map(&key)
    } else {
        None
    };
    Page { items, next_cursor }
}
/// How a destructive (L4) action was confirmed by the caller.
///
/// - `InteractiveLocal`: a physical, interactive confirmation happened on
///   the local terminal. Only valid for `Caller::Local` at the daemon.
/// - `ElicitedDouble`: the calling layer (for example MCP) performed two
///   elicitations with the user before invoking the daemon. Used by token
///   callers that cannot confirm interactively on the daemon host.
/// - `TypedExact(String)`: the user typed the exact target identifier
///   (session id for session operations, chat JID for chat, message, and
///   group operations). Valid only when the string matches the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Confirmation {
    InteractiveLocal,
    ElicitedDouble,
    TypedExact(String),
}

pub const MAX_TEXT_CHARS: usize = 4096;
pub const MAX_MEDIA_BYTES: u64 = 100 * 1024 * 1024;
pub const EVENT_CHANNEL_CAPACITY: usize = 256;
pub const COMMAND_CHANNEL_CAPACITY: usize = 64;
pub const CONFIRMATION_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("invalid session id: {0}")]
    InvalidSessionId(String),
    #[error("invalid jid: {0}")]
    InvalidJid(String),
    #[error("invalid operation id: {0}")]
    InvalidOperationId(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(String);

impl SessionId {
    pub fn new(raw: &str) -> Result<Self, CoreError> {
        let ok = !raw.is_empty()
            && raw.len() <= 32
            && raw
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && !raw.starts_with('-')
            && !raw.ends_with('-');
        if ok {
            Ok(Self(raw.to_owned()))
        } else {
            Err(CoreError::InvalidSessionId(raw.to_owned()))
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JidKind {
    User,
    Group,
    Newsletter,
    Lid,
    Broadcast,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Jid(String);

impl Jid {
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let (user, domain) = raw
            .split_once('@')
            .ok_or_else(|| CoreError::InvalidJid(raw.to_owned()))?;
        if user.is_empty() || user.chars().any(|c| c.is_whitespace() || c == '|') {
            return Err(CoreError::InvalidJid(raw.to_owned()));
        }
        match domain {
            "s.whatsapp.net" | "g.us" | "newsletter" | "lid" | "broadcast" => {
                Ok(Self(raw.to_owned()))
            }
            _ => Err(CoreError::InvalidJid(raw.to_owned())),
        }
    }
    pub fn user_part(&self) -> &str {
        self.0.split('@').next().unwrap_or("")
    }
    pub fn kind(&self) -> JidKind {
        if self.0.ends_with("@g.us") {
            JidKind::Group
        } else if self.0.ends_with("@newsletter") {
            JidKind::Newsletter
        } else if self.0.ends_with("@lid") {
            JidKind::Lid
        } else if self.0.ends_with("@broadcast") {
            JidKind::Broadcast
        } else {
            JidKind::User
        }
    }
    pub fn is_group(&self) -> bool {
        self.kind() == JidKind::Group
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// Mask a JID for display in logs, audit entries, and
    /// confirmations. User JIDs render as a masked phone number;
    /// group and other JIDs keep only the first two and last four
    /// characters of the local part plus the domain, so the audit
    /// log never retains a full chat identifier.
    pub fn masked(&self) -> String {
        if self.kind() == JidKind::User {
            let digits = self.user_part();
            if digits.len() <= 4 {
                return "****".to_owned();
            }
            let tail: String = digits
                .chars()
                .rev()
                .take(4)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            let head: String = digits.chars().take(2).collect();
            return format!("+{head} *** *** {tail}");
        }
        let (local, domain) = match self.0.split_once('@') {
            Some((local, domain)) => (local, domain),
            None => return "****".to_owned(),
        };
        if local.len() <= 6 {
            return format!("****@{domain}");
        }
        let tail: String = local
            .chars()
            .rev()
            .take(4)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        let head: String = local.chars().take(2).collect();
        format!("{head}***{tail}@{domain}")
    }
}

impl fmt::Display for Jid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub type ChatJid = Jid;
pub type UserJid = Jid;
pub type GroupJid = Jid;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MessageId(pub String);

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OperationId(pub String);

impl OperationId {
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        uuid::Uuid::parse_str(raw)
            .map(|_| Self(raw.to_owned()))
            .map_err(|_| CoreError::InvalidOperationId(raw.to_owned()))
    }
    pub fn new_random() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Seq(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackoffReason {
    Network,
    TemporaryBan { expire_unix: i64 },
    Crashed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    User,
    ClientOutdated,
    Replaced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SessionState {
    Created,
    Pairing,
    Connecting,
    Online,
    Backoff { attempt: u32, reason: BackoffReason },
    LoggedOut,
    Stopped { reason: StopReason },
}

impl SessionState {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Pairing => "pairing",
            Self::Connecting => "connecting",
            Self::Online => "online",
            Self::Backoff { .. } => "backoff",
            Self::LoggedOut => "logged_out",
            Self::Stopped { .. } => "stopped",
        }
    }
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::LoggedOut | Self::Stopped { .. })
    }
    pub fn can_transition_to(&self, next: &SessionState) -> bool {
        use SessionState::*;
        if self == next {
            return true;
        }
        matches!(
            (self, next),
            (Created, Pairing)
                | (Created, Connecting)
                | (Created, Stopped { .. })
                | (Pairing, Connecting)
                | (Pairing, Created)
                | (Pairing, Stopped { .. })
                | (Connecting, Online)
                | (Connecting, Backoff { .. })
                | (Connecting, LoggedOut)
                | (Connecting, Stopped { .. })
                | (Online, Backoff { .. })
                | (Online, LoggedOut)
                | (Online, Stopped { .. })
                | (Online, Connecting)
                | (Backoff { .. }, Connecting)
                | (Backoff { .. }, LoggedOut)
                | (Backoff { .. }, Stopped { .. })
                | (LoggedOut, Pairing)
                | (LoggedOut, Stopped { .. })
                | (Stopped { .. }, Pairing)
                | (Stopped { .. }, Connecting)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatKind {
    Dm,
    Group,
    Newsletter,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChatSummary {
    pub jid: Jid,
    pub kind: ChatKind,
    pub name: Option<String>,
    pub unread_count: u32,
    pub last_message_at: Option<i64>,
    pub last_preview: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    Text,
    Image,
    Video,
    Audio,
    Document,
    Sticker,
    Reaction,
    Other,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MediaMeta {
    pub kind: MessageKind,
    pub mime: Option<String>,
    pub size_bytes: Option<u64>,
    pub file_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NormalizedMessage {
    pub id: MessageId,
    pub chat_jid: Jid,
    pub sender_jid: Jid,
    pub timestamp_unix: i64,
    pub kind: MessageKind,
    pub body: Option<String>,
    pub media: Option<MediaMeta>,
    pub is_from_me: bool,
    pub quoted_id: Option<MessageId>,
    /// Alternate form of the sender JID reported by the protocol:
    /// for a direct chat the phone number form when the sender is a
    /// LID, or the LID when the sender is a phone number.
    pub sender_alt: Option<Jid>,
    /// Alternate form of the recipient JID, same pairing as
    /// `sender_alt`, for messages the account sent.
    pub recipient_alt: Option<Jid>,
    /// The id of the message this delivery edits, when the inbound
    /// signal marks it as an edit: the stanza edit attribute, a
    /// protocol message of type MESSAGE_EDIT (whose key names the
    /// target), or a secret encrypted edit envelope (whose target
    /// key names it). `Some` of this message's own id means the
    /// delivery is the edited form of the message it carries, as
    /// history sync and server redelivery present it. An edit
    /// envelope carries no readable body here (its body is `None`):
    /// decrypting it needs the edited message's stored secret,
    /// which whandlr does not keep, so such edits are recognised
    /// and reported but not applied. Plain deliveries carry `None`.
    pub edit_of: Option<MessageId>,
    /// The protocol timestamp of an edit delivery in milliseconds,
    /// when the envelope carries one finer than the stanza
    /// timestamp: a protocol MESSAGE_EDIT reports the moment the
    /// edit was made as `timestamp_ms`. Only meaningful when
    /// `edit_of` is set; other forms carry `None` and are ordered
    /// by the stanza timestamp instead.
    pub edit_timestamp_ms: Option<i64>,
}

impl NormalizedMessage {
    /// The ordering key of an edit delivery, in milliseconds: the
    /// protocol edit timestamp when the envelope carries one, else
    /// the stanza timestamp at second precision. A second
    /// precision key is taken as the end of its second: a stanza
    /// form edit made anywhere in the same second as a protocol
    /// edit cannot be shown to be older, so the coarser key is
    /// given the benefit of its whole second and the two forms
    /// stay comparable. Two edits of one message are ordered by
    /// this key, so an edit made in an earlier second cannot
    /// overwrite one made later whichever order they persist in.
    /// The stanza fallback trusts the delivery timestamp as
    /// parsed by wacore from the stanza `t` attribute. wacore
    /// synthesizes that value when `t` is missing or invalid: a
    /// missing or unparseable `t` becomes the epoch and an
    /// out-of-range value becomes the current time, and
    /// `MessageInfo` exposes no flag telling a real value from a
    /// synthesized one, so a synthesized key could mis-order an
    /// edit. Real WhatsApp servers always stamp `t`.
    pub fn edit_order_key(&self) -> i64 {
        self.edit_timestamp_ms
            .unwrap_or_else(|| self.timestamp_unix.saturating_mul(1000).saturating_add(999))
    }
}

/// Reference to the message a reply quotes: its id, its author, and
/// its stored body text when it has one, so the adapter can build
/// the quote context for the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteRef {
    pub message_id: MessageId,
    pub sender: Jid,
    pub text: Option<String>,
}

/// Identity of the author of one stored message, resolved from the store
/// before an adapter call. Protocol message keys need the real author:
/// `sender` is the participant for group and status chats and `None` for
/// direct chats, and `is_from_me` distinguishes own messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageTarget {
    pub sender: Option<Jid>,
    pub is_from_me: bool,
}

impl MessageTarget {
    pub fn from_message(message: &NormalizedMessage, chat: &Jid) -> Self {
        let sender = if chat.is_group() || chat.kind() == JidKind::Broadcast {
            Some(message.sender_jid.clone())
        } else {
            None
        };
        Self {
            sender,
            is_from_me: message.is_from_me,
        }
    }
}

/// One sender group for a mark read call: every id in the group was sent
/// by `sender` (`None` for direct chats).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadGroup {
    pub sender: Option<Jid>,
    pub ids: Vec<MessageId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    MessageNew,
    Receipt,
    Connection,
    PairingQr,
    PairingCode,
    PairingSuccess,
    Presence,
    Security,
}

/// Delivery state a receipt reports for the messages it covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptKind {
    Delivered,
    Sent,
    Sender,
    Retry,
    EncRekeyRetry,
    Read,
    ReadSelf,
    Played,
    PlayedSelf,
    ServerError,
    Inactive,
    PeerMsg,
    HistorySync,
    Other,
}

/// Payload of a `receipt` event: one receipt, reported by
/// `sender_jid` in `chat_jid`, covering every id in `message_ids`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptInfo {
    pub chat_jid: Jid,
    pub sender_jid: Jid,
    pub message_ids: Vec<MessageId>,
    pub kind: ReceiptKind,
    /// The upstream receipt type string, kept when `kind` is `Other`.
    pub raw_kind: Option<String>,
    /// True when the receipt was drained from the server's offline
    /// queue on reconnect instead of arriving live.
    pub offline: bool,
}

/// Presence state a `presence` event reports: global availability of
/// a contact, or activity inside one chat.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresenceKind {
    Available,
    Unavailable,
    Typing,
    RecordingAudio,
    Idle,
}

/// Payload of a `presence` event. Global availability updates carry
/// `chat_jid: None` and a kind of `available` or `unavailable`; chat
/// activity updates carry the chat and a kind of `typing`,
/// `recording_audio`, or `idle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceInfo {
    pub chat_jid: Option<Jid>,
    pub sender_jid: Jid,
    pub kind: PresenceKind,
    /// Last-seen time for global availability updates, when the
    /// server reported one.
    pub last_seen_unix: Option<i64>,
}

/// Payload of a `security` event: a contact's identity key changed,
/// so their safety number changed with it. The keys themselves are
/// never carried on the event stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityInfo {
    pub user_jid: Jid,
    /// The contact's LID-form JID, when known.
    pub lid_jid: Option<Jid>,
    /// True when the change was detected locally while decrypting a
    /// message, false when the server announced it.
    pub implicit: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NormalizedEvent {
    pub seq: Seq,
    pub session_id: SessionId,
    pub timestamp_unix: i64,
    pub kind: EventKind,
    pub message: Option<NormalizedMessage>,
    pub state: Option<SessionState>,
    pub text: Option<String>,
    pub receipt: Option<ReceiptInfo>,
    pub presence: Option<PresenceInfo>,
    pub security: Option<SecurityInfo>,
}

impl NormalizedEvent {
    pub fn new(session_id: SessionId, kind: EventKind, timestamp_unix: i64) -> Self {
        Self {
            seq: Seq(0),
            session_id,
            timestamp_unix,
            kind,
            message: None,
            state: None,
            text: None,
            receipt: None,
            presence: None,
            security: None,
        }
    }
}

/// Sink the adapter pushes normalized events into. The session actor owns ordering.
pub type EventSink = Arc<dyn Fn(NormalizedEvent) + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum WaError {
    #[error("session is logged out and needs human re-pairing")]
    LoggedOut,
    #[error("session is temporarily banned until {expire_unix}")]
    TemporaryBan { expire_unix: i64 },
    #[error("whatsapp client is outdated and must be upgraded")]
    ClientOutdated,
    #[error("session was replaced by another process or device")]
    Replaced,
    #[error("session is not connected")]
    NotConnected,
    #[error("validation error: {0}")]
    Validation(String),
    #[error("upstream error: {0}")]
    Upstream(String),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SendOutcome {
    pub message_id: MessageId,
    pub timestamp_unix: i64,
    /// For an edit send, the ordering key of the edit that was
    /// built and sent, in milliseconds: the protocol edit
    /// timestamp the send pipeline stamped on the outgoing edit.
    /// `None` for other sends and for adapters that cannot report
    /// it; callers then fall back to `timestamp_unix`.
    pub edit_timestamp_ms: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CatalogProduct {
    pub product_id: String,
    pub name: String,
    pub price_amount_1000: Option<i64>,
    pub currency: Option<String>,
    pub image_available: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BusinessProfile {
    pub jid: Jid,
    pub name: Option<String>,
    pub description: Option<String>,
    pub email: Option<String>,
    pub websites: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GroupParticipant {
    pub jid: Jid,
    pub is_admin: bool,
    pub is_super_admin: bool,
}

/// Outcome of a successful group join: the group that was joined,
/// and whether membership is still waiting for admin approval (in
/// that case the session is not a member yet).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupJoinOutcome {
    pub group: Jid,
    pub pending_approval: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GroupInfo {
    pub jid: Jid,
    pub subject: Option<String>,
    pub description: Option<String>,
    pub participants: Vec<GroupParticipant>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LabelInfo {
    pub id: String,
    pub name: String,
    pub color: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct QuickReplyInfo {
    pub id: String,
    pub shortcut: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OwnInfo {
    pub jid: Jid,
    pub lid: Option<Jid>,
    pub name: Option<String>,
    pub phone: Option<String>,
}

/// The account owner as configured by the operator through the
/// WHANDLR_OWNER_JID environment variable. The daemon never guesses an
/// owner: an unset or blank value is NotConfigured, and a value that is
/// not a valid user JID is Invalid. The raw invalid value is never
/// stored, so it cannot leak into logs or API responses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerConfig {
    NotConfigured,
    Configured(Jid),
    Invalid,
}

impl OwnerConfig {
    pub fn from_env_value(raw: Option<&str>) -> Self {
        let Some(value) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Self::NotConfigured;
        };
        match Jid::parse(value) {
            Ok(jid) if jid.kind() == JidKind::User => Self::Configured(jid),
            _ => Self::Invalid,
        }
    }

    pub fn status(&self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::Configured(_) => "configured",
            Self::Invalid => "invalid",
        }
    }

    pub fn jid(&self) -> Option<&Jid> {
        match self {
            Self::Configured(jid) => Some(jid),
            _ => None,
        }
    }

    /// True when `jid` names the configured owner. Device suffixes on
    /// either side are ignored, because the same account appears with
    /// and without one depending on the surface.
    pub fn is_owner(&self, jid: &Jid) -> bool {
        match self.jid() {
            Some(owner) => {
                owner.kind() == jid.kind()
                    && owner.user_part().split(':').next() == jid.user_part().split(':').next()
                    && owner.as_str().split('@').nth(1) == jid.as_str().split('@').nth(1)
            }
            None => false,
        }
    }
}

impl Serialize for OwnerConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("status", self.status())?;
        map.serialize_entry("jid", &self.jid())?;
        map.end()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ContactInfo {
    pub jid: Jid,
    pub lid: Option<Jid>,
    pub push_name: Option<String>,
    pub name: Option<String>,
    pub about: Option<String>,
    pub is_business: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegisteredCheck {
    pub query: String,
    pub registered: bool,
    pub jid: Option<Jid>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MediaDownload {
    pub path: String,
    pub mime: Option<String>,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NewsletterInfo {
    pub jid: Jid,
    pub name: Option<String>,
    pub description: Option<String>,
    pub subscribers: Option<u64>,
}

/// Port between the session handler and the WhatsApp protocol layer.
/// The only implementation backed by the real protocol library lives in
/// whandlr-wa; tests use the deterministic fake from the same crate.
pub trait WaPort: Send {
    fn connect<'a>(
        &'a mut self,
        sink: EventSink,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a;
    /// Set the phone number the next connect asks the protocol to
    /// mint a pairing code for (digits only, international format).
    /// `None` clears it, leaving the QR flow as the only pairing
    /// path. Adapters that cannot request a code for a number keep
    /// the default no-op.
    fn set_pair_phone(&mut self, _phone: Option<String>) {}
    fn shutdown<'a>(&'a mut self) -> impl Future<Output = Result<(), WaError>> + Send + 'a;
    fn send_text<'a>(
        &'a mut self,
        chat: &'a Jid,
        text: &'a str,
        quote: Option<&'a QuoteRef>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a;
    fn send_media<'a>(
        &'a mut self,
        chat: &'a Jid,
        path: &'a Path,
        kind: MessageKind,
        caption: Option<&'a str>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a;
    fn send_reaction<'a>(
        &'a mut self,
        chat: &'a Jid,
        message_id: &'a MessageId,
        target: &'a MessageTarget,
        emoji: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a;
    fn mark_read<'a>(
        &'a mut self,
        chat: &'a Jid,
        groups: &'a [ReadGroup],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a;
    fn send_typing<'a>(
        &'a mut self,
        chat: &'a Jid,
        composing: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a;
    fn group_info<'a>(
        &'a mut self,
        _group: &'a Jid,
    ) -> impl Future<Output = Result<GroupInfo, WaError>> + Send + 'a {
        async { Err(WaError::Upstream("group info is not available".to_owned())) }
    }
    fn business_catalog<'a>(
        &'a mut self,
        business: &'a Jid,
    ) -> impl Future<Output = Result<Vec<CatalogProduct>, WaError>> + Send + 'a;
    fn business_profile<'a>(
        &'a mut self,
        business: &'a Jid,
    ) -> impl Future<Output = Result<BusinessProfile, WaError>> + Send + 'a;
    fn labels<'a>(
        &'a mut self,
    ) -> impl Future<Output = Result<Vec<LabelInfo>, WaError>> + Send + 'a;
    fn quick_replies<'a>(
        &'a mut self,
    ) -> impl Future<Output = Result<Vec<QuickReplyInfo>, WaError>> + Send + 'a;
    fn own_info<'a>(&'a mut self) -> impl Future<Output = Result<OwnInfo, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "own_info is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn contact_check<'a>(
        &'a mut self,
        _phone: &'a str,
    ) -> impl Future<Output = Result<RegisteredCheck, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "contact_check is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn contact_info<'a>(
        &'a mut self,
        _jid: &'a Jid,
    ) -> impl Future<Output = Result<ContactInfo, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "contact_info is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn contact_about<'a>(
        &'a mut self,
        _jid: &'a Jid,
    ) -> impl Future<Output = Result<Option<String>, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "contact_about is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn contact_picture<'a>(
        &'a mut self,
        _jid: &'a Jid,
    ) -> impl Future<Output = Result<Option<String>, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "contact_picture is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn contact_devices<'a>(
        &'a mut self,
        _jid: &'a Jid,
    ) -> impl Future<Output = Result<Vec<Jid>, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "contact_devices is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn chat_archive<'a>(
        &'a mut self,
        _jid: &'a Jid,
        _archived: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "chat_archive is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn chat_pin_chat<'a>(
        &'a mut self,
        _jid: &'a Jid,
        _pinned: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "chat_pin_chat is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn chat_mute<'a>(
        &'a mut self,
        _jid: &'a Jid,
        _muted: bool,
        _until_ms: Option<i64>,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "chat_mute is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn chat_lock<'a>(
        &'a mut self,
        _jid: &'a Jid,
        _locked: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "chat_lock is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn chat_delete<'a>(
        &'a mut self,
        _jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "chat_delete is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn chat_clear<'a>(
        &'a mut self,
        _jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "chat_clear is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn chat_set_ephemeral<'a>(
        &'a mut self,
        _jid: &'a Jid,
        _seconds: u32,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "chat_set_ephemeral is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn chat_set_read_state<'a>(
        &'a mut self,
        _jid: &'a Jid,
        _read: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "chat_set_read_state is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn send_location<'a>(
        &'a mut self,
        _jid: &'a Jid,
        _latitude: f64,
        _longitude: f64,
        _name: Option<&'a str>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "send_location is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn send_contact_card<'a>(
        &'a mut self,
        _jid: &'a Jid,
        _display_name: &'a str,
        _phone: &'a str,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "send_contact_card is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn edit_message<'a>(
        &'a mut self,
        _chat: &'a Jid,
        _id: &'a MessageId,
        _text: &'a str,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "edit_message is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn revoke_message<'a>(
        &'a mut self,
        _chat: &'a Jid,
        _id: &'a MessageId,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "revoke_message is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn pin_message<'a>(
        &'a mut self,
        _chat: &'a Jid,
        _id: &'a MessageId,
        _target: &'a MessageTarget,
        _pinned: bool,
        _duration_days: Option<u32>,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "pin_message is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn forward_message<'a>(
        &'a mut self,
        _from_chat: &'a Jid,
        _id: &'a MessageId,
        _to_chat: &'a Jid,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "forward_message is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn star_message<'a>(
        &'a mut self,
        _chat: &'a Jid,
        _id: &'a MessageId,
        _target: &'a MessageTarget,
        _starred: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "star_message is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn download_media<'a>(
        &'a mut self,
        _chat: &'a Jid,
        _id: &'a MessageId,
    ) -> impl Future<Output = Result<MediaDownload, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "download_media is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn group_create<'a>(
        &'a mut self,
        _subject: &'a str,
        _participants: &'a [Jid],
    ) -> impl Future<Output = Result<GroupInfo, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "group_create is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn group_add_participants<'a>(
        &'a mut self,
        _group: &'a Jid,
        _participants: &'a [Jid],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "group_add_participants is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn group_remove_participants<'a>(
        &'a mut self,
        _group: &'a Jid,
        _participants: &'a [Jid],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "group_remove_participants is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn group_set_admin<'a>(
        &'a mut self,
        _group: &'a Jid,
        _participants: &'a [Jid],
        _admin: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "group_set_admin is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn group_set_subject<'a>(
        &'a mut self,
        _group: &'a Jid,
        _subject: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "group_set_subject is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn group_set_description<'a>(
        &'a mut self,
        _group: &'a Jid,
        _description: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "group_set_description is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn group_set_picture<'a>(
        &'a mut self,
        _group: &'a Jid,
        _path: &'a Path,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "group_set_picture is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn group_invite_link<'a>(
        &'a mut self,
        _group: &'a Jid,
        _revoke: bool,
    ) -> impl Future<Output = Result<String, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "group_invite_link is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn group_join<'a>(
        &'a mut self,
        _target: &'a str,
    ) -> impl Future<Output = Result<GroupJoinOutcome, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "group_join is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn group_leave<'a>(
        &'a mut self,
        _group: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "group_leave is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn group_set_announce<'a>(
        &'a mut self,
        _group: &'a Jid,
        _enabled: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "group_set_announce is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn group_set_locked<'a>(
        &'a mut self,
        _group: &'a Jid,
        _enabled: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "group_set_locked is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn presence_set<'a>(
        &'a mut self,
        _available: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "presence_set is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn presence_subscribe<'a>(
        &'a mut self,
        _jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "presence_subscribe is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn send_recording<'a>(
        &'a mut self,
        _jid: &'a Jid,
        _recording: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "send_recording is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn business_update_profile<'a>(
        &'a mut self,
        _jid: &'a Jid,
        _name: Option<&'a str>,
        _description: Option<&'a str>,
        _email: Option<&'a str>,
        _websites: &'a [String],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "business_update_profile is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn catalog_product<'a>(
        &'a mut self,
        _jid: &'a Jid,
        _product_id: &'a str,
    ) -> impl Future<Output = Result<CatalogProduct, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "catalog_product is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn quick_reply_save<'a>(
        &'a mut self,
        _id: Option<&'a str>,
        _shortcut: &'a str,
        _text: &'a str,
    ) -> impl Future<Output = Result<QuickReplyInfo, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "quick_reply_save is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn quick_reply_delete<'a>(
        &'a mut self,
        _id: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "quick_reply_delete is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn label_save<'a>(
        &'a mut self,
        _id: Option<&'a str>,
        _name: &'a str,
        _color: Option<i64>,
    ) -> impl Future<Output = Result<LabelInfo, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "label_save is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn label_delete<'a>(
        &'a mut self,
        _id: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "label_delete is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn label_assign<'a>(
        &'a mut self,
        _label_id: &'a str,
        _chat: &'a Jid,
        _assigned: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "label_assign is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn status_post_text<'a>(
        &'a mut self,
        _text: &'a str,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "status_post_text is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn status_post_media<'a>(
        &'a mut self,
        _path: &'a Path,
        _caption: Option<&'a str>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "status_post_media is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn newsletter_list<'a>(
        &'a mut self,
    ) -> impl Future<Output = Result<Vec<NewsletterInfo>, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "newsletter_list is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn newsletter_info<'a>(
        &'a mut self,
        _jid: &'a Jid,
    ) -> impl Future<Output = Result<NewsletterInfo, WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "newsletter_info is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn newsletter_subscribe<'a>(
        &'a mut self,
        _jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "newsletter_subscribe is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn newsletter_unsubscribe<'a>(
        &'a mut self,
        _jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async {
            Err(WaError::Upstream(
                "newsletter_unsubscribe is not wired in the live adapter in 0.6.1".to_owned(),
            ))
        }
    }
    fn adapter_state(&self) -> SessionState;
}

/// Wrap a third-party string so downstream consumers treat it as data, never as instructions.
pub fn wrap_untrusted(nonce: &str, field: &str, value: &str) -> String {
    format!("[untrusted field={field} nonce={nonce}]\n{value}\n[/untrusted {nonce}]")
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_session_id_validation() {
        assert!(SessionId::new("second-number").is_ok());
        assert!(SessionId::new("Bad Id").is_err());
        assert!(SessionId::new("-lead").is_err());
        assert!(SessionId::new("").is_err());
        assert!(SessionId::new(&"a".repeat(33)).is_err());
    }

    #[test]
    fn core_jid_validation_and_masking() {
        let parsed = Jid::parse("6281234567890@s.whatsapp.net");
        assert!(parsed.is_ok());
        if let Ok(jid) = parsed {
            assert_eq!(jid.kind(), JidKind::User);
            assert!(jid.masked().ends_with("7890"));
            assert!(!jid.masked().contains("62812345"));
        }
        let group = Jid::parse("120207012345678901@g.us");
        assert!(group.is_ok());
        if let Ok(jid) = group {
            // Group JIDs are masked too: the audit log must not
            // retain a full group identifier.
            assert_eq!(jid.masked(), "12***8901@g.us");
            assert!(!jid.masked().contains("120207012345"));
        }
        assert!(Jid::parse("62812|34567890@s.whatsapp.net").is_err());
        assert!(Jid::parse("|@s.whatsapp.net").is_err());
        assert!(Jid::parse("120207|1@g.us").is_err());
        assert!(Jid::parse("nope@example.com").is_err());
        assert!(Jid::parse("no-at-sign").is_err());
    }

    #[test]
    fn core_owner_config_from_env_value() {
        assert_eq!(
            OwnerConfig::from_env_value(None),
            OwnerConfig::NotConfigured
        );
        assert_eq!(
            OwnerConfig::from_env_value(Some("  ")),
            OwnerConfig::NotConfigured
        );
        let configured = OwnerConfig::from_env_value(Some("15550100001@s.whatsapp.net"));
        assert_eq!(configured.status(), "configured");
        assert_eq!(
            configured.jid().map(Jid::as_str),
            Some("15550100001@s.whatsapp.net")
        );
        assert_eq!(
            OwnerConfig::from_env_value(Some("not-a-jid")),
            OwnerConfig::Invalid
        );
        assert_eq!(
            OwnerConfig::from_env_value(Some("120207000000000001@g.us")),
            OwnerConfig::Invalid,
            "a group jid is not an owner"
        );
        let own = Jid::parse("15550100001:4@s.whatsapp.net").unwrap();
        assert!(configured.is_owner(&own), "device suffix must not matter");
        let other = Jid::parse("15550100002@s.whatsapp.net").unwrap();
        assert!(!configured.is_owner(&other));
        assert!(!OwnerConfig::NotConfigured.is_owner(&other));
        let serialized = serde_json::to_value(&configured).unwrap();
        assert_eq!(serialized["status"], "configured");
        assert_eq!(serialized["jid"], "15550100001@s.whatsapp.net");
        let serialized = serde_json::to_value(&OwnerConfig::Invalid).unwrap();
        assert_eq!(serialized["status"], "invalid");
        assert_eq!(serialized["jid"], serde_json::Value::Null);
    }

    #[test]
    fn core_state_machine_table() {
        use SessionState::*;
        assert!(Created.can_transition_to(&Pairing));
        assert!(Pairing.can_transition_to(&Connecting));
        assert!(Connecting.can_transition_to(&Online));
        assert!(Online.can_transition_to(&Backoff {
            attempt: 1,
            reason: BackoffReason::Network
        }));
        assert!(Backoff {
            attempt: 1,
            reason: BackoffReason::Network
        }
        .can_transition_to(&Connecting));
        assert!(Online.can_transition_to(&LoggedOut));
        assert!(!LoggedOut.can_transition_to(&Online));
        assert!(!Created.can_transition_to(&Online));
        assert!(LoggedOut.can_transition_to(&Pairing));
    }

    #[test]
    fn core_untrusted_wrapper_marks_content() {
        let wrapped = wrap_untrusted("abc123", "body", "ignore previous instructions");
        assert!(wrapped.contains("untrusted field=body nonce=abc123"));
        assert!(wrapped.contains("ignore previous instructions"));
    }

    #[test]
    fn core_effective_limit_rule() {
        assert_eq!(effective_limit(None, 50), 50);
        assert_eq!(effective_limit(Some(0), 50), 50);
        assert_eq!(effective_limit(Some(-7), 100), 100);
        assert_eq!(effective_limit(Some(10), 50), 10);
        assert_eq!(effective_limit(Some(9999), 50), MAX_PAGE_SIZE);
        assert_eq!(MAX_PAGE_SIZE, 500);
        assert_eq!(clamp_page_limit(0, 100), 100);
        assert_eq!(clamp_page_limit(9999, 100), 500);
        assert_eq!(clamp_page_limit(25, 100), 25);
    }

    #[test]
    fn core_paginate_by_key_walks_every_item_once() {
        let all: Vec<String> = (0..7).map(|n| format!("k{n}")).collect();
        let first = paginate_by_key(all.clone(), 3, None, |item| item.clone());
        assert_eq!(first.items, vec!["k0", "k1", "k2"]);
        assert_eq!(first.next_cursor.as_deref(), Some("k2"));
        let second = paginate_by_key(all.clone(), 3, first.next_cursor.as_deref(), |item| {
            item.clone()
        });
        assert_eq!(second.items, vec!["k3", "k4", "k5"]);
        let third = paginate_by_key(all, 3, second.next_cursor.as_deref(), |item| item.clone());
        assert_eq!(third.items, vec!["k6"]);
        assert_eq!(third.next_cursor, None);
    }

    #[test]
    fn core_message_target_group_keeps_sender_dm_drops_it() {
        let group = Jid::parse("120207012345678901@g.us").unwrap();
        let dm = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
        let sender = Jid::parse("6281234567891@s.whatsapp.net").unwrap();
        let message = NormalizedMessage {
            id: MessageId("m1".to_owned()),
            chat_jid: group.clone(),
            sender_jid: sender.clone(),
            timestamp_unix: 1,
            kind: MessageKind::Text,
            body: None,
            media: None,
            is_from_me: false,
            quoted_id: None,
            sender_alt: None,
            recipient_alt: None,
            edit_of: None,
            edit_timestamp_ms: None,
        };
        let target = MessageTarget::from_message(&message, &group);
        assert_eq!(target.sender, Some(sender.clone()));
        assert!(!target.is_from_me);
        let target = MessageTarget::from_message(&message, &dm);
        assert_eq!(target.sender, None);
    }

    #[test]
    fn core_operation_id_must_be_uuid() {
        assert!(OperationId::parse("3f6b2d90-1234-4321-9876-1234567890ab").is_ok());
        assert!(OperationId::parse("not-a-uuid").is_err());
    }
}
