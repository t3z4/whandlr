use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use whandlr_core::{
    now_unix, BusinessProfile, CatalogProduct, ContactInfo, EventKind, EventSink, GroupInfo,
    GroupJoinOutcome, GroupParticipant, Jid, JidKind, LabelInfo, MediaDownload, MediaMeta,
    MessageId, MessageKind, MessageTarget, NewsletterInfo, NormalizedEvent, NormalizedMessage,
    OwnInfo, PresenceInfo, PresenceKind, QuickReplyInfo, QuoteRef, ReadGroup, ReceiptInfo,
    ReceiptKind, RegisteredCheck, SecurityInfo, SendOutcome, SessionState, StopReason, WaError,
    WaPort,
};
use whatsapp_rust::prelude::*;
use whatsapp_rust::wacore::types::events::{Event as WaEvent, EventKind as WaEventKind};
use whatsapp_rust::wacore::types::presence::{
    ChatActivity as WaChatActivity, PresenceStatus as WaPresenceStatus,
    ReceiptType as WaReceiptType,
};
use whatsapp_rust::{
    BusinessProfileUpdate, CatalogOptions, EditRequest, GroupCreateOptions, GroupDescription,
    GroupParticipantOptions, GroupSubject, JoinGroupResult, PinDuration, PreviousDescription,
    ProfilePictureRequest, ProfilePictureTarget, ProfilePictureType, RevokeType,
};

use crate::AdapterConfig;

type MediaBuilder =
    fn(whatsapp_rust::upload::UploadResponse, Option<String>, Option<String>) -> wa::Message;

/// Hard cap on catalog pages followed in one business_catalog call.
const MAX_CATALOG_PAGES: u32 = 50;

/// Pagination state for one business_catalog walk. The server drives
/// the walk with after_cursor values; this guard keeps a misbehaving
/// server from looping the walk forever, duplicating products, or
/// silently truncating the catalog at the page cap.
struct CatalogPager {
    seen_cursors: std::collections::HashSet<String>,
    seen_products: std::collections::HashSet<String>,
    next_cursor: Option<String>,
    pages_fetched: u32,
}

impl CatalogPager {
    fn new() -> Self {
        Self {
            seen_cursors: std::collections::HashSet::new(),
            seen_products: std::collections::HashSet::new(),
            next_cursor: None,
            pages_fetched: 0,
        }
    }

    fn next_cursor(&self) -> Option<&str> {
        self.next_cursor.as_deref()
    }

    /// Fold one fetched page into `products`, deduplicating by product
    /// id. Returns true when another page must be fetched and false at
    /// the normal end of the catalog (no cursor, or an empty cursor).
    /// A repeated cursor is an upstream error, and so is a server that
    /// still offers a cursor once the page cap is reached: the catalog
    /// is never silently truncated.
    fn observe_page(
        &mut self,
        products: &mut Vec<CatalogProduct>,
        page: Vec<CatalogProduct>,
        after_cursor: Option<String>,
    ) -> Result<bool, WaError> {
        self.pages_fetched += 1;
        for product in page {
            if self.seen_products.insert(product.product_id.clone()) {
                products.push(product);
            }
        }
        let cursor = match after_cursor {
            None => return Ok(false),
            Some(cursor) if cursor.is_empty() => return Ok(false),
            Some(cursor) => cursor,
        };
        if !self.seen_cursors.insert(cursor.clone()) {
            return Err(WaError::Upstream(format!(
                "business_catalog failed: the server repeated pagination cursor {cursor}"
            )));
        }
        if self.pages_fetched >= MAX_CATALOG_PAGES {
            return Err(WaError::Upstream(format!(
                "business_catalog failed: catalog truncated at the {MAX_CATALOG_PAGES} page limit while the server still offered more pages"
            )));
        }
        self.next_cursor = Some(cursor);
        Ok(true)
    }
}

fn unsupported(method: &str, reason: &str) -> WaError {
    WaError::Upstream(format!(
        "{method} cannot be wired in the live adapter: {reason}"
    ))
}

fn lock_state(state: &Arc<Mutex<SessionState>>) -> MutexGuard<'_, SessionState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn set_state(state: &Arc<Mutex<SessionState>>, next: SessionState) {
    *lock_state(state) = next;
}

/// Read a file the user pointed at, with a hard size cap. The
/// session layer checks the size from metadata before dispatch,
/// but a file can grow between that check and this read, so the
/// read itself is bounded: at most the media limit plus one byte
/// is read, and anything larger is rejected.
fn read_file_capped(path: &Path, what: &str) -> Result<Vec<u8>, WaError> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| {
        WaError::Validation(format!("{what} not accessible: {}: {e}", path.display()))
    })?;
    let mut data = Vec::new();
    file.take(whandlr_core::MAX_MEDIA_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| {
            WaError::Validation(format!("{what} not readable: {}: {e}", path.display()))
        })?;
    if data.len() as u64 > whandlr_core::MAX_MEDIA_BYTES {
        return Err(WaError::Validation(format!(
            "{what} exceeds the {} byte media limit: {}",
            whandlr_core::MAX_MEDIA_BYTES,
            path.display()
        )));
    }
    Ok(data)
}

/// Identity of an existing session database file, used to confirm
/// the file the upstream store opened is the file that was verified.
#[cfg(unix)]
type SessionDbId = (u64, u64);
#[cfg(not(unix))]
type SessionDbId = ();

fn session_db_id(meta: &std::fs::Metadata) -> SessionDbId {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
    }
}

/// Verify the chain and leaf for the upstream session database
/// before the store is opened. The session dir and the sessions
/// root must not be symlinks and the canonicalized session dir must
/// stay under its parent, the same discipline as the fake state
/// file. An existing `session.db` must be a regular file with no
/// other links: a symlink, hardlink, FIFO, or any other non-regular
/// file is refused here, before the upstream store can initialize
/// (or block on) a file outside the session tree. A missing file is
/// fine: the upstream store creates it normally. Returns the
/// identity of an existing verified file.
fn verify_session_db(data_dir: &Path) -> Result<Option<SessionDbId>, WaError> {
    if let Some(problem) = crate::fake::session_chain_problem(data_dir) {
        return Err(WaError::Upstream(format!(
            "refusing to open the session database: {problem}"
        )));
    }
    let db_path = data_dir.join("session.db");
    let meta = match std::fs::symlink_metadata(&db_path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(WaError::Upstream(format!(
                "refusing to open the session database: checking {} failed: {e}",
                db_path.display()
            )))
        }
    };
    #[cfg(unix)]
    let linked = {
        use std::os::unix::fs::MetadataExt;
        meta.file_type().is_symlink() || !meta.is_file() || meta.nlink() > 1
    };
    #[cfg(not(unix))]
    let linked = meta.file_type().is_symlink() || !meta.is_file();
    if linked {
        return Err(WaError::Upstream(format!(
            "refusing to open the session database: {} is a link or not a regular file; remove it and retry",
            db_path.display()
        )));
    }
    Ok(Some(session_db_id(&meta)))
}

/// Re-verify after the upstream store opened the database: the file
/// at the path must still be the verified regular file (same inode
/// when it existed before the open), so the permission tightening
/// below never follows a swapped link either.
fn verify_session_db_after_open(
    data_dir: &Path,
    expected: Option<SessionDbId>,
) -> Result<(), WaError> {
    let now = verify_session_db(data_dir)?;
    match (expected, now) {
        (_, None) => Err(WaError::Upstream(
            "refusing to use the session database: it vanished while the store opened it"
                .to_owned(),
        )),
        (Some(expected), Some(now)) if now != expected => Err(WaError::Upstream(
            "refusing to use the session database: it changed while the store opened it".to_owned(),
        )),
        _ => Ok(()),
    }
}

/// Server error code for "already a member" in the group join code
/// space (wacore's `GroupJoinError::AlreadyMember`).
const GROUP_ERROR_ALREADY_MEMBER: u16 = 304;

/// Map a group join failure: the already a member case is a typed
/// validation error, everything else stays an upstream error.
fn map_group_join_error(err: whatsapp_rust::GroupError) -> WaError {
    if let whatsapp_rust::GroupError::Iq(whatsapp_rust::IqError::ServerError { code, .. }) = &err {
        if *code == GROUP_ERROR_ALREADY_MEMBER {
            return WaError::Validation("already a member of this group".to_owned());
        }
    }
    WaError::Upstream(format!("group_join failed: {err}"))
}

/// Decide the outcome of a participant add from the per-participant
/// results: `(jid, error code)` for each failed add. A 304 failure
/// means that participant is already a member. When at least one
/// add succeeded, already-member failures are the goal state and do
/// not fail the call; when nothing was added and every failure is a
/// 304, the call reports the typed already-member error. Any other
/// failure is reported, never silently dropped.
fn participant_add_error(failures: &[(String, Option<String>)], any_ok: bool) -> Option<WaError> {
    if failures.is_empty() {
        return None;
    }
    let mut already: Vec<&str> = Vec::new();
    let mut other: Vec<String> = Vec::new();
    for (jid, error) in failures {
        match error.as_deref() {
            Some("304") => already.push(jid.as_str()),
            Some(code) => other.push(format!("{jid} (error {code})")),
            None => other.push(format!("{jid} (unknown error)")),
        }
    }
    if !other.is_empty() {
        return Some(WaError::Upstream(format!(
            "group_add_participants failed for: {}",
            other.join(", ")
        )));
    }
    if any_ok {
        return None;
    }
    Some(WaError::Validation(format!(
        "already a member: {}",
        already.join(", ")
    )))
}

fn connection_event(session_id: &whandlr_core::SessionId, state: SessionState) -> NormalizedEvent {
    let mut event = NormalizedEvent::new(session_id.clone(), EventKind::Connection, now_unix());
    event.state = Some(state);
    event
}

/// Normalize the upstream stream events the bot-level handlers do
/// not cover: receipts, global and per-chat presence, and identity
/// changes. Anything else returns `None`. Identity keys themselves
/// are never copied onto the event stream; only the fact of the
/// change and the contact it concerns.
fn normalize_stream_event(
    session_id: &whandlr_core::SessionId,
    event: &WaEvent,
) -> Option<NormalizedEvent> {
    match event {
        WaEvent::Receipt(receipt) => {
            let chat_jid = core_jid(&receipt.source.chat.to_string())?;
            let sender_jid = core_jid(&receipt.source.sender.to_string())?;
            let (kind, raw_kind) = match &receipt.r#type {
                WaReceiptType::Delivered => (ReceiptKind::Delivered, None),
                WaReceiptType::Sent => (ReceiptKind::Sent, None),
                WaReceiptType::Sender => (ReceiptKind::Sender, None),
                WaReceiptType::Retry => (ReceiptKind::Retry, None),
                WaReceiptType::EncRekeyRetry => (ReceiptKind::EncRekeyRetry, None),
                WaReceiptType::Read => (ReceiptKind::Read, None),
                WaReceiptType::ReadSelf => (ReceiptKind::ReadSelf, None),
                WaReceiptType::Played => (ReceiptKind::Played, None),
                WaReceiptType::PlayedSelf => (ReceiptKind::PlayedSelf, None),
                WaReceiptType::ServerError => (ReceiptKind::ServerError, None),
                WaReceiptType::Inactive => (ReceiptKind::Inactive, None),
                WaReceiptType::PeerMsg => (ReceiptKind::PeerMsg, None),
                WaReceiptType::HistorySync => (ReceiptKind::HistorySync, None),
                WaReceiptType::Other(raw) => (ReceiptKind::Other, Some(raw.clone())),
                _ => (ReceiptKind::Other, None),
            };
            let mut normalized = NormalizedEvent::new(
                session_id.clone(),
                EventKind::Receipt,
                receipt.timestamp.as_secs(),
            );
            normalized.receipt = Some(ReceiptInfo {
                chat_jid,
                sender_jid,
                message_ids: receipt
                    .message_ids
                    .iter()
                    .map(|id| MessageId(id.to_string()))
                    .collect(),
                kind,
                raw_kind,
                offline: receipt.offline,
            });
            Some(normalized)
        }
        WaEvent::Presence(presence) => {
            let sender_jid = core_jid(&presence.from.to_string())?;
            let kind = match presence.status {
                WaPresenceStatus::Available => PresenceKind::Available,
                _ => PresenceKind::Unavailable,
            };
            let mut normalized =
                NormalizedEvent::new(session_id.clone(), EventKind::Presence, now_unix());
            normalized.presence = Some(PresenceInfo {
                chat_jid: None,
                sender_jid,
                kind,
                last_seen_unix: presence.last_seen.map(|seen| seen.as_secs()),
            });
            Some(normalized)
        }
        WaEvent::ChatPresence(chat_presence) => {
            let chat_jid = core_jid(&chat_presence.source.chat.to_string())?;
            let sender_jid = core_jid(&chat_presence.source.sender.to_string())?;
            let kind = match chat_presence.state {
                WaChatActivity::Typing => PresenceKind::Typing,
                WaChatActivity::RecordingAudio => PresenceKind::RecordingAudio,
                _ => PresenceKind::Idle,
            };
            let mut normalized =
                NormalizedEvent::new(session_id.clone(), EventKind::Presence, now_unix());
            normalized.presence = Some(PresenceInfo {
                chat_jid: Some(chat_jid),
                sender_jid,
                kind,
                last_seen_unix: None,
            });
            Some(normalized)
        }
        WaEvent::IdentityChange(change) => {
            let user_jid = core_jid(&change.user.to_string())?;
            let mut normalized =
                NormalizedEvent::new(session_id.clone(), EventKind::Security, now_unix());
            normalized.security = Some(SecurityInfo {
                user_jid,
                lid_jid: change
                    .lid_user
                    .as_ref()
                    .and_then(|lid| core_jid(&lid.to_string())),
                implicit: change.implicit,
            });
            Some(normalized)
        }
        _ => None,
    }
}

fn up_jid(jid: &Jid) -> Result<whatsapp_rust::Jid, WaError> {
    jid.as_str()
        .parse()
        .map_err(|e| WaError::Validation(format!("invalid upstream jid: {e}")))
}

fn core_jid(raw: &str) -> Option<Jid> {
    Jid::parse(raw).ok()
}

/// The ordering key an outgoing edit carries: the send result
/// holds the message exactly as the pipeline built it, and an
/// edit built by the pipeline is a protocol MESSAGE_EDIT whose
/// timestamp_ms is the moment the edit was made, in milliseconds.
fn protocol_edit_timestamp_ms(msg: &wa::Message) -> Option<i64> {
    let protocol = msg.protocol_message.as_option()?;
    if protocol.r#type == Some(wa::message::protocol_message::Type::MESSAGE_EDIT) {
        protocol.timestamp_ms
    } else {
        None
    }
}

fn send_outcome(result: &SendResult) -> SendOutcome {
    SendOutcome {
        message_id: MessageId(result.message_id.to_string()),
        timestamp_unix: now_unix(),
        edit_timestamp_ms: protocol_edit_timestamp_ms(&result.message),
    }
}

fn sticker_message(
    url: String,
    direct_path: String,
    media_key: Vec<u8>,
    file_sha256: Vec<u8>,
    file_enc_sha256: Vec<u8>,
    file_length: u64,
    media_key_timestamp: i64,
) -> wa::Message {
    let mut inner = wa::message::StickerMessage::default();
    inner.url = Some(url);
    inner.direct_path = Some(direct_path);
    inner.media_key = Some(media_key);
    inner.file_sha256 = Some(file_sha256);
    inner.file_enc_sha256 = Some(file_enc_sha256);
    inner.file_length = Some(file_length);
    inner.media_key_timestamp = Some(media_key_timestamp);
    inner.mimetype = Some("image/webp".to_owned());
    let mut message = wa::Message::default();
    message.sticker_message = MessageField::some(inner);
    message
}

/// Detect the edit signal on an incoming message, returning the id
/// of the message it edits and the edited body when the envelope
/// itself carries one in readable form.
///
/// Three signals, strongest first:
/// - a protocol message of type MESSAGE_EDIT: its key names the
///   target and its edited_message carries the new body;
/// - a secret encrypted edit envelope: its target key names the
///   target, but the body is encrypted with the edited message's
///   stored secret, which whandlr does not keep, so no body is
///   returned and the edit is recognised but not applied;
/// - the stanza edit attribute (`MessageInfo.edit`): the delivery
///   is the edited form of the message under its own id, as
///   history sync and server redelivery present it, and the body
///   is the message body itself, read by the caller. In both
///   readable forms, an edited message carrying media but no
///   caption is a caption removal and reports an empty body.
fn detect_edit(
    msg: &wa::Message,
    info_edit: &whatsapp_rust::wacore::types::message::EditAttribute,
    own_id: &str,
) -> (Option<MessageId>, Option<String>, Option<i64>) {
    use whatsapp_rust::wacore::types::message::EditAttribute;
    if let Some(protocol) = msg.protocol_message.as_option() {
        if protocol.r#type == Some(wa::message::protocol_message::Type::MESSAGE_EDIT) {
            let target = protocol
                .key
                .as_option()
                .and_then(|key| key.id.clone())
                .map(MessageId);
            let body = protocol.edited_message.as_option().and_then(|edited| {
                edited
                    .conversation
                    .clone()
                    .or_else(|| {
                        edited
                            .extended_text_message
                            .as_option()
                            .and_then(|ext| ext.text.clone())
                    })
                    .or_else(|| {
                        edited
                            .image_message
                            .as_option()
                            .and_then(|image| image.caption.clone())
                    })
                    .or_else(|| {
                        edited
                            .video_message
                            .as_option()
                            .and_then(|video| video.caption.clone())
                    })
                    .or_else(|| {
                        edited
                            .document_message
                            .as_option()
                            .and_then(|doc| doc.caption.clone())
                    })
                    .or_else(|| {
                        // A readable edited message that carries
                        // media but no caption is a caption
                        // removal, not an unreadable edit: the
                        // body is the empty string, so the removal
                        // reaches the store instead of taking the
                        // bodyless path reserved for encrypted
                        // envelopes.
                        let has_media = edited.image_message.as_option().is_some()
                            || edited.video_message.as_option().is_some()
                            || edited.document_message.as_option().is_some();
                        has_media.then(String::new)
                    })
            });
            if target.is_some() {
                // The protocol envelope carries the moment the
                // edit was made in milliseconds, finer than the
                // stanza timestamp: it is the ordering key for
                // this edit.
                return (target, body, protocol.timestamp_ms);
            }
        }
    }
    if let Some(envelope) = whatsapp_rust::features::message_edit::extract_envelope(msg) {
        if let Some(target) = envelope.target_id() {
            return (Some(MessageId(target.to_owned())), None, None);
        }
    }
    if *info_edit == EditAttribute::MessageEdit {
        // The same caption removal rule as the protocol form:
        // a readable delivery carrying media but no caption is a
        // removal, reported as an empty body; anything else in
        // this form carries its body as the message body itself,
        // read by the caller.
        let has_media = msg.image_message.as_option().is_some()
            || msg.video_message.as_option().is_some()
            || msg.document_message.as_option().is_some();
        let body = has_media.then(String::new);
        return (Some(MessageId(own_id.to_owned())), body, None);
    }
    (None, None, None)
}

/// The media a protocol edit's edited message carries, if any:
/// a caption edit of a media message describes the media in the
/// nested message, and the normalized delivery keeps that kind
/// and metadata instead of collapsing to plain text.
fn edited_media(msg: &wa::Message) -> Option<(MessageKind, MediaMeta)> {
    let edited = msg
        .protocol_message
        .as_option()?
        .edited_message
        .as_option()?;
    if let Some(image) = edited.image_message.as_option() {
        return Some((
            MessageKind::Image,
            MediaMeta {
                kind: MessageKind::Image,
                mime: image.mimetype.clone(),
                size_bytes: image.file_length,
                file_name: None,
            },
        ));
    }
    if let Some(video) = edited.video_message.as_option() {
        return Some((
            MessageKind::Video,
            MediaMeta {
                kind: MessageKind::Video,
                mime: video.mimetype.clone(),
                size_bytes: video.file_length,
                file_name: None,
            },
        ));
    }
    if let Some(doc) = edited.document_message.as_option() {
        return Some((
            MessageKind::Document,
            MediaMeta {
                kind: MessageKind::Document,
                mime: doc.mimetype.clone(),
                size_bytes: doc.file_length,
                file_name: doc.file_name.clone(),
            },
        ));
    }
    None
}

fn message_key(chat: &Jid, id: &MessageId, target: &MessageTarget) -> wa::MessageKey {
    let mut key = wa::MessageKey::default();
    key.remote_jid = Some(chat.as_str().to_owned());
    key.from_me = Some(target.is_from_me);
    key.id = Some(id.0.clone());
    key.participant = target
        .sender
        .as_ref()
        .map(|sender| sender.as_str().to_owned());
    key
}

fn generated_id(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{prefix}{nanos}")
}

pub struct UpstreamAdapter {
    cfg: AdapterConfig,
    shared_state: Arc<Mutex<SessionState>>,
    client: Option<Arc<Client>>,
    handle: Option<BotHandle>,
    pair_phone: Option<String>,
}

impl UpstreamAdapter {
    pub fn new(cfg: AdapterConfig) -> Self {
        Self {
            cfg,
            shared_state: Arc::new(Mutex::new(SessionState::Created)),
            client: None,
            handle: None,
            pair_phone: None,
        }
    }

    fn live_client(&self) -> Result<Arc<Client>, WaError> {
        if matches!(*lock_state(&self.shared_state), SessionState::LoggedOut) {
            return Err(WaError::LoggedOut);
        }
        self.client.clone().ok_or(WaError::NotConnected)
    }
}

impl WaPort for UpstreamAdapter {
    fn connect<'a>(
        &'a mut self,
        sink: EventSink,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            tracing::debug!(
                session = %self.cfg.session_id,
                device_os = %self.cfg.device_os_name,
                "connecting upstream whatsapp adapter"
            );
            // Verify before anything opens the database: a plant at
            // session.db (symlink, hardlink, FIFO) must be refused
            // here, never handed to the upstream store. The check
            // runs before and after create_dir_all, which can follow
            // or materialize path components of its own.
            let verified = verify_session_db(&self.cfg.data_dir)?;
            std::fs::create_dir_all(&self.cfg.data_dir)
                .map_err(|e| WaError::Upstream(format!("create data dir failed: {e}")))?;
            let verified_after_create = verify_session_db(&self.cfg.data_dir)?;
            if verified.is_some() && verified_after_create != verified {
                return Err(WaError::Upstream(
                    "refusing to open the session database: it changed while the data dir was created"
                        .to_owned(),
                ));
            }
            let db_path = self.cfg.data_dir.join("session.db");
            let db_path_str = db_path
                .to_str()
                .ok_or_else(|| WaError::Upstream("data dir path is not valid UTF-8".to_owned()))?;
            let store = SqliteStore::open(db_path_str)
                .await
                .map_err(|e| WaError::Upstream(format!("open session store failed: {e}")))?;
            verify_session_db_after_open(&self.cfg.data_dir, verified_after_create)?;
            // The upstream session database holds the paired account
            // credentials: restrict it to the owner, best effort.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600));
            }

            let session_id = self.cfg.session_id.clone();

            let qr_sink = Arc::clone(&sink);
            let qr_session = session_id.clone();
            let code_sink = Arc::clone(&sink);
            let code_session = session_id.clone();
            let connected_sink = Arc::clone(&sink);
            let connected_session = session_id.clone();
            let connected_state = Arc::clone(&self.shared_state);
            let logged_out_sink = Arc::clone(&sink);
            let logged_out_session = session_id.clone();
            let logged_out_state = Arc::clone(&self.shared_state);
            let message_sink = Arc::clone(&sink);
            let message_session = session_id.clone();
            let stream_sink = Arc::clone(&sink);
            let stream_session = session_id.clone();

            let mut bot_builder = Bot::builder().with_backend(store);
            if let Some(phone) = self.pair_phone.clone() {
                bot_builder =
                    bot_builder.with_pair_code(whatsapp_rust::pair_code::PairCodeOptions {
                        phone_number: phone,
                        ..Default::default()
                    });
            }
            let bot = bot_builder
                .with_event_delivery(EventDelivery::Ordered { capacity: 256 })
                .on_qr_code(move |code, _timeout| {
                    let sink = Arc::clone(&qr_sink);
                    let session_id = qr_session.clone();
                    async move {
                        let mut event =
                            NormalizedEvent::new(session_id, EventKind::PairingQr, now_unix());
                        event.text = Some(code.to_string());
                        sink(event);
                    }
                })
                .on_pair_code(move |code, _timeout| {
                    let sink = Arc::clone(&code_sink);
                    let session_id = code_session.clone();
                    async move {
                        let mut event =
                            NormalizedEvent::new(session_id, EventKind::PairingCode, now_unix());
                        event.text = Some(code.to_string());
                        sink(event);
                    }
                })
                .on_connected(move |_client| {
                    let sink = Arc::clone(&connected_sink);
                    let session_id = connected_session.clone();
                    let state = Arc::clone(&connected_state);
                    async move {
                        set_state(&state, SessionState::Online);
                        sink(connection_event(&session_id, SessionState::Online));
                    }
                })
                .on_logged_out(move |_info| {
                    let sink = Arc::clone(&logged_out_sink);
                    let session_id = logged_out_session.clone();
                    let state = Arc::clone(&logged_out_state);
                    async move {
                        set_state(&state, SessionState::LoggedOut);
                        sink(connection_event(&session_id, SessionState::LoggedOut));
                    }
                })
                .on_event_for(
                    &[
                        WaEventKind::Receipt,
                        WaEventKind::Presence,
                        WaEventKind::ChatPresence,
                        WaEventKind::IdentityChange,
                    ],
                    move |event, _client| {
                        let sink = Arc::clone(&stream_sink);
                        let session_id = stream_session.clone();
                        async move {
                            if let Some(normalized) = normalize_stream_event(&session_id, &event) {
                                sink(normalized);
                            }
                        }
                    },
                )
                .on_message(move |ctx| {
                    let sink = Arc::clone(&message_sink);
                    let session_id = message_session.clone();
                    async move {
                        let msg = &ctx.message;
                        let mut body: Option<String> = msg.conversation.clone();
                        let mut kind = if body.is_some() {
                            MessageKind::Text
                        } else {
                            MessageKind::Other
                        };
                        let mut media: Option<MediaMeta> = None;
                        let mut quoted_id: Option<MessageId> = None;
                        if let Some(ext) = msg.extended_text_message.as_option() {
                            if body.is_none() {
                                body = ext.text.clone();
                                kind = MessageKind::Text;
                            }
                            quoted_id = ext
                                .context_info
                                .as_option()
                                .and_then(|c| c.stanza_id.clone())
                                .map(MessageId);
                        }
                        if let Some(image) = msg.image_message.as_option() {
                            kind = MessageKind::Image;
                            if body.is_none() {
                                body = image.caption.clone();
                            }
                            quoted_id = quoted_id.or_else(|| {
                                image
                                    .context_info
                                    .as_option()
                                    .and_then(|c| c.stanza_id.clone())
                                    .map(MessageId)
                            });
                            media = Some(MediaMeta {
                                kind: MessageKind::Image,
                                mime: image.mimetype.clone(),
                                size_bytes: image.file_length,
                                file_name: None,
                            });
                        } else if let Some(video) = msg.video_message.as_option() {
                            kind = MessageKind::Video;
                            if body.is_none() {
                                body = video.caption.clone();
                            }
                            quoted_id = quoted_id.or_else(|| {
                                video
                                    .context_info
                                    .as_option()
                                    .and_then(|c| c.stanza_id.clone())
                                    .map(MessageId)
                            });
                            media = Some(MediaMeta {
                                kind: MessageKind::Video,
                                mime: video.mimetype.clone(),
                                size_bytes: video.file_length,
                                file_name: None,
                            });
                        } else if let Some(audio) = msg.audio_message.as_option() {
                            kind = MessageKind::Audio;
                            quoted_id = quoted_id.or_else(|| {
                                audio
                                    .context_info
                                    .as_option()
                                    .and_then(|c| c.stanza_id.clone())
                                    .map(MessageId)
                            });
                            media = Some(MediaMeta {
                                kind: MessageKind::Audio,
                                mime: audio.mimetype.clone(),
                                size_bytes: audio.file_length,
                                file_name: None,
                            });
                        } else if let Some(doc) = msg.document_message.as_option() {
                            kind = MessageKind::Document;
                            if body.is_none() {
                                body = doc.caption.clone();
                            }
                            quoted_id = quoted_id.or_else(|| {
                                doc.context_info
                                    .as_option()
                                    .and_then(|c| c.stanza_id.clone())
                                    .map(MessageId)
                            });
                            media = Some(MediaMeta {
                                kind: MessageKind::Document,
                                mime: doc.mimetype.clone(),
                                size_bytes: doc.file_length,
                                file_name: doc.file_name.clone(),
                            });
                        } else if let Some(sticker) = msg.sticker_message.as_option() {
                            kind = MessageKind::Sticker;
                            quoted_id = quoted_id.or_else(|| {
                                sticker
                                    .context_info
                                    .as_option()
                                    .and_then(|c| c.stanza_id.clone())
                                    .map(MessageId)
                            });
                            media = Some(MediaMeta {
                                kind: MessageKind::Sticker,
                                mime: sticker.mimetype.clone(),
                                size_bytes: sticker.file_length,
                                file_name: None,
                            });
                        } else if let Some(reaction) = msg.reaction_message.as_option() {
                            kind = MessageKind::Reaction;
                            body = reaction.text.clone();
                            quoted_id = reaction
                                .key
                                .as_option()
                                .and_then(|k| k.id.clone())
                                .map(MessageId);
                        } else if let Some(location) = msg.location_message.as_option() {
                            body = Some(
                                match (location.degrees_latitude, location.degrees_longitude) {
                                    (Some(lat), Some(lon)) => match &location.name {
                                        Some(name) => format!("{name} ({lat}, {lon})"),
                                        None => format!("{lat}, {lon}"),
                                    },
                                    _ => "location".to_owned(),
                                },
                            );
                        } else if let Some(contact) = msg.contact_message.as_option() {
                            body = contact.display_name.clone();
                        }
                        let Ok(chat_jid) = Jid::parse(&ctx.info.source.chat.to_string()) else {
                            return;
                        };
                        let Ok(sender_jid) = Jid::parse(&ctx.info.source.sender.to_string()) else {
                            return;
                        };
                        let sender_alt = ctx
                            .info
                            .source
                            .sender_alt
                            .as_ref()
                            .and_then(|alt| Jid::parse(&alt.to_string()).ok());
                        let recipient_alt = ctx
                            .info
                            .source
                            .recipient_alt
                            .as_ref()
                            .and_then(|alt| Jid::parse(&alt.to_string()).ok());
                        // An edit signal re-targets this delivery
                        // at the message it edits; the session actor
                        // routes such deliveries to the store's edit
                        // path instead of the plain upsert, so a
                        // genuine later edit is not dropped as a
                        // stale replay of a marked row. A protocol
                        // edit envelope carries the edited body
                        // inside it, which the extraction above
                        // never sees, so it is read here.
                        let (edit_of, edit_body, edit_timestamp_ms) =
                            detect_edit(msg, &ctx.info.edit, ctx.info.id.as_ref());
                        if body.is_none() {
                            if let Some(edit_body) = edit_body {
                                body = Some(edit_body);
                                if media.is_none() {
                                    // A stanza delivery already
                                    // carries its own kind and
                                    // media, which stand. A
                                    // protocol edit describes the
                                    // media in its nested message;
                                    // adopt it. Only a plain text
                                    // edit collapses to text.
                                    if let Some((media_kind, meta)) = edited_media(msg) {
                                        kind = media_kind;
                                        media = Some(meta);
                                    } else {
                                        kind = MessageKind::Text;
                                    }
                                }
                            }
                        }
                        let message = NormalizedMessage {
                            id: MessageId(ctx.info.id.to_string()),
                            chat_jid,
                            sender_jid,
                            timestamp_unix: ctx.info.timestamp.as_secs(),
                            kind,
                            body,
                            media,
                            is_from_me: ctx.info.source.is_from_me,
                            quoted_id,
                            sender_alt,
                            recipient_alt,
                            edit_of,
                            edit_timestamp_ms,
                        };
                        let mut event = NormalizedEvent::new(
                            session_id,
                            EventKind::MessageNew,
                            message.timestamp_unix,
                        );
                        event.message = Some(message);
                        sink(event);
                    }
                })
                .build()
                .await
                .map_err(|e| WaError::Upstream(format!("build bot failed: {e}")))?;

            set_state(&self.shared_state, SessionState::Connecting);
            let handle = bot.spawn();
            let client = handle.client();
            self.client = Some(client);
            self.handle = Some(handle);
            Ok(())
        }
    }

    fn set_pair_phone(&mut self, phone: Option<String>) {
        self.pair_phone = phone;
    }

    fn shutdown<'a>(&'a mut self) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            if let Some(handle) = self.handle.take() {
                let _report = handle.shutdown().await;
            }
            self.client = None;
            set_state(
                &self.shared_state,
                SessionState::Stopped {
                    reason: StopReason::User,
                },
            );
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
            let client = self.live_client()?;
            let jid = up_jid(chat)?;
            let res = match quote {
                None => client
                    .send_text(jid, text)
                    .await
                    .map_err(|e| WaError::Upstream(format!("send_text failed: {e}")))?,
                Some(quote) => {
                    let mut ctx = wa::ContextInfo::default();
                    ctx.stanza_id = Some(quote.message_id.0.clone());
                    ctx.participant = Some(quote.sender.as_str().to_owned());
                    if let Some(quoted_text) = &quote.text {
                        let quoted = wa::Message::text(quoted_text.clone());
                        ctx.quoted_message = MessageField::from_box(quoted.prepare_for_quote());
                    }
                    let message = wa::Message::text_with_context(text, ctx);
                    client
                        .send_message(jid, message)
                        .await
                        .map_err(|e| WaError::Upstream(format!("send_text failed: {e}")))?
                }
            };
            Ok(send_outcome(&res))
        }
    }

    fn send_media<'a>(
        &'a mut self,
        chat: &'a Jid,
        path: &'a Path,
        kind: MessageKind,
        caption: Option<&'a str>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let jid = up_jid(chat)?;
            let data = read_file_capped(path, &format!("media file for chat {chat}"))?;
            use whatsapp_rust::media;
            use whatsapp_rust::wacore::download::MediaType;
            let (media_type, build): (MediaType, MediaBuilder) = match kind {
                MessageKind::Image => (MediaType::Image, |upload, caption, _name| {
                    let mut options = media::ImageOptions::default();
                    if let Some(caption) = caption {
                        options = options.with_caption(caption);
                    }
                    media::image_message(upload, options)
                }),
                MessageKind::Video => (MediaType::Video, |upload, caption, _name| {
                    let mut options = media::VideoOptions::default();
                    if let Some(caption) = caption {
                        options = options.with_caption(caption);
                    }
                    media::video_message(upload, options)
                }),
                MessageKind::Audio => (MediaType::Audio, |upload, _caption, _name| {
                    media::audio_message(upload, media::AudioOptions::default())
                }),
                MessageKind::Sticker => (MediaType::Sticker, |upload, _caption, _name| {
                    sticker_message(
                        upload.url,
                        upload.direct_path,
                        upload.media_key.to_vec(),
                        upload.file_sha256.to_vec(),
                        upload.file_enc_sha256.to_vec(),
                        upload.file_length,
                        upload.media_key_timestamp,
                    )
                }),
                MessageKind::Document => (MediaType::Document, |upload, caption, name| {
                    let mut options = media::DocumentOptions::default();
                    if let Some(name) = name {
                        options = options.with_file_name(name);
                    }
                    if let Some(caption) = caption {
                        options = options.with_caption(caption);
                    }
                    media::document_message(upload, options)
                }),
                _ => {
                    return Err(WaError::Validation(format!(
                        "send_media kind {kind:?} is not a sendable media kind"
                    )))
                }
            };
            let file_name = path.file_name().map(|n| n.to_string_lossy().into_owned());
            let upload = client
                .upload(data, media_type, whatsapp_rust::UploadOptions::default())
                .await
                .map_err(|e| WaError::Upstream(format!("media upload failed: {e}")))?;
            let message = build(upload, caption.map(str::to_owned), file_name);
            let res = client
                .send_message(jid, message)
                .await
                .map_err(|e| WaError::Upstream(format!("send_media failed: {e}")))?;
            Ok(send_outcome(&res))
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
            let client = self.live_client()?;
            let jid = up_jid(chat)?;
            client
                .send_reaction_raw(jid, message_key(chat, message_id, target), emoji)
                .await
                .map_err(|e| WaError::Upstream(format!("send_reaction failed: {e}")))?;
            Ok(())
        }
    }

    fn mark_read<'a>(
        &'a mut self,
        chat: &'a Jid,
        groups: &'a [ReadGroup],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let jid = up_jid(chat)?;
            for group in groups {
                let sender = match &group.sender {
                    Some(sender) => Some(up_jid(sender)?),
                    None => None,
                };
                let id_refs: Vec<&str> = group.ids.iter().map(|id| id.0.as_str()).collect();
                client
                    .mark_as_read(&jid, sender.as_ref(), &id_refs)
                    .await
                    .map_err(|e| WaError::Upstream(format!("mark_read failed: {e}")))?;
            }
            Ok(())
        }
    }

    fn send_typing<'a>(
        &'a mut self,
        chat: &'a Jid,
        composing: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let jid = up_jid(chat)?;
            let chatstate = client.chatstate();
            let result = if composing {
                chatstate.send_composing(&jid).await
            } else {
                chatstate.send_paused(&jid).await
            };
            result.map_err(|e| WaError::Upstream(format!("send_typing failed: {e}")))?;
            Ok(())
        }
    }

    fn send_location<'a>(
        &'a mut self,
        chat: &'a Jid,
        latitude: f64,
        longitude: f64,
        name: Option<&'a str>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let jid = up_jid(chat)?;
            let mut location = wa::message::LocationMessage::default();
            location.degrees_latitude = Some(latitude);
            location.degrees_longitude = Some(longitude);
            location.name = name.map(str::to_owned);
            let mut message = wa::Message::default();
            message.location_message = MessageField::some(location);
            let res = client
                .send_message(jid, message)
                .await
                .map_err(|e| WaError::Upstream(format!("send_location failed: {e}")))?;
            Ok(send_outcome(&res))
        }
    }

    fn send_contact_card<'a>(
        &'a mut self,
        chat: &'a Jid,
        display_name: &'a str,
        phone: &'a str,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let jid = up_jid(chat)?;
            let mut contact = wa::message::ContactMessage::default();
            contact.display_name = Some(display_name.to_owned());
            contact.vcard = Some(format!(
                "BEGIN:VCARD\nVERSION:3.0\nFN:{display_name}\nTEL;type=CELL:{phone}\nEND:VCARD"
            ));
            let mut message = wa::Message::default();
            message.contact_message = MessageField::some(contact);
            let res = client
                .send_message(jid, message)
                .await
                .map_err(|e| WaError::Upstream(format!("send_contact_card failed: {e}")))?;
            Ok(send_outcome(&res))
        }
    }

    fn edit_message<'a>(
        &'a mut self,
        chat: &'a Jid,
        id: &'a MessageId,
        text: &'a str,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let jid = up_jid(chat)?;
            let up_id = whatsapp_rust::MessageId::new(id.0.clone())
                .map_err(|e| WaError::Validation(format!("invalid message id: {e}")))?;
            let target = whatsapp_rust::MessageRef::new(&jid, up_id, None, true)
                .map_err(|e| WaError::Validation(format!("invalid edit target: {e}")))?;
            let request = EditRequest::new(target, wa::Message::text(text));
            let res = client
                .edit_message(request)
                .await
                .map_err(|e| WaError::Upstream(format!("edit_message failed: {e}")))?;
            Ok(send_outcome(&res))
        }
    }

    fn revoke_message<'a>(
        &'a mut self,
        chat: &'a Jid,
        id: &'a MessageId,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let jid = up_jid(chat)?;
            client
                .revoke_message_raw(jid, id.0.clone(), RevokeType::Sender)
                .await
                .map_err(|e| WaError::Upstream(format!("revoke_message failed: {e}")))?;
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
            let client = self.live_client()?;
            let jid = up_jid(chat)?;
            let key = message_key(chat, id, target);
            let result = if pinned {
                let duration = match duration_days {
                    None => PinDuration::default(),
                    Some(1) => PinDuration::Hours24,
                    Some(7) => PinDuration::Days7,
                    Some(30) => PinDuration::Days30,
                    Some(other) => {
                        return Err(WaError::Validation(format!(
                            "pin duration_days must be 1, 7 or 30 days, got {other}"
                        )))
                    }
                };
                client.pin_message_raw(jid, key, duration).await
            } else {
                client.unpin_message_raw(jid, key).await
            };
            result.map_err(|e| WaError::Upstream(format!("pin_message failed: {e}")))?;
            Ok(())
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
            let client = self.live_client()?;
            let jid = up_jid(chat)?;
            let up_id = whatsapp_rust::MessageId::new(id.0.clone())
                .map_err(|e| WaError::Validation(format!("invalid message id: {e}")))?;
            let sender = match &target.sender {
                Some(sender) => Some(up_jid(sender)?),
                None => None,
            };
            let target =
                whatsapp_rust::MessageRef::new(&jid, up_id, sender.as_ref(), target.is_from_me)
                    .map_err(|e| WaError::Validation(format!("invalid star target: {e}")))?;
            let actions = client.chat_actions();
            let result = if starred {
                actions.star_message(&target).await
            } else {
                actions.unstar_message(&target).await
            };
            result.map_err(|e| WaError::Upstream(format!("star_message failed: {e}")))?;
            Ok(())
        }
    }

    fn forward_message<'a>(
        &'a mut self,
        _from_chat: &'a Jid,
        _id: &'a MessageId,
        _to_chat: &'a Jid,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            Err(unsupported(
                "forward_message",
                "upstream Client::forward_message needs the original wa::Message body, but WaPort only supplies chat and message id and the adapter does not retain received message bodies",
            ))
        }
    }

    fn download_media<'a>(
        &'a mut self,
        _chat: &'a Jid,
        _id: &'a MessageId,
    ) -> impl Future<Output = Result<MediaDownload, WaError>> + Send + 'a {
        async move {
            Err(unsupported(
                "download_media",
                "upstream Client::download needs a Downloadable media object from the original message, but WaPort only supplies chat and message id and the adapter does not retain received message bodies",
            ))
        }
    }

    fn own_info<'a>(&'a mut self) -> impl Future<Output = Result<OwnInfo, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let pn = client.pn().ok_or_else(|| {
                WaError::Upstream("own phone jid is not available yet".to_owned())
            })?;
            let jid = core_jid(&pn.to_string())
                .ok_or_else(|| WaError::Upstream("own jid is not a valid core jid".to_owned()))?;
            let phone = Some(jid.user_part().to_owned());
            let name = {
                let push = client.push_name();
                if push.is_empty() {
                    None
                } else {
                    Some(push)
                }
            };
            Ok(OwnInfo {
                lid: client.lid().and_then(|lid| core_jid(&lid.to_string())),
                jid,
                name,
                phone,
            })
        }
    }

    fn contact_check<'a>(
        &'a mut self,
        phone: &'a str,
    ) -> impl Future<Output = Result<RegisteredCheck, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let digits: String = phone.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                return Err(WaError::Validation("phone number has no digits".to_owned()));
            }
            let query_jid = whatsapp_rust::Jid::pn(digits.clone());
            let results = client
                .contacts()
                .is_on_whatsapp(&[query_jid])
                .await
                .map_err(|e| WaError::Upstream(format!("contact_check failed: {e}")))?;
            let first = results.into_iter().next();
            let (registered, jid) = match first {
                Some(result) => {
                    let jid = if result.is_registered {
                        core_jid(&result.jid.to_string())
                            .or_else(|| {
                                result
                                    .pn_jid
                                    .as_ref()
                                    .and_then(|pn| core_jid(&pn.to_string()))
                            })
                            .or_else(|| core_jid(&format!("{digits}@s.whatsapp.net")))
                    } else {
                        None
                    };
                    (result.is_registered, jid)
                }
                None => (false, None),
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
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            let infos = client
                .contacts()
                .get_user_info(&[target])
                .await
                .map_err(|e| WaError::Upstream(format!("contact_info failed: {e}")))?;
            let info = infos.into_values().next();
            match info {
                Some(info) => Ok(ContactInfo {
                    jid: jid.clone(),
                    lid: info.lid.as_ref().and_then(|lid| core_jid(&lid.to_string())),
                    push_name: None,
                    name: info
                        .verified_name
                        .as_ref()
                        .and_then(|verified| verified.name.clone()),
                    about: info.status.clone(),
                    is_business: info.is_business,
                }),
                None => Err(WaError::Upstream(format!(
                    "contact_info failed: no contact info returned for {jid}"
                ))),
            }
        }
    }

    fn contact_about<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<Option<String>, WaError>> + Send + 'a {
        async move { Ok(self.contact_info(jid).await?.about) }
    }

    fn contact_picture<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<Option<String>, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            let target_kind = if jid.is_group() {
                ProfilePictureTarget::Group(&target)
            } else {
                ProfilePictureTarget::Contact(&target)
            };
            let lookup = client
                .pictures()
                .lookup(ProfilePictureRequest::new(
                    target_kind,
                    ProfilePictureType::Full,
                ))
                .await
                .map_err(|e| WaError::Upstream(format!("contact_picture failed: {e}")))?;
            Ok(lookup.found().map(|picture| picture.url.clone()))
        }
    }

    fn contact_devices<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<Vec<Jid>, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            let infos = client
                .contacts()
                .get_user_info(&[target])
                .await
                .map_err(|e| WaError::Upstream(format!("contact_devices failed: {e}")))?;
            let devices = infos
                .into_values()
                .next()
                .map(|info| info.devices)
                .unwrap_or_default();
            let server = jid.as_str().rsplit('@').next().unwrap_or("s.whatsapp.net");
            Ok(devices
                .iter()
                .filter_map(|device| {
                    core_jid(&format!("{}:{}@{}", jid.user_part(), device, server))
                })
                .collect())
        }
    }

    fn chat_archive<'a>(
        &'a mut self,
        jid: &'a Jid,
        archived: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            let actions = client.chat_actions();
            let result = if archived {
                actions.archive_chat(&target, None).await
            } else {
                actions.unarchive_chat(&target, None).await
            };
            result.map_err(|e| WaError::Upstream(format!("chat_archive failed: {e}")))?;
            Ok(())
        }
    }

    fn chat_pin_chat<'a>(
        &'a mut self,
        jid: &'a Jid,
        pinned: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            let actions = client.chat_actions();
            let result = if pinned {
                actions.pin_chat(&target).await
            } else {
                actions.unpin_chat(&target).await
            };
            result.map_err(|e| WaError::Upstream(format!("chat_pin_chat failed: {e}")))?;
            Ok(())
        }
    }

    fn chat_mute<'a>(
        &'a mut self,
        jid: &'a Jid,
        muted: bool,
        until_ms: Option<i64>,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            let actions = client.chat_actions();
            let result = match (muted, until_ms) {
                (false, _) => actions.unmute_chat(&target).await,
                (true, Some(until)) => actions.mute_chat_until(&target, until).await,
                (true, None) => actions.mute_chat(&target).await,
            };
            result.map_err(|e| WaError::Upstream(format!("chat_mute failed: {e}")))?;
            Ok(())
        }
    }

    fn chat_lock<'a>(
        &'a mut self,
        jid: &'a Jid,
        locked: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            let actions = client.chat_actions();
            let result = if locked {
                actions.lock_chat(&target).await
            } else {
                actions.unlock_chat(&target).await
            };
            result.map_err(|e| WaError::Upstream(format!("chat_lock failed: {e}")))?;
            Ok(())
        }
    }

    fn chat_delete<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            client
                .chat_actions()
                .delete_chat(&target, false, None)
                .await
                .map_err(|e| WaError::Upstream(format!("chat_delete failed: {e}")))?;
            Ok(())
        }
    }

    fn chat_clear<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            client
                .chat_actions()
                .clear_chat_with_options(&target, whatsapp_rust::ClearChatOptions::default(), None)
                .await
                .map_err(|e| WaError::Upstream(format!("chat_clear failed: {e}")))?;
            Ok(())
        }
    }

    fn chat_set_ephemeral<'a>(
        &'a mut self,
        jid: &'a Jid,
        seconds: u32,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            if jid.is_group() {
                client
                    .groups()
                    .set_ephemeral(target, seconds)
                    .await
                    .map_err(|e| WaError::Upstream(format!("chat_set_ephemeral failed: {e}")))?;
            } else {
                client
                    .set_chat_disappearing_timer(target, seconds)
                    .await
                    .map_err(|e| WaError::Upstream(format!("chat_set_ephemeral failed: {e}")))?;
            }
            Ok(())
        }
    }

    fn chat_set_read_state<'a>(
        &'a mut self,
        jid: &'a Jid,
        read: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            client
                .chat_actions()
                .mark_chat_as_read(&target, read, None)
                .await
                .map_err(|e| WaError::Upstream(format!("chat_set_read_state failed: {e}")))?;
            Ok(())
        }
    }

    fn presence_set<'a>(
        &'a mut self,
        available: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let presence = client.presence();
            let result = if available {
                presence.set_available().await
            } else {
                presence.set_unavailable().await
            };
            result.map_err(|e| WaError::Upstream(format!("presence_set failed: {e}")))?;
            Ok(())
        }
    }

    fn presence_subscribe<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            client
                .presence()
                .subscribe(target)
                .await
                .map_err(|e| WaError::Upstream(format!("presence_subscribe failed: {e}")))?;
            Ok(())
        }
    }

    fn send_recording<'a>(
        &'a mut self,
        jid: &'a Jid,
        recording: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            let chatstate = client.chatstate();
            let result = if recording {
                chatstate.send_recording(&target).await
            } else {
                chatstate.send_paused(&target).await
            };
            result.map_err(|e| WaError::Upstream(format!("send_recording failed: {e}")))?;
            Ok(())
        }
    }

    fn group_info<'a>(
        &'a mut self,
        group: &'a Jid,
    ) -> impl Future<Output = Result<GroupInfo, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(group)?;
            let metadata = client
                .groups()
                .fetch_metadata(&target)
                .await
                .map_err(|e| WaError::Upstream(format!("group_info failed: {e}")))?;
            Ok(group_info_from_metadata(group, &metadata))
        }
    }

    fn group_create<'a>(
        &'a mut self,
        subject: &'a str,
        participants: &'a [Jid],
    ) -> impl Future<Output = Result<GroupInfo, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let mut options = GroupCreateOptions::new(subject.to_owned());
            let mut up_participants = Vec::with_capacity(participants.len());
            for participant in participants {
                up_participants.push(GroupParticipantOptions::new(up_jid(participant)?));
            }
            options.participants = up_participants;
            let created = client
                .groups()
                .create_group(options)
                .await
                .map_err(|e| WaError::Upstream(format!("group_create failed: {e}")))?;
            let metadata = &created.metadata;
            let fallback = core_jid(&metadata.id.to_string())
                .ok_or_else(|| WaError::Upstream("created group id is invalid".to_owned()))?;
            Ok(group_info_from_metadata(&fallback, metadata))
        }
    }

    fn group_add_participants<'a>(
        &'a mut self,
        group: &'a Jid,
        participants: &'a [Jid],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(group)?;
            let members = up_jid_list(participants)?;
            let results = client
                .groups()
                .add_participants(target, &members)
                .await
                .map_err(|e| WaError::Upstream(format!("group_add_participants failed: {e}")))?;
            // The upstream call reports per-participant results: a
            // failed add is not an IQ failure, so without this check
            // a refused add looked exactly like a successful one.
            let any_ok = results.iter().any(|result| result.is_ok());
            let failures: Vec<(String, Option<String>)> = results
                .iter()
                .filter(|result| !result.is_ok())
                .map(|result| (result.jid.to_string(), result.error.clone()))
                .collect();
            match participant_add_error(&failures, any_ok) {
                Some(err) => Err(err),
                None => Ok(()),
            }
        }
    }

    fn group_remove_participants<'a>(
        &'a mut self,
        group: &'a Jid,
        participants: &'a [Jid],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(group)?;
            let members = up_jid_list(participants)?;
            client
                .groups()
                .remove_participants(target, &members)
                .await
                .map_err(|e| WaError::Upstream(format!("group_remove_participants failed: {e}")))?;
            Ok(())
        }
    }

    fn group_set_admin<'a>(
        &'a mut self,
        group: &'a Jid,
        participants: &'a [Jid],
        admin: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(group)?;
            let members = up_jid_list(participants)?;
            let groups = client.groups();
            let result = if admin {
                groups.promote_participants(target, &members).await
            } else {
                groups.demote_participants(target, &members).await
            };
            result.map_err(|e| WaError::Upstream(format!("group_set_admin failed: {e}")))?;
            Ok(())
        }
    }

    fn group_set_subject<'a>(
        &'a mut self,
        group: &'a Jid,
        subject: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(group)?;
            let subject = GroupSubject::new(subject.to_owned())
                .map_err(|e| WaError::Validation(format!("invalid group subject: {e}")))?;
            client
                .groups()
                .set_subject(target, subject)
                .await
                .map_err(|e| WaError::Upstream(format!("group_set_subject failed: {e}")))?;
            Ok(())
        }
    }

    fn group_set_description<'a>(
        &'a mut self,
        group: &'a Jid,
        description: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(group)?;
            let description =
                if description.is_empty() {
                    None
                } else {
                    Some(GroupDescription::new(description.to_owned()).map_err(|e| {
                        WaError::Validation(format!("invalid group description: {e}"))
                    })?)
                };
            client
                .groups()
                .set_description(target, description, PreviousDescription::Resolve)
                .await
                .map_err(|e| WaError::Upstream(format!("group_set_description failed: {e}")))?;
            Ok(())
        }
    }

    fn group_set_picture<'a>(
        &'a mut self,
        group: &'a Jid,
        path: &'a Path,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(group)?;
            let data = read_file_capped(path, &format!("group picture for group {group}"))?;
            client
                .groups()
                .set_profile_picture(target, data)
                .await
                .map_err(|e| WaError::Upstream(format!("group_set_picture failed: {e}")))?;
            Ok(())
        }
    }

    fn group_invite_link<'a>(
        &'a mut self,
        group: &'a Jid,
        revoke: bool,
    ) -> impl Future<Output = Result<String, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(group)?;
            let code = client
                .groups()
                .get_invite_link(target, revoke)
                .await
                .map_err(|e| WaError::Upstream(format!("group_invite_link failed: {e}")))?;
            if code.starts_with("http") {
                Ok(code)
            } else {
                Ok(format!("https://chat.whatsapp.com/{code}"))
            }
        }
    }

    fn group_join<'a>(
        &'a mut self,
        target: &'a str,
    ) -> impl Future<Output = Result<GroupJoinOutcome, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let result = client
                .groups()
                .join_with_invite_code(target)
                .await
                .map_err(map_group_join_error)?;
            let group = core_jid(&result.group_jid().to_string()).ok_or_else(|| {
                WaError::Upstream("group_join returned an invalid group jid".to_owned())
            })?;
            Ok(GroupJoinOutcome {
                group,
                pending_approval: matches!(result, JoinGroupResult::PendingApproval(_)),
            })
        }
    }

    fn group_leave<'a>(
        &'a mut self,
        group: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(group)?;
            client
                .groups()
                .leave(target)
                .await
                .map_err(|e| WaError::Upstream(format!("group_leave failed: {e}")))?;
            Ok(())
        }
    }

    fn group_set_announce<'a>(
        &'a mut self,
        group: &'a Jid,
        enabled: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(group)?;
            client
                .groups()
                .set_announce(target, enabled)
                .await
                .map_err(|e| WaError::Upstream(format!("group_set_announce failed: {e}")))?;
            Ok(())
        }
    }

    fn group_set_locked<'a>(
        &'a mut self,
        group: &'a Jid,
        enabled: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(group)?;
            client
                .groups()
                .set_locked(target, enabled)
                .await
                .map_err(|e| WaError::Upstream(format!("group_set_locked failed: {e}")))?;
            Ok(())
        }
    }

    fn business_catalog<'a>(
        &'a mut self,
        business: &'a Jid,
    ) -> impl Future<Output = Result<Vec<CatalogProduct>, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(business)?;
            let business_api = client.business();
            let mut products: Vec<CatalogProduct> = Vec::new();
            let mut pager = CatalogPager::new();
            // Follow after_cursor until the server reports the last
            // page. The pager rejects repeated cursors and fails loudly
            // instead of truncating when the page cap is reached.
            loop {
                let mut options = CatalogOptions::default();
                if let Some(cursor) = pager.next_cursor() {
                    options = options.with_after(cursor.to_owned());
                }
                let catalog = business_api
                    .get_catalog(&target, &options)
                    .await
                    .map_err(|e| WaError::Upstream(format!("business_catalog failed: {e}")))?;
                let page: Vec<CatalogProduct> =
                    catalog.products.iter().map(catalog_product_from).collect();
                if !pager.observe_page(&mut products, page, catalog.after_cursor)? {
                    break;
                }
            }
            Ok(products)
        }
    }

    fn catalog_product<'a>(
        &'a mut self,
        business: &'a Jid,
        product_id: &'a str,
    ) -> impl Future<Output = Result<CatalogProduct, WaError>> + Send + 'a {
        async move {
            let products = self.business_catalog(business).await?;
            products
                .into_iter()
                .find(|product| product.product_id == product_id)
                .ok_or_else(|| WaError::Validation(format!("unknown product: {product_id}")))
        }
    }

    fn business_profile<'a>(
        &'a mut self,
        business: &'a Jid,
    ) -> impl Future<Output = Result<BusinessProfile, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(business)?;
            let profile = client
                .get_business_profile(&target)
                .await
                .map_err(|e| WaError::Upstream(format!("business_profile failed: {e}")))?;
            let profile = profile
                .ok_or_else(|| WaError::Upstream("no business profile for this jid".to_owned()))?;
            let name = match client.contacts().get_user_info(&[target]).await {
                Ok(mut infos) => infos
                    .values_mut()
                    .next()
                    .and_then(|info| info.verified_name.take())
                    .and_then(|verified| verified.name),
                Err(_) => None,
            };
            Ok(BusinessProfile {
                jid: business.clone(),
                name,
                description: if profile.description.is_empty() {
                    None
                } else {
                    Some(profile.description.clone())
                },
                email: profile.email.clone(),
                websites: profile.website.clone(),
            })
        }
    }

    fn business_update_profile<'a>(
        &'a mut self,
        jid: &'a Jid,
        name: Option<&'a str>,
        description: Option<&'a str>,
        email: Option<&'a str>,
        websites: &'a [String],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            // Upstream BusinessProfileUpdate has no name field, so a name
            // change cannot be applied here; reject it instead of dropping
            // it silently.
            if name.is_some() {
                return Err(WaError::Validation(
                    "business profile name cannot be changed through business_update_profile"
                        .to_owned(),
                ));
            }
            let client = self.live_client()?;
            let own = client.pn().ok_or_else(|| {
                WaError::Upstream("own phone jid is not available yet".to_owned())
            })?;
            if own.to_string() != jid.as_str() {
                return Err(WaError::Validation(
                    "business profile can only be updated for the session own jid".to_owned(),
                ));
            }
            let update = BusinessProfileUpdate {
                address: None,
                latitude: None,
                longitude: None,
                description: description.map(str::to_owned),
                email: email.map(str::to_owned),
                websites: if websites.is_empty() {
                    None
                } else {
                    Some(websites.to_vec())
                },
                categories: None,
                business_hours: None,
            };
            client
                .business()
                .update_profile(&update)
                .await
                .map_err(|e| WaError::Upstream(format!("business_update_profile failed: {e}")))?;
            Ok(())
        }
    }

    fn labels<'a>(
        &'a mut self,
    ) -> impl Future<Output = Result<Vec<LabelInfo>, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let view = client
                .labels()
                .view()
                .await
                .map_err(|e| WaError::Upstream(format!("labels failed: {e}")))?;
            Ok(view
                .labels
                .iter()
                .map(|label| LabelInfo {
                    id: label.id.clone(),
                    name: label.name.clone(),
                    color: label.color.map(i64::from),
                })
                .collect())
        }
    }

    fn label_save<'a>(
        &'a mut self,
        id: Option<&'a str>,
        name: &'a str,
        color: Option<i64>,
    ) -> impl Future<Output = Result<LabelInfo, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let resolved = id.map(str::to_owned).unwrap_or_else(|| generated_id("lbl"));
            let color_i32 = match color {
                Some(value) => i32::try_from(value).map_err(|_| {
                    WaError::Validation(format!("label color {value} does not fit in i32"))
                })?,
                None => 0,
            };
            client
                .labels()
                .create_label(&resolved, name, color_i32)
                .await
                .map_err(|e| WaError::Upstream(format!("label_save failed: {e}")))?;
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
            let client = self.live_client()?;
            client
                .labels()
                .delete_label(id)
                .await
                .map_err(|e| WaError::Upstream(format!("label_delete failed: {e}")))?;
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
            let client = self.live_client()?;
            let target = up_jid(chat)?;
            let labels = client.labels();
            let result = if assigned {
                labels.add_chat_label(label_id, &target).await
            } else {
                labels.remove_chat_label(label_id, &target).await
            };
            result.map_err(|e| WaError::Upstream(format!("label_assign failed: {e}")))?;
            Ok(())
        }
    }

    fn quick_replies<'a>(
        &'a mut self,
    ) -> impl Future<Output = Result<Vec<QuickReplyInfo>, WaError>> + Send + 'a {
        async move {
            Err(unsupported(
                "quick_replies",
                "whatsapp-rust 0.8.0 QuickReplies exposes set and delete only, with no list or read API for existing quick replies",
            ))
        }
    }

    fn quick_reply_save<'a>(
        &'a mut self,
        id: Option<&'a str>,
        shortcut: &'a str,
        text: &'a str,
    ) -> impl Future<Output = Result<QuickReplyInfo, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let resolved = id.map(str::to_owned).unwrap_or_else(|| generated_id("qr"));
            client
                .quick_replies()
                .set_quick_reply(&resolved, shortcut, text, Vec::new(), 0)
                .await
                .map_err(|e| WaError::Upstream(format!("quick_reply_save failed: {e}")))?;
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
            let client = self.live_client()?;
            client
                .quick_replies()
                .delete_quick_reply(id)
                .await
                .map_err(|e| WaError::Upstream(format!("quick_reply_delete failed: {e}")))?;
            Ok(())
        }
    }

    fn status_post_text<'a>(
        &'a mut self,
        _text: &'a str,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            Err(unsupported(
                "status_post_text",
                "upstream Status send methods require an explicit recipient Jid list, WaPort supplies none, and upstream exposes no contact enumeration to derive the audience from",
            ))
        }
    }

    fn status_post_media<'a>(
        &'a mut self,
        _path: &'a Path,
        _caption: Option<&'a str>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            Err(unsupported(
                "status_post_media",
                "upstream Status send methods require an explicit recipient Jid list, WaPort supplies none, and upstream exposes no contact enumeration to derive the audience from",
            ))
        }
    }

    fn newsletter_list<'a>(
        &'a mut self,
    ) -> impl Future<Output = Result<Vec<NewsletterInfo>, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let list = client
                .newsletter()
                .list_subscribed()
                .await
                .map_err(|e| WaError::Upstream(format!("newsletter_list failed: {e}")))?;
            list.iter().map(newsletter_info_from).collect()
        }
    }

    fn newsletter_info<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<NewsletterInfo, WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            let metadata = client
                .newsletter()
                .get_metadata(&target)
                .await
                .map_err(|e| WaError::Upstream(format!("newsletter_info failed: {e}")))?;
            newsletter_info_from(&metadata)
        }
    }

    fn newsletter_subscribe<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            client
                .newsletter()
                .join(&target)
                .await
                .map_err(|e| WaError::Upstream(format!("newsletter_subscribe failed: {e}")))?;
            Ok(())
        }
    }

    fn newsletter_unsubscribe<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            let client = self.live_client()?;
            let target = up_jid(jid)?;
            client
                .newsletter()
                .leave(&target)
                .await
                .map_err(|e| WaError::Upstream(format!("newsletter_unsubscribe failed: {e}")))?;
            Ok(())
        }
    }

    fn adapter_state(&self) -> SessionState {
        *lock_state(&self.shared_state)
    }
}

fn up_jid_list(jids: &[Jid]) -> Result<Vec<whatsapp_rust::Jid>, WaError> {
    jids.iter().map(up_jid).collect()
}

fn group_info_from_metadata(
    fallback_jid: &Jid,
    metadata: &whatsapp_rust::GroupMetadata,
) -> GroupInfo {
    let jid = core_jid(&metadata.id.to_string()).unwrap_or_else(|| fallback_jid.clone());
    let participants = metadata
        .participants
        .iter()
        .filter_map(group_participant_from_upstream)
        .collect();
    GroupInfo {
        jid,
        subject: metadata.subject.clone(),
        description: metadata.description.clone(),
        participants,
    }
}

/// Convert one upstream group participant to the core form.
///
/// In LID-addressed groups the participant JID is the `@lid` form,
/// while the session's stored own JID is the PN form only, so a
/// verbatim `@lid` JID can never match the own JID in the session
/// membership check and the group would never be recorded. When a
/// participant is LID-addressed and a phone number is available,
/// surface the PN form as the participant JID instead, consistent
/// with the PN-canonical thread model used elsewhere. Admin flags
/// are carried over from the same upstream participant, so the
/// canonicalized participant keeps its role. A PN-addressed
/// participant is passed through unchanged.
fn group_participant_from_upstream(
    participant: &whatsapp_rust::GroupParticipant,
) -> Option<GroupParticipant> {
    let phone_number = participant
        .phone_number
        .as_ref()
        .and_then(|pn| core_jid(&pn.to_string()));
    let parsed = core_jid(&participant.jid.to_string()).or_else(|| phone_number.clone())?;
    let jid = if parsed.kind() == JidKind::Lid {
        phone_number.unwrap_or(parsed)
    } else {
        parsed
    };
    Some(GroupParticipant {
        jid,
        is_admin: participant.is_admin(),
        is_super_admin: participant.is_super_admin(),
    })
}

fn catalog_product_from(product: &whatsapp_rust::Product) -> CatalogProduct {
    CatalogProduct {
        product_id: product.id.clone(),
        name: product.name.clone().unwrap_or_default(),
        price_amount_1000: product.price.as_ref().map(|price| price.amount_1000),
        currency: product
            .price
            .as_ref()
            .and_then(|price| price.currency.clone()),
        image_available: !product.images.is_empty(),
    }
}

fn newsletter_info_from(
    metadata: &whatsapp_rust::NewsletterMetadata,
) -> Result<NewsletterInfo, WaError> {
    let jid = core_jid(&metadata.jid.to_string())
        .ok_or_else(|| WaError::Upstream("newsletter jid is invalid".to_owned()))?;
    Ok(NewsletterInfo {
        jid,
        name: Some(metadata.name.clone()),
        description: metadata.description.clone(),
        subscribers: Some(metadata.subscriber_count),
    })
}

#[cfg(test)]
mod catalog_pager_tests {
    use super::*;

    fn product(id: &str) -> CatalogProduct {
        CatalogProduct {
            product_id: id.to_owned(),
            name: format!("product {id}"),
            price_amount_1000: None,
            currency: None,
            image_available: false,
        }
    }

    #[test]
    fn sticker_message_carries_the_upload_fields() {
        let message = sticker_message(
            "https://example.invalid/sticker".to_owned(),
            "/direct/sticker".to_owned(),
            vec![7u8; 32],
            vec![8u8; 32],
            vec![9u8; 32],
            1234,
            1_700_000_000,
        );
        let sticker = message
            .sticker_message
            .as_option()
            .expect("sticker message must be set");
        assert_eq!(sticker.mimetype.as_deref(), Some("image/webp"));
        assert_eq!(
            sticker.url.as_deref(),
            Some("https://example.invalid/sticker")
        );
        assert_eq!(sticker.media_key.as_deref(), Some(vec![7u8; 32].as_slice()));
        assert_eq!(sticker.file_length, Some(1234));
    }

    #[test]
    fn detect_edit_reads_a_protocol_message_edit() {
        use whatsapp_rust::wacore::types::message::EditAttribute;
        let mut edited = wa::Message::default();
        edited.conversation = Some("edited wording".to_owned());
        let mut protocol = wa::message::ProtocolMessage::default();
        protocol.r#type = Some(wa::message::protocol_message::Type::MESSAGE_EDIT);
        let mut key = wa::MessageKey::default();
        key.id = Some("m1".to_owned());
        protocol.key = MessageField::some(key);
        protocol.edited_message = MessageField::some(edited);
        protocol.timestamp_ms = Some(1_700_000_300_900);
        let mut msg = wa::Message::default();
        msg.protocol_message = MessageField::some(protocol);
        let (target, body, edit_ts_ms) = detect_edit(&msg, &EditAttribute::Empty, "edit-1");
        assert_eq!(target, Some(MessageId("m1".to_owned())));
        assert_eq!(body.as_deref(), Some("edited wording"));
        assert_eq!(
            edit_ts_ms,
            Some(1_700_000_300_900),
            "the protocol edit timestamp is the ordering key"
        );
    }

    #[test]
    fn detect_edit_reports_a_removed_media_caption_as_an_empty_body() {
        use whatsapp_rust::wacore::types::message::EditAttribute;
        // A readable protocol edit of an image whose caption was
        // removed: the edited message carries the image and no
        // caption. That is a removal, not an unreadable edit: the
        // body is the empty string.
        let mut edited = wa::Message::default();
        edited.image_message = MessageField::some(wa::message::ImageMessage::default());
        let mut protocol = wa::message::ProtocolMessage::default();
        protocol.r#type = Some(wa::message::protocol_message::Type::MESSAGE_EDIT);
        let mut key = wa::MessageKey::default();
        key.id = Some("m1".to_owned());
        protocol.key = MessageField::some(key);
        protocol.edited_message = MessageField::some(edited);
        protocol.timestamp_ms = Some(1_700_000_300_900);
        let mut msg = wa::Message::default();
        msg.protocol_message = MessageField::some(protocol);
        let (target, body, _) = detect_edit(&msg, &EditAttribute::Empty, "edit-1");
        assert_eq!(target, Some(MessageId("m1".to_owned())));
        assert_eq!(
            body.as_deref(),
            Some(""),
            "a removed caption is an empty body, not a bodyless edit"
        );
    }

    #[test]
    fn detect_edit_reports_a_removed_caption_in_the_stanza_form_as_an_empty_body() {
        use whatsapp_rust::wacore::types::message::EditAttribute;
        // The stanza form of the same removal: the delivery is
        // the edited message itself under its own id, carrying
        // media and no caption.
        let mut msg = wa::Message::default();
        msg.image_message = MessageField::some(wa::message::ImageMessage::default());
        let (target, body, _) = detect_edit(&msg, &EditAttribute::MessageEdit, "m1");
        assert_eq!(target, Some(MessageId("m1".to_owned())));
        assert_eq!(
            body.as_deref(),
            Some(""),
            "a removed caption in the stanza form is an empty body, not a bodyless edit"
        );
        // Without the edit attribute the same delivery is not an
        // edit at all.
        let (target, _, _) = detect_edit(&msg, &EditAttribute::Empty, "m1");
        assert_eq!(target, None);
    }

    #[test]
    fn edited_media_reads_the_media_of_a_protocol_edit() {
        let mut edited = wa::Message::default();
        let mut image = wa::message::ImageMessage::default();
        image.mimetype = Some("image/jpeg".to_owned());
        image.file_length = Some(4321);
        edited.image_message = MessageField::some(image);
        let mut protocol = wa::message::ProtocolMessage::default();
        protocol.r#type = Some(wa::message::protocol_message::Type::MESSAGE_EDIT);
        protocol.edited_message = MessageField::some(edited);
        let mut msg = wa::Message::default();
        msg.protocol_message = MessageField::some(protocol);
        let (kind, meta) = edited_media(&msg).expect("the nested image must be read");
        assert_eq!(kind, MessageKind::Image);
        assert_eq!(meta.kind, MessageKind::Image);
        assert_eq!(meta.mime.as_deref(), Some("image/jpeg"));
        assert_eq!(meta.size_bytes, Some(4321));
        let plain = wa::Message::default();
        assert!(edited_media(&plain).is_none());
    }

    #[test]
    fn protocol_edit_timestamp_ms_reads_the_outgoing_edit_key() {
        let mut protocol = wa::message::ProtocolMessage::default();
        protocol.r#type = Some(wa::message::protocol_message::Type::MESSAGE_EDIT);
        protocol.timestamp_ms = Some(1_700_000_300_900);
        let mut msg = wa::Message::default();
        msg.protocol_message = MessageField::some(protocol);
        assert_eq!(
            protocol_edit_timestamp_ms(&msg),
            Some(1_700_000_300_900),
            "an outgoing protocol edit reports its own ordering key"
        );
        let plain = wa::Message::default();
        assert_eq!(protocol_edit_timestamp_ms(&plain), None);
    }

    #[test]
    fn detect_edit_reads_the_stanza_edit_attribute_as_a_self_edit() {
        use whatsapp_rust::wacore::types::message::EditAttribute;
        let mut msg = wa::Message::default();
        msg.conversation = Some("edited wording".to_owned());
        let (target, body, edit_ts_ms) = detect_edit(&msg, &EditAttribute::MessageEdit, "m1");
        assert_eq!(target, Some(MessageId("m1".to_owned())));
        assert_eq!(body, None, "the body is the message body itself");
        assert_eq!(edit_ts_ms, None, "the stanza form carries no finer key");
        let (target, _, _) = detect_edit(&msg, &EditAttribute::Empty, "m1");
        assert_eq!(target, None, "a plain delivery carries no edit signal");
    }

    #[test]
    fn detect_edit_names_the_target_of_a_secret_encrypted_edit() {
        use whatsapp_rust::wacore::types::message::EditAttribute;
        let mut secret = wa::message::SecretEncryptedMessage::default();
        let mut key = wa::MessageKey::default();
        key.remote_jid = Some("6281234567890@s.whatsapp.net".to_owned());
        key.from_me = Some(false);
        key.id = Some("m1".to_owned());
        secret.target_message_key = MessageField::some(key);
        secret.enc_payload = Some(vec![7u8; 32]);
        secret.enc_iv = Some(vec![3u8; 12]);
        secret.secret_enc_type =
            Some(wa::message::secret_encrypted_message::SecretEncType::MESSAGE_EDIT);
        let mut msg = wa::Message::default();
        msg.secret_encrypted_message = MessageField::some(secret);
        let (target, body, _) = detect_edit(&msg, &EditAttribute::MessageEdit, "edit-9");
        assert_eq!(target, Some(MessageId("m1".to_owned())));
        assert_eq!(
            body, None,
            "an encrypted edit carries no readable body for the caller"
        );
    }

    #[test]
    fn pager_walks_pages_until_no_cursor() {
        let mut pager = CatalogPager::new();
        let mut products = Vec::new();
        assert_eq!(pager.next_cursor(), None);
        let more = pager
            .observe_page(&mut products, vec![product("a")], Some("c1".to_owned()))
            .unwrap_or(false);
        assert!(more);
        assert_eq!(pager.next_cursor(), Some("c1"));
        let more = pager
            .observe_page(&mut products, vec![product("b")], None)
            .unwrap_or(true);
        assert!(!more);
        assert_eq!(products.len(), 2);
    }

    #[test]
    fn pager_treats_an_empty_cursor_as_the_end() {
        let mut pager = CatalogPager::new();
        let mut products = Vec::new();
        let more = pager
            .observe_page(&mut products, vec![product("a")], Some(String::new()))
            .unwrap_or(true);
        assert!(!more);
        assert_eq!(products.len(), 1);
    }

    #[test]
    fn pager_rejects_a_repeated_cursor() {
        let mut pager = CatalogPager::new();
        let mut products = Vec::new();
        let _ = pager.observe_page(&mut products, vec![product("a")], Some("c1".to_owned()));
        let _ = pager.observe_page(&mut products, vec![product("b")], Some("c2".to_owned()));
        let err = pager.observe_page(&mut products, vec![product("c")], Some("c1".to_owned()));
        assert!(
            matches!(err, Err(WaError::Upstream(_))),
            "a repeated cursor must be an upstream error, got {err:?}"
        );
    }

    #[test]
    fn pager_deduplicates_products_by_id() {
        let mut pager = CatalogPager::new();
        let mut products = Vec::new();
        let _ = pager.observe_page(
            &mut products,
            vec![product("a"), product("b")],
            Some("c1".to_owned()),
        );
        let _ = pager.observe_page(&mut products, vec![product("b"), product("c")], None);
        let ids: Vec<&str> = products.iter().map(|p| p.product_id.as_str()).collect();
        assert_eq!(ids, ["a", "b", "c"]);
    }

    #[test]
    fn pager_fails_instead_of_truncating_at_the_page_cap() {
        let mut pager = CatalogPager::new();
        let mut products = Vec::new();
        let mut outcome = Ok(true);
        for page in 0..MAX_CATALOG_PAGES {
            outcome = pager.observe_page(
                &mut products,
                vec![product(&format!("p{page}"))],
                Some(format!("cursor-{page}")),
            );
            if outcome.is_err() {
                assert_eq!(
                    page + 1,
                    MAX_CATALOG_PAGES,
                    "only the last allowed page may fail this way"
                );
                break;
            }
        }
        match outcome {
            Err(WaError::Upstream(message)) => {
                assert!(
                    message.contains("truncated"),
                    "the error must say the catalog was truncated: {message}"
                );
            }
            other => panic!("reaching the cap with a pending cursor must fail, got {other:?}"),
        }
    }
}

#[cfg(all(test, unix))]
mod session_db_guard_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use whandlr_core::SessionId;

    fn setup(name: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let base = std::path::PathBuf::from(format!(
            "/tmp/whandlr-up-guard-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let session_dir = base.join("sessions").join("s1");
        std::fs::create_dir_all(&session_dir).unwrap();
        let victim = base.join("victim.db");
        std::fs::write(&victim, "VICTIM-ORIGINAL").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        (base, session_dir, victim)
    }

    fn cfg(session_dir: std::path::PathBuf) -> AdapterConfig {
        AdapterConfig {
            session_id: SessionId::new("s1").unwrap(),
            data_dir: session_dir,
            device_os_name: "whandlr".to_owned(),
        }
    }

    fn assert_victim_intact(victim: &Path) {
        assert_eq!(std::fs::read(victim).unwrap(), b"VICTIM-ORIGINAL");
        let mode = std::fs::metadata(victim).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "the victim file mode must not change");
    }

    async fn connect_timed(
        adapter: &mut UpstreamAdapter,
    ) -> Result<Result<(), WaError>, tokio::time::error::Elapsed> {
        let sink: EventSink = Arc::new(|_| {});
        tokio::time::timeout(std::time::Duration::from_secs(10), adapter.connect(sink)).await
    }

    #[tokio::test]
    async fn upstream_connect_refuses_a_symlinked_session_db() {
        let (base, session_dir, victim) = setup("symlink");
        std::os::unix::fs::symlink(&victim, session_dir.join("session.db")).unwrap();
        let mut adapter = UpstreamAdapter::new(cfg(session_dir));
        let result = connect_timed(&mut adapter).await;
        let _ = adapter.shutdown().await;
        let result = result.expect("connect must refuse a symlinked session.db, not hang");
        assert!(
            matches!(result, Err(WaError::Upstream(_))),
            "a symlinked session.db must be refused, got {result:?}"
        );
        assert_victim_intact(&victim);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn upstream_connect_refuses_a_hardlinked_session_db() {
        let (base, session_dir, victim) = setup("hardlink");
        std::fs::hard_link(&victim, session_dir.join("session.db")).unwrap();
        let mut adapter = UpstreamAdapter::new(cfg(session_dir));
        let result = connect_timed(&mut adapter).await;
        let _ = adapter.shutdown().await;
        let result = result.expect("connect must refuse a hardlinked session.db, not hang");
        assert!(
            matches!(result, Err(WaError::Upstream(_))),
            "a hardlinked session.db must be refused, got {result:?}"
        );
        assert_victim_intact(&victim);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn upstream_connect_refuses_a_fifo_session_db_without_hanging() {
        let (base, session_dir, _victim) = setup("fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(session_dir.join("session.db"))
            .status()
            .unwrap();
        assert!(status.success());
        let mut adapter = UpstreamAdapter::new(cfg(session_dir));
        let result = connect_timed(&mut adapter).await;
        let _ = adapter.shutdown().await;
        let result = result.expect("connect must refuse a FIFO session.db quickly, not hang");
        assert!(
            matches!(result, Err(WaError::Upstream(_))),
            "a FIFO session.db must be refused, got {result:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn upstream_connect_with_no_session_db_still_starts() {
        let (base, session_dir, _victim) = setup("normal");
        let mut adapter = UpstreamAdapter::new(cfg(session_dir.clone()));
        let result = connect_timed(&mut adapter).await;
        let _ = adapter.shutdown().await;
        let result = result.expect("a normal connect must not hang");
        assert!(
            result.is_ok(),
            "a normal connect must start, got {result:?}"
        );
        assert!(
            session_dir.join("session.db").is_file(),
            "the upstream store must create session.db in the session dir"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(jid: &str, code: Option<&str>) -> (String, Option<String>) {
        (jid.to_owned(), code.map(str::to_owned))
    }

    #[test]
    fn participant_add_all_members_is_a_typed_error() {
        let failures = vec![failure("123@s.whatsapp.net", Some("304"))];
        let err = participant_add_error(&failures, false).expect("typed error");
        assert!(matches!(err, WaError::Validation(_)));
        assert!(err.to_string().contains("already a member"));
    }

    #[test]
    fn participant_add_member_failure_with_a_success_is_ok() {
        let failures = vec![failure("123@s.whatsapp.net", Some("304"))];
        assert!(participant_add_error(&failures, true).is_none());
    }

    #[test]
    fn participant_add_other_failures_are_reported() {
        let failures = vec![failure("123@s.whatsapp.net", Some("403"))];
        let err = participant_add_error(&failures, true).expect("reported error");
        assert!(matches!(err, WaError::Upstream(_)));
        assert!(err.to_string().contains("123@s.whatsapp.net"));
    }

    #[test]
    fn participant_add_without_failures_is_ok() {
        assert!(participant_add_error(&[], false).is_none());
    }

    #[test]
    fn lid_participant_with_phone_number_converts_to_pn_jid() {
        let mut participant = whatsapp_rust::GroupParticipant::new(
            "111222333444@lid".parse().expect("lid jid parses"),
        );
        participant.phone_number =
            Some("15550100001@s.whatsapp.net".parse().expect("pn jid parses"));
        participant.participant_type = whatsapp_rust::ParticipantType::Admin;
        let converted = group_participant_from_upstream(&participant)
            .expect("lid participant with a phone number converts");
        assert_eq!(converted.jid.as_str(), "15550100001@s.whatsapp.net");
        assert!(converted.is_admin, "admin flag must survive conversion");
        assert!(!converted.is_super_admin);
    }

    #[test]
    fn pn_participant_converts_unchanged() {
        let participant = whatsapp_rust::GroupParticipant::new(
            "15550100002@s.whatsapp.net".parse().expect("pn jid parses"),
        );
        let converted =
            group_participant_from_upstream(&participant).expect("pn participant converts");
        assert_eq!(converted.jid.as_str(), "15550100002@s.whatsapp.net");
        assert!(!converted.is_admin);
        assert!(!converted.is_super_admin);
    }

    #[test]
    fn lid_participant_without_phone_number_stays_lid() {
        let participant = whatsapp_rust::GroupParticipant::new(
            "111222333444@lid".parse().expect("lid jid parses"),
        );
        let converted =
            group_participant_from_upstream(&participant).expect("lid participant converts");
        assert_eq!(converted.jid.as_str(), "111222333444@lid");
    }
}
