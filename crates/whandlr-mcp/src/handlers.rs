//! Dispatch of tools/call requests to the daemon.
//!
//! Read results that carry text written by other WhatsApp users (message
//! bodies, names, subjects, about texts, descriptions, product names) are
//! wrapped as untrusted data with a per call nonce before they leave the
//! server. Write tools follow the daemon write classes: Light writes go
//! straight through, Confirmed and Confirmed send writes collect an
//! elicitation confirmation first when the client supports it, and pass
//! confirmed=false to the daemon when it does not.

use serde_json::{json, Value};
use std::sync::Arc;
use whandlr_core::{
    wrap_untrusted, CatalogProduct, ChatSummary, Confirmation, Jid, MessageId, MessageKind,
    NormalizedMessage, OperationId, SessionId,
};
use whandlr_policy::Caller;
use whandlr_session::SessionView;

use crate::{
    elicit_action, elicit_action_l4, elicit_confirmation, BackendError, McpSession, Shared,
};

pub(crate) fn new_nonce() -> String {
    uuid::Uuid::new_v4()
        .simple()
        .to_string()
        .chars()
        .take(8)
        .collect()
}

pub(crate) fn wrap_field(value: &mut Value, key: &str, field: &str, nonce: &str) {
    if let Some(obj) = value.as_object_mut() {
        if let Some(Value::String(text)) = obj.get(key) {
            let wrapped = wrap_untrusted(nonce, field, text);
            obj.insert(key.to_owned(), Value::String(wrapped));
        }
    }
}

/// Wrap the free text fields another party can control on a serialized
/// object (contact info, newsletter info, own info, group info, ...).
fn wrap_party_text(value: &mut Value, nonce: &str) {
    for key in [
        "name",
        "push_name",
        "display_name",
        "subject",
        "about",
        "description",
        "status",
    ] {
        wrap_field(value, key, "name", nonce);
    }
}

fn message_json(message: &NormalizedMessage, nonce: &str) -> Value {
    let mut value = serde_json::to_value(message).unwrap_or(Value::Null);
    wrap_field(&mut value, "body", "body", nonce);
    value
}

fn messages_json(messages: &[NormalizedMessage], nonce: &str) -> Value {
    Value::Array(messages.iter().map(|m| message_json(m, nonce)).collect())
}

fn chat_json(chat: &ChatSummary, nonce: &str) -> Value {
    let mut value = serde_json::to_value(chat).unwrap_or(Value::Null);
    wrap_field(&mut value, "name", "name", nonce);
    wrap_field(&mut value, "last_preview", "preview", nonce);
    value
}

fn chats_json(chats: &[ChatSummary], nonce: &str) -> Value {
    Value::Array(chats.iter().map(|chat| chat_json(chat, nonce)).collect())
}

fn products_json(products: &[CatalogProduct], nonce: &str) -> Value {
    let mut value = serde_json::to_value(products).unwrap_or(Value::Null);
    if let Some(items) = value.as_array_mut() {
        for item in items {
            wrap_field(item, "name", "name", nonce);
        }
    }
    value
}

pub(crate) fn session_json(view: &SessionView) -> Value {
    json!({
        "account_id": view.id.as_str(),
        "own_jid": view.own_jid.as_ref().map(|jid| jid.as_str()),
        "owner_jid": view.owner_jid.as_ref().map(|jid| jid.masked()),
        "state": view.state.name(),
        "connected": view.state.name() == "online",
        "needs_repair": view.needs_repair,
        "unread_count": view.unread_count,
        "writes_enabled": view.writes_enabled,
        "autostart": view.autostart
    })
}

pub(crate) struct Args(pub Value);

impl Args {
    pub fn str_required(&self, key: &str) -> Result<String, BackendError> {
        self.0
            .get(key)
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
            .map(ToOwned::to_owned)
            .ok_or_else(|| BackendError::validation(format!("missing or invalid argument: {key}")))
    }
    pub fn str_optional(&self, key: &str) -> Result<Option<String>, BackendError> {
        match self.0.get(key) {
            None => Ok(None),
            Some(Value::String(text)) if text.is_empty() => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(BackendError::validation(format!(
                "argument must be a string: {key}"
            ))),
        }
    }
    pub fn bool_or(&self, key: &str, fallback: bool) -> Result<bool, BackendError> {
        match self.0.get(key) {
            None => Ok(fallback),
            Some(Value::Bool(value)) => Ok(*value),
            Some(_) => Err(BackendError::validation(format!(
                "argument must be a boolean: {key}"
            ))),
        }
    }
    pub fn bool_required(&self, key: &str) -> Result<bool, BackendError> {
        self.0
            .get(key)
            .and_then(Value::as_bool)
            .ok_or_else(|| BackendError::validation(format!("missing or invalid argument: {key}")))
    }
    pub fn limit(&self, key: &str, fallback: usize) -> Result<usize, BackendError> {
        // The shared limit rule from whandlr-core: missing, zero, or
        // negative falls back to the surface default; above the maximum
        // clamps to the maximum. See docs/pagination.md. A present value
        // that is not a JSON integer is a validation error, like every
        // other argument parser here, instead of silently falling back.
        let requested = match self.0.get(key) {
            None => None,
            Some(Value::Number(raw)) if raw.is_i64() => raw.as_i64(),
            Some(Value::Number(raw)) if raw.is_u64() => raw
                .as_u64()
                .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
            Some(_) => {
                return Err(BackendError::validation(format!(
                    "argument must be an integer: {key}"
                )))
            }
        };
        Ok(whandlr_core::effective_limit(requested, fallback))
    }
    pub fn cursor(&self) -> Result<Option<String>, BackendError> {
        self.str_optional("cursor")
    }
    pub fn i64_optional(&self, key: &str) -> Result<Option<i64>, BackendError> {
        match self.0.get(key) {
            None => Ok(None),
            Some(value) => value.as_i64().map(Some).ok_or_else(|| {
                BackendError::validation(format!("argument must be an integer: {key}"))
            }),
        }
    }
    pub fn u64_or(&self, key: &str, fallback: u64) -> Result<u64, BackendError> {
        match self.0.get(key) {
            None => Ok(fallback),
            Some(value) => value.as_u64().ok_or_else(|| {
                BackendError::validation(format!("argument must be a non-negative integer: {key}"))
            }),
        }
    }
    pub fn u32_required(&self, key: &str) -> Result<u32, BackendError> {
        let raw = self.0.get(key).and_then(Value::as_u64).ok_or_else(|| {
            BackendError::validation(format!("missing or invalid argument: {key}"))
        })?;
        u32::try_from(raw)
            .map_err(|_| BackendError::validation(format!("argument out of range: {key}")))
    }
    pub fn u32_optional(&self, key: &str) -> Result<Option<u32>, BackendError> {
        match self.0.get(key) {
            None => Ok(None),
            Some(value) => {
                let raw = value.as_u64().ok_or_else(|| {
                    BackendError::validation(format!(
                        "argument must be a non-negative integer: {key}"
                    ))
                })?;
                u32::try_from(raw)
                    .map(Some)
                    .map_err(|_| BackendError::validation(format!("argument out of range: {key}")))
            }
        }
    }
    pub fn f64_required(&self, key: &str) -> Result<f64, BackendError> {
        self.0
            .get(key)
            .and_then(Value::as_f64)
            .ok_or_else(|| BackendError::validation(format!("missing or invalid argument: {key}")))
    }
    pub fn f64_optional(&self, key: &str) -> Result<Option<f64>, BackendError> {
        match self.0.get(key) {
            None => Ok(None),
            Some(value) => value.as_f64().map(Some).ok_or_else(|| {
                BackendError::validation(format!("argument must be a number: {key}"))
            }),
        }
    }
    pub fn str_array(&self, key: &str) -> Result<Vec<String>, BackendError> {
        match self.0.get(key) {
            None => Ok(Vec::new()),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| {
                    item.as_str().map(ToOwned::to_owned).ok_or_else(|| {
                        BackendError::validation(format!(
                            "argument must be an array of strings: {key}"
                        ))
                    })
                })
                .collect(),
            Some(_) => Err(BackendError::validation(format!(
                "argument must be an array of strings: {key}"
            ))),
        }
    }
    pub fn account(&self) -> Result<SessionId, BackendError> {
        let raw = self.str_required("account_id")?;
        SessionId::new(&raw)
            .map_err(|_| BackendError::validation(format!("invalid account_id: {raw}")))
    }
    pub fn jid(&self, key: &str) -> Result<Jid, BackendError> {
        let raw = self.str_required(key)?;
        Jid::parse(&raw).map_err(|_| BackendError::validation(format!("invalid {key}: {raw}")))
    }
    pub fn jid_optional(&self, key: &str) -> Result<Option<Jid>, BackendError> {
        match self.str_optional(key)? {
            Some(raw) => Jid::parse(&raw)
                .map(Some)
                .map_err(|_| BackendError::validation(format!("invalid {key}: {raw}"))),
            None => Ok(None),
        }
    }
    pub fn jid_array(&self, key: &str) -> Result<Vec<Jid>, BackendError> {
        let mut out = Vec::new();
        for raw in self.str_array(key)? {
            out.push(
                Jid::parse(&raw)
                    .map_err(|_| BackendError::validation(format!("invalid {key} entry: {raw}")))?,
            );
        }
        Ok(out)
    }
    pub fn message_id(&self, key: &str) -> Result<MessageId, BackendError> {
        Ok(MessageId(self.str_required(key)?))
    }
    pub fn operation(&self) -> Result<OperationId, BackendError> {
        let raw = self.str_required("operation_id")?;
        OperationId::parse(&raw)
            .map_err(|_| BackendError::validation("operation_id must be a UUID".to_owned()))
    }
    /// The (account, chat) pair most chat scoped tools need.
    pub fn account_chat(&self) -> Result<(SessionId, Jid), BackendError> {
        Ok((self.account()?, self.jid("chat_jid")?))
    }
    /// The (account, group) pair most group scoped tools need.
    pub fn account_group(&self) -> Result<(SessionId, Jid), BackendError> {
        Ok((self.account()?, self.jid("group_jid")?))
    }
}

fn tool_ok(value: Value) -> Value {
    json!({ "content": [{ "type": "text", "text": value.to_string() }], "structuredContent": value, "isError": false })
}

fn tool_err(err: &BackendError) -> Value {
    let body = json!({ "code": err.code, "message": err.message });
    json!({ "content": [{ "type": "text", "text": body.to_string() }], "isError": true })
}

/// Parse the optional `media_kind` argument strictly.
///
/// Takes the raw JSON value so an absent key stays distinguishable from
/// a present but invalid one. An absent key returns `None`, meaning no
/// kind override: the daemon infers the kind from the file extension, as
/// the tool schema documents. A present value must be one of the known
/// kind names. Anything else is a validation error, including an empty
/// string and a non-string value, so a typo or a mistyped value fails
/// loudly instead of silently dropping the caller's kind filter.
fn media_kind(raw: Option<&Value>) -> Result<Option<MessageKind>, BackendError> {
    match raw {
        None => Ok(None),
        Some(Value::String(text)) => match text.as_str() {
            "image" => Ok(Some(MessageKind::Image)),
            "video" => Ok(Some(MessageKind::Video)),
            "audio" => Ok(Some(MessageKind::Audio)),
            "document" => Ok(Some(MessageKind::Document)),
            "sticker" => Ok(Some(MessageKind::Sticker)),
            other => Err(BackendError::validation(format!(
                "unknown media_kind: {other}"
            ))),
        },
        Some(other) => Err(BackendError::validation(format!(
            "unknown media_kind: {other}"
        ))),
    }
}

fn ok_flag(key: &str) -> Value {
    json!({ key: true })
}

/// Parse the `presence_send_typing` state argument strictly.
///
/// Takes the raw JSON value so an absent key stays distinguishable from
/// a present but invalid one. Returns the `composing` flag for
/// `daemon.send_typing`: `true` for composing, `false` for paused. An
/// absent state defaults to composing, as the tool schema documents.
/// `paused`, `stopped`, and `stop` all map to paused. Anything else is
/// a validation error, including an empty string and a non-string
/// value, so a typo such as `pause` fails loudly instead of silently
/// sending a composing indicator.
fn parse_typing_state(raw: Option<&Value>) -> Result<bool, BackendError> {
    match raw {
        None => Ok(true),
        Some(Value::String(text)) => match text.as_str() {
            "composing" => Ok(true),
            "paused" | "stopped" | "stop" => Ok(false),
            other => Err(BackendError::validation(format!(
                "invalid state: {other} (expected composing or paused)"
            ))),
        },
        Some(other) => Err(BackendError::validation(format!(
            "invalid state: {other} (expected composing or paused)"
        ))),
    }
}

/// Map a completed L4 double elicitation to the daemon confirmation.
/// Callers check `confirmed` first and fail with CONFIRMATION_REQUIRED
/// when it is false, so this is only reached after both stages passed.
fn l4_confirmation(_confirmed: bool) -> Confirmation {
    Confirmation::ElicitedDouble
}

fn to_value<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

pub(crate) async fn call_tool(
    shared: &Shared,
    caller: &Caller,
    session: Option<Arc<McpSession>>,
    params: &Value,
) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    // A present `arguments` value must be a JSON object. Anything else
    // is a validation error instead of silently behaving like {}.
    if let Some(arguments) = params.get("arguments") {
        if !arguments.is_object() {
            return tool_err(&BackendError::validation(
                "arguments must be an object".to_owned(),
            ));
        }
    }
    let args = Args(
        params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({})),
    );
    // additionalProperties: false, enforced at call time: a tool called
    // directly with undeclared arguments fails, even though its schema
    // already says so.
    let unknown = crate::tools::unknown_arguments(name, &args.0);
    if !unknown.is_empty() {
        return tool_err(&BackendError::validation(format!(
            "unknown argument(s) for tool {name}: {}",
            unknown.join(", ")
        )));
    }
    // The tools/list visibility rule, enforced at call time: a caller
    // who cannot write may not run a write tool by calling it directly,
    // bypassing the filtered list.
    if crate::tools::is_write_tool(name) && !crate::caller_can_write(shared, caller) {
        let err = BackendError::new(
            "WRITE_DISABLED",
            "writes are disabled for this caller, so write tools cannot be called",
        );
        // The daemon is never called on this path, so record the
        // denial here or the blocked write leaves no audit row. A
        // session caller keys the row to its own session, the key
        // `caller_can_write` checked; admin and local callers have
        // no session key and record nothing.
        if let Caller::Session(own) = caller {
            shared
                .daemon
                .record_denial_coded(caller, own, name, &err.code);
        }
        return tool_err(&err);
    }
    let nonce = new_nonce();
    let daemon = &shared.daemon;
    let outcome: Result<Value, BackendError> = async {
        match name {
            // ---- sessions and daemon -------------------------------------
            "session_list" => {
                let only_connected = args.bool_or("only_connected", false)?;
                let limit = args.limit("limit", whandlr_core::PAGE_DEFAULT_SESSIONS)?;
                let mut sessions: Vec<whandlr_session::SessionView> = daemon
                    .list_sessions(caller)?
                    .into_iter()
                    .filter(|view| !only_connected || view.state.name() == "online")
                    .collect();
                sessions.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
                let page = whandlr_core::paginate_by_key(sessions, limit, args.cursor()?.as_deref(),
                    |view| view.id.as_str().to_owned());
                let out: Vec<Value> = page.items.iter().map(session_json).collect();
                Ok(json!({ "sessions": out, "next_cursor": page.next_cursor }))
            }
            "session_get_status" => {
                let account = args.account()?;
                Ok(session_json(&daemon.session_status(caller, &account)?))
            }
            "session_get_health" => {
                let account = args.account()?;
                Ok(to_value(daemon.session_health(caller, &account)?))
            }
            "session_stop" => {
                let account = args.account()?;
                daemon.stop_session(caller, &account).await?;
                Ok(json!({ "account_id": account.as_str(), "stopped": true }))
            }
            "session_logout" => {
                let account = args.account()?;
                let confirmed = elicit_action_l4(shared, session.as_ref(), account.as_str(),
                    "log out session", account.as_str(),
                    "Logging out unlinks this device from WhatsApp. Stored credentials are dropped and the session must be paired again before it can reconnect.").await?;
                if !confirmed {
                    // Defer to the daemon gate: it checks access before
                    // confirmation, so a foreign or missing target gets
                    // its denial (and row), never a confirmation row
                    // keyed to a session the caller cannot access.
                    daemon
                        .logout_session(caller, &account, Confirmation::TypedExact(String::new()))
                        .await?;
                    return Err(BackendError::new("CONFIRMATION_REQUIRED", "logging out a session needs explicit confirmation first"));
                }
                daemon.logout_session(caller, &account, l4_confirmation(confirmed)).await?;
                Ok(json!({ "account_id": account.as_str(), "logged_out": true }))
            }
            "session_remove" => {
                let account = args.account()?;
                let retained_dir = args.bool_or("retained_dir", false)?;
                let (action, detail) = if retained_dir {
                    (
                        "delete retained session directory",
                        "Deleting the retained directory removes the stored credentials and data left behind for this removed session id. This cannot be undone.",
                    )
                } else {
                    (
                        "remove session",
                        "Removing a session deletes the session and all of its stored data from this daemon. This cannot be undone.",
                    )
                };
                let confirmed = elicit_action_l4(shared, session.as_ref(), account.as_str(),
                    action, account.as_str(), detail).await?;
                if !confirmed {
                    // Defer to the daemon gate, as in session_logout.
                    if retained_dir {
                        daemon
                            .remove_retained_session_dir(caller, &account, Confirmation::TypedExact(String::new()))
                            .await?;
                    } else {
                        daemon
                            .remove_session(caller, &account, Confirmation::TypedExact(String::new()))
                            .await?;
                    }
                    return Err(BackendError::new("CONFIRMATION_REQUIRED", "removing a session needs explicit confirmation first"));
                }
                if retained_dir {
                    daemon.remove_retained_session_dir(caller, &account, l4_confirmation(confirmed)).await?;
                } else {
                    daemon.remove_session(caller, &account, l4_confirmation(confirmed)).await?;
                }
                Ok(json!({ "account_id": account.as_str(), "removed": true }))
            }
            "daemon_get_status" => Ok(to_value(daemon.daemon_status(caller)?)),
            "daemon_doctor" => Ok(json!({ "checks": to_value(daemon.daemon_doctor(caller)?) })),
            // ---- chats ----------------------------------------------------
            "chat_list" => {
                let account = args.account()?;
                let limit = args.limit("limit", whandlr_core::PAGE_DEFAULT_CHATS)?;
                let page = daemon.list_chats_page(caller, &account, Some(limit as i64),
                    args.cursor()?.as_deref(),
                    args.bool_or("only_unread", false)?, args.str_optional("query")?.as_deref())?;
                Ok(json!({ "chats": chats_json(&page.items, &nonce), "next_cursor": page.next_cursor }))
            }
            "chat_get" => {
                let (account, chat) = args.account_chat()?;
                Ok(chat_json(&daemon.chat_get(caller, &account, &chat)?, &nonce))
            }
            "chat_archive" => {
                let (account, chat) = args.account_chat()?;
                let archived = args.bool_or("archived", true)?;
                daemon.chat_archive(caller, &account, &chat, archived).await?;
                Ok(json!({ "archived": archived }))
            }
            "chat_pin" => {
                let (account, chat) = args.account_chat()?;
                let pinned = args.bool_or("pinned", true)?;
                daemon.chat_pin(caller, &account, &chat, pinned).await?;
                Ok(json!({ "pinned": pinned }))
            }
            "chat_mute" => {
                let (account, chat) = args.account_chat()?;
                let muted = args.bool_or("muted", true)?;
                daemon.chat_mute(caller, &account, &chat, muted, args.i64_optional("until_unix_ms")?).await?;
                Ok(json!({ "muted": muted }))
            }
            "chat_lock" => {
                let (account, chat) = args.account_chat()?;
                let locked = args.bool_or("locked", true)?;
                daemon.chat_lock(caller, &account, &chat, locked).await?;
                Ok(json!({ "locked": locked }))
            }
            "chat_mark_unread" => {
                let (account, chat) = args.account_chat()?;
                let affected = daemon.chat_mark_unread(caller, &account, &chat).await?;
                Ok(json!({ "marked_unread": affected }))
            }
            "chat_delete" => {
                let (account, chat) = args.account_chat()?;
                let confirmed = elicit_action_l4(shared, session.as_ref(), account.as_str(),
                    "delete the chat with", &chat.masked(),
                    "Deleting the chat removes the conversation and its local history for this session.").await?;
                if !confirmed {
                    // Defer to the daemon gate, as in session_logout.
                    daemon
                        .chat_delete(caller, &account, &chat, Confirmation::TypedExact(String::new()))
                        .await?;
                    return Err(BackendError::new("CONFIRMATION_REQUIRED", "deleting a chat needs explicit confirmation first"));
                }
                daemon.chat_delete(caller, &account, &chat, l4_confirmation(confirmed)).await?;
                Ok(ok_flag("deleted"))
            }
            "chat_clear" => {
                let (account, chat) = args.account_chat()?;
                let confirmed = elicit_action_l4(shared, session.as_ref(), account.as_str(),
                    "clear the chat with", &chat.masked(),
                    "Clearing the chat removes all of its messages while keeping the chat itself.").await?;
                if !confirmed {
                    // Defer to the daemon gate, as in session_logout.
                    daemon
                        .chat_clear(caller, &account, &chat, Confirmation::TypedExact(String::new()))
                        .await?;
                    return Err(BackendError::new("CONFIRMATION_REQUIRED", "clearing a chat needs explicit confirmation first"));
                }
                let removed = daemon.chat_clear(caller, &account, &chat, l4_confirmation(confirmed)).await?;
                Ok(json!({ "cleared": removed }))
            }
            "chat_set_ephemeral" => {
                let (account, chat) = args.account_chat()?;
                let seconds = args.u32_required("duration_seconds")?;
                daemon.chat_set_ephemeral(caller, &account, &chat, seconds).await?;
                Ok(json!({ "duration_seconds": seconds }))
            }
            // ---- messages -------------------------------------------------
            "message_list_in_chat" => {
                let (account, chat) = args.account_chat()?;
                let limit = args.limit("limit", whandlr_core::PAGE_DEFAULT_MESSAGES)?;
                let cursor = args.cursor()?.or(args.str_optional("before_message_id")?);
                let page = daemon.list_messages_page(caller, &account, &chat, Some(limit as i64),
                    cursor.as_deref())?;
                Ok(json!({ "messages": messages_json(&page.items, &nonce), "next_cursor": page.next_cursor }))
            }
            "message_get" => {
                let (account, chat) = args.account_chat()?;
                let message_id = args.message_id("message_id")?;
                Ok(message_json(&daemon.message_get(caller, &account, &chat, &message_id)?, &nonce))
            }
            "message_search" => {
                let account = args.account()?;
                let query = args.str_required("query")?;
                let limit = args.limit("limit", whandlr_core::PAGE_DEFAULT_SEARCH)?;
                let chat = args.jid_optional("chat_jid")?;
                let sender = args.jid_optional("sender_jid")?;
                let page = daemon.search_page(caller, &account, &query, chat.as_ref(), sender.as_ref(),
                    args.i64_optional("after")?, args.i64_optional("before")?, Some(limit as i64),
                    args.cursor()?.as_deref())?;
                Ok(json!({ "messages": messages_json(&page.items, &nonce), "next_cursor": page.next_cursor }))
            }
            "message_list_unread" => {
                let account = args.account()?;
                let limit = args.limit("limit", whandlr_core::DEFAULT_PAGE_SIZE)?;
                let per_chat = args.limit("per_chat_limit", whandlr_core::DEFAULT_PER_CHAT_LIMIT)?;
                let groups = daemon.unread(caller, &account, limit, per_chat)?;
                let out: Vec<Value> = groups.iter().map(|group| json!({
                    "chat": chat_json(&group.chat, &nonce),
                    "messages": messages_json(&group.messages, &nonce)
                })).collect();
                Ok(json!({ "groups": out }))
            }
            "message_download_media" => {
                let (account, chat) = args.account_chat()?;
                let message_id = args.message_id("message_id")?;
                Ok(to_value(daemon.download_media(caller, &account, &chat, &message_id).await?))
            }
            "message_wait_new" => {
                let account = args.account()?;
                let chat = args.jid_optional("chat_jid")?;
                let timeout = args.u64_or("timeout_secs", 30)?;
                match daemon.wait_new_message(caller, &account, chat.as_ref(), timeout).await? {
                    Some(message) => Ok(json!({ "found": true, "message": message_json(&message, &nonce) })),
                    None => Ok(json!({ "found": false, "message": Value::Null })),
                }
            }
            "message_send_text" => {
                let (account, chat) = args.account_chat()?;
                let text = args.str_required("text")?;
                let operation = args.operation()?;
                let confirmed = elicit_confirmation(shared, session.as_ref(), account.as_str(), &chat, &text).await?;
                let receipt = daemon.send_text(caller, &account, &operation, &chat, &text, confirmed).await?;
                Ok(to_value(receipt))
            }
            "message_send_media" => {
                let (account, chat) = args.account_chat()?;
                let media_path = args.str_required("media_path")?;
                let caption = args.str_optional("caption")?;
                let operation = args.operation()?;
                let kind = media_kind(args.0.get("media_kind"))?;
                let content = match &caption {
                    Some(caption) => format!("[media file {media_path}] {caption}"),
                    None => format!("[media file {media_path}]"),
                };
                let confirmed = elicit_confirmation(shared, session.as_ref(), account.as_str(), &chat, &content).await?;
                let receipt = daemon.send_media(caller, &account, &operation, &chat, &media_path, kind, caption.as_deref(), confirmed).await?;
                Ok(to_value(receipt))
            }
            "message_send_reply" => {
                let (account, chat) = args.account_chat()?;
                let message_id = args.message_id("message_id")?;
                let text = args.str_required("text")?;
                let operation = args.operation()?;
                let confirmed = elicit_confirmation(shared, session.as_ref(), account.as_str(), &chat, &text).await?;
                let receipt = daemon.send_reply(caller, &account, &operation, &chat, &message_id, &text, confirmed).await?;
                Ok(to_value(receipt))
            }
            "message_send_reaction" => {
                let (account, chat) = args.account_chat()?;
                let message_id = args.message_id("message_id")?;
                let emoji = args.str_required("emoji")?;
                // The daemon treats reactions as Light writes and takes no
                // operation id; the catalog argument is accepted and unused.
                let _ = args.operation()?;
                daemon.send_reaction(caller, &account, &chat, &message_id, &emoji).await?;
                Ok(ok_flag("reacted"))
            }
            "message_mark_read" => {
                let (account, chat) = args.account_chat()?;
                let ids: Vec<MessageId> = args.str_array("message_ids")?.into_iter().map(MessageId).collect();
                // Accepted for catalog compatibility; the daemon mark_read
                // call takes no operation id.
                let marked = daemon.mark_read(caller, &account, &chat, &ids).await?;
                Ok(json!({ "marked_message_ids": to_value(marked) }))
            }
            "message_send_location" => {
                let (account, chat) = args.account_chat()?;
                let latitude = args.f64_required("latitude")?;
                let longitude = args.f64_required("longitude")?;
                let name = args.str_optional("name")?;
                let operation = args.operation()?;
                let content = match &name {
                    Some(name) => format!("[location {name}] {latitude}, {longitude}"),
                    None => format!("[location] {latitude}, {longitude}"),
                };
                let confirmed = elicit_confirmation(shared, session.as_ref(), account.as_str(), &chat, &content).await?;
                let receipt = daemon.send_location(caller, &account, &operation, &chat, latitude, longitude, name.as_deref(), confirmed).await?;
                Ok(to_value(receipt))
            }
            "message_send_contact" => {
                let (account, chat) = args.account_chat()?;
                let display_name = args.str_required("display_name")?;
                let phone = args.str_required("phone")?;
                let operation = args.operation()?;
                let content = format!("[contact card] {display_name} ({phone})");
                let confirmed = elicit_confirmation(shared, session.as_ref(), account.as_str(), &chat, &content).await?;
                let receipt = daemon.send_contact_card(caller, &account, &operation, &chat, &display_name, &phone, confirmed).await?;
                Ok(to_value(receipt))
            }
            "message_send_sticker" => {
                let (account, chat) = args.account_chat()?;
                let media_path = args.str_required("media_path")?;
                let operation = args.operation()?;
                let content = format!("[sticker file {media_path}]");
                let confirmed = elicit_confirmation(shared, session.as_ref(), account.as_str(), &chat, &content).await?;
                let receipt = daemon.send_media(caller, &account, &operation, &chat, &media_path, Some(MessageKind::Sticker), None, confirmed).await?;
                Ok(to_value(receipt))
            }
            "message_edit" => {
                let (account, chat) = args.account_chat()?;
                let message_id = args.message_id("message_id")?;
                let text = args.str_required("text")?;
                let operation = args.operation()?;
                let content = format!("[edit message] {text}");
                let confirmed = elicit_confirmation(shared, session.as_ref(), account.as_str(), &chat, &content).await?;
                let receipt = daemon.edit_message(caller, &account, &operation, &chat, &message_id, &text, confirmed).await?;
                Ok(to_value(receipt))
            }
            "message_revoke" => {
                let (account, chat) = args.account_chat()?;
                let message_id = args.message_id("message_id")?;
                let operation = args.operation()?;
                let confirmed = elicit_action_l4(shared, session.as_ref(), account.as_str(),
                    "revoke a message in the chat with", &chat.masked(),
                    "Revoking deletes the message for everyone in the chat.").await?;
                if !confirmed {
                    // Defer to the daemon gate, as in session_logout.
                    daemon
                        .revoke_message(
                            caller,
                            &account,
                            &operation,
                            &chat,
                            &message_id,
                            Confirmation::TypedExact(String::new()),
                        )
                        .await?;
                    return Err(BackendError::new("CONFIRMATION_REQUIRED", "revoking a message needs explicit confirmation first"));
                }
                daemon.revoke_message(caller, &account, &operation, &chat, &message_id, l4_confirmation(confirmed)).await?;
                Ok(ok_flag("revoked"))
            }
            "message_pin" => {
                let (account, chat) = args.account_chat()?;
                let message_id = args.message_id("message_id")?;
                let pinned = args.bool_or("pinned", true)?;
                daemon.pin_message(caller, &account, &chat, &message_id, pinned, args.u32_optional("duration_days")?).await?;
                Ok(json!({ "pinned": pinned }))
            }
            "message_forward" => {
                let account = args.account()?;
                let from_chat = args.jid("from_chat_jid")?;
                let message_id = args.message_id("message_id")?;
                let to_chat = args.jid("to_chat_jid")?;
                let operation = args.operation()?;
                let content = format!("[forward a message from {}]", from_chat.masked());
                let confirmed = elicit_confirmation(shared, session.as_ref(), account.as_str(), &to_chat, &content).await?;
                let receipt = daemon.forward_message(caller, &account, &operation, &from_chat, &message_id, &to_chat, confirmed).await?;
                Ok(to_value(receipt))
            }
            "message_star" => {
                let (account, chat) = args.account_chat()?;
                let message_id = args.message_id("message_id")?;
                let starred = args.bool_or("starred", true)?;
                daemon.star_message(caller, &account, &chat, &message_id, starred).await?;
                Ok(json!({ "starred": starred }))
            }
            // ---- contacts and identity ------------------------------------
            "contact_search" => {
                let account = args.account()?;
                let query = args.str_required("query")?;
                let limit = args.limit("limit", whandlr_core::PAGE_DEFAULT_CONTACTS)?;
                let page = daemon.contact_search_page(caller, &account, Some(&query),
                    Some(limit as i64), args.cursor()?.as_deref())?;
                let needle = query.to_lowercase();
                let contacts: Vec<Value> = page.items.iter()
                    .filter(|chat| chat.jid.as_str().to_lowercase().contains(&needle)
                        || chat.name.as_deref().unwrap_or("").to_lowercase().contains(&needle))
                    .map(|chat| {
                        let mut contact = json!({
                            "jid": chat.jid.as_str(),
                            "display_name": chat.name.clone().unwrap_or_default()
                        });
                        wrap_field(&mut contact, "display_name", "name", &nonce);
                        contact
                    }).collect();
                Ok(json!({ "contacts": contacts, "next_cursor": page.next_cursor }))
            }
            "contact_check_registered" => {
                let account = args.account()?;
                let phone = args.str_required("phone")?;
                Ok(to_value(daemon.contact_check(caller, &account, &phone).await?))
            }
            "contact_get_info" => {
                let account = args.account()?;
                let contact = args.jid("contact_jid")?;
                let mut info = to_value(daemon.contact_info(caller, &account, &contact).await?);
                wrap_party_text(&mut info, &nonce);
                Ok(info)
            }
            "contact_get_about" => {
                let account = args.account()?;
                let contact = args.jid("contact_jid")?;
                let about = daemon.contact_about(caller, &account, &contact).await?;
                let wrapped = about.map(|text| wrap_untrusted(&nonce, "about", &text));
                Ok(json!({ "jid": contact.as_str(), "about": wrapped }))
            }
            "contact_get_profile_picture" => {
                let account = args.account()?;
                let contact = args.jid("contact_jid")?;
                let picture = daemon.contact_picture(caller, &account, &contact).await?;
                Ok(json!({ "jid": contact.as_str(), "profile_picture": picture }))
            }
            "contact_get_business_info" => {
                let account = args.account()?;
                let contact = args.jid("contact_jid")?;
                let mut profile = to_value(daemon.business_profile(caller, &account, &contact).await?);
                wrap_party_text(&mut profile, &nonce);
                Ok(profile)
            }
            "contact_list_devices" => {
                let account = args.account()?;
                let contact = args.jid("contact_jid")?;
                let devices = daemon.contact_devices(caller, &account, &contact).await?;
                let out: Vec<Value> = devices.iter().map(|jid| Value::String(jid.as_str().to_owned())).collect();
                Ok(json!({ "devices": out }))
            }
            "identity_get_own_info" => {
                let account = args.account()?;
                let mut info = to_value(daemon.identity_context(caller, &account).await?);
                wrap_party_text(&mut info, &nonce);
                Ok(info)
            }
            // ---- groups ----------------------------------------------------
            "group_list" => {
                let account = args.account()?;
                let limit = args.limit("limit", whandlr_core::PAGE_DEFAULT_GROUPS)?;
                let page = daemon.group_list_page(caller, &account, Some(limit as i64),
                    args.cursor()?.as_deref())?;
                Ok(json!({ "groups": chats_json(&page.items, &nonce), "next_cursor": page.next_cursor }))
            }
            "group_get_info" => {
                let (account, group) = args.account_group()?;
                let mut info = to_value(daemon.group_info(caller, &account, &group).await?);
                wrap_party_text(&mut info, &nonce);
                Ok(info)
            }
            "group_get_participants" => {
                let (account, group) = args.account_group()?;
                let participants = if args.bool_or("admins_only", false)? {
                    daemon.group_admins(caller, &account, &group).await?
                } else {
                    daemon.group_participants(caller, &account, &group).await?
                };
                Ok(json!({ "participants": to_value(participants) }))
            }
            "group_get_invite_link" => {
                let (account, group) = args.account_group()?;
                let link = daemon.group_invite_link(caller, &account, &group).await?;
                Ok(json!({ "invite_link": link }))
            }
            "group_create" => {
                let account = args.account()?;
                let subject = args.str_required("subject")?;
                let participants = args.jid_array("participant_jids")?;
                let confirmed = elicit_action(shared, session.as_ref(), account.as_str(),
                    "create a group", &subject,
                    &format!("The group starts with {} participant(s).", participants.len())).await?;
                let mut info = to_value(daemon.group_create(caller, &account, &subject, &participants, confirmed).await?);
                wrap_party_text(&mut info, &nonce);
                Ok(info)
            }
            "group_add_participants" => {
                let (account, group) = args.account_group()?;
                let participants = args.jid_array("participant_jids")?;
                let confirmed = elicit_action(shared, session.as_ref(), account.as_str(),
                    "add participants to the group", group.as_str(),
                    &format!("{} participant(s) will be added to the group and will see this account in it.", participants.len())).await?;
                daemon.group_add_participants(caller, &account, &group, &participants, confirmed).await?;
                Ok(ok_flag("added"))
            }
            "group_remove_participants" => {
                let (account, group) = args.account_group()?;
                let participants = args.jid_array("participant_jids")?;
                let confirmed = elicit_action_l4(shared, session.as_ref(), account.as_str(),
                    "remove participants from the group", group.as_str(),
                    &format!("{} participant(s) will be removed from the group.", participants.len())).await?;
                if !confirmed {
                    // Defer to the daemon gate, as in session_logout.
                    daemon
                        .group_remove_participants(
                            caller,
                            &account,
                            &group,
                            &participants,
                            Confirmation::TypedExact(String::new()),
                        )
                        .await?;
                    return Err(BackendError::new("CONFIRMATION_REQUIRED", "removing group participants needs explicit confirmation first"));
                }
                daemon.group_remove_participants(caller, &account, &group, &participants, l4_confirmation(confirmed)).await?;
                Ok(ok_flag("removed"))
            }
            "group_promote_participants" => {
                let (account, group) = args.account_group()?;
                let participants = args.jid_array("participant_jids")?;
                let confirmed = elicit_action(shared, session.as_ref(), account.as_str(),
                    "promote participants to group admin in", group.as_str(),
                    &format!("{} participant(s) will become group admins.", participants.len())).await?;
                daemon.group_set_admin(caller, &account, &group, &participants, true, confirmed).await?;
                Ok(ok_flag("promoted"))
            }
            "group_demote_participants" => {
                let (account, group) = args.account_group()?;
                let participants = args.jid_array("participant_jids")?;
                let confirmed = elicit_action(shared, session.as_ref(), account.as_str(),
                    "demote participants from group admin in", group.as_str(),
                    &format!("{} participant(s) will stop being group admins.", participants.len())).await?;
                daemon.group_set_admin(caller, &account, &group, &participants, false, confirmed).await?;
                Ok(ok_flag("demoted"))
            }
            "group_set_name" => {
                let (account, group) = args.account_group()?;
                let subject = args.str_required("subject")?;
                daemon.group_set_subject(caller, &account, &group, &subject).await?;
                Ok(ok_flag("renamed"))
            }
            "group_set_description" => {
                let (account, group) = args.account_group()?;
                let description = args.str_required("description")?;
                daemon.group_set_description(caller, &account, &group, &description).await?;
                Ok(ok_flag("updated"))
            }
            "group_set_picture" => {
                let (account, group) = args.account_group()?;
                let media_path = args.str_required("media_path")?;
                let confirmed = elicit_action(shared, session.as_ref(), account.as_str(),
                    "change the picture of the group", group.as_str(),
                    &format!("New picture file: {media_path}")).await?;
                daemon.group_set_picture(caller, &account, &group, &media_path, confirmed).await?;
                Ok(ok_flag("updated"))
            }
            "group_revoke_invite_link" => {
                let (account, group) = args.account_group()?;
                let confirmed = elicit_action(shared, session.as_ref(), account.as_str(),
                    "revoke the invite link of the group", group.as_str(),
                    "The current invite link stops working and a new one is issued.").await?;
                let link = daemon.group_revoke_invite_link(caller, &account, &group, confirmed).await?;
                Ok(json!({ "invite_link": link }))
            }
            "group_join" => {
                let account = args.account()?;
                let target = args.str_required("target")?;
                let confirmed = elicit_action(shared, session.as_ref(), account.as_str(),
                    "join a group", &target,
                    "This account joins the group and its number becomes visible to the other members.").await?;
                let outcome = daemon.group_join(caller, &account, &target, confirmed).await?;
                Ok(json!({
                    "joined": !outcome.pending_approval,
                    "pending_approval": outcome.pending_approval
                }))
            }
            "group_leave" => {
                let (account, group) = args.account_group()?;
                let confirmed = elicit_action_l4(shared, session.as_ref(), account.as_str(),
                    "leave the group", group.as_str(),
                    "Leaving removes this account from the group. An admin must add it back before it can take part again.").await?;
                if !confirmed {
                    // Defer to the daemon gate, as in session_logout.
                    daemon
                        .group_leave(caller, &account, &group, Confirmation::TypedExact(String::new()))
                        .await?;
                    return Err(BackendError::new("CONFIRMATION_REQUIRED", "leaving a group needs explicit confirmation first"));
                }
                daemon.group_leave(caller, &account, &group, l4_confirmation(confirmed)).await?;
                Ok(ok_flag("left"))
            }
            "group_set_announce" => {
                let (account, group) = args.account_group()?;
                let announce = args.bool_or("announce", true)?;
                let confirmed = elicit_action(shared, session.as_ref(), account.as_str(),
                    "change the announce mode of the group", group.as_str(),
                    if announce { "Only admins will be able to send messages in the group." } else { "Everyone will be able to send messages in the group." }).await?;
                daemon.group_set_announce(caller, &account, &group, announce, confirmed).await?;
                Ok(ok_flag("updated"))
            }
            "group_set_locked" => {
                let (account, group) = args.account_group()?;
                let locked = args.bool_or("locked", true)?;
                let confirmed = elicit_action(shared, session.as_ref(), account.as_str(),
                    "change the locked mode of the group", group.as_str(),
                    if locked { "Only admins will be able to edit the group info." } else { "Everyone will be able to edit the group info." }).await?;
                daemon.group_set_locked(caller, &account, &group, locked, confirmed).await?;
                Ok(ok_flag("updated"))
            }
            // ---- presence ---------------------------------------------------
            "presence_send_typing" => {
                let (account, chat) = args.account_chat()?;
                let composing = parse_typing_state(args.0.get("state"))?;
                daemon.send_typing(caller, &account, &chat, composing).await?;
                Ok(ok_flag("sent"))
            }
            "presence_set" => {
                let account = args.account()?;
                let available = args.bool_required("available")?;
                daemon.presence_set(caller, &account, available).await?;
                Ok(json!({ "available": available }))
            }
            "presence_subscribe" => {
                let account = args.account()?;
                let contact = args.jid("contact_jid")?;
                daemon.presence_subscribe(caller, &account, &contact).await?;
                Ok(ok_flag("subscribed"))
            }
            "presence_record_voice" => {
                let (account, chat) = args.account_chat()?;
                let recording = args.bool_required("recording")?;
                daemon.send_recording(caller, &account, &chat, recording).await?;
                Ok(ok_flag("sent"))
            }
            // ---- business ---------------------------------------------------
            "business_list_catalog" => {
                let account = args.account()?;
                let business = args.jid("business_jid")?;
                let limit = args.limit("limit", whandlr_core::DEFAULT_PAGE_SIZE)?;
                // The catalog comes back whole from the daemon, so the
                // cursor is the offset of the next page, as a string.
                // A cursor that is not a valid offset matches nothing,
                // per the pagination contract: it returns an empty page
                // with a null next_cursor, never an error and never a
                // restart from the top.
                let offset = match args.cursor()? {
                    Some(raw) => raw.parse::<usize>().ok(),
                    None => Some(0),
                };
                let products = daemon.business_catalog(caller, &account, &business).await?;
                let total = products.len();
                let page: Vec<CatalogProduct> = match offset {
                    Some(offset) => products.into_iter().skip(offset).take(limit).collect(),
                    None => Vec::new(),
                };
                let next_cursor = match offset {
                    Some(offset) if offset + page.len() < total => {
                        Some((offset + page.len()).to_string())
                    }
                    _ => None,
                };
                Ok(json!({ "products": products_json(&page, &nonce), "next_cursor": next_cursor }))
            }
            "business_get_profile" => {
                let account = args.account()?;
                let business = args.jid("business_jid")?;
                let mut profile = to_value(daemon.business_profile(caller, &account, &business).await?);
                wrap_party_text(&mut profile, &nonce);
                Ok(profile)
            }
            "business_get_product" => {
                let account = args.account()?;
                let business = args.jid("business_jid")?;
                let product_id = args.str_required("product_id")?;
                let mut product = to_value(daemon.catalog_product(caller, &account, &business, &product_id).await?);
                wrap_field(&mut product, "name", "name", &nonce);
                Ok(product)
            }
            "business_update_profile" => {
                let account = args.account()?;
                let target = match args.jid_optional("business_jid")? {
                    Some(jid) => jid,
                    None => daemon.session_status(caller, &account)?.own_jid.ok_or_else(|| {
                        BackendError::validation("business_jid is required when the session has no own jid".to_owned())
                    })?,
                };
                let name = args.str_optional("name")?;
                let description = args.str_optional("description")?;
                let email = args.str_optional("email")?;
                let websites = args.str_array("websites")?;
                let confirmed = elicit_action(shared, session.as_ref(), account.as_str(),
                    "update the business profile of", &target.masked(),
                    "The business profile fields given in this call replace the current profile values.").await?;
                daemon.business_update_profile(caller, &account, &target, name, description, email, websites, confirmed).await?;
                Ok(ok_flag("updated"))
            }
            "business_list_quick_replies" => {
                let account = args.account()?;
                let replies = daemon.quick_replies(caller, &account).await?;
                Ok(json!({ "quick_replies": to_value(replies) }))
            }
            "business_save_quick_reply" => {
                let account = args.account()?;
                let id = args.str_optional("id")?;
                let shortcut = args.str_required("shortcut")?;
                let text = args.str_required("text")?;
                Ok(to_value(daemon.quick_reply_save(caller, &account, id.as_deref(), &shortcut, &text).await?))
            }
            "business_delete_quick_reply" => {
                let account = args.account()?;
                let id = args.str_required("quick_reply_id")?;
                let confirmed = elicit_action(shared, session.as_ref(), account.as_str(),
                    "delete a quick reply", &id,
                    "The quick reply is removed from the business account.").await?;
                daemon.quick_reply_delete(caller, &account, &id, confirmed).await?;
                Ok(ok_flag("deleted"))
            }
            "business_list_labels" => {
                let account = args.account()?;
                let labels = daemon.labels(caller, &account).await?;
                Ok(json!({ "labels": to_value(labels) }))
            }
            "business_save_label" => {
                let account = args.account()?;
                let id = args.str_optional("id")?;
                let name = args.str_required("name")?;
                let color = args.i64_optional("color")?;
                Ok(to_value(daemon.label_save(caller, &account, id.as_deref(), &name, color).await?))
            }
            "business_delete_label" => {
                let account = args.account()?;
                let id = args.str_required("label_id")?;
                let confirmed = elicit_action(shared, session.as_ref(), account.as_str(),
                    "delete a label", &id,
                    "The label is removed from the business account. Chats keep their content; only the label goes away.").await?;
                daemon.label_delete(caller, &account, &id, confirmed).await?;
                Ok(ok_flag("deleted"))
            }
            "business_assign_label" => {
                let (account, chat) = args.account_chat()?;
                let label_id = args.str_required("label_id")?;
                let assigned = args.bool_or("assigned", true)?;
                daemon.label_assign(caller, &account, &label_id, &chat, assigned).await?;
                Ok(json!({ "assigned": assigned }))
            }
            // ---- status ------------------------------------------------------
            "status_post_text" => {
                let account = args.account()?;
                let text = args.str_required("text")?;
                let operation = args.operation()?;
                let target = Jid::parse("status@broadcast")
                    .map_err(|_| BackendError::validation("invalid status target".to_owned()))?;
                let confirmed = elicit_confirmation(shared, session.as_ref(), account.as_str(), &target, &text).await?;
                Ok(to_value(daemon.status_post_text(caller, &account, &operation, &text, confirmed).await?))
            }
            "status_post_media" => {
                let account = args.account()?;
                let media_path = args.str_required("media_path")?;
                let caption = args.str_optional("caption")?;
                let operation = args.operation()?;
                let target = Jid::parse("status@broadcast")
                    .map_err(|_| BackendError::validation("invalid status target".to_owned()))?;
                let content = match &caption {
                    Some(caption) => format!("[media file {media_path}] {caption}"),
                    None => format!("[media file {media_path}]"),
                };
                let confirmed = elicit_confirmation(shared, session.as_ref(), account.as_str(), &target, &content).await?;
                let receipt = daemon.status_post_media(caller, &account, &operation, &media_path, caption.as_deref(), confirmed).await?;
                Ok(to_value(receipt))
            }
            // ---- newsletters --------------------------------------------------
            "newsletter_list" => {
                let account = args.account()?;
                let newsletters = daemon.newsletter_list(caller, &account).await?;
                let mut value = to_value(newsletters);
                if let Some(items) = value.as_array_mut() {
                    for item in items {
                        wrap_party_text(item, &nonce);
                    }
                }
                Ok(json!({ "newsletters": value }))
            }
            "newsletter_get_info" => {
                let account = args.account()?;
                let newsletter = args.jid("newsletter_jid")?;
                let mut info = to_value(daemon.newsletter_info(caller, &account, &newsletter).await?);
                wrap_party_text(&mut info, &nonce);
                Ok(info)
            }
            "newsletter_subscribe" => {
                let account = args.account()?;
                let newsletter = args.jid("newsletter_jid")?;
                daemon.newsletter_subscribe(caller, &account, &newsletter).await?;
                Ok(ok_flag("subscribed"))
            }
            "newsletter_unsubscribe" => {
                let account = args.account()?;
                let newsletter = args.jid("newsletter_jid")?;
                daemon.newsletter_unsubscribe(caller, &account, &newsletter).await?;
                Ok(ok_flag("unsubscribed"))
            }
            // ---- utilities (no account) ---------------------------------------
            "util_get_weather" => {
                let location = args.str_optional("location")?;
                let latitude = args.f64_optional("latitude")?;
                let longitude = args.f64_optional("longitude")?;
                Ok(to_value(daemon.util_weather(location.as_deref(), latitude, longitude).await?))
            }
            "util_get_datetime" => {
                let timezone = args.str_optional("timezone")?;
                Ok(to_value(daemon.util_datetime(timezone.as_deref())?))
            }
            "util_calculate" => {
                let expression = args.str_required("expression")?;
                Ok(to_value(daemon.util_calculate(&expression)?))
            }
            _ => Err(BackendError::validation(format!("unknown tool: {name}"))),
        }
    }
    .await;
    match outcome {
        Ok(value) => tool_ok(value),
        Err(err) => {
            // Elicitation failures (CONFIRMATION_DECLINED and
            // CONFIRMATION_TIMEOUT) propagate with `?` from the
            // elicit helpers before the daemon is called, for every
            // elicited tool (L4 actions, Confirmed actions, and
            // sends alike), so the denial is recorded here, once,
            // keyed to the account parsed from the call arguments.
            // CONFIRMATION_REQUIRED is not recorded here: the L4
            // handlers defer it to the daemon gate, which records
            // the unconfirmed write itself after its access check,
            // and for the other tools the daemon does the same.
            if matches!(
                err.code.as_str(),
                "CONFIRMATION_DECLINED" | "CONFIRMATION_TIMEOUT"
            ) {
                if let Ok(account) = args.account() {
                    daemon.record_denial_coded(caller, &account, name, &err.code);
                }
            }
            tracing::debug!(tool = name, code = %err.code, "mcp tool call failed");
            tool_err(&err)
        }
    }
}

#[cfg(test)]
mod typing_state_tests {
    use super::parse_typing_state;
    use serde_json::json;

    #[test]
    fn typing_state_defaults_to_composing_when_absent() {
        assert_eq!(parse_typing_state(None).ok(), Some(true));
        assert_eq!(
            parse_typing_state(Some(&json!("composing"))).ok(),
            Some(true)
        );
    }

    #[test]
    fn typing_state_paused_and_its_aliases_map_to_not_composing() {
        for state in ["paused", "stopped", "stop"] {
            assert_eq!(
                parse_typing_state(Some(&json!(state))).ok(),
                Some(false),
                "state {state}"
            );
        }
    }

    #[test]
    fn typing_state_rejects_typos_as_validation_errors() {
        for state in ["pause", "composin", "PAUSED", "typing"] {
            let err = match parse_typing_state(Some(&json!(state))) {
                Ok(_) => unreachable!("state {state:?} must be rejected"),
                Err(err) => err,
            };
            assert_eq!(err.code, "VALIDATION_ERROR", "state {state:?}");
            assert!(
                err.message.contains(state),
                "error names the bad state: {err}"
            );
        }
    }

    #[test]
    fn typing_state_rejects_empty_and_non_string_values() {
        for raw in [json!(""), json!(123)] {
            let err = match parse_typing_state(Some(&raw)) {
                Ok(_) => unreachable!("state {raw} must be rejected"),
                Err(err) => err,
            };
            assert_eq!(err.code, "VALIDATION_ERROR", "state {raw}");
        }
    }
}

#[cfg(test)]
mod media_kind_tests {
    use super::{media_kind, MessageKind};
    use serde_json::json;

    #[test]
    fn media_kind_is_none_when_absent() {
        assert_eq!(media_kind(None).ok(), Some(None));
    }

    #[test]
    fn media_kind_accepts_the_documented_kind_names() {
        for (raw, expected) in [
            ("image", MessageKind::Image),
            ("video", MessageKind::Video),
            ("audio", MessageKind::Audio),
            ("document", MessageKind::Document),
            ("sticker", MessageKind::Sticker),
        ] {
            assert_eq!(
                media_kind(Some(&json!(raw))).ok(),
                Some(Some(expected)),
                "media_kind {raw}"
            );
        }
    }

    #[test]
    fn media_kind_rejects_unknown_strings_as_validation_errors() {
        for raw in ["images", "IMAGE", "gif", "text"] {
            let err = match media_kind(Some(&json!(raw))) {
                Ok(_) => unreachable!("media_kind {raw:?} must be rejected"),
                Err(err) => err,
            };
            assert_eq!(err.code, "VALIDATION_ERROR", "media_kind {raw:?}");
            assert!(err.message.contains(raw), "error names the bad kind: {err}");
        }
    }

    #[test]
    fn media_kind_rejects_empty_and_non_string_values() {
        for raw in [json!(""), json!(123)] {
            let err = match media_kind(Some(&raw)) {
                Ok(_) => unreachable!("media_kind {raw} must be rejected"),
                Err(err) => err,
            };
            assert_eq!(err.code, "VALIDATION_ERROR", "media_kind {raw}");
        }
    }
}

#[cfg(test)]
mod bool_or_tests {
    use super::Args;
    use serde_json::json;

    #[test]
    fn bool_or_uses_the_fallback_when_the_argument_is_absent() {
        let args = Args(json!({}));
        assert_eq!(args.bool_or("archived", true).ok(), Some(true));
        assert_eq!(args.bool_or("archived", false).ok(), Some(false));
    }

    #[test]
    fn bool_or_uses_the_boolean_value_when_present() {
        let args = Args(json!({ "archived": false, "pinned": true }));
        assert_eq!(args.bool_or("archived", true).ok(), Some(false));
        assert_eq!(args.bool_or("pinned", false).ok(), Some(true));
    }

    #[test]
    fn bool_or_rejects_non_boolean_values_as_validation_errors() {
        for raw in [
            json!("false"),
            json!("true"),
            json!(0),
            json!(1),
            json!(null),
        ] {
            let args = Args(json!({ "archived": raw }));
            let err = match args.bool_or("archived", true) {
                Ok(_) => unreachable!("archived {raw} must be rejected"),
                Err(err) => err,
            };
            assert_eq!(err.code, "VALIDATION_ERROR", "archived {raw}");
            assert!(
                err.message.contains("archived"),
                "error names the key: {err}"
            );
        }
    }

    #[test]
    fn optional_helpers_reject_wrong_typed_values() {
        let args = Args(json!({
            "query": 42,
            "until_unix_ms": "tomorrow",
            "duration_days": -1,
            "latitude": "north",
            "timeout_secs": "30",
            "message_ids": "abc",
        }));
        for result in [
            args.str_optional("query").map(|_| ()),
            args.i64_optional("until_unix_ms").map(|_| ()),
            args.u32_optional("duration_days").map(|_| ()),
            args.f64_optional("latitude").map(|_| ()),
            args.u64_or("timeout_secs", 30).map(|_| ()),
            args.str_array("message_ids").map(|_| ()),
        ] {
            let err = match result {
                Ok(()) => unreachable!("wrong typed argument must be rejected"),
                Err(err) => err,
            };
            assert_eq!(err.code, "VALIDATION_ERROR");
        }
    }

    #[test]
    fn optional_helpers_accept_absent_and_correctly_typed_values() {
        let args = Args(json!({
            "query": "hi",
            "until_unix_ms": 123,
            "duration_days": 7,
            "latitude": 1.5,
            "timeout_secs": 45,
            "message_ids": ["a", "b"],
        }));
        assert_eq!(args.str_optional("missing").ok(), Some(None));
        assert_eq!(args.str_optional("query").ok(), Some(Some("hi".to_owned())));
        assert_eq!(args.i64_optional("until_unix_ms").ok(), Some(Some(123)));
        assert_eq!(args.u32_optional("duration_days").ok(), Some(Some(7)));
        assert_eq!(args.f64_optional("latitude").ok(), Some(Some(1.5)));
        assert_eq!(args.u64_or("timeout_secs", 30).ok(), Some(45));
        assert_eq!(args.u64_or("missing", 30).ok(), Some(30));
        assert_eq!(
            args.str_array("message_ids").ok(),
            Some(vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(args.str_array("missing").ok(), Some(Vec::new()));
    }
}

#[cfg(test)]
mod limit_tests {
    use super::Args;
    use serde_json::json;

    #[test]
    fn limit_uses_the_fallback_when_the_argument_is_absent() {
        let args = Args(json!({}));
        assert_eq!(args.limit("limit", 50).ok(), Some(50));
    }

    #[test]
    fn limit_keeps_the_documented_fallback_and_clamp_rules() {
        for (raw, expected) in [
            (json!(0), 50),
            (json!(-3), 50),
            (json!(10), 10),
            (json!(501), 500),
            (json!(500), 500),
        ] {
            let args = Args(json!({ "limit": raw }));
            assert_eq!(args.limit("limit", 50).ok(), Some(expected));
        }
    }

    #[test]
    fn limit_rejects_non_integer_values_as_validation_errors() {
        for raw in [
            json!("abc"),
            json!("10"),
            json!(1.5),
            json!(true),
            json!([10]),
            json!({ "value": 10 }),
            json!(null),
        ] {
            let args = Args(json!({ "limit": raw.clone(), "per_chat_limit": raw }));
            for key in ["limit", "per_chat_limit"] {
                let err = match args.limit(key, 50) {
                    Ok(_) => unreachable!("{key} {raw} must be rejected"),
                    Err(err) => err,
                };
                assert_eq!(err.code, "VALIDATION_ERROR", "{key} {raw}");
                assert!(err.message.contains(key), "error names the key: {err}");
            }
        }
    }
}
