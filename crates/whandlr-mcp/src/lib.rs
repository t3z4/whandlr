//! MCP surface for whandlr: JSON-RPC 2.0 over Streamable HTTP, implemented
//! in crate (no external MCP SDK). Tools follow the internal whandlr catalog.
//!
//! The crate is split by responsibility: this file owns the HTTP transport,
//! MCP session handling, and elicitation; `tools` owns the tool catalog;
//! `handlers` owns dispatch of tools/call requests to the daemon.

mod handlers;
mod tools;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::ReceiverStream;
use whandlr_core::{Jid, CONFIRMATION_TIMEOUT_SECS};
use whandlr_policy::Caller;
use whandlr_session::{Daemon, SessionError};

pub use tools::tool_definitions;

pub const PROTOCOL_VERSION: &str = "2025-06-18";
const SUPPORTED_VERSIONS: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-06-18"];
const SSE_CHANNEL_CAPACITY: usize = 64;
const KEEPALIVE_SECS: u64 = 20;
pub const MAX_MCP_SESSIONS: usize = 256;
pub const MAX_MCP_SESSIONS_PER_CALLER: usize = 64;
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpConfig {
    pub enabled: bool,
    pub elicitation_timeout_secs: u64,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            elicitation_timeout_secs: CONFIRMATION_TIMEOUT_SECS,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct BackendError {
    pub code: String,
    pub message: String,
}

impl BackendError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
        }
    }
    pub fn validation(message: impl Into<String>) -> Self {
        Self::new("VALIDATION_ERROR", message)
    }
}

impl From<SessionError> for BackendError {
    fn from(err: SessionError) -> Self {
        Self {
            code: err.code().to_owned(),
            message: err.to_string(),
        }
    }
}

struct McpSession {
    // Kept with the session for introspection; ownership checks use
    // the derived `owner` key below.
    #[allow(dead_code)]
    caller: Caller,
    /// Per token ownership key (see `owner_key`): sessions are counted,
    /// evicted, and resolved per owner, never per caller class, so two
    /// distinct tokens of the same class cannot affect each other.
    owner: String,
    elicitation: bool,
    // Negotiated at initialize and kept with the session for introspection.
    #[allow(dead_code)]
    protocol_version: String,
    sse_tx: Mutex<Option<mpsc::Sender<Event>>>,
    keepalive: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pending: Mutex<HashMap<String, oneshot::Sender<Value>>>,
    counter: AtomicU64,
    last_used: Mutex<std::time::Instant>,
}

impl McpSession {
    fn touch(&self) {
        let mut slot = self.last_used.lock().unwrap_or_else(|p| p.into_inner());
        *slot = std::time::Instant::now();
    }
    fn idle_for(&self) -> Duration {
        let slot = self.last_used.lock().unwrap_or_else(|p| p.into_inner());
        slot.elapsed()
    }
    fn has_pending(&self) -> bool {
        let pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        !pending.is_empty()
    }
    fn is_evictable(&self) -> bool {
        !self.has_pending()
    }
    /// Install a new keepalive task, aborting the previous one so a
    /// session has at most one keepalive at any time.
    fn set_keepalive(&self, handle: tokio::task::JoinHandle<()>) {
        let mut slot = self.keepalive.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(old) = slot.take() {
            old.abort();
        }
        *slot = Some(handle);
    }
    #[cfg(test)]
    fn has_keepalive(&self) -> bool {
        let slot = self.keepalive.lock().unwrap_or_else(|p| p.into_inner());
        slot.is_some()
    }
    /// Terminate the SSE side of this session: abort the keepalive
    /// task and drop the SSE sender so the stream closes. Pending
    /// elicitations are dropped too, so a tools/call waiting on one
    /// fails at once instead of waiting out its timeout.
    fn terminate(&self) {
        let handle = {
            let mut slot = self.keepalive.lock().unwrap_or_else(|p| p.into_inner());
            slot.take()
        };
        if let Some(handle) = handle {
            handle.abort();
        }
        let sender = {
            let mut slot = self.sse_tx.lock().unwrap_or_else(|p| p.into_inner());
            slot.take()
        };
        drop(sender);
        let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        pending.clear();
    }
}

/// Drop sessions idle for longer than the idle timeout. Called on
/// initialize and on session resolution (access). A session with a
/// pending elicitation is never pruned; it becomes prunable again
/// once its pending map is empty. Pruned sessions have their SSE
/// side terminated.
fn prune_idle_sessions(sessions: &mut HashMap<String, Arc<McpSession>>) {
    let expired: Vec<String> = sessions
        .iter()
        .filter(|(_, session)| session.is_evictable() && session.idle_for() > SESSION_IDLE_TIMEOUT)
        .map(|(id, _)| id.clone())
        .collect();
    for id in expired {
        if let Some(session) = sessions.remove(&id) {
            session.terminate();
        }
    }
}

/// Fingerprint of a presented Bearer token: the first 16 hex chars of
/// its SHA-256 digest. The raw token is never stored or logged, and
/// neither is the full digest; the truncated fingerprint lives in
/// in-memory ownership keys and, for an admin token used over MCP,
/// in that warning's audit row so the token stays identifiable.
fn token_fingerprint(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.as_bytes());
    let mut out = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Ownership key for MCP sessions: the caller identity combined with
/// the fingerprint of the exact token presented, so two distinct
/// tokens of the same caller class (for example two admin tokens) own
/// disjoint session pools. Local callers have no token and keep one
/// stable local key.
fn owner_key(caller: &Caller, raw_token: Option<&str>) -> String {
    match (caller, raw_token) {
        (Caller::Local, _) => "local".to_owned(),
        (_, Some(token)) => format!("{}:{}", caller.label(), token_fingerprint(token)),
        (_, None) => caller.label(),
    }
}

fn caller_session_count(sessions: &HashMap<String, Arc<McpSession>>, owner: &str) -> usize {
    sessions
        .values()
        .filter(|session| session.owner == owner)
        .count()
}

/// The eviction candidate for `owner`: their own longest-idle
/// evictable session. Sessions owned by other owners and sessions
/// with a pending elicitation are never candidates.
fn eviction_candidate(sessions: &HashMap<String, Arc<McpSession>>, owner: &str) -> Option<String> {
    sessions
        .iter()
        .filter(|(_, session)| session.owner == owner && session.is_evictable())
        .max_by_key(|(_, session)| session.idle_for())
        .map(|(id, _)| id.clone())
}

fn evict_one(sessions: &mut HashMap<String, Arc<McpSession>>, owner: &str) -> bool {
    match eviction_candidate(sessions, owner) {
        Some(id) => {
            if let Some(session) = sessions.remove(&id) {
                session.terminate();
            }
            true
        }
        None => false,
    }
}

struct Shared {
    daemon: Arc<Daemon>,
    cfg: McpConfig,
    sessions: Mutex<HashMap<String, Arc<McpSession>>>,
    /// Owner keys of admin tokens that already got the
    /// admin-over-MCP warning, so one token warns once per daemon
    /// lifetime instead of on every request it makes.
    warned_admin_owners: Mutex<HashSet<String>>,
}

impl Shared {
    /// Terminate every live MCP session: each SSE stream closes and
    /// each pending elicitation fails, so a graceful server shutdown
    /// is not held open by long lived streams.
    fn terminate_all_sessions(&self) {
        let drained: Vec<Arc<McpSession>> = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            sessions.drain().map(|(_, session)| session).collect()
        };
        for session in drained {
            session.terminate();
        }
    }
}

pub fn router(daemon: Arc<Daemon>, cfg: McpConfig) -> Router {
    build_router(daemon, cfg, None)
}

/// Router variant wired to the daemon shutdown signal: when a value
/// is sent on `shutdown`, every live MCP session is terminated so
/// its SSE stream closes and the server can finish its graceful
/// shutdown in bounded time instead of waiting for clients to
/// disconnect on their own.
pub fn router_with_shutdown(
    daemon: Arc<Daemon>,
    cfg: McpConfig,
    shutdown: tokio::sync::broadcast::Sender<()>,
) -> Router {
    build_router(daemon, cfg, Some(shutdown))
}

fn build_router(
    daemon: Arc<Daemon>,
    cfg: McpConfig,
    shutdown: Option<tokio::sync::broadcast::Sender<()>>,
) -> Router {
    let shared = Arc::new(Shared {
        daemon,
        cfg,
        sessions: Mutex::new(HashMap::new()),
        warned_admin_owners: Mutex::new(HashSet::new()),
    });
    if let Some(sender) = shutdown {
        let mut receiver = sender.subscribe();
        let watcher_shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let _ = receiver.recv().await;
            watcher_shared.terminate_all_sessions();
        });
    }
    Router::new()
        .route(
            "/mcp",
            axum::routing::post(post_mcp)
                .get(get_mcp)
                .delete(delete_mcp),
        )
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .with_state(shared)
}

fn disabled_response() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "code": "MCP_DISABLED", "message": "MCP is disabled on this daemon" })),
    )
        .into_response()
}

fn unauthorized_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "code": "UNAUTHORIZED", "message": "missing or invalid bearer token" })),
    )
        .into_response()
}

/// Authenticate a request. On success returns the daemon side caller
/// plus the per token ownership key for this exact token; the raw
/// token itself is dropped as soon as its fingerprint is taken.
fn authenticate(shared: &Shared, headers: &HeaderMap) -> Result<(Caller, String), Response> {
    let raw = match headers.get("authorization") {
        Some(value) => match value.to_str() {
            Ok(text) => text.to_owned(),
            Err(_) => return Err(unauthorized_response()),
        },
        None => return Err(unauthorized_response()),
    };
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "));
    match token {
        Some(token) if !token.is_empty() => match shared.daemon.authenticate(token) {
            Some(caller) => {
                let owner = owner_key(&caller, Some(token));
                warn_admin_over_mcp_once(shared, &caller, &owner);
                Ok((caller, owner))
            }
            None => Err(unauthorized_response()),
        },
        _ => Err(unauthorized_response()),
    }
}

/// Emit the admin-over-MCP warning the first time a given admin
/// token authenticates over MCP. The daemon writes the log line
/// and the audit row; session-scoped tokens never warn. The owner
/// key carries the token fingerprint, so distinct admin tokens
/// each warn once and repeats from the same token do not spam
/// the audit log on every request.
fn warn_admin_over_mcp_once(shared: &Shared, caller: &Caller, owner: &str) {
    if !matches!(caller, Caller::Admin) {
        return;
    }
    let first_use = {
        let mut warned = shared
            .warned_admin_owners
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        warned.insert(owner.to_owned())
    };
    if first_use {
        // The owner key is "<caller label>:<token fingerprint>";
        // pass the fingerprint on so the audit row identifies the
        // exact token without storing it.
        let fingerprint = owner.rsplit(':').next().unwrap_or_default();
        shared
            .daemon
            .record_mcp_admin_token_warning(caller, fingerprint);
    }
}

fn session_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

/// Shared session resolution for every path that acts on an existing
/// MCP session (tools/call, the SSE attach, session delete, and
/// elicitation responses): the session must belong to the authenticated
/// caller. A session owned by a different caller is an authentication
/// failure, exactly as if the token were invalid, and the caller must
/// not observe or affect the session in any way.
fn resolve_session(
    shared: &Shared,
    headers: &HeaderMap,
    owner: &str,
) -> Result<Option<(String, Arc<McpSession>)>, Response> {
    let found = {
        let mut sessions = shared.sessions.lock().unwrap_or_else(|p| p.into_inner());
        prune_idle_sessions(&mut sessions);
        session_header(headers)
            .and_then(|id| sessions.get(&id).map(|session| (id, Arc::clone(session))))
    };
    match found {
        None => Ok(None),
        Some((id, session)) => {
            if session.owner == owner {
                session.touch();
                Ok(Some((id, session)))
            } else {
                Err(unauthorized_response())
            }
        }
    }
}

fn rpc_result(id: &Value, result: Value) -> Response {
    Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })).into_response()
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Response {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    }))
    .into_response()
}

async fn post_mcp(State(shared): State<Arc<Shared>>, headers: HeaderMap, body: Bytes) -> Response {
    if !shared.cfg.enabled {
        return disabled_response();
    }
    let (caller, owner) = match authenticate(&shared, &headers) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let value: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return rpc_error(&Value::Null, -32700, "parse error"),
    };
    let method = value
        .get("method")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    let has_id = value.get("id").is_some() && !id.is_null();

    if method.is_none() {
        // Response to a server initiated request (elicitation). A
        // response from a different caller than the session owner is
        // rejected and never completes the pending elicitation.
        let resolved = match resolve_session(&shared, &headers, &owner) {
            Ok(resolved) => resolved,
            Err(resp) => return resp,
        };
        if let Some((_, session)) = resolved {
            let key = id_to_key(&id);
            let sender = {
                let mut pending = session.pending.lock().unwrap_or_else(|p| p.into_inner());
                pending.remove(&key)
            };
            if let Some(sender) = sender {
                let payload = value
                    .get("result")
                    .cloned()
                    .or_else(|| value.get("error").cloned())
                    .unwrap_or(Value::Null);
                let _ = sender.send(payload);
            }
        }
        return StatusCode::ACCEPTED.into_response();
    }
    let method = method.unwrap_or_default();

    if !has_id {
        // Notification: nothing to answer.
        return StatusCode::ACCEPTED.into_response();
    }

    // ping and tools/list count as real use when they carry a
    // session id: resolve (and thereby touch) the session so a
    // session used only through them is not counted idle. A session
    // owned by a different caller is rejected exactly as on the
    // other paths; an unknown session id does not fail these two
    // methods, matching their previous session-less behaviour.
    if matches!(method.as_str(), "ping" | "tools/list") && session_header(&headers).is_some() {
        match resolve_session(&shared, &headers, &owner) {
            Ok(_) => {}
            Err(resp) => return resp,
        }
    }

    match method.as_str() {
        "initialize" => handle_initialize(&shared, &value, &id, caller, owner),
        "ping" => rpc_result(&id, json!({})),
        "tools/list" => {
            let include_write = caller_can_write(&shared, &caller);
            rpc_result(&id, json!({ "tools": tool_definitions(include_write) }))
        }
        "tools/call" => {
            let session = match resolve_session(&shared, &headers, &owner) {
                Ok(resolved) => resolved.map(|(_, s)| s),
                Err(resp) => return resp,
            };
            if session.is_none() && session_header(&headers).is_some() {
                // A call that names a session expects that session to
                // exist: after DELETE (or idle expiry) the id is dead
                // and the call fails, exactly like the SSE attach.
                // Session-less calls (no header) stay allowed.
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "code": "SESSION_NOT_FOUND", "message": "unknown MCP session" })),
                )
                    .into_response();
            }
            let params = value.get("params").cloned().unwrap_or(Value::Null);
            let result = handlers::call_tool(&shared, &caller, session, &params).await;
            rpc_result(&id, result)
        }
        _ => rpc_error(&id, -32601, "method not found"),
    }
}

fn id_to_key(id: &Value) -> String {
    match id {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn handle_initialize(
    shared: &Shared,
    value: &Value,
    id: &Value,
    caller: Caller,
    owner: String,
) -> Response {
    let params = value.get("params").cloned().unwrap_or(Value::Null);
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or("");
    let version = if SUPPORTED_VERSIONS.contains(&requested) {
        requested.to_owned()
    } else {
        PROTOCOL_VERSION.to_owned()
    };
    let elicitation = params
        .get("capabilities")
        .and_then(|caps| caps.get("elicitation"))
        .is_some_and(|cap| !cap.is_null());
    let session_id = uuid::Uuid::new_v4().to_string();
    let session = Arc::new(McpSession {
        caller,
        owner,
        elicitation,
        protocol_version: version.clone(),
        sse_tx: Mutex::new(None),
        keepalive: Mutex::new(None),
        pending: Mutex::new(HashMap::new()),
        counter: AtomicU64::new(0),
        last_used: Mutex::new(std::time::Instant::now()),
    });
    {
        let mut sessions = shared.sessions.lock().unwrap_or_else(|p| p.into_inner());
        prune_idle_sessions(&mut sessions);
        // Cap live sessions. Eviction only ever removes sessions
        // owned by the initializing caller, so one caller flooding
        // initialize cannot evict another caller's sessions. The
        // per-caller cap bounds any single caller to
        // MAX_MCP_SESSIONS_PER_CALLER sessions; the global cap is
        // MAX_MCP_SESSIONS. When no session owned by this caller is
        // evictable, initialize fails instead of evicting someone
        // else's session.
        while sessions.len() >= MAX_MCP_SESSIONS
            || caller_session_count(&sessions, &session.owner) >= MAX_MCP_SESSIONS_PER_CALLER
        {
            if !evict_one(&mut sessions, &session.owner) {
                return rpc_error(
                    id,
                    -32000,
                    "session limit reached: no evictable session owned by this caller",
                );
            }
        }
        sessions.insert(session_id.clone(), session);
    }
    let result = json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "whandlr", "version": whandlr_core::VERSION }
    });
    let mut response = rpc_result(id, result);
    if let Ok(header_value) = session_id.parse() {
        response.headers_mut().insert(
            axum::http::header::HeaderName::from_static("mcp-session-id"),
            header_value,
        );
    }
    response
}

pub(crate) fn caller_can_write(shared: &Shared, caller: &Caller) -> bool {
    match caller {
        Caller::Admin | Caller::Local => true,
        Caller::Session(id) => match shared.daemon.list_sessions(caller) {
            Ok(sessions) => sessions.iter().any(|s| s.id == *id && s.writes_enabled),
            Err(_) => false,
        },
    }
}

async fn get_mcp(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    if !shared.cfg.enabled {
        return disabled_response();
    }
    let (_, owner) = match authenticate(&shared, &headers) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let (_, session) = match resolve_session(&shared, &headers, &owner) {
        Ok(Some(found)) => found,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "code": "SESSION_NOT_FOUND", "message": "unknown MCP session" })),
            )
                .into_response()
        }
        Err(resp) => return resp,
    };
    let (tx, rx) = mpsc::channel::<Event>(SSE_CHANNEL_CAPACITY);
    {
        let mut slot = session.sse_tx.lock().unwrap_or_else(|p| p.into_inner());
        *slot = Some(tx.clone());
    }
    let keepalive_session = Arc::clone(&session);
    let handle = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(KEEPALIVE_SECS));
        loop {
            tick.tick().await;
            keepalive_session.touch();
            if tx
                .send(Event::default().comment("keepalive"))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    // Installing the new keepalive aborts any previous one, so a
    // re-attach replaces the old stream's keepalive instead of
    // stacking a second task on the same session.
    session.set_keepalive(handle);
    let stream = tokio_stream::StreamExt::map(ReceiverStream::new(rx), |event| {
        Ok::<Event, Infallible>(event)
    });
    Sse::new(stream).into_response()
}

async fn delete_mcp(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    if !shared.cfg.enabled {
        return disabled_response();
    }
    let (_, owner) = match authenticate(&shared, &headers) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let resolved = match resolve_session(&shared, &headers, &owner) {
        Ok(resolved) => resolved,
        Err(resp) => return resp,
    };
    if let Some((id, session)) = resolved {
        {
            let mut sessions = shared.sessions.lock().unwrap_or_else(|p| p.into_inner());
            sessions.remove(&id);
        }
        session.terminate();
    }
    (StatusCode::OK, Json(json!({}))).into_response()
}

/// Render the confirmation prompt for a pending send. The recipient is
/// masked; the full number never appears in the prompt.
pub fn render_elicitation_message(
    account_id: &str,
    chat: &Jid,
    content: &str,
    timeout_secs: u64,
) -> String {
    format!(
        "Account {account_id} is about to send a message to {}.\n\n{content}\n\nSend it? No answer within {timeout_secs} seconds cancels the send.",
        chat.masked()
    )
}

/// Render the confirmation prompt for a pending non-send action (a
/// Confirmed write such as deleting a chat or logging out a session).
pub fn render_action_elicitation_message(
    account_id: &str,
    action: &str,
    target: &str,
    content: &str,
    timeout_secs: u64,
) -> String {
    format!(
        "Account {account_id} is about to {action}: {target}.\n\n{content}\n\nProceed? No answer within {timeout_secs} seconds cancels this action."
    )
}

/// Ask the user to confirm a pending send through MCP elicitation.
///
/// Returns Ok(false) when the client session has no elicitation support;
/// callers pass that false on to the daemon, which rejects Confirmed
/// writes with CONFIRMATION_REQUIRED.
pub(crate) async fn elicit_confirmation(
    shared: &Shared,
    session: Option<&Arc<McpSession>>,
    account_id: &str,
    chat: &Jid,
    content: &str,
) -> Result<bool, BackendError> {
    let message = render_elicitation_message(
        account_id,
        chat,
        content,
        shared.cfg.elicitation_timeout_secs,
    );
    elicit_with_message(shared, session, message, "Send this message?").await
}

/// Ask the user to confirm a pending non-send Confirmed action. Same
/// fallback contract as `elicit_confirmation`.
pub(crate) async fn elicit_action(
    shared: &Shared,
    session: Option<&Arc<McpSession>>,
    account_id: &str,
    action: &str,
    target: &str,
    content: &str,
) -> Result<bool, BackendError> {
    let message = render_action_elicitation_message(
        account_id,
        action,
        target,
        content,
        shared.cfg.elicitation_timeout_secs,
    );
    elicit_with_message(shared, session, message, "Confirm this action?").await
}

/// Second stage confirmation for L4 (destructive) actions: a short final
/// warning that must also be accepted before the action runs.
pub(crate) async fn elicit_final_warning(
    shared: &Shared,
    session: Option<&Arc<McpSession>>,
    message: String,
) -> Result<bool, BackendError> {
    elicit_with_message(shared, session, message, "Confirm again to proceed?").await
}

/// Two stage elicitation for L4 actions: the regular action prompt first,
/// then a final destructive warning. Both must be accepted.
pub(crate) async fn elicit_action_l4(
    shared: &Shared,
    session: Option<&Arc<McpSession>>,
    account_id: &str,
    action: &str,
    target: &str,
    content: &str,
) -> Result<bool, BackendError> {
    let first = elicit_action(shared, session, account_id, action, target, content).await?;
    if !first {
        return Ok(false);
    }
    let message = format!(
        "Final confirmation: {action} {target}. This action is destructive (sensitivity level L4) and cannot be undone. Confirm again to proceed. No answer within {} seconds cancels the action.",
        shared.cfg.elicitation_timeout_secs
    );
    elicit_final_warning(shared, session, message).await
}

async fn elicit_with_message(
    shared: &Shared,
    session: Option<&Arc<McpSession>>,
    message: String,
    confirm_title: &str,
) -> Result<bool, BackendError> {
    let session = match session {
        Some(session) if session.elicitation => session,
        // No elicitation support: let the daemon reject the unconfirmed write.
        _ => return Ok(false),
    };
    let n = session.counter.fetch_add(1, Ordering::SeqCst) + 1;
    let request_id = format!("elicit-{n}");
    let (tx, rx) = oneshot::channel::<Value>();
    {
        let mut pending = session.pending.lock().unwrap_or_else(|p| p.into_inner());
        pending.insert(request_id.clone(), tx);
    }
    let request = json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "elicitation/create",
        "params": {
            "mode": "form",
            "message": message,
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "confirm": { "type": "boolean", "title": confirm_title }
                },
                "required": ["confirm"]
            }
        }
    });
    let sse_tx = {
        let slot = session.sse_tx.lock().unwrap_or_else(|p| p.into_inner());
        slot.clone()
    };
    let sent = match sse_tx {
        Some(sender) => sender
            .send(Event::default().event("message").data(request.to_string()))
            .await
            .is_ok(),
        None => false,
    };
    if !sent {
        let mut pending = session.pending.lock().unwrap_or_else(|p| p.into_inner());
        pending.remove(&request_id);
        return Err(BackendError::new(
            "CONFIRMATION_TIMEOUT",
            "no SSE stream is connected for this MCP session, so confirmation cannot be collected",
        ));
    }
    let timeout = Duration::from_secs(shared.cfg.elicitation_timeout_secs);
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(answer)) => {
            let action = answer.get("action").and_then(Value::as_str).unwrap_or("");
            let confirmed = answer
                .get("content")
                .and_then(|content| content.get("confirm"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if action == "accept" && confirmed {
                Ok(true)
            } else {
                Err(BackendError::new(
                    "CONFIRMATION_DECLINED",
                    "the user did not confirm this action",
                ))
            }
        }
        Ok(Err(_)) => Err(BackendError::new(
            "CONFIRMATION_TIMEOUT",
            "the MCP session ended before confirmation arrived",
        )),
        Err(_) => {
            let mut pending = session.pending.lock().unwrap_or_else(|p| p.into_inner());
            pending.remove(&request_id);
            Err(BackendError::new(
                "CONFIRMATION_TIMEOUT",
                "no confirmation arrived before the timeout, so the action was cancelled",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]
    use super::*;

    pub(crate) fn test_session(caller: Caller) -> Arc<McpSession> {
        test_session_for_token(caller, None)
    }

    pub(crate) fn test_session_for_token(caller: Caller, token: Option<&str>) -> Arc<McpSession> {
        let owner = owner_key(&caller, token);
        Arc::new(McpSession {
            caller,
            owner,
            elicitation: false,
            protocol_version: PROTOCOL_VERSION.to_owned(),
            sse_tx: Mutex::new(None),
            keepalive: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            counter: AtomicU64::new(0),
            last_used: Mutex::new(std::time::Instant::now()),
        })
    }

    pub(crate) fn backdate(session: &McpSession, age: Duration) {
        let mut slot = session.last_used.lock().unwrap_or_else(|p| p.into_inner());
        // On a very freshly booted host the monotonic clock may not
        // reach back this far; fall back to now rather than panicking
        // on the subtraction.
        *slot = match std::time::Instant::now().checked_sub(age) {
            Some(past) => past,
            None => std::time::Instant::now(),
        };
    }

    fn pending_session(session: &Arc<McpSession>) {
        let (tx, _rx) = oneshot::channel::<Value>();
        let mut pending = session.pending.lock().unwrap_or_else(|p| p.into_inner());
        pending.insert("elicit-1".to_owned(), tx);
    }

    /// Sets its flag when dropped, so a test can observe that the
    /// task holding it was aborted (dropping the task drops its
    /// captured values).
    struct DropFlag(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn flag() -> (DropFlag, Arc<std::sync::atomic::AtomicBool>) {
        let state = Arc::new(std::sync::atomic::AtomicBool::new(false));
        (DropFlag(Arc::clone(&state)), state)
    }

    #[tokio::test]
    async fn keepalive_reattach_replaces_previous_task() {
        let session = test_session(Caller::Admin);
        let (guard, dropped) = flag();
        let first = tokio::spawn(async move {
            let _guard = guard;
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        session.set_keepalive(first);
        assert!(session.has_keepalive());
        let second = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        session.set_keepalive(second);
        assert!(session.has_keepalive());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            dropped.load(Ordering::SeqCst),
            "re-attach must abort the previous keepalive task"
        );
        session.terminate();
        assert!(!session.has_keepalive());
    }

    #[tokio::test]
    async fn keepalive_terminate_aborts_task_and_drops_sse_sender() {
        let session = test_session(Caller::Admin);
        let (tx, mut rx) = mpsc::channel::<Event>(4);
        {
            let mut slot = session.sse_tx.lock().unwrap_or_else(|p| p.into_inner());
            *slot = Some(tx);
        }
        let (guard, dropped) = flag();
        let handle = tokio::spawn(async move {
            let _guard = guard;
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        session.set_keepalive(handle);
        session.terminate();
        assert!(!session.has_keepalive());
        // The SSE sender was dropped, so the channel is closed.
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            dropped.load(Ordering::SeqCst),
            "terminate must abort the keepalive task"
        );
    }

    #[tokio::test]
    async fn terminate_all_sessions_closes_sse_and_fails_pending() {
        let dir = std::env::temp_dir().join(format!(
            "whandlr-mcp-shutdown-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let daemon = Daemon::new_fake(&dir).await.unwrap();
        let shared = Shared {
            daemon,
            cfg: McpConfig::default(),
            sessions: Mutex::new(HashMap::new()),
            warned_admin_owners: Mutex::new(HashSet::new()),
        };
        let session = test_session(Caller::Admin);
        let (tx, mut rx) = mpsc::channel::<Event>(4);
        {
            let mut slot = session.sse_tx.lock().unwrap_or_else(|p| p.into_inner());
            *slot = Some(tx);
        }
        let (answer_tx, answer_rx) = oneshot::channel::<Value>();
        {
            let mut pending = session.pending.lock().unwrap_or_else(|p| p.into_inner());
            pending.insert("elicit-1".to_owned(), answer_tx);
        }
        {
            let mut sessions = shared.sessions.lock().unwrap_or_else(|p| p.into_inner());
            sessions.insert("s1".to_owned(), Arc::clone(&session));
        }
        shared.terminate_all_sessions();
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        assert!(
            answer_rx.await.is_err(),
            "a pending elicitation must fail when its session is terminated"
        );
        assert!(shared
            .sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn bearer_headers(raw: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {raw}").parse().unwrap(),
        );
        headers
    }

    fn admin_warning_rows(daemon: &Daemon) -> usize {
        daemon
            .audit_list(&Caller::Admin, None, 100)
            .unwrap()
            .iter()
            .filter(|entry| entry.action == "mcp_admin_token")
            .count()
    }

    #[tokio::test]
    async fn admin_token_over_mcp_warns_once_and_session_token_does_not_warn() {
        let dir = std::env::temp_dir().join(format!(
            "whandlr-mcp-admin-warning-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let daemon = Daemon::new_fake(&dir).await.unwrap();
        let shared = Shared {
            daemon: Arc::clone(&daemon),
            cfg: McpConfig::default(),
            sessions: Mutex::new(HashMap::new()),
            warned_admin_owners: Mutex::new(HashSet::new()),
        };
        let session_id = whandlr_core::SessionId::new("alpha").unwrap();
        daemon
            .create_session(&Caller::Local, session_id.clone(), false)
            .unwrap();
        let admin_raw = daemon.create_token(&Caller::Local, "admin", None).unwrap();
        let session_raw = daemon
            .create_token(&Caller::Local, "session", Some(&session_id))
            .unwrap();

        // A session-scoped token authenticates with no warning row.
        let (caller, _) = match authenticate(&shared, &bearer_headers(&session_raw)) {
            Ok(pair) => pair,
            Err(_) => panic!("session token must authenticate over MCP"),
        };
        assert!(matches!(caller, Caller::Session(_)));
        assert_eq!(admin_warning_rows(&daemon), 0);

        // An admin token warns on first MCP use, exactly once even
        // when it authenticates again.
        let (caller, _) = match authenticate(&shared, &bearer_headers(&admin_raw)) {
            Ok(pair) => pair,
            Err(_) => panic!("admin token must authenticate over MCP"),
        };
        assert_eq!(caller, Caller::Admin);
        assert_eq!(admin_warning_rows(&daemon), 1);
        let audit = daemon.audit_list(&Caller::Admin, None, 100).unwrap();
        let row = audit
            .iter()
            .find(|entry| entry.action == "mcp_admin_token")
            .unwrap();
        assert_eq!(row.caller, "admin");
        assert_eq!(row.result, "admin_token_over_mcp");
        assert_eq!(row.content_hash, token_fingerprint(&admin_raw));
        // The row is daemon-level, but a per-session listing (the
        // REST and CLI audit surface) must show it too.
        let scoped = daemon
            .audit_list(&Caller::Local, Some(&session_id), 100)
            .unwrap();
        assert!(
            scoped.iter().any(|entry| entry.action == "mcp_admin_token"),
            "the warning row must appear in the per-session audit list: {scoped:?}"
        );
        let _ = authenticate(&shared, &bearer_headers(&admin_raw));
        assert_eq!(admin_warning_rows(&daemon), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn session_map(entries: Vec<(&str, Caller, Duration)>) -> HashMap<String, Arc<McpSession>> {
        let mut map = HashMap::new();
        for (id, caller, age) in entries {
            let session = test_session(caller);
            backdate(&session, age);
            map.insert(id.to_owned(), session);
        }
        map
    }

    #[test]
    fn eviction_candidate_is_callers_own_longest_idle() {
        let alpha = whandlr_core::SessionId::new("alpha")
            .ok()
            .map(Caller::Session);
        let beta = whandlr_core::SessionId::new("beta")
            .ok()
            .map(Caller::Session);
        let (alpha, beta) = match (alpha, beta) {
            (Some(a), Some(b)) => (a, b),
            _ => return,
        };
        let mut sessions = session_map(vec![
            ("a-old", alpha.clone(), Duration::from_secs(300)),
            ("a-new", alpha.clone(), Duration::from_secs(10)),
            ("b-oldest", beta.clone(), Duration::from_secs(900)),
        ]);
        // Caller alpha's candidate is its own oldest, never beta's
        // even though beta's session is idle longer.
        let alpha_owner = owner_key(&alpha, None);
        let beta_owner = owner_key(&beta, None);
        assert_eq!(
            eviction_candidate(&sessions, &alpha_owner).as_deref(),
            Some("a-old")
        );
        assert!(evict_one(&mut sessions, &alpha_owner));
        assert!(!sessions.contains_key("a-old"));
        assert!(sessions.contains_key("b-oldest"));
        assert_eq!(caller_session_count(&sessions, &beta_owner), 1);
    }

    #[test]
    fn distinct_tokens_of_one_class_have_independent_owner_pools() {
        // Two different admin tokens must not share an eviction pool:
        // token A filling its per caller cap cannot evict token B.
        let owner_a = owner_key(&Caller::Admin, Some("token-a-value"));
        let owner_b = owner_key(&Caller::Admin, Some("token-b-value"));
        assert_ne!(owner_a, owner_b);
        assert!(owner_a.starts_with("admin:"));
        // The key carries only a truncated fingerprint, never the token.
        assert!(!owner_a.contains("token-a-value"));
        assert_eq!(owner_a.len(), "admin:".len() + 16);
        // The same token always maps to the same owner, and local
        // callers keep one stable key with no fingerprint at all.
        assert_eq!(owner_a, owner_key(&Caller::Admin, Some("token-a-value")));
        assert_eq!(owner_key(&Caller::Local, None), "local");
        assert_eq!(owner_key(&Caller::Local, Some("anything")), "local");

        let mut sessions: HashMap<String, Arc<McpSession>> = HashMap::new();
        let b_session = test_session_for_token(Caller::Admin, Some("token-b-value"));
        backdate(&b_session, Duration::from_secs(900));
        sessions.insert("b-one".to_owned(), b_session);
        for n in 0..MAX_MCP_SESSIONS_PER_CALLER {
            let session = test_session_for_token(Caller::Admin, Some("token-a-value"));
            backdate(&session, Duration::from_secs(60));
            sessions.insert(format!("a-{n}"), session);
        }
        assert_eq!(
            caller_session_count(&sessions, &owner_a),
            MAX_MCP_SESSIONS_PER_CALLER
        );
        assert_eq!(caller_session_count(&sessions, &owner_b), 1);
        // A is at its cap: eviction for A removes only an A session,
        // even though B's session is idle far longer.
        let candidate = eviction_candidate(&sessions, &owner_a);
        assert!(candidate.as_deref().is_some_and(|id| id.starts_with("a-")));
        assert!(evict_one(&mut sessions, &owner_a));
        assert!(sessions.contains_key("b-one"));
        // Binding is per owner too: a session stored under B's owner
        // key never matches A's key (resolve_session compares exactly
        // this), so A cannot attach to B's MCP session id.
        if let Some(session) = sessions.get("b-one") {
            assert_eq!(session.owner, owner_b);
            assert_ne!(session.owner, owner_a);
        }
    }

    #[test]
    fn eviction_skips_pending_and_prune_keeps_pending() {
        let mut sessions = session_map(vec![
            ("pending", Caller::Admin, Duration::from_secs(3600)),
            ("plain", Caller::Admin, Duration::from_secs(60)),
        ]);
        if let Some(session) = sessions.get("pending") {
            pending_session(session);
        }
        // The pending session is idle the longest but is not a
        // candidate; the plain session is evicted instead.
        assert_eq!(
            eviction_candidate(&sessions, &owner_key(&Caller::Admin, None)).as_deref(),
            Some("plain")
        );
        // Idle pruning also skips it despite its age.
        prune_idle_sessions(&mut sessions);
        assert!(sessions.contains_key("pending"));
        assert!(sessions.contains_key("plain"));
        // Once its pending map is empty it becomes prunable.
        if let Some(session) = sessions.get("pending") {
            let mut pending = session.pending.lock().unwrap_or_else(|p| p.into_inner());
            pending.clear();
        }
        prune_idle_sessions(&mut sessions);
        assert!(!sessions.contains_key("pending"));
    }

    #[test]
    fn eviction_fails_when_caller_owns_no_evictable_session() {
        let mut sessions = session_map(vec![("other", Caller::Admin, Duration::from_secs(900))]);
        let beta = whandlr_core::SessionId::new("beta")
            .ok()
            .map(Caller::Session);
        if let Some(beta) = beta {
            assert!(!evict_one(&mut sessions, &owner_key(&beta, None)));
            assert!(sessions.contains_key("other"));
        }
    }

    #[test]
    fn touched_session_is_not_idle_pruned() {
        let mut sessions = session_map(vec![(
            "used",
            Caller::Admin,
            SESSION_IDLE_TIMEOUT + Duration::from_secs(60),
        )]);
        // Without a touch the aged session would be pruned; touching
        // it (as resolve_session does for ping and tools/list) makes
        // it current again, so pruning keeps it.
        if let Some(session) = sessions.get("used") {
            session.touch();
        }
        prune_idle_sessions(&mut sessions);
        assert!(sessions.contains_key("used"));
        // And an untouched aged session is pruned.
        let mut sessions = session_map(vec![(
            "stale",
            Caller::Admin,
            SESSION_IDLE_TIMEOUT + Duration::from_secs(60),
        )]);
        prune_idle_sessions(&mut sessions);
        assert!(!sessions.contains_key("stale"));
    }

    #[test]
    fn pending_session_is_not_evictable() {
        let session = test_session(Caller::Admin);
        assert!(session.is_evictable());
        pending_session(&session);
        assert!(session.has_pending());
        assert!(!session.is_evictable());
    }
}
