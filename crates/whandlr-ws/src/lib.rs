//! WebSocket event stream for whandlr.
//!
//! One route: `GET /v1/ws`. Authentication uses the `Authorization:
//! Bearer <token>` header at upgrade time; a `?token=` query parameter is
//! rejected. After the upgrade the client sends JSON control frames:
//! `{"type":"subscribe","session":"<id>","since_seq":0}`,
//! `{"type":"unsubscribe","session":"<id>"}`, and `{"type":"ping"}`.
//! Server frames carry `"v": 1` and a `type` of `subscribed`,
//! `unsubscribed`, `event`, `stale`, `pong`, or `error`.
//! `since_seq` is accepted for forward compatibility; the underlying
//! broadcast channel is live only, so no backlog is replayed.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;

use whandlr_core::{NormalizedEvent, SessionId};
use whandlr_policy::Caller;
use whandlr_session::Daemon;

/// Global cap on concurrent WebSocket connections, mirroring the MCP
/// session cap (`MAX_MCP_SESSIONS` in whandlr-mcp).
pub const MAX_WS_CONNECTIONS: usize = 256;
/// Per owner cap on concurrent WebSocket connections, mirroring the
/// MCP per caller session cap (`MAX_MCP_SESSIONS_PER_CALLER`).
pub const MAX_WS_CONNECTIONS_PER_OWNER: usize = 64;

/// Fingerprint of a presented Bearer token: the first 16 hex chars of
/// its SHA-256 digest. The raw token is never stored or logged.
///
/// Duplication note: this is the same derivation `owner_key` uses in
/// whandlr-mcp. The ws crate cannot reuse that helper (it is private
/// to the MCP crate), so the small derivation is implemented locally
/// here; the two must be kept in step.
fn token_fingerprint(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.as_bytes());
    let mut out = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Ownership key for connection counting: the caller label combined
/// with the fingerprint of the exact token presented, so two distinct
/// tokens of the same caller class count separately. Local callers
/// have no token and keep one stable `local` key. Mirrors `owner_key`
/// in whandlr-mcp (see the duplication note on `token_fingerprint`).
fn owner_key(caller: &Caller, raw_token: Option<&str>) -> String {
    match (caller, raw_token) {
        (Caller::Local, _) => "local".to_owned(),
        (_, Some(token)) => format!("{}:{}", caller.label(), token_fingerprint(token)),
        (_, None) => caller.label(),
    }
}

#[derive(Default)]
struct LimiterState {
    total: usize,
    per_owner: HashMap<String, usize>,
}

/// A concurrent connection limiter with a global cap and a per owner
/// cap. A slot is taken with [`ConnectionLimiter::try_acquire`] before
/// an upgrade completes and released exactly once when the returned
/// [`ConnectionGuard`] drops, which happens when the socket handling
/// for that connection ends for any reason.
#[derive(Default)]
pub struct ConnectionLimiter {
    state: Mutex<LimiterState>,
}

impl ConnectionLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, LimiterState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Take one connection slot for `owner`, or return `None` when the
    /// global cap or the owner's cap is already reached.
    pub fn try_acquire(self: &Arc<Self>, owner: &str) -> Option<ConnectionGuard> {
        let mut state = self.lock_state();
        if state.total >= MAX_WS_CONNECTIONS {
            return None;
        }
        let owner_count = state.per_owner.get(owner).copied().unwrap_or(0);
        if owner_count >= MAX_WS_CONNECTIONS_PER_OWNER {
            return None;
        }
        state.total += 1;
        state.per_owner.insert(owner.to_owned(), owner_count + 1);
        Some(ConnectionGuard {
            limiter: Arc::clone(self),
            owner: owner.to_owned(),
        })
    }

    /// Number of connection slots currently held, across all owners.
    pub fn total(&self) -> usize {
        self.lock_state().total
    }

    /// Number of connection slots currently held by one owner.
    pub fn owner_count(&self, owner: &str) -> usize {
        self.lock_state().per_owner.get(owner).copied().unwrap_or(0)
    }

    fn release(&self, owner: &str) {
        let mut state = self.lock_state();
        state.total = state.total.saturating_sub(1);
        if let Some(count) = state.per_owner.get_mut(owner) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.per_owner.remove(owner);
            }
        }
    }
}

/// One held connection slot. Dropping the guard releases the slot
/// exactly once; the guard is not cloneable, so a slot cannot be
/// released twice.
pub struct ConnectionGuard {
    limiter: Arc<ConnectionLimiter>,
    owner: String,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.limiter.release(&self.owner);
    }
}

#[derive(Clone)]
pub struct WsState {
    pub daemon: Arc<Daemon>,
    pub limiter: Arc<ConnectionLimiter>,
    /// Daemon shutdown signal: when a value is sent, every open
    /// socket is closed cleanly so a graceful server shutdown is not
    /// held open by long lived connections.
    pub shutdown: Option<tokio::sync::broadcast::Sender<()>>,
}

pub fn router(daemon: Arc<Daemon>) -> Router {
    build_router(daemon, None)
}

/// Router variant wired to the daemon shutdown signal (see
/// [`WsState::shutdown`]).
pub fn router_with_shutdown(
    daemon: Arc<Daemon>,
    shutdown: tokio::sync::broadcast::Sender<()>,
) -> Router {
    build_router(daemon, Some(shutdown))
}

fn build_router(
    daemon: Arc<Daemon>,
    shutdown: Option<tokio::sync::broadcast::Sender<()>>,
) -> Router {
    Router::new()
        .route("/v1/ws", get(ws_handler))
        .with_state(WsState {
            daemon,
            limiter: Arc::new(ConnectionLimiter::new()),
            shutdown,
        })
}

/// A session caller may only subscribe to its own session; admin and
/// local callers may subscribe to any session.
pub fn can_subscribe(caller: &Caller, session: &SessionId) -> bool {
    caller.can_access(session)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Control {
    Subscribe {
        session: SessionId,
        since_seq: Option<u64>,
    },
    Unsubscribe {
        session: SessionId,
    },
    Ping,
}

#[derive(Debug, Deserialize)]
struct ControlWire {
    #[serde(rename = "type")]
    kind: String,
    session: Option<String>,
    since_seq: Option<u64>,
}

/// Parse one client control frame. Errors are `(code, message)` pairs in
/// the same vocabulary as the REST error envelope.
pub fn parse_control(text: &str) -> Result<Control, (&'static str, String)> {
    let wire: ControlWire = serde_json::from_str(text)
        .map_err(|e| ("VALIDATION_ERROR", format!("invalid control frame: {e}")))?;
    let session = |wire: &ControlWire| -> Result<SessionId, (&'static str, String)> {
        let raw = wire
            .session
            .as_deref()
            .ok_or(("VALIDATION_ERROR", "session is required".to_owned()))?;
        SessionId::new(raw).map_err(|e| ("VALIDATION_ERROR", e.to_string()))
    };
    match wire.kind.as_str() {
        "subscribe" => Ok(Control::Subscribe {
            session: session(&wire)?,
            since_seq: wire.since_seq,
        }),
        "unsubscribe" => Ok(Control::Unsubscribe {
            session: session(&wire)?,
        }),
        "ping" => Ok(Control::Ping),
        other => Err(("VALIDATION_ERROR", format!("unknown control type: {other}"))),
    }
}

fn error_body(code: &str, message: &str) -> Value {
    json!({ "ok": false, "error": { "code": code, "message": message } })
}

fn error_frame(code: &str, message: &str) -> String {
    json!({ "v": 1, "type": "error", "code": code, "message": message }).to_string()
}

async fn ws_handler(State(state): State<WsState>, req: axum::extract::Request) -> Response {
    // Authentication runs before the upgrade extractor is touched, so an
    // unauthenticated request always gets 401, never an upgrade error.
    let (mut parts, _body) = req.into_parts();
    let headers = parts.headers.clone();
    let uri = parts.uri.clone();
    if uri.query().map(|q| q.contains("token=")).unwrap_or(false) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(error_body(
                "UNAUTHORIZED",
                "token must use Authorization header",
            )),
        )
            .into_response();
    }
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let caller = match token.and_then(|value| state.daemon.authenticate(value)) {
        Some(caller) => caller,
        None => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(error_body("UNAUTHORIZED", "invalid bearer token")),
            )
                .into_response()
        }
    };
    // Connection caps, enforced after authentication and before the
    // upgrade completes: a caller at the global or per owner cap is
    // rejected with 429 and never upgraded. The guard is held for the
    // life of the socket and releases the slot exactly once on drop;
    // if the upgrade extraction below fails, the guard drops with this
    // handler and the slot is released immediately.
    let owner = owner_key(&caller, token);
    let guard = match state.limiter.try_acquire(&owner) {
        Some(guard) => guard,
        None => {
            if let Caller::Session(own) = &caller {
                state
                    .daemon
                    .record_denial_coded(&caller, own, "ws_connect", "RATE_LIMITED");
            }
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(error_body(
                    "RATE_LIMITED",
                    "too many concurrent websocket connections",
                )),
            )
                .into_response();
        }
    };
    let ws =
        match <WebSocketUpgrade as axum::extract::FromRequestParts<WsState>>::from_request_parts(
            &mut parts, &state,
        )
        .await
        {
            Ok(ws) => ws,
            Err(rejection) => return rejection.into_response(),
        };
    let daemon = Arc::clone(&state.daemon);
    let token_owned = token.map(ToOwned::to_owned);
    // Explicit size limits, stated here instead of inherited from the
    // library defaults: a whole message may not exceed the same 1 MiB
    // cap the REST and MCP bodies use, and a single frame may not
    // exceed 256 KiB. Clients only send small control frames
    // (subscribe, ping), so this never affects a conforming client.
    let shutdown_rx = state.shutdown.as_ref().map(|sender| sender.subscribe());
    ws.max_message_size(1024 * 1024)
        .max_frame_size(256 * 1024)
        .on_upgrade(move |socket| {
            handle_socket(socket, daemon, caller, guard, token_owned, shutdown_rx)
        })
}

fn spawn_forwarder(
    session: SessionId,
    mut receiver: broadcast::Receiver<NormalizedEvent>,
    out: mpsc::Sender<String>,
    daemon: Arc<Daemon>,
    token: Option<String>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match receiver.recv().await {
                Ok(event) => {
                    // Gate every event on the token still
                    // authenticating: a revoked token must not
                    // receive one more event, so the periodic
                    // revalidation in the socket loop is only the
                    // backstop that closes the idle socket.
                    if let Some(raw) = &token {
                        if daemon.authenticate(raw).is_none() {
                            let frame = error_frame(
                                "UNAUTHORIZED",
                                "the token for this connection is no longer valid",
                            );
                            let _ = out.send(frame).await;
                            break;
                        }
                    }
                    let frame = json!({
                        "v": 1,
                        "type": "event",
                        "session": session.as_str(),
                        "data": event,
                    })
                    .to_string();
                    if out.send(frame).await.is_err() {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let frame = json!({
                        "v": 1,
                        "type": "stale",
                        "session": session.as_str(),
                    })
                    .to_string();
                    let _ = out.send(frame).await;
                    break;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}

async fn handle_socket(
    socket: WebSocket,
    daemon: Arc<Daemon>,
    caller: Caller,
    // Held for the life of the socket: dropping it when this function
    // returns (the socket closed, for any reason) releases the
    // connection slot exactly once.
    _guard: ConnectionGuard,
    // The raw token that authorized the upgrade, kept so the socket
    // can be closed when the token stops authenticating (a revoked
    // token dies instantly on REST and MCP, which authenticate per
    // request; a long-lived socket must not outlive it).
    token: Option<String>,
    // Subscription to the daemon shutdown signal, when the router
    // was built with one: a fired signal closes the socket with a
    // clean Close frame instead of leaving the server shutdown
    // waiting on this connection.
    mut shutdown_rx: Option<tokio::sync::broadcast::Receiver<()>>,
) {
    let (mut sink, mut stream) = socket.split();
    let (out_tx, mut out_rx) = mpsc::channel::<String>(256);
    let mut subscriptions: HashMap<SessionId, JoinHandle<()>> = HashMap::new();
    let mut revalidate = tokio::time::interval(std::time::Duration::from_secs(30));
    revalidate.tick().await;

    loop {
        tokio::select! {
            _ = async {
                match shutdown_rx.as_mut() {
                    Some(receiver) => {
                        let _ = receiver.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {
                let _ = sink.send(Message::Close(None)).await;
                break;
            }
            _ = revalidate.tick() => {
                if let Some(raw) = &token {
                    if daemon.authenticate(raw).is_none() {
                        // Write the error frame straight to the
                        // socket: queueing it on the out channel and
                        // breaking would drop it when the channel
                        // closes with the handler.
                        let frame = error_frame(
                            "UNAUTHORIZED",
                            "the token for this connection is no longer valid",
                        );
                        let _ = sink.send(Message::Text(frame.into())).await;
                        let _ = sink.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
            incoming = stream.next() => {
                let text = match incoming {
                    Some(Ok(Message::Text(text))) => text.to_string(),
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => continue,
                    Some(Err(err)) => {
                        tracing::debug!(%err, "websocket receive error");
                        break;
                    }
                };
                match parse_control(&text) {
                    Ok(Control::Ping) => {
                        let frame = json!({ "v": 1, "type": "pong" }).to_string();
                        if out_tx.send(frame).await.is_err() {
                            break;
                        }
                    }
                    Ok(Control::Subscribe { session, since_seq }) => {
                        let _ = since_seq;
                        // Re-check the token on subscribe too, so a
                        // revoked token cannot regain event access
                        // between the periodic revalidations.
                        if let Some(raw) = &token {
                            if daemon.authenticate(raw).is_none() {
                                // Direct socket write, as in the
                                // revalidation branch: a queued frame
                                // would be dropped on break.
                                let frame = error_frame(
                                    "UNAUTHORIZED",
                                    "the token for this connection is no longer valid",
                                );
                                let _ = sink.send(Message::Text(frame.into())).await;
                                let _ = sink.send(Message::Close(None)).await;
                                break;
                            }
                        }
                        if !can_subscribe(&caller, &session) {
                            // The subscribe is refused here, so
                            // record the denial on the target session
                            // or it leaves no audit row, but only
                            // when the target session exists: a
                            // nonexistent session never gains a row.
                            if daemon.session_exists(&session) {
                                daemon.record_denial_coded(
                                    &caller,
                                    &session,
                                    "ws_subscribe",
                                    "SESSION_NOT_FOUND",
                                );
                            }
                            let frame = error_frame(
                                "SESSION_NOT_FOUND",
                                &format!("session {session} is not accessible to this caller"),
                            );
                            if out_tx.send(frame).await.is_err() {
                                break;
                            }
                            continue;
                        }
                        if let Some(old) = subscriptions.remove(&session) {
                            old.abort();
                        }
                        match daemon.subscribe(&session) {
                            Some(receiver) => {
                                let handle = spawn_forwarder(
                                    session.clone(),
                                    receiver,
                                    out_tx.clone(),
                                    Arc::clone(&daemon),
                                    token.clone(),
                                );
                                subscriptions.insert(session.clone(), handle);
                                let frame = json!({
                                    "v": 1,
                                    "type": "subscribed",
                                    "session": session.as_str(),
                                })
                                .to_string();
                                if out_tx.send(frame).await.is_err() {
                                    break;
                                }
                            }
                            None => {
                                let frame = error_frame(
                                    "SESSION_NOT_FOUND",
                                    &format!("session {session} not found"),
                                );
                                if out_tx.send(frame).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Ok(Control::Unsubscribe { session }) => {
                        if let Some(handle) = subscriptions.remove(&session) {
                            handle.abort();
                        }
                        let frame = json!({
                            "v": 1,
                            "type": "unsubscribed",
                            "session": session.as_str(),
                        })
                        .to_string();
                        if out_tx.send(frame).await.is_err() {
                            break;
                        }
                    }
                    Err((code, message)) => {
                        if out_tx.send(error_frame(code, &message)).await.is_err() {
                            break;
                        }
                    }
                }
            }
            outgoing = out_rx.recv() => {
                match outgoing {
                    Some(frame) => {
                        if sink.send(Message::Text(frame.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }

    for (_, handle) in subscriptions.drain() {
        handle.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_acquire_and_release_on_drop() {
        let limiter = Arc::new(ConnectionLimiter::new());
        let first = limiter.try_acquire("owner-a");
        assert!(first.is_some());
        let second = limiter.try_acquire("owner-a");
        assert!(second.is_some());
        assert_eq!(limiter.total(), 2);
        assert_eq!(limiter.owner_count("owner-a"), 2);
        drop(first);
        assert_eq!(limiter.total(), 1);
        assert_eq!(limiter.owner_count("owner-a"), 1);
        drop(second);
        assert_eq!(limiter.total(), 0);
        assert_eq!(limiter.owner_count("owner-a"), 0);
    }

    #[test]
    fn limiter_enforces_the_per_owner_cap() {
        let limiter = Arc::new(ConnectionLimiter::new());
        let mut guards = Vec::new();
        for _ in 0..MAX_WS_CONNECTIONS_PER_OWNER {
            match limiter.try_acquire("owner-a") {
                Some(guard) => guards.push(guard),
                None => panic!("acquire below the per owner cap must succeed"),
            }
        }
        assert!(limiter.try_acquire("owner-a").is_none());
        // Another owner is unaffected by owner-a reaching its cap.
        assert!(limiter.try_acquire("owner-b").is_some());
        assert_eq!(limiter.owner_count("owner-a"), MAX_WS_CONNECTIONS_PER_OWNER);
        // Releasing one slot lets the same owner acquire again.
        guards.pop();
        assert!(limiter.try_acquire("owner-a").is_some());
    }

    #[test]
    fn limiter_enforces_the_global_cap() {
        let limiter = Arc::new(ConnectionLimiter::new());
        let mut guards = Vec::new();
        // Four owners at their per owner cap fill the global cap
        // exactly (4 * 64 = 256).
        for owner in ["owner-a", "owner-b", "owner-c", "owner-d"] {
            for _ in 0..MAX_WS_CONNECTIONS_PER_OWNER {
                match limiter.try_acquire(owner) {
                    Some(guard) => guards.push(guard),
                    None => panic!("acquire below both caps must succeed"),
                }
            }
        }
        assert_eq!(limiter.total(), MAX_WS_CONNECTIONS);
        // A fifth owner, nowhere near its own cap, is refused by the
        // global cap.
        assert!(limiter.try_acquire("owner-e").is_none());
        drop(guards.pop());
        assert!(limiter.try_acquire("owner-e").is_some());
    }

    #[test]
    fn owner_key_matches_the_mcp_derivation() {
        let by_token = owner_key(&Caller::Admin, Some("token-a-value"));
        assert!(by_token.starts_with("admin:"));
        // The key carries only a truncated fingerprint, never the token.
        assert!(!by_token.contains("token-a-value"));
        assert_eq!(by_token.len(), "admin:".len() + 16);
        assert_eq!(by_token, owner_key(&Caller::Admin, Some("token-a-value")));
        assert_ne!(by_token, owner_key(&Caller::Admin, Some("token-b-value")));
        assert_eq!(owner_key(&Caller::Admin, None), "admin");
        // Local callers keep one stable key with no fingerprint at all.
        assert_eq!(owner_key(&Caller::Local, None), "local");
        assert_eq!(owner_key(&Caller::Local, Some("anything")), "local");
    }
}
