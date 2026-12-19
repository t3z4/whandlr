//! REST API for whandlr, built on axum.
//!
//! Every route except `GET /v1/health` requires an
//! `Authorization: Bearer <token>` header for non-loopback peers;
//! `GET /v1/openapi.json` and `GET /docs` are public only to loopback
//! peers. Tokens resolve through
//! `Daemon::authenticate`, which never returns `Caller::Local`.
//! Success envelope: `{"ok": true, "data": ...}`.
//! Error envelope: `{"ok": false, "error": {"code", "message"}}` with the
//! HTTP status taken from `SessionError::http_status`.

// The OpenAPI document is one large json! literal.
#![recursion_limit = "512"]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

use std::sync::Arc;

use axum::extract::{FromRequest, FromRequestParts, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use whandlr_core::{
    clamp_page_limit, Confirmation, Jid, MessageId, MessageKind, OperationId, Page, SessionId,
    DEFAULT_PAGE_SIZE, DEFAULT_PER_CHAT_LIMIT, SESSION_REMOVE_KEEP_DIR_FEATURE,
    SESSION_REMOVE_RETAINED_DIR_FEATURE, VERSION,
};
use whandlr_policy::Caller;
use whandlr_session::{Daemon, PairingAttemptView, PairingMethod, SessionError};

#[derive(Clone)]
pub struct ApiState {
    pub daemon: Arc<Daemon>,
}

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error(transparent)]
    Session(#[from] SessionError),
    #[error("{message}")]
    Coded {
        status: u16,
        code: &'static str,
        message: String,
    },
}

impl ApiError {
    fn coded(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self::Coded {
            status,
            code,
            message: message.into(),
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::coded(401, "UNAUTHORIZED", message)
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self::coded(403, "FORBIDDEN", message)
    }

    fn validation(message: impl Into<String>) -> Self {
        Self::coded(400, "VALIDATION_ERROR", message)
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::coded(404, "NOT_FOUND", message)
    }

    fn method_not_allowed(message: impl Into<String>) -> Self {
        Self::coded(405, "METHOD_NOT_ALLOWED", message)
    }

    fn session_not_found(session: &SessionId) -> Self {
        Self::coded(
            404,
            "SESSION_NOT_FOUND",
            format!("session {session} is not accessible to this caller"),
        )
    }

    fn status_and_code(&self) -> (u16, &str, String) {
        match self {
            Self::Session(err) => (err.http_status(), err.code(), err.to_string()),
            Self::Coded {
                status,
                code,
                message,
            } => (*status, code, message.clone()),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = self.status_and_code();
        let http = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (
            http,
            Json(json!({
                "ok": false,
                "error": { "code": code, "message": message },
            })),
        )
            .into_response()
    }
}

/// Map a JSON rejection to the error envelope. An oversized body
/// keeps its 413 status, also in envelope form; every other rejection
/// becomes a 400 validation error.
fn json_rejection_error(rejection: axum::extract::rejection::JsonRejection) -> ApiError {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ApiError::coded(413, "PAYLOAD_TOO_LARGE", rejection.body_text())
    } else {
        ApiError::validation(rejection.body_text())
    }
}

/// JSON body extractor that routes framework rejections through
/// `ApiError`, so a malformed or mistyped body gets the standard error
/// envelope instead of the plain text axum rejection.
struct ApiJson<T>(T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(rejection) => Err(json_rejection_error(rejection)),
        }
    }
}

impl<T, S> axum::extract::OptionalFromRequest<S> for ApiJson<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(
        req: axum::extract::Request,
        state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        match Option::<Json<T>>::from_request(req, state).await {
            Ok(Some(Json(value))) => Ok(Some(Self(value))),
            Ok(None) => Ok(None),
            Err(rejection) => Err(json_rejection_error(rejection)),
        }
    }
}

/// Query string extractor with the same rejection mapping as
/// `ApiJson`: a mistyped parameter gets the standard error envelope
/// with status 400 instead of the plain text axum rejection.
struct ApiQuery<T>(T);

impl<T, S> FromRequestParts<S> for ApiQuery<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(Self(value)),
            Err(rejection) => Err(ApiError::validation(rejection.body_text())),
        }
    }
}

type ApiResult<T> = Result<T, ApiError>;

fn ok<T: serde::Serialize>(value: T) -> ApiResult<Response> {
    let data = serde_json::to_value(value)
        .map_err(|e| ApiError::coded(500, "INTERNAL", format!("serialization failed: {e}")))?;
    Ok((StatusCode::OK, Json(json!({ "ok": true, "data": data }))).into_response())
}

fn ok_status<T: serde::Serialize>(status: StatusCode, value: T) -> ApiResult<Response> {
    let data = serde_json::to_value(value)
        .map_err(|e| ApiError::coded(500, "INTERNAL", format!("serialization failed: {e}")))?;
    Ok((status, Json(json!({ "ok": true, "data": data }))).into_response())
}

fn authenticate(state: &ApiState, headers: &HeaderMap) -> ApiResult<Caller> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::unauthorized("missing Authorization header"))?;
    let token = raw
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| ApiError::unauthorized("Authorization header must be a Bearer token"))?;
    state
        .daemon
        .authenticate(token)
        .ok_or_else(|| ApiError::unauthorized("invalid bearer token"))
}

fn require_admin(caller: &Caller) -> ApiResult<()> {
    match caller {
        Caller::Admin | Caller::Local => Ok(()),
        Caller::Session(_) => Err(ApiError::forbidden("admin token required")),
    }
}

/// The session a session scoped caller owns, if any. Admin and
/// local callers have no own session to key a denial against.
fn caller_session(caller: &Caller) -> Option<&SessionId> {
    match caller {
        Caller::Session(id) => Some(id),
        Caller::Admin | Caller::Local => None,
    }
}

/// Record a pre-gate denial against the session named by `raw`
/// when it parses, and against the caller own session when it
/// does not. Callers with no own session leave no row.
fn record_denial_for_raw(daemon: &Daemon, caller: &Caller, raw: &str, action: &str) {
    match parse_session(raw) {
        Ok(target) => daemon.record_denial(caller, &target, action),
        Err(_) => {
            if let Some(own) = caller_session(caller) {
                daemon.record_denial(caller, own, action);
            }
        }
    }
}

fn record_denial_coded_for_raw(
    daemon: &Daemon,
    caller: &Caller,
    raw: &str,
    action: &str,
    result: &str,
) {
    match parse_session(raw) {
        Ok(target) => daemon.record_denial_coded(caller, &target, action, result),
        Err(_) => {
            if let Some(own) = caller_session(caller) {
                daemon.record_denial_coded(caller, own, action, result);
            }
        }
    }
}

fn require_access(caller: &Caller, session: &SessionId) -> ApiResult<()> {
    if caller.can_access(session) {
        Ok(())
    } else {
        Err(ApiError::session_not_found(session))
    }
}

fn parse_session(raw: &str) -> ApiResult<SessionId> {
    SessionId::new(raw).map_err(|e| ApiError::validation(e.to_string()))
}

fn parse_jid(raw: &str) -> ApiResult<Jid> {
    Jid::parse(raw).map_err(|e| ApiError::validation(e.to_string()))
}

fn parse_operation(raw: &str) -> ApiResult<OperationId> {
    OperationId::parse(raw).map_err(|e| ApiError::validation(e.to_string()))
}

/// The pagination rule from docs/pagination.md for the surfaces that
/// take an already parsed `usize` limit (unread, audit): a missing limit
/// or a limit of 0 falls back to the default, and a limit above the
/// maximum is clamped to the maximum.
fn clamp_limit(limit: Option<usize>) -> usize {
    clamp_page_limit(limit.unwrap_or(0), DEFAULT_PAGE_SIZE)
}

/// The per chat cap of the unread grouping defaults to
/// DEFAULT_PER_CHAT_LIMIT (20), not the page default.
fn clamp_per_chat_limit(limit: Option<usize>) -> usize {
    clamp_page_limit(limit.unwrap_or(0), DEFAULT_PER_CHAT_LIMIT)
}

/// Query parameters shared by every paginated list surface. See
/// docs/pagination.md for the standard.
#[derive(Debug, Deserialize)]
struct PageQuery {
    limit: Option<i64>,
    cursor: Option<String>,
}

/// Serialize a page as the standard envelope inside `data`:
/// `{ "items": [...], "next_cursor": <string or null> }`.
fn ok_page<T: serde::Serialize>(page: Page<T>) -> ApiResult<Response> {
    ok(json!({ "items": page.items, "next_cursor": page.next_cursor }))
}

fn confirmed_flag(headers: &HeaderMap) -> bool {
    headers
        .get("x-whandlr-confirm")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

fn confirm_header_value(headers: &HeaderMap) -> String {
    headers
        .get("x-whandlr-confirm")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_owned())
        .unwrap_or_default()
}

/// L4 (destructive) confirmation for REST callers: the header must carry
/// the exact target identifier, which the daemon validates against the
/// target. The legacy value "true" therefore never satisfies an L4 route.
fn typed_confirmation(headers: &HeaderMap) -> Confirmation {
    Confirmation::TypedExact(confirm_header_value(headers))
}

async fn route_not_found() -> ApiError {
    ApiError::not_found("route not found")
}

async fn route_method_not_allowed() -> ApiError {
    ApiError::method_not_allowed("method not allowed for this route")
}

pub fn router(daemon: Arc<Daemon>) -> Router {
    let state = ApiState { daemon };
    Router::new()
        .route("/docs", get(docs_page))
        .route("/v1/health", get(health))
        .route("/v1/openapi.json", get(openapi))
        .route("/v1/sessions", get(list_sessions).post(create_session))
        .route(
            "/v1/sessions/{id}",
            get(session_status).delete(remove_session),
        )
        .route(
            "/v1/sessions/{id}/retained-dir",
            delete(remove_retained_session_dir),
        )
        .route("/v1/sessions/{id}/start", post(start_session))
        .route("/v1/sessions/{id}/stop", post(stop_session))
        .route("/v1/sessions/{id}/logout", post(logout_session))
        .route("/v1/sessions/{id}/pair", post(pair_session))
        .route("/v1/sessions/{id}/pair/status", get(pair_status))
        .route("/v1/sessions/{id}/pair/wait", get(pair_wait))
        .route("/v1/sessions/{id}/chats", get(list_chats))
        .route("/v1/sessions/{id}/messages", get(list_messages))
        .route("/v1/sessions/{id}/messages/unread", get(unread))
        .route("/v1/sessions/{id}/messages/search", get(search))
        .route("/v1/sessions/{id}/send", post(send))
        .route("/v1/sessions/{id}/mark-read", post(mark_read))
        .route("/v1/sessions/{id}/typing", post(typing))
        .route("/v1/sessions/{id}/groups/{group_jid}", get(group_info))
        .route(
            "/v1/sessions/{id}/business/profile",
            get(business_profile).put(business_update_profile),
        )
        .route("/v1/sessions/{id}/business/catalog", get(business_catalog))
        .route(
            "/v1/sessions/{id}/business/catalog/{product_id}",
            get(business_catalog_product),
        )
        .route(
            "/v1/sessions/{id}/business/labels",
            get(business_labels).post(business_label_save),
        )
        .route(
            "/v1/sessions/{id}/business/labels/{label_id}",
            delete(business_label_delete),
        )
        .route(
            "/v1/sessions/{id}/business/labels/{label_id}/assign",
            post(business_label_assign),
        )
        .route(
            "/v1/sessions/{id}/business/quick-replies",
            get(business_quick_replies).post(business_quick_reply_save),
        )
        .route(
            "/v1/sessions/{id}/business/quick-replies/{reply_id}",
            delete(business_quick_reply_delete),
        )
        .route("/v1/daemon/status", get(daemon_status_route))
        .route("/v1/daemon/doctor", get(daemon_doctor_route))
        .route("/v1/util/weather", get(util_weather_route))
        .route("/v1/util/datetime", get(util_datetime_route))
        .route("/v1/util/calculate", post(util_calculate_route))
        .route("/v1/sessions/{id}/health", get(session_health_route))
        .route("/v1/sessions/{id}/identity", get(session_identity_route))
        .route("/v1/sessions/{id}/contacts", get(contact_list_route))
        .route(
            "/v1/sessions/{id}/contacts/check",
            post(contact_check_route),
        )
        .route("/v1/sessions/{id}/contacts/{jid}", get(contact_info_route))
        .route(
            "/v1/sessions/{id}/contacts/{jid}/about",
            get(contact_about_route),
        )
        .route(
            "/v1/sessions/{id}/contacts/{jid}/picture",
            get(contact_picture_route),
        )
        .route(
            "/v1/sessions/{id}/contacts/{jid}/business",
            get(contact_business_route),
        )
        .route(
            "/v1/sessions/{id}/contacts/{jid}/devices",
            get(contact_devices_route),
        )
        .route(
            "/v1/sessions/{id}/chats/{jid}",
            get(chat_get_route).delete(chat_delete_route),
        )
        .route(
            "/v1/sessions/{id}/chats/{jid}/archive",
            post(chat_archive_route),
        )
        .route("/v1/sessions/{id}/chats/{jid}/pin", post(chat_pin_route))
        .route("/v1/sessions/{id}/chats/{jid}/mute", post(chat_mute_route))
        .route("/v1/sessions/{id}/chats/{jid}/lock", post(chat_lock_route))
        .route(
            "/v1/sessions/{id}/chats/{jid}/mark-unread",
            post(chat_mark_unread_route),
        )
        .route(
            "/v1/sessions/{id}/chats/{jid}/clear",
            post(chat_clear_route),
        )
        .route(
            "/v1/sessions/{id}/chats/{jid}/ephemeral",
            post(chat_ephemeral_route),
        )
        .route(
            "/v1/sessions/{id}/messages/wait-new",
            get(message_wait_new_route),
        )
        .route("/v1/sessions/{id}/messages/{mid}", get(message_get_route))
        .route(
            "/v1/sessions/{id}/messages/{mid}/media",
            get(message_media_route),
        )
        .route(
            "/v1/sessions/{id}/messages/{mid}/edit",
            post(message_edit_route),
        )
        .route(
            "/v1/sessions/{id}/messages/{mid}/revoke",
            post(message_revoke_route),
        )
        .route(
            "/v1/sessions/{id}/messages/{mid}/pin",
            post(message_pin_route),
        )
        .route(
            "/v1/sessions/{id}/messages/{mid}/star",
            post(message_star_route),
        )
        .route(
            "/v1/sessions/{id}/messages/{mid}/forward",
            post(message_forward_route),
        )
        .route(
            "/v1/sessions/{id}/groups",
            get(group_list_route).post(group_create_route),
        )
        .route("/v1/sessions/{id}/groups/join", post(group_join_route))
        .route(
            "/v1/sessions/{id}/groups/{jid}/participants",
            get(group_participants_route).post(group_add_participants_route),
        )
        .route(
            "/v1/sessions/{id}/groups/{jid}/participants/remove",
            post(group_remove_participants_route),
        )
        .route(
            "/v1/sessions/{id}/groups/{jid}/promote",
            post(group_promote_route),
        )
        .route(
            "/v1/sessions/{id}/groups/{jid}/demote",
            post(group_demote_route),
        )
        .route(
            "/v1/sessions/{id}/groups/{jid}/name",
            post(group_name_route),
        )
        .route(
            "/v1/sessions/{id}/groups/{jid}/description",
            post(group_description_route),
        )
        .route(
            "/v1/sessions/{id}/groups/{jid}/picture",
            post(group_picture_route),
        )
        .route(
            "/v1/sessions/{id}/groups/{jid}/invite-link",
            get(group_invite_link_route),
        )
        .route(
            "/v1/sessions/{id}/groups/{jid}/invite-link/revoke",
            post(group_revoke_invite_route),
        )
        .route(
            "/v1/sessions/{id}/groups/{jid}/leave",
            post(group_leave_route),
        )
        .route(
            "/v1/sessions/{id}/groups/{jid}/announce",
            post(group_announce_route),
        )
        .route(
            "/v1/sessions/{id}/groups/{jid}/locked",
            post(group_locked_route),
        )
        .route("/v1/sessions/{id}/presence", post(presence_set_route))
        .route(
            "/v1/sessions/{id}/presence/subscribe",
            post(presence_subscribe_route),
        )
        .route(
            "/v1/sessions/{id}/presence/recording",
            post(presence_recording_route),
        )
        .route("/v1/sessions/{id}/status/text", post(status_text_route))
        .route("/v1/sessions/{id}/status/media", post(status_media_route))
        .route("/v1/sessions/{id}/newsletters", get(newsletter_list_route))
        .route(
            "/v1/sessions/{id}/newsletters/{jid}",
            get(newsletter_info_route),
        )
        .route(
            "/v1/sessions/{id}/newsletters/{jid}/subscribe",
            post(newsletter_subscribe_route),
        )
        .route(
            "/v1/sessions/{id}/newsletters/{jid}/unsubscribe",
            post(newsletter_unsubscribe_route),
        )
        .route(
            "/v1/sessions/{id}/allowlist",
            get(get_allowlist).put(put_allowlist),
        )
        .route("/v1/sessions/{id}/writes-enabled", put(put_writes_enabled))
        .route("/v1/sessions/{id}/audit", get(audit_list))
        .route("/v1/tokens", post(create_token))
        .fallback(route_not_found)
        .method_not_allowed_fallback(route_method_not_allowed)
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .with_state(state)
}

/// Static HTML for `GET /docs`: no auth, no external assets.
const DOCS_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>whandlr docs</title>
</head>
<body>
<h1>whandlr docs</h1>
<p>whandlr is a WhatsApp backend for AI agents: a local daemon with a
REST API, a WebSocket event stream, and an MCP tool surface.</p>
<p>Machine readable API description:
<a href="/v1/openapi.json">/v1/openapi.json</a> (OpenAPI JSON).</p>
<h2>MCP tool categories</h2>
<ul>
<li>session</li>
<li>daemon</li>
<li>contact</li>
<li>chat</li>
<li>message</li>
<li>group</li>
<li>presence</li>
<li>business</li>
<li>status</li>
<li>newsletter</li>
<li>util</li>
</ul>
<p>The full list of MCP tools lives in <code>docs/mcp-tools.md</code>
in the whandlr repository.</p>
</body>
</html>
"#;

/// Whether docs and the OpenAPI document may be served without a token
/// to this peer: only loopback peers are trusted. A missing peer
/// address fails closed (not loopback), so embedders that do not
/// attach ConnectInfo get token-gated docs instead of public ones.
/// The shipped CLI serve path attaches real peer addresses.
pub fn peer_is_loopback(peer: Option<std::net::SocketAddr>) -> bool {
    match peer {
        None => false,
        Some(addr) => addr.ip().is_loopback(),
    }
}

fn peer_addr(req: &axum::extract::Request) -> Option<std::net::SocketAddr> {
    req.extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0)
}

fn authorize_docs(state: &ApiState, req: &axum::extract::Request) -> ApiResult<()> {
    if peer_is_loopback(peer_addr(req)) {
        return Ok(());
    }
    authenticate(state, req.headers())?;
    Ok(())
}

async fn docs_page(State(state): State<ApiState>, req: axum::extract::Request) -> Response {
    if let Err(err) = authorize_docs(&state, &req) {
        return err.into_response();
    }
    axum::response::Html(DOCS_HTML).into_response()
}

async fn health() -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "data": {
                "status": "ok",
                "version": VERSION,
                "features": [SESSION_REMOVE_KEEP_DIR_FEATURE, SESSION_REMOVE_RETAINED_DIR_FEATURE],
            },
        })),
    )
        .into_response()
}

async fn openapi(State(state): State<ApiState>, req: axum::extract::Request) -> Response {
    if let Err(err) = authorize_docs(&state, &req) {
        return err.into_response();
    }
    let mut doc = json!({
        "openapi": "3.0.0",
        "info": {
            "title": "whandlr",
            "version": VERSION,
            "description": "Every operation, its response envelopes, the bearer auth scheme, and the shared query and header parameters. Request body schemas are not modeled in this document."
        },
        "paths": {
            "/v1/health": { "get": { "summary": "liveness, version, and feature flags, no auth" } },
            "/v1/sessions": {
                "get": { "summary": "list sessions visible to the caller" },
                "post": { "summary": "create a session (admin)" }
            },
            "/v1/sessions/{id}": {
                "get": { "summary": "session status" },
                "delete": { "summary": "remove a session and its stored data (keep_dir=true keeps the session directory)" }
            },
            "/v1/sessions/{id}/retained-dir": {
                "delete": { "summary": "delete a retained session directory whose session is already gone (admin, typed confirmation; refuses while the session still exists)" }
            },
            "/v1/sessions/{id}/start": { "post": { "summary": "start a session" } },
            "/v1/sessions/{id}/stop": { "post": { "summary": "stop a session" } },
            "/v1/sessions/{id}/logout": { "post": { "summary": "log a session out" } },
            "/v1/sessions/{id}/pair": { "post": { "summary": "start a daemon pairing attempt (admin); body method code needs a phone number and returns the pairing code, method qr returns the QR payload" } },
            "/v1/sessions/{id}/pair/status": { "get": { "summary": "pairing attempt status: pending, linked, expired, or failed; never returns a pairing payload" } },
            "/v1/sessions/{id}/pair/wait": { "get": { "summary": "long poll the pairing attempt status until it is terminal or timeout_secs (1 to 120) passes" } },
            "/v1/sessions/{id}/chats": { "get": { "summary": "list chats" } },
            "/v1/sessions/{id}/messages": { "get": { "summary": "list messages in one chat" } },
            "/v1/sessions/{id}/messages/unread": { "get": { "summary": "unread messages grouped by chat" } },
            "/v1/sessions/{id}/messages/search": { "get": { "summary": "full text message search" } },
            "/v1/sessions/{id}/send": { "post": { "summary": "send text, media, reply, or reaction; confirmed writes need the x-whandlr-confirm header" } },
            "/v1/sessions/{id}/mark-read": { "post": { "summary": "mark messages read" } },
            "/v1/sessions/{id}/typing": { "post": { "summary": "send a typing indicator" } },
            "/v1/sessions/{id}/groups/{group_jid}": { "get": { "summary": "group metadata from the live adapter" } },
            "/v1/sessions/{id}/business/profile": {
                "get": { "summary": "business profile" },
                "put": { "summary": "update a business profile (confirmed)" }
            },
            "/v1/sessions/{id}/business/catalog": { "get": { "summary": "business catalog" } },
            "/v1/sessions/{id}/business/labels": {
                "get": { "summary": "chat labels" },
                "post": { "summary": "create or update a label" }
            },
            "/v1/sessions/{id}/business/quick-replies": {
                "get": { "summary": "quick replies" },
                "post": { "summary": "create or update a quick reply" }
            },
            "/v1/sessions/{id}/allowlist": {
                "get": { "summary": "read the write allowlist" },
                "put": { "summary": "replace the write allowlist (admin)" }
            },
            "/v1/sessions/{id}/writes-enabled": { "put": { "summary": "enable or disable writes (admin)" } },
            "/v1/sessions/{id}/audit": { "get": { "summary": "audit log for the session" } },
            "/v1/daemon/status": { "get": { "summary": "daemon version, uptime, and session count" } },
            "/v1/daemon/doctor": { "get": { "summary": "daemon health checks (admin)" } },
            "/v1/util/weather": { "get": { "summary": "weather for a location name or coordinates" } },
            "/v1/util/datetime": { "get": { "summary": "current date and time, optionally in a timezone" } },
            "/v1/util/calculate": { "post": { "summary": "evaluate an arithmetic expression" } },
            "/v1/sessions/{id}/health": { "get": { "summary": "session health: adapter state and stored counts" } },
            "/v1/sessions/{id}/identity": { "get": { "summary": "the session own account info plus the configured owner" } },
            "/v1/sessions/{id}/contacts": { "get": { "summary": "list contacts" } },
            "/v1/sessions/{id}/contacts/check": { "post": { "summary": "check whether a phone number is registered" } },
            "/v1/sessions/{id}/contacts/{jid}": { "get": { "summary": "contact info" } },
            "/v1/sessions/{id}/contacts/{jid}/about": { "get": { "summary": "contact about text" } },
            "/v1/sessions/{id}/contacts/{jid}/picture": { "get": { "summary": "contact profile picture reference" } },
            "/v1/sessions/{id}/contacts/{jid}/business": { "get": { "summary": "contact business profile" } },
            "/v1/sessions/{id}/contacts/{jid}/devices": { "get": { "summary": "contact linked devices" } },
            "/v1/sessions/{id}/chats/{jid}": {
                "get": { "summary": "one chat summary" },
                "delete": { "summary": "delete a chat (confirmed, needs the x-whandlr-confirm header)" }
            },
            "/v1/sessions/{id}/chats/{jid}/archive": { "post": { "summary": "archive or unarchive a chat" } },
            "/v1/sessions/{id}/chats/{jid}/pin": { "post": { "summary": "pin or unpin a chat" } },
            "/v1/sessions/{id}/chats/{jid}/mute": { "post": { "summary": "mute or unmute a chat" } },
            "/v1/sessions/{id}/chats/{jid}/lock": { "post": { "summary": "lock or unlock a chat" } },
            "/v1/sessions/{id}/chats/{jid}/mark-unread": { "post": { "summary": "mark a chat as unread" } },
            "/v1/sessions/{id}/chats/{jid}/clear": { "post": { "summary": "clear a chat history (confirmed)" } },
            "/v1/sessions/{id}/chats/{jid}/ephemeral": { "post": { "summary": "set disappearing message duration" } },
            "/v1/sessions/{id}/messages/wait-new": { "get": { "summary": "wait for the next new message, with timeout" } },
            "/v1/sessions/{id}/messages/{mid}": { "get": { "summary": "one stored message by id, chat given as a query parameter" } },
            "/v1/sessions/{id}/messages/{mid}/media": { "get": { "summary": "download info for a message media attachment" } },
            "/v1/sessions/{id}/messages/{mid}/edit": { "post": { "summary": "edit a sent message (confirmed)" } },
            "/v1/sessions/{id}/messages/{mid}/revoke": { "post": { "summary": "revoke a sent message (confirmed)" } },
            "/v1/sessions/{id}/messages/{mid}/pin": { "post": { "summary": "pin or unpin a message" } },
            "/v1/sessions/{id}/messages/{mid}/star": { "post": { "summary": "star or unstar a message" } },
            "/v1/sessions/{id}/messages/{mid}/forward": { "post": { "summary": "forward a message to another chat (confirmed)" } },
            "/v1/sessions/{id}/groups": {
                "get": { "summary": "list groups" },
                "post": { "summary": "create a group (confirmed)" }
            },
            "/v1/sessions/{id}/groups/join": { "post": { "summary": "join a group by invite link or code (confirmed)" } },
            "/v1/sessions/{id}/groups/{jid}/participants": {
                "get": { "summary": "list group participants, admins only with admins_only=true" },
                "post": { "summary": "add group participants (confirmed)" }
            },
            "/v1/sessions/{id}/groups/{jid}/participants/remove": { "post": { "summary": "remove group participants (confirmed)" } },
            "/v1/sessions/{id}/groups/{jid}/promote": { "post": { "summary": "promote participants to admin (confirmed)" } },
            "/v1/sessions/{id}/groups/{jid}/demote": { "post": { "summary": "demote participants from admin (confirmed)" } },
            "/v1/sessions/{id}/groups/{jid}/name": { "post": { "summary": "set the group subject" } },
            "/v1/sessions/{id}/groups/{jid}/description": { "post": { "summary": "set the group description" } },
            "/v1/sessions/{id}/groups/{jid}/picture": { "post": { "summary": "set the group picture (confirmed)" } },
            "/v1/sessions/{id}/groups/{jid}/invite-link": { "get": { "summary": "current group invite link" } },
            "/v1/sessions/{id}/groups/{jid}/invite-link/revoke": { "post": { "summary": "revoke and regenerate the group invite link (confirmed)" } },
            "/v1/sessions/{id}/groups/{jid}/leave": { "post": { "summary": "leave a group (confirmed)" } },
            "/v1/sessions/{id}/groups/{jid}/announce": { "post": { "summary": "toggle announcement only mode (confirmed)" } },
            "/v1/sessions/{id}/groups/{jid}/locked": { "post": { "summary": "toggle group info lock (confirmed)" } },
            "/v1/sessions/{id}/presence": { "post": { "summary": "set own availability" } },
            "/v1/sessions/{id}/presence/subscribe": { "post": { "summary": "subscribe to a contact presence" } },
            "/v1/sessions/{id}/presence/recording": { "post": { "summary": "send a recording indicator" } },
            "/v1/sessions/{id}/business/catalog/{product_id}": { "get": { "summary": "one catalog product" } },
            "/v1/sessions/{id}/business/labels/{label_id}": { "delete": { "summary": "delete a label (confirmed)" } },
            "/v1/sessions/{id}/business/labels/{label_id}/assign": { "post": { "summary": "assign or unassign a label on a chat" } },
            "/v1/sessions/{id}/business/quick-replies/{reply_id}": { "delete": { "summary": "delete a quick reply (confirmed)" } },
            "/v1/sessions/{id}/status/text": { "post": { "summary": "post a text status (confirmed)" } },
            "/v1/sessions/{id}/status/media": { "post": { "summary": "post a media status (confirmed)" } },
            "/v1/sessions/{id}/newsletters": { "get": { "summary": "list newsletters" } },
            "/v1/sessions/{id}/newsletters/{jid}": { "get": { "summary": "newsletter info" } },
            "/v1/sessions/{id}/newsletters/{jid}/subscribe": { "post": { "summary": "subscribe to a newsletter" } },
            "/v1/sessions/{id}/newsletters/{jid}/unsubscribe": { "post": { "summary": "unsubscribe from a newsletter" } },
            "/v1/tokens": { "post": { "summary": "mint a bearer token, shown once (admin)" } },
            "/v1/ws": { "get": { "summary": "websocket event stream, served by whandlr-ws" } }
        }
    });
    // Every operation answers with the same two envelopes (see the
    // crate header), so the responses and their schemas are attached
    // programmatically instead of repeated in every literal above.
    if let Some(root) = doc.as_object_mut() {
        root.insert(
            "components".to_owned(),
            json!({
        "securitySchemes": {
            "BearerAuth": { "type": "http", "scheme": "bearer" }
        },
        "parameters": {
            "Limit": { "name": "limit", "in": "query", "schema": { "type": "integer" }, "description": "page size; missing, 0, or negative uses the surface default, above 500 is clamped" },
            "Cursor": { "name": "cursor", "in": "query", "schema": { "type": "string" }, "description": "the next_cursor value from the previous page" },
            "Query": { "name": "query", "in": "query", "schema": { "type": "string" }, "description": "name or JID substring filter" },
            "OnlyUnread": { "name": "only_unread", "in": "query", "schema": { "type": "boolean" } },
            "KeepDir": { "name": "keep_dir", "in": "query", "schema": { "type": "boolean" }, "description": "on session removal, drop the registry row but leave the session directory on disk, with a .whandlr-retained record left in it when the directory accepts one, naming the removed session; delete the retained directory later with DELETE /v1/sessions/{id}/retained-dir" },
            "Chat": { "name": "chat", "in": "query", "schema": { "type": "string" }, "description": "chat JID" },
            "ChatRequired": { "name": "chat", "in": "query", "required": true, "schema": { "type": "string" }, "description": "chat JID" },
            "TimeoutSecs": { "name": "timeout_secs", "in": "query", "schema": { "type": "integer" }, "description": "max seconds to wait for a new message" },
            "Before": { "name": "before", "in": "query", "schema": { "type": "string" }, "description": "legacy alias for cursor: a message id to page back from" },
            "PerChatLimit": { "name": "per_chat_limit", "in": "query", "schema": { "type": "integer" }, "description": "max unread messages per chat" },
            "SearchText": { "name": "q", "in": "query", "required": true, "schema": { "type": "string" }, "description": "full text search terms; every word must match" },
            "Sender": { "name": "sender", "in": "query", "schema": { "type": "string" }, "description": "sender JID filter" },
            "After": { "name": "after", "in": "query", "schema": { "type": "integer" }, "description": "only messages at or after this unix timestamp" },
            "BeforeTimestamp": { "name": "before", "in": "query", "schema": { "type": "integer" }, "description": "only messages at or before this unix timestamp" },
            "BusinessJid": { "name": "business_jid", "in": "query", "required": true, "schema": { "type": "string" }, "description": "business account JID" },
            "Location": { "name": "location", "in": "query", "schema": { "type": "string" }, "description": "place name" },
            "Latitude": { "name": "latitude", "in": "query", "schema": { "type": "number" } },
            "Longitude": { "name": "longitude", "in": "query", "schema": { "type": "number" } },
            "Timezone": { "name": "timezone", "in": "query", "schema": { "type": "string" }, "description": "IANA timezone, for example Asia/Makassar" },
            "ConfirmHeader": { "name": "x-whandlr-confirm", "in": "header", "schema": { "type": "string" }, "description": "confirmation for guarded writes: the value true for confirmed writes, or the exact target id for destructive (L4) writes; operations that need it refuse with 428 CONFIRMATION_REQUIRED without it" }
        },
        "schemas": {
            "SuccessEnvelope": {
                "type": "object",
                "required": ["ok", "data"],
                "properties": {
                    "ok": { "type": "boolean", "enum": [true] },
                    "data": { "description": "operation result; shape depends on the operation" }
                }
            },
            "ErrorEnvelope": {
                "type": "object",
                "required": ["ok", "error"],
                "properties": {
                    "ok": { "type": "boolean", "enum": [false] },
                    "error": {
                        "type": "object",
                        "required": ["code", "message"],
                        "properties": {
                            "code": { "type": "string", "description": "stable machine readable error code" },
                            "message": { "type": "string" }
                        }
                    }
                }
            }
        }
            }),
        );
    }
    if let Some(paths) = doc.get_mut("paths").and_then(Value::as_object_mut) {
        for (path, path_item) in paths.iter_mut() {
            let Some(item) = path_item.as_object_mut() else {
                continue;
            };
            for method in ["get", "post", "put", "delete", "patch"] {
                let Some(operation) = item.get_mut(method).and_then(Value::as_object_mut) else {
                    continue;
                };
                operation.entry("responses").or_insert_with(|| {
                    json!({
                        "2XX": {
                            "description": "success, in the success envelope",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SuccessEnvelope" } } }
                        },
                        "default": {
                            "description": "error, in the error envelope",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        }
                    })
                });
                // Every operation except the public health probe needs
                // the bearer token.
                if !(path == "/v1/health" && method == "get") {
                    operation
                        .entry("security")
                        .or_insert_with(|| json!([{ "BearerAuth": [] }]));
                }
                let mut parameters: Vec<Value> = path_template_params(path);
                parameters.extend(
                    operation_query_params(path, method)
                        .iter()
                        .map(|name| json!({ "$ref": format!("#/components/parameters/{name}") })),
                );
                if matches!(method, "post" | "put" | "delete" | "patch") {
                    parameters.push(json!({ "$ref": "#/components/parameters/ConfirmHeader" }));
                }
                if !parameters.is_empty() {
                    operation
                        .entry("parameters")
                        .or_insert_with(|| Value::Array(parameters));
                }
            }
        }
    }
    (StatusCode::OK, Json(doc)).into_response()
}

/// The path parameters an operation declares, derived from the
/// template variables in its path: every `{name}` segment becomes a
/// required string path parameter of the same name.
fn path_template_params(path: &str) -> Vec<Value> {
    let mut parameters = Vec::new();
    let mut rest = path;
    while let Some(start) = rest.find('{') {
        let Some(end) = rest[start..].find('}') else {
            break;
        };
        let name = &rest[start + 1..start + end];
        if !name.is_empty() {
            parameters.push(json!({
                "name": name,
                "in": "path",
                "required": true,
                "schema": { "type": "string" }
            }));
        }
        rest = &rest[start + end + 1..];
    }
    parameters
}

/// The shared query parameters an operation accepts, as keys into
/// `components.parameters` of the OpenAPI document. Derived from the
/// query structs of the handlers; operations not listed take no query
/// parameters beyond their path parameters.
fn operation_query_params(path: &str, method: &str) -> &'static [&'static str] {
    match (path, method) {
        ("/v1/sessions", "get") => &["Limit", "Cursor"],
        ("/v1/sessions/{id}", "delete") => &["KeepDir"],
        ("/v1/sessions/{id}/chats", "get") => &["Limit", "Cursor", "OnlyUnread", "Query"],
        ("/v1/sessions/{id}/messages", "get") => &["ChatRequired", "Limit", "Cursor", "Before"],
        ("/v1/sessions/{id}/messages/unread", "get") => &["Limit", "PerChatLimit"],
        ("/v1/sessions/{id}/messages/search", "get") => &[
            "SearchText",
            "Chat",
            "Sender",
            "After",
            "BeforeTimestamp",
            "Limit",
            "Cursor",
        ],
        ("/v1/sessions/{id}/messages/{mid}", "get") => &["ChatRequired"],
        ("/v1/sessions/{id}/messages/{mid}/media", "get") => &["ChatRequired"],
        ("/v1/sessions/{id}/messages/wait-new", "get") => &["Chat", "TimeoutSecs"],
        ("/v1/sessions/{id}/pair/wait", "get") => &["TimeoutSecs"],
        ("/v1/sessions/{id}/contacts", "get") => &["Query", "Limit", "Cursor"],
        ("/v1/sessions/{id}/groups", "get") => &["Limit", "Cursor"],
        ("/v1/sessions/{id}/audit", "get") => &["Limit"],
        ("/v1/sessions/{id}/business/profile", "get") => &["BusinessJid"],
        ("/v1/sessions/{id}/business/catalog", "get") => &["BusinessJid"],
        ("/v1/sessions/{id}/business/catalog/{product_id}", "get") => &["BusinessJid"],
        ("/v1/util/weather", "get") => &["Location", "Latitude", "Longitude"],
        ("/v1/util/datetime", "get") => &["Timezone"],
        _ => &[],
    }
}

async fn list_sessions(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let page = state
        .daemon
        .list_sessions_page(&caller, query.limit, query.cursor.as_deref())?;
    ok_page(page)
}

#[derive(Debug, Deserialize)]
struct CreateSessionBody {
    id: String,
    #[serde(default)]
    autostart: bool,
    #[serde(default)]
    strict: bool,
}

async fn create_session(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateSessionBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    if let Err(err) = require_admin(&caller) {
        // The daemon is never called on this path, so record the
        // denial here or a REST caller leaves no audit row.
        record_denial_for_raw(&state.daemon, &caller, &body.id, "session_create");
        return Err(err);
    }
    let id = parse_session(&body.id)?;
    let status = if body.strict {
        state
            .daemon
            .create_session_strict(&caller, id, body.autostart)?
    } else {
        state.daemon.create_session(&caller, id, body.autostart)?
    };
    ok_status(StatusCode::CREATED, status)
}

async fn session_status(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let status = state.daemon.session_status(&caller, &id)?;
    ok(status)
}

async fn start_session(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    _body: Option<ApiJson<Value>>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    // REST callers are always token callers (authenticate never returns
    // Caller::Local), and starting a session for them requires the
    // confirmation header. Local in-process callers use the daemon
    // directly and are unaffected.
    if !confirmed_flag(&headers) {
        // The daemon is never called on this path, so record the
        // denial here or the refused start leaves no audit row.
        record_denial_coded_for_raw(
            &state.daemon,
            &caller,
            &id,
            "session_start",
            "CONFIRMATION_REQUIRED",
        );
        return Err(ApiError::coded(
            428,
            "CONFIRMATION_REQUIRED",
            "starting a session needs the x-whandlr-confirm: true header",
        ));
    }
    let id = parse_session(&id)?;
    state.daemon.start_session(&caller, &id).await?;
    let status = state.daemon.session_status(&caller, &id)?;
    ok(status)
}

async fn stop_session(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    _body: Option<ApiJson<Value>>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    state.daemon.stop_session(&caller, &id).await?;
    let status = state.daemon.session_status(&caller, &id)?;
    ok(status)
}

async fn logout_session(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    _body: Option<ApiJson<Value>>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    state
        .daemon
        .logout_session(&caller, &id, typed_confirmation(&headers))
        .await?;
    let status = state.daemon.session_status(&caller, &id)?;
    ok(status)
}

async fn remove_session(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiQuery(query): ApiQuery<RemoveQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    if query.keep_dir.unwrap_or(false) {
        state
            .daemon
            .remove_session_keep_dir(&caller, &id, typed_confirmation(&headers))
            .await?;
    } else {
        state
            .daemon
            .remove_session(&caller, &id, typed_confirmation(&headers))
            .await?;
    }
    ok(json!({ "removed": id.as_str() }))
}

/// `?keep_dir=true` on session removal: drop the registry row
/// but leave the session directory on disk, with a
/// `.whandlr-retained` record left in it when the directory
/// accepts one, naming the removed session so the leftover
/// credentials can be found for a full deletion retry. A failed
/// add over a directory that pre-existed the run cleans up with
/// this, so the directory, which may hold another session's
/// credentials, survives. Without it removal deletes the
/// directory too. The explicit full deletion for a retained
/// directory whose registry row an earlier keep-dir removal
/// already dropped is `DELETE /v1/sessions/{id}/retained-dir`, a
/// route an older daemon does not have, so it rejects the
/// request instead of carrying it out as a plain removal. A
/// plain removal of a gone id stays not found and never deletes
/// a retained directory as a side effect.
#[derive(Debug, Deserialize)]
struct RemoveQuery {
    keep_dir: Option<bool>,
}

/// Delete a retained session directory whose registry row is
/// already gone. Same admin caller and typed confirmation as
/// session removal; refuses while the session still exists.
async fn remove_retained_session_dir(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiQuery(query): ApiQuery<RemoveQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    if query.keep_dir.unwrap_or(false) {
        return Err(ApiError::validation(
            "keep_dir cannot be combined with retained directory deletion",
        ));
    }
    state
        .daemon
        .remove_retained_session_dir(&caller, &id, typed_confirmation(&headers))
        .await?;
    ok(json!({ "removed": id.as_str() }))
}

#[derive(Debug, Deserialize)]
struct PairBody {
    method: Option<String>,
    phone: Option<String>,
}

fn pairing_attempt_json(view: &PairingAttemptView) -> Value {
    json!({
        "session": view.session.as_str(),
        "generation": view.generation,
        "method": view.method.name(),
        "status": view.status.name(),
        "failure_reason": view.failure_reason,
        "started_unix": view.started_unix,
        "expires_unix": view.expires_unix,
    })
}

/// Start a pairing attempt in the running daemon. Admin only: the
/// response carries the pairing code or QR payload, which are secrets
/// on the same level as a token. They are returned only here, in the
/// start response; status and wait never carry a payload, and nothing
/// pairing related is written to the audit log.
async fn pair_session(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Option<ApiJson<PairBody>>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    if let Err(err) = require_admin(&caller) {
        record_denial_for_raw(&state.daemon, &caller, &id, "session_pair");
        return Err(err);
    }
    let id = parse_session(&id)?;
    let body = body.map(|ApiJson(body)| body);
    let method = match body.as_ref().and_then(|b| b.method.as_deref()) {
        None | Some("qr") => PairingMethod::Qr,
        Some("code") => PairingMethod::Code,
        Some(other) => {
            return Err(ApiError::validation(format!(
                "unknown pairing method: {other}; use code or qr"
            )))
        }
    };
    let phone = body.as_ref().and_then(|b| b.phone.as_deref());
    let start = state
        .daemon
        .start_pairing(&caller, &id, method, phone)
        .await?;
    let mut data = pairing_attempt_json(&start.view);
    if let Some(object) = data.as_object_mut() {
        object.insert("code".to_owned(), json!(start.code));
        object.insert("qr".to_owned(), json!(start.qr));
    }
    ok(data)
}

async fn pair_status(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let view = state.daemon.pairing_status(&caller, &id)?;
    ok(pairing_attempt_json(&view))
}

#[derive(Debug, Deserialize)]
struct PairWaitQuery {
    timeout_secs: Option<u64>,
}

async fn pair_wait(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiQuery(query): ApiQuery<PairWaitQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let view = state
        .daemon
        .wait_pairing(&caller, &id, query.timeout_secs.unwrap_or(120))
        .await?;
    ok(pairing_attempt_json(&view))
}

#[derive(Debug, Deserialize)]
struct ChatsQuery {
    limit: Option<i64>,
    cursor: Option<String>,
    only_unread: Option<bool>,
    query: Option<String>,
}

async fn list_chats(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiQuery(query): ApiQuery<ChatsQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let page = state.daemon.list_chats_page(
        &caller,
        &id,
        query.limit,
        query.cursor.as_deref(),
        query.only_unread.unwrap_or(false),
        query.query.as_deref(),
    )?;
    ok_page(page)
}

#[derive(Debug, Deserialize)]
struct MessagesQuery {
    chat: Option<String>,
    limit: Option<i64>,
    cursor: Option<String>,
    /// Legacy alias for `cursor`: a message id to page back from.
    before: Option<String>,
}

async fn list_messages(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiQuery(query): ApiQuery<MessagesQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let chat_raw = query
        .chat
        .ok_or_else(|| ApiError::validation("query parameter chat is required"))?;
    let chat = parse_jid(&chat_raw)?;
    let cursor = query.cursor.as_deref().or(query.before.as_deref());
    let page = state
        .daemon
        .list_messages_page(&caller, &id, &chat, query.limit, cursor)?;
    ok_page(page)
}

#[derive(Debug, Deserialize)]
struct UnreadQuery {
    limit: Option<usize>,
    /// Named `per_chat_limit` in docs/pagination.md, matching the
    /// MCP argument; the shorter `per_chat` stays as an alias so
    /// existing REST clients keep working.
    #[serde(alias = "per_chat")]
    per_chat_limit: Option<usize>,
}

async fn unread(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiQuery(query): ApiQuery<UnreadQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let groups = state.daemon.unread(
        &caller,
        &id,
        clamp_limit(query.limit),
        clamp_per_chat_limit(query.per_chat_limit),
    )?;
    // UnreadGroup has no Serialize impl in whandlr-store, so map it by hand.
    let data: Vec<Value> = groups
        .iter()
        .map(|group| json!({ "chat": group.chat, "messages": group.messages }))
        .collect();
    ok(data)
}

#[derive(Debug, Deserialize)]
struct SearchQuery {
    q: Option<String>,
    chat: Option<String>,
    sender: Option<String>,
    after: Option<i64>,
    before: Option<i64>,
    limit: Option<i64>,
    cursor: Option<String>,
}

async fn search(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiQuery(query): ApiQuery<SearchQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let text = query
        .q
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| ApiError::validation("query parameter q is required"))?;
    let chat = match &query.chat {
        Some(raw) => Some(parse_jid(raw)?),
        None => None,
    };
    let sender = match &query.sender {
        Some(raw) => Some(parse_jid(raw)?),
        None => None,
    };
    let page = state.daemon.search_page(
        &caller,
        &id,
        &text,
        chat.as_ref(),
        sender.as_ref(),
        query.after,
        query.before,
        query.limit,
        query.cursor.as_deref(),
    )?;
    ok_page(page)
}

#[derive(Debug, Deserialize)]
struct SendBody {
    kind: String,
    chat_jid: String,
    text: Option<String>,
    media_path: Option<String>,
    media_kind: Option<String>,
    caption: Option<String>,
    message_id: Option<String>,
    emoji: Option<String>,
    operation_id: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    name: Option<String>,
    contact_name: Option<String>,
    contact_phone: Option<String>,
}

fn parse_media_kind(raw: Option<&str>) -> ApiResult<Option<MessageKind>> {
    match raw {
        None => Ok(None),
        Some("text") => Ok(Some(MessageKind::Text)),
        Some("image") => Ok(Some(MessageKind::Image)),
        Some("video") => Ok(Some(MessageKind::Video)),
        Some("audio") => Ok(Some(MessageKind::Audio)),
        Some("document") => Ok(Some(MessageKind::Document)),
        Some("sticker") => Ok(Some(MessageKind::Sticker)),
        Some(other) => Err(ApiError::validation(format!("unknown media_kind: {other}"))),
    }
}

async fn send(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<SendBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let chat = parse_jid(&body.chat_jid)?;
    let operation_raw = body
        .operation_id
        .ok_or_else(|| ApiError::validation("operation_id is required"))?;
    let operation = parse_operation(&operation_raw)?;
    let confirmed = confirmed_flag(&headers);
    match body.kind.as_str() {
        "text" => {
            let text = body
                .text
                .filter(|value| !value.is_empty())
                .ok_or_else(|| ApiError::validation("text is required for kind text"))?;
            let outcome = state
                .daemon
                .send_text(&caller, &id, &operation, &chat, &text, confirmed)
                .await?;
            ok(outcome)
        }
        "media" => {
            let rel_path = body
                .media_path
                .filter(|value| !value.is_empty())
                .ok_or_else(|| ApiError::validation("media_path is required for kind media"))?;
            let kind = parse_media_kind(body.media_kind.as_deref())?;
            let outcome = state
                .daemon
                .send_media(
                    &caller,
                    &id,
                    &operation,
                    &chat,
                    &rel_path,
                    kind,
                    body.caption.as_deref(),
                    confirmed,
                )
                .await?;
            ok(outcome)
        }
        "location" => {
            let latitude = body
                .latitude
                .ok_or_else(|| ApiError::validation("latitude is required for kind location"))?;
            let longitude = body
                .longitude
                .ok_or_else(|| ApiError::validation("longitude is required for kind location"))?;
            let outcome = state
                .daemon
                .send_location(
                    &caller,
                    &id,
                    &operation,
                    &chat,
                    latitude,
                    longitude,
                    body.name.as_deref(),
                    confirmed,
                )
                .await?;
            ok(outcome)
        }
        "contact" => {
            let contact_name = body
                .contact_name
                .filter(|value| !value.is_empty())
                .ok_or_else(|| ApiError::validation("contact_name is required for kind contact"))?;
            let contact_phone = body
                .contact_phone
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    ApiError::validation("contact_phone is required for kind contact")
                })?;
            let outcome = state
                .daemon
                .send_contact_card(
                    &caller,
                    &id,
                    &operation,
                    &chat,
                    &contact_name,
                    &contact_phone,
                    confirmed,
                )
                .await?;
            ok(outcome)
        }
        "sticker" => {
            let rel_path = body
                .media_path
                .filter(|value| !value.is_empty())
                .ok_or_else(|| ApiError::validation("media_path is required for kind sticker"))?;
            let outcome = state
                .daemon
                .send_media(
                    &caller,
                    &id,
                    &operation,
                    &chat,
                    &rel_path,
                    Some(MessageKind::Sticker),
                    body.caption.as_deref(),
                    confirmed,
                )
                .await?;
            ok(outcome)
        }
        "reply" => {
            let message_id = body
                .message_id
                .filter(|value| !value.is_empty())
                .ok_or_else(|| ApiError::validation("message_id is required for kind reply"))?;
            let text = body
                .text
                .filter(|value| !value.is_empty())
                .ok_or_else(|| ApiError::validation("text is required for kind reply"))?;
            let outcome = state
                .daemon
                .send_reply(
                    &caller,
                    &id,
                    &operation,
                    &chat,
                    &MessageId(message_id),
                    &text,
                    confirmed,
                )
                .await?;
            ok(outcome)
        }
        "reaction" => {
            let message_id = body
                .message_id
                .filter(|value| !value.is_empty())
                .ok_or_else(|| ApiError::validation("message_id is required for kind reaction"))?;
            let emoji = body
                .emoji
                .filter(|value| !value.is_empty())
                .ok_or_else(|| ApiError::validation("emoji is required for kind reaction"))?;
            // The daemon enforces the Light write class for reactions
            // itself; operation_id was validated above for uniformity.
            state
                .daemon
                .send_reaction(&caller, &id, &chat, &MessageId(message_id.clone()), &emoji)
                .await?;
            ok(json!({ "reacted": true, "message_id": message_id }))
        }
        other => Err(ApiError::validation(format!("unknown send kind: {other}"))),
    }
}

#[derive(Debug, Deserialize)]
struct MarkReadBody {
    chat_jid: String,
    #[serde(default)]
    message_ids: Option<Vec<String>>,
    operation_id: Option<String>,
}

async fn mark_read(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<MarkReadBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let chat = parse_jid(&body.chat_jid)?;
    let ids: Vec<MessageId> = body
        .message_ids
        .unwrap_or_default()
        .into_iter()
        .map(MessageId)
        .collect();
    // A supplied operation_id is validated, but the daemon mark_read
    // path (Light class) does not take one.
    if let Some(raw) = &body.operation_id {
        parse_operation(raw)?;
    }
    let marked = state.daemon.mark_read(&caller, &id, &chat, &ids).await?;
    let marked_ids: Vec<String> = marked.iter().map(|marked_id| marked_id.0.clone()).collect();
    ok(json!({ "marked": marked_ids }))
}

#[derive(Debug, Deserialize)]
struct TypingBody {
    chat_jid: String,
    composing: bool,
}

async fn typing(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<TypingBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let chat = parse_jid(&body.chat_jid)?;
    state
        .daemon
        .send_typing(&caller, &id, &chat, body.composing)
        .await?;
    ok(json!({ "typing": body.composing }))
}

async fn group_info(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, group_jid)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let group = parse_jid(&group_jid)?;
    if !group.is_group() {
        return Err(ApiError::validation("group_jid must be a group JID"));
    }
    let info = state.daemon.group_info(&caller, &id, &group).await?;
    ok(info)
}

#[derive(Debug, Deserialize)]
struct BusinessQuery {
    business_jid: Option<String>,
}

fn require_business_jid(query: &BusinessQuery) -> ApiResult<Jid> {
    let raw = query
        .business_jid
        .as_ref()
        .ok_or_else(|| ApiError::validation("query parameter business_jid is required"))?;
    parse_jid(raw)
}

async fn business_profile(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiQuery(query): ApiQuery<BusinessQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let business = require_business_jid(&query)?;
    let profile = state
        .daemon
        .business_profile(&caller, &id, &business)
        .await?;
    ok(profile)
}

async fn business_catalog(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiQuery(query): ApiQuery<BusinessQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let business = require_business_jid(&query)?;
    let catalog = state
        .daemon
        .business_catalog(&caller, &id, &business)
        .await?;
    ok(catalog)
}

async fn business_labels(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let labels = state.daemon.labels(&caller, &id).await?;
    ok(labels)
}

async fn business_quick_replies(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let replies = state.daemon.quick_replies(&caller, &id).await?;
    ok(replies)
}

async fn get_allowlist(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    if let Err(err) = require_admin(&caller) {
        record_denial_for_raw(&state.daemon, &caller, &id, "get_allowlist");
        return Err(err);
    }
    let id = parse_session(&id)?;
    let entries = state.daemon.allowlist(&id);
    ok(json!({ "allowlist": entries }))
}

#[derive(Debug, Deserialize)]
struct AllowlistBody {
    allowlist: Vec<String>,
}

async fn put_allowlist(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<AllowlistBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    if let Err(err) = require_admin(&caller) {
        record_denial_for_raw(&state.daemon, &caller, &id, "set_allowlist");
        return Err(err);
    }
    let id = parse_session(&id)?;
    state.daemon.set_allowlist(&caller, &id, body.allowlist)?;
    let entries = state.daemon.allowlist(&id);
    ok(json!({ "allowlist": entries }))
}

#[derive(Debug, Deserialize)]
struct WritesEnabledBody {
    enabled: bool,
}

async fn put_writes_enabled(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<WritesEnabledBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    if let Err(err) = require_admin(&caller) {
        record_denial_for_raw(&state.daemon, &caller, &id, "set_writes_enabled");
        return Err(err);
    }
    let id = parse_session(&id)?;
    state
        .daemon
        .set_writes_enabled(&caller, &id, body.enabled)?;
    ok(json!({ "writes_enabled": body.enabled }))
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
}

async fn audit_list(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiQuery(query): ApiQuery<AuditQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    if let Err(err) = require_access(&caller, &id) {
        // Record the denial only when the target session exists: a
        // nonexistent session never gains a deny row, and the
        // presented response is the same either way.
        if state.daemon.session_exists(&id) {
            state
                .daemon
                .record_denial_coded(&caller, &id, "audit_list", "SESSION_NOT_FOUND");
        }
        return Err(err);
    }
    let entries = state
        .daemon
        .audit_list(&caller, Some(&id), clamp_limit(query.limit))?;
    // AuditEntry has no Serialize impl in whandlr-store, so map it by hand.
    let data: Vec<Value> = entries
        .iter()
        .map(|entry| {
            json!({
                "id": entry.id,
                "ts_unix": entry.ts_unix,
                "caller": entry.caller,
                "session": entry.session,
                "action": entry.action,
                "target": entry.target,
                "content_hash": entry.content_hash,
                "decision": entry.decision,
                "result": entry.result,
                "operation_id": entry.operation_id,
            })
        })
        .collect();
    ok(data)
}

#[derive(Debug, Deserialize)]
struct CreateTokenBody {
    scope: String,
    session_id: Option<String>,
}

async fn create_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreateTokenBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    if let Err(err) = require_admin(&caller) {
        // The target is the session a session scoped request names
        // when it parses; a request with no such target keys the
        // denial to the caller own session instead, and a caller
        // with neither leaves no row.
        let target = match body.scope.as_str() {
            "session" => body
                .session_id
                .as_deref()
                .and_then(|raw| parse_session(raw).ok()),
            _ => None,
        };
        let target = target.or_else(|| caller_session(&caller).cloned());
        if let Some(target) = target {
            state.daemon.record_denial(&caller, &target, "token_create");
        }
        return Err(err);
    }
    let session = match body.scope.as_str() {
        "admin" => None,
        "session" => {
            let raw = body
                .session_id
                .ok_or_else(|| ApiError::validation("session_id is required for scope session"))?;
            Some(parse_session(&raw)?)
        }
        other => {
            return Err(ApiError::validation(format!(
                "scope must be admin or session, got: {other}"
            )))
        }
    };
    let token = state
        .daemon
        .create_token(&caller, &body.scope, session.as_ref())?;
    ok_status(StatusCode::CREATED, json!({ "token": token }))
}

// ---------------------------------------------------------------------------
// Expansion routes (0.5.0): daemon, util, contacts, chats, messages,
// groups, presence, business writes, status, and newsletters.
// Daemon contract notes: Confirmed-class handlers forward the boolean from
// the `x-whandlr-confirm: true` header; without it the daemon itself
// refuses with CONFIRMATION_REQUIRED (428). Plain digit recipients are
// normalized to personal JIDs, mirroring the MCP surface.
// ---------------------------------------------------------------------------

fn parse_jid_or_phone(raw: &str) -> ApiResult<Jid> {
    let trimmed = raw.trim();
    if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit()) {
        return parse_jid(&format!("{trimmed}@s.whatsapp.net"));
    }
    parse_jid(trimmed)
}

fn parse_jid_list(raws: &[String]) -> ApiResult<Vec<Jid>> {
    raws.iter().map(|raw| parse_jid_or_phone(raw)).collect()
}

fn require_group(jid: &Jid) -> ApiResult<()> {
    if jid.is_group() {
        Ok(())
    } else {
        Err(ApiError::validation("jid must be a group JID"))
    }
}

async fn daemon_status_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let status = state.daemon.daemon_status(&caller)?;
    ok(status)
}

async fn daemon_doctor_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    if let Err(err) = require_admin(&caller) {
        if let Some(own) = caller_session(&caller) {
            state.daemon.record_denial(&caller, own, "daemon_doctor");
        }
        return Err(err);
    }
    let checks = state.daemon.daemon_doctor(&caller)?;
    ok(checks)
}

#[derive(Debug, Deserialize)]
struct WeatherQuery {
    location: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
}

async fn util_weather_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ApiQuery(query): ApiQuery<WeatherQuery>,
) -> ApiResult<Response> {
    let _caller = authenticate(&state, &headers)?;
    let report = state
        .daemon
        .util_weather(query.location.as_deref(), query.latitude, query.longitude)
        .await?;
    ok(report)
}

#[derive(Debug, Deserialize)]
struct DateTimeQuery {
    timezone: Option<String>,
}

async fn util_datetime_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ApiQuery(query): ApiQuery<DateTimeQuery>,
) -> ApiResult<Response> {
    let _caller = authenticate(&state, &headers)?;
    let report = state.daemon.util_datetime(query.timezone.as_deref())?;
    ok(report)
}

#[derive(Debug, Deserialize)]
struct CalculateBody {
    expression: String,
}

async fn util_calculate_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CalculateBody>,
) -> ApiResult<Response> {
    let _caller = authenticate(&state, &headers)?;
    let result = state.daemon.util_calculate(&body.expression)?;
    ok(result)
}

async fn session_health_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let health = state.daemon.session_health(&caller, &id)?;
    ok(health)
}

async fn session_identity_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let info = state.daemon.identity_context(&caller, &id).await?;
    ok(info)
}

#[derive(Debug, Deserialize)]
struct ContactCheckBody {
    phone: String,
}

async fn contact_check_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<ContactCheckBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let check = state
        .daemon
        .contact_check(&caller, &id, &body.phone)
        .await?;
    ok(check)
}

async fn contact_info_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    let info = state.daemon.contact_info(&caller, &id, &jid).await?;
    ok(info)
}

async fn contact_about_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    let about = state.daemon.contact_about(&caller, &id, &jid).await?;
    ok(json!({ "about": about }))
}

async fn contact_picture_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    let picture = state.daemon.contact_picture(&caller, &id, &jid).await?;
    ok(json!({ "picture": picture }))
}

async fn contact_business_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    let profile = state.daemon.business_profile(&caller, &id, &jid).await?;
    ok(profile)
}

async fn contact_devices_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    let devices = state.daemon.contact_devices(&caller, &id, &jid).await?;
    ok(devices)
}

async fn chat_get_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    let chat = state.daemon.chat_get(&caller, &id, &jid)?;
    ok(chat)
}

#[derive(Debug, Deserialize)]
struct BoolBody {
    #[serde(default)]
    archived: Option<bool>,
    #[serde(default)]
    pinned: Option<bool>,
    #[serde(default)]
    muted: Option<bool>,
    #[serde(default)]
    locked: Option<bool>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    available: Option<bool>,
}

fn bool_field(body: &BoolBody, name: &str) -> ApiResult<bool> {
    let value = match name {
        "archived" => body.archived,
        "pinned" => body.pinned,
        "muted" => body.muted,
        "locked" => body.locked,
        "enabled" => body.enabled,
        "available" => body.available,
        _ => None,
    };
    value.ok_or_else(|| ApiError::validation(format!("{name} is required")))
}

async fn chat_archive_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<BoolBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    let archived = bool_field(&body, "archived")?;
    state
        .daemon
        .chat_archive(&caller, &id, &jid, archived)
        .await?;
    ok(json!({ "archived": archived }))
}

async fn chat_pin_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<BoolBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    let pinned = bool_field(&body, "pinned")?;
    state.daemon.chat_pin(&caller, &id, &jid, pinned).await?;
    ok(json!({ "pinned": pinned }))
}

#[derive(Debug, Deserialize)]
struct MuteBody {
    muted: bool,
    until_ms: Option<i64>,
}

async fn chat_mute_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<MuteBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    state
        .daemon
        .chat_mute(&caller, &id, &jid, body.muted, body.until_ms)
        .await?;
    ok(json!({ "muted": body.muted }))
}

async fn chat_lock_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<BoolBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    let locked = bool_field(&body, "locked")?;
    state.daemon.chat_lock(&caller, &id, &jid, locked).await?;
    ok(json!({ "locked": locked }))
}

async fn chat_mark_unread_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    _body: Option<ApiJson<Value>>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    let marked = state.daemon.chat_mark_unread(&caller, &id, &jid).await?;
    ok(json!({ "marked_unread": marked }))
}

async fn chat_clear_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    _body: Option<ApiJson<Value>>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    let cleared = state
        .daemon
        .chat_clear(&caller, &id, &jid, typed_confirmation(&headers))
        .await?;
    ok(json!({ "cleared": cleared }))
}

async fn chat_delete_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    state
        .daemon
        .chat_delete(&caller, &id, &jid, typed_confirmation(&headers))
        .await?;
    ok(json!({ "deleted": jid.as_str() }))
}

#[derive(Debug, Deserialize)]
struct EphemeralBody {
    seconds: u32,
}

async fn chat_ephemeral_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<EphemeralBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    state
        .daemon
        .chat_set_ephemeral(&caller, &id, &jid, body.seconds)
        .await?;
    ok(json!({ "ephemeral_seconds": body.seconds }))
}

#[derive(Debug, Deserialize)]
struct MessageGetQuery {
    chat: Option<String>,
}

async fn message_get_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, mid)): AxumPath<(String, String)>,
    ApiQuery(query): ApiQuery<MessageGetQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let chat_raw = query
        .chat
        .ok_or_else(|| ApiError::validation("query parameter chat is required"))?;
    let chat = parse_jid(&chat_raw)?;
    let message = state
        .daemon
        .message_get(&caller, &id, &chat, &MessageId(mid))?;
    ok(message)
}

async fn message_media_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, mid)): AxumPath<(String, String)>,
    ApiQuery(query): ApiQuery<MessageGetQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let chat_raw = query
        .chat
        .ok_or_else(|| ApiError::validation("query parameter chat is required"))?;
    let chat = parse_jid(&chat_raw)?;
    let media = state
        .daemon
        .download_media(&caller, &id, &chat, &MessageId(mid))
        .await?;
    ok(media)
}

#[derive(Debug, Deserialize)]
struct WaitNewQuery {
    chat: Option<String>,
    timeout_secs: Option<u64>,
}

async fn message_wait_new_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiQuery(query): ApiQuery<WaitNewQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let chat = match &query.chat {
        Some(raw) => Some(parse_jid(raw)?),
        None => None,
    };
    let timeout = query.timeout_secs.unwrap_or(30);
    let message = state
        .daemon
        .wait_new_message(&caller, &id, chat.as_ref(), timeout)
        .await?;
    match message {
        Some(message) => ok(json!({ "found": true, "message": message })),
        None => ok(json!({ "found": false, "message": Value::Null })),
    }
}

#[derive(Debug, Deserialize)]
struct EditBody {
    chat_jid: String,
    text: String,
    operation_id: String,
}

async fn message_edit_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, mid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<EditBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let chat = parse_jid(&body.chat_jid)?;
    let operation = parse_operation(&body.operation_id)?;
    let confirmed = confirmed_flag(&headers);
    let receipt = state
        .daemon
        .edit_message(
            &caller,
            &id,
            &operation,
            &chat,
            &MessageId(mid),
            &body.text,
            confirmed,
        )
        .await?;
    ok(receipt)
}

#[derive(Debug, Deserialize)]
struct RevokeBody {
    chat_jid: String,
    operation_id: String,
}

async fn message_revoke_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, mid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<RevokeBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let chat = parse_jid(&body.chat_jid)?;
    let operation = parse_operation(&body.operation_id)?;
    state
        .daemon
        .revoke_message(
            &caller,
            &id,
            &operation,
            &chat,
            &MessageId(mid),
            typed_confirmation(&headers),
        )
        .await?;
    ok(json!({ "revoked": true }))
}

#[derive(Debug, Deserialize)]
struct PinMessageBody {
    chat_jid: String,
    pinned: bool,
    duration_days: Option<u32>,
}

async fn message_pin_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, mid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<PinMessageBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let chat = parse_jid(&body.chat_jid)?;
    state
        .daemon
        .pin_message(
            &caller,
            &id,
            &chat,
            &MessageId(mid),
            body.pinned,
            body.duration_days,
        )
        .await?;
    ok(json!({ "pinned": body.pinned }))
}

#[derive(Debug, Deserialize)]
struct StarMessageBody {
    chat_jid: String,
    starred: bool,
}

async fn message_star_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, mid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<StarMessageBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let chat = parse_jid(&body.chat_jid)?;
    state
        .daemon
        .star_message(&caller, &id, &chat, &MessageId(mid), body.starred)
        .await?;
    ok(json!({ "starred": body.starred }))
}

#[derive(Debug, Deserialize)]
struct ForwardBody {
    from_chat_jid: String,
    to_chat_jid: String,
    operation_id: String,
}

async fn message_forward_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, mid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<ForwardBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let from_chat = parse_jid(&body.from_chat_jid)?;
    let to_chat = parse_jid(&body.to_chat_jid)?;
    let operation = parse_operation(&body.operation_id)?;
    let confirmed = confirmed_flag(&headers);
    let receipt = state
        .daemon
        .forward_message(
            &caller,
            &id,
            &operation,
            &from_chat,
            &MessageId(mid),
            &to_chat,
            confirmed,
        )
        .await?;
    ok(receipt)
}

async fn group_list_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiQuery(query): ApiQuery<PageQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let page = state
        .daemon
        .group_list_page(&caller, &id, query.limit, query.cursor.as_deref())?;
    ok_page(page)
}

#[derive(Debug, Deserialize)]
struct ContactsQuery {
    query: Option<String>,
    limit: Option<i64>,
    cursor: Option<String>,
}

async fn contact_list_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiQuery(query): ApiQuery<ContactsQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let page = state.daemon.contact_search_page(
        &caller,
        &id,
        query.query.as_deref(),
        query.limit,
        query.cursor.as_deref(),
    )?;
    let items: Vec<Value> = page
        .items
        .iter()
        .map(|chat| {
            json!({
                "jid": chat.jid.as_str(),
                "display_name": chat.name,
            })
        })
        .collect();
    ok(json!({ "items": items, "next_cursor": page.next_cursor }))
}

#[derive(Debug, Deserialize)]
struct GroupCreateBody {
    subject: String,
    #[serde(default)]
    participants: Vec<String>,
}

async fn group_create_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<GroupCreateBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let participants = parse_jid_list(&body.participants)?;
    let confirmed = confirmed_flag(&headers);
    let info = state
        .daemon
        .group_create(&caller, &id, &body.subject, &participants, confirmed)
        .await?;
    ok(info)
}

#[derive(Debug, Deserialize)]
struct ParticipantsQuery {
    #[serde(default)]
    admins_only: bool,
}

async fn group_participants_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiQuery(query): ApiQuery<ParticipantsQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    require_group(&jid)?;
    let participants = if query.admins_only {
        state.daemon.group_admins(&caller, &id, &jid).await?
    } else {
        state.daemon.group_participants(&caller, &id, &jid).await?
    };
    ok(participants)
}

#[derive(Debug, Deserialize)]
struct ParticipantsBody {
    #[serde(default)]
    participants: Vec<String>,
}

async fn group_add_participants_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<ParticipantsBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    require_group(&jid)?;
    let participants = parse_jid_list(&body.participants)?;
    let confirmed = confirmed_flag(&headers);
    state
        .daemon
        .group_add_participants(&caller, &id, &jid, &participants, confirmed)
        .await?;
    ok(json!({ "added": participants.len() }))
}

async fn group_remove_participants_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<ParticipantsBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    require_group(&jid)?;
    let participants = parse_jid_list(&body.participants)?;
    state
        .daemon
        .group_remove_participants(
            &caller,
            &id,
            &jid,
            &participants,
            typed_confirmation(&headers),
        )
        .await?;
    ok(json!({ "removed": participants.len() }))
}

async fn group_promote_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<ParticipantsBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    require_group(&jid)?;
    let participants = parse_jid_list(&body.participants)?;
    let confirmed = confirmed_flag(&headers);
    state
        .daemon
        .group_set_admin(&caller, &id, &jid, &participants, true, confirmed)
        .await?;
    ok(json!({ "promoted": participants.len() }))
}

async fn group_demote_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<ParticipantsBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    require_group(&jid)?;
    let participants = parse_jid_list(&body.participants)?;
    let confirmed = confirmed_flag(&headers);
    state
        .daemon
        .group_set_admin(&caller, &id, &jid, &participants, false, confirmed)
        .await?;
    ok(json!({ "demoted": participants.len() }))
}

#[derive(Debug, Deserialize)]
struct GroupNameBody {
    subject: String,
}

async fn group_name_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<GroupNameBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    require_group(&jid)?;
    state
        .daemon
        .group_set_subject(&caller, &id, &jid, &body.subject)
        .await?;
    ok(json!({ "subject": body.subject }))
}

#[derive(Debug, Deserialize)]
struct GroupDescriptionBody {
    description: String,
}

async fn group_description_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<GroupDescriptionBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    require_group(&jid)?;
    state
        .daemon
        .group_set_description(&caller, &id, &jid, &body.description)
        .await?;
    ok(json!({ "description": body.description }))
}

#[derive(Debug, Deserialize)]
struct GroupPictureBody {
    media_path: String,
}

async fn group_picture_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<GroupPictureBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    require_group(&jid)?;
    let confirmed = confirmed_flag(&headers);
    state
        .daemon
        .group_set_picture(&caller, &id, &jid, &body.media_path, confirmed)
        .await?;
    ok(json!({ "picture_set": true }))
}

async fn group_invite_link_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    require_group(&jid)?;
    let link = state.daemon.group_invite_link(&caller, &id, &jid).await?;
    ok(json!({ "invite_link": link }))
}

async fn group_revoke_invite_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    _body: Option<ApiJson<Value>>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    require_group(&jid)?;
    let confirmed = confirmed_flag(&headers);
    let link = state
        .daemon
        .group_revoke_invite_link(&caller, &id, &jid, confirmed)
        .await?;
    ok(json!({ "invite_link": link }))
}

#[derive(Debug, Deserialize)]
struct GroupJoinBody {
    target: String,
}

async fn group_join_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<GroupJoinBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let confirmed = confirmed_flag(&headers);
    let outcome = state
        .daemon
        .group_join(&caller, &id, &body.target, confirmed)
        .await?;
    ok(json!({
        "joined": !outcome.pending_approval,
        "pending_approval": outcome.pending_approval
    }))
}

async fn group_leave_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    _body: Option<ApiJson<Value>>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    require_group(&jid)?;
    state
        .daemon
        .group_leave(&caller, &id, &jid, typed_confirmation(&headers))
        .await?;
    ok(json!({ "left": jid.as_str() }))
}

async fn group_announce_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<BoolBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    require_group(&jid)?;
    let enabled = bool_field(&body, "enabled")?;
    let confirmed = confirmed_flag(&headers);
    state
        .daemon
        .group_set_announce(&caller, &id, &jid, enabled, confirmed)
        .await?;
    ok(json!({ "announce": enabled }))
}

async fn group_locked_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<BoolBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    require_group(&jid)?;
    let enabled = bool_field(&body, "enabled")?;
    let confirmed = confirmed_flag(&headers);
    state
        .daemon
        .group_set_locked(&caller, &id, &jid, enabled, confirmed)
        .await?;
    ok(json!({ "locked": enabled }))
}

async fn presence_set_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<BoolBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let available = bool_field(&body, "available")?;
    state.daemon.presence_set(&caller, &id, available).await?;
    ok(json!({ "available": available }))
}

#[derive(Debug, Deserialize)]
struct PresenceSubscribeBody {
    jid: String,
}

async fn presence_subscribe_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<PresenceSubscribeBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&body.jid)?;
    state.daemon.presence_subscribe(&caller, &id, &jid).await?;
    ok(json!({ "subscribed": jid.as_str() }))
}

#[derive(Debug, Deserialize)]
struct RecordingBody {
    chat_jid: String,
    recording: bool,
}

async fn presence_recording_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<RecordingBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let chat = parse_jid(&body.chat_jid)?;
    state
        .daemon
        .send_recording(&caller, &id, &chat, body.recording)
        .await?;
    ok(json!({ "recording": body.recording }))
}

#[derive(Debug, Deserialize)]
struct BusinessUpdateBody {
    business_jid: String,
    name: Option<String>,
    description: Option<String>,
    email: Option<String>,
    websites: Option<Vec<String>>,
}

async fn business_update_profile(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<BusinessUpdateBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let business = parse_jid(&body.business_jid)?;
    let confirmed = confirmed_flag(&headers);
    let websites = body.websites.unwrap_or_default();
    state
        .daemon
        .business_update_profile(
            &caller,
            &id,
            &business,
            body.name,
            body.description,
            body.email,
            websites,
            confirmed,
        )
        .await?;
    ok(json!({ "updated": business.as_str() }))
}

#[derive(Debug, Deserialize)]
struct CatalogProductQuery {
    business_jid: Option<String>,
}

async fn business_catalog_product(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, product_id)): AxumPath<(String, String)>,
    ApiQuery(query): ApiQuery<CatalogProductQuery>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let business_raw = query
        .business_jid
        .ok_or_else(|| ApiError::validation("query parameter business_jid is required"))?;
    let business = parse_jid(&business_raw)?;
    let product = state
        .daemon
        .catalog_product(&caller, &id, &business, &product_id)
        .await?;
    ok(product)
}

#[derive(Debug, Deserialize)]
struct QuickReplySaveBody {
    id: Option<String>,
    shortcut: String,
    text: String,
}

async fn business_quick_reply_save(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<QuickReplySaveBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let reply = state
        .daemon
        .quick_reply_save(&caller, &id, body.id.as_deref(), &body.shortcut, &body.text)
        .await?;
    ok(reply)
}

async fn business_quick_reply_delete(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, reply_id)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let confirmed = confirmed_flag(&headers);
    state
        .daemon
        .quick_reply_delete(&caller, &id, &reply_id, confirmed)
        .await?;
    ok(json!({ "deleted": reply_id }))
}

#[derive(Debug, Deserialize)]
struct LabelSaveBody {
    id: Option<String>,
    name: String,
    color: Option<i64>,
}

async fn business_label_save(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<LabelSaveBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let label = state
        .daemon
        .label_save(&caller, &id, body.id.as_deref(), &body.name, body.color)
        .await?;
    ok(label)
}

async fn business_label_delete(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, label_id)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let confirmed = confirmed_flag(&headers);
    state
        .daemon
        .label_delete(&caller, &id, &label_id, confirmed)
        .await?;
    ok(json!({ "deleted": label_id }))
}

#[derive(Debug, Deserialize)]
struct LabelAssignBody {
    chat_jid: String,
    assigned: bool,
}

async fn business_label_assign(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, label_id)): AxumPath<(String, String)>,
    ApiJson(body): ApiJson<LabelAssignBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let chat = parse_jid(&body.chat_jid)?;
    state
        .daemon
        .label_assign(&caller, &id, &label_id, &chat, body.assigned)
        .await?;
    ok(json!({ "assigned": body.assigned }))
}

#[derive(Debug, Deserialize)]
struct StatusTextBody {
    text: String,
    operation_id: String,
}

async fn status_text_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<StatusTextBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let operation = parse_operation(&body.operation_id)?;
    let confirmed = confirmed_flag(&headers);
    let receipt = state
        .daemon
        .status_post_text(&caller, &id, &operation, &body.text, confirmed)
        .await?;
    ok(receipt)
}

#[derive(Debug, Deserialize)]
struct StatusMediaBody {
    media_path: String,
    caption: Option<String>,
    operation_id: String,
}

async fn status_media_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    ApiJson(body): ApiJson<StatusMediaBody>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let operation = parse_operation(&body.operation_id)?;
    let confirmed = confirmed_flag(&headers);
    let receipt = state
        .daemon
        .status_post_media(
            &caller,
            &id,
            &operation,
            &body.media_path,
            body.caption.as_deref(),
            confirmed,
        )
        .await?;
    ok(receipt)
}

async fn newsletter_list_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let newsletters = state.daemon.newsletter_list(&caller, &id).await?;
    ok(newsletters)
}

async fn newsletter_info_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    let info = state.daemon.newsletter_info(&caller, &id, &jid).await?;
    ok(info)
}

async fn newsletter_subscribe_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    _body: Option<ApiJson<Value>>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    state
        .daemon
        .newsletter_subscribe(&caller, &id, &jid)
        .await?;
    ok(json!({ "subscribed": jid.as_str() }))
}

async fn newsletter_unsubscribe_route(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath((id, jid)): AxumPath<(String, String)>,
    _body: Option<ApiJson<Value>>,
) -> ApiResult<Response> {
    let caller = authenticate(&state, &headers)?;
    let id = parse_session(&id)?;
    let jid = parse_jid(&jid)?;
    state
        .daemon
        .newsletter_unsubscribe(&caller, &id, &jid)
        .await?;
    ok(json!({ "unsubscribed": jid.as_str() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use whandlr_core::MAX_PAGE_SIZE;

    #[test]
    fn clamp_limit_follows_the_pagination_rule() {
        assert_eq!(clamp_limit(None), DEFAULT_PAGE_SIZE);
        assert_eq!(clamp_limit(Some(0)), DEFAULT_PAGE_SIZE);
        assert_eq!(clamp_limit(Some(1)), 1);
        assert_eq!(clamp_limit(Some(42)), 42);
        assert_eq!(clamp_limit(Some(MAX_PAGE_SIZE)), MAX_PAGE_SIZE);
        assert_eq!(clamp_limit(Some(MAX_PAGE_SIZE + 1)), MAX_PAGE_SIZE);
        assert_eq!(clamp_limit(Some(usize::MAX)), MAX_PAGE_SIZE);
    }

    #[test]
    fn unread_query_accepts_per_chat_limit_and_its_per_chat_alias() {
        // Deserialization form only: serde_json exercises the same
        // derived rename and alias the query extractor uses, and
        // serde_urlencoded is not a direct dependency of this crate.
        let named: UnreadQuery =
            serde_json::from_str(r#"{"per_chat_limit": 5}"#).expect("per_chat_limit parses");
        assert_eq!(named.per_chat_limit, Some(5));
        assert_eq!(clamp_per_chat_limit(named.per_chat_limit), 5);
        let alias: UnreadQuery =
            serde_json::from_str(r#"{"per_chat": 5}"#).expect("per_chat alias parses");
        assert_eq!(alias.per_chat_limit, Some(5));
        assert_eq!(clamp_per_chat_limit(alias.per_chat_limit), 5);
        let missing: UnreadQuery = serde_json::from_str("{}").expect("empty query parses");
        assert_eq!(missing.per_chat_limit, None);
        assert_eq!(
            clamp_per_chat_limit(missing.per_chat_limit),
            DEFAULT_PER_CHAT_LIMIT
        );
    }

    #[test]
    fn clamp_per_chat_limit_defaults_to_twenty() {
        assert_eq!(clamp_per_chat_limit(None), DEFAULT_PER_CHAT_LIMIT);
        assert_eq!(clamp_per_chat_limit(Some(0)), DEFAULT_PER_CHAT_LIMIT);
        assert_eq!(DEFAULT_PER_CHAT_LIMIT, 20);
        assert_eq!(clamp_per_chat_limit(Some(7)), 7);
        assert_eq!(clamp_per_chat_limit(Some(usize::MAX)), MAX_PAGE_SIZE);
    }
}
