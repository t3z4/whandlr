//! Integration tests for whandlr-api against a Fake mode daemon.
//!
//! Session crate surface used here: `Daemon::new_fake(data_dir)` returns
//! `Arc<Daemon>` whose sessions run the deterministic fake adapter, and
//! `Daemon::create_token(&Caller, scope, Option<&SessionId>)` mints admin
//! tokens for scope "admin" and session tokens for scope "session".

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;

use whandlr_api::router;
use whandlr_core::{Jid, OperationId, OwnerConfig, SessionId};
use whandlr_policy::Caller;
use whandlr_session::{AdapterMode, Daemon, DaemonConfig};

const CHAT: &str = "15550100002@s.whatsapp.net";

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("whandlr-api-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        panic!("create temp dir: {e}");
    }
    dir
}

async fn fake_daemon(name: &str) -> Arc<Daemon> {
    let dir = temp_dir(name);
    match Daemon::new_fake(&dir).await {
        Ok(daemon) => daemon,
        Err(e) => panic!("fake daemon: {e}"),
    }
}

async fn fake_daemon_with_owner(name: &str, owner: OwnerConfig) -> Arc<Daemon> {
    let dir = temp_dir(name);
    let daemon = Daemon::start(DaemonConfig {
        media_root: dir.join("media"),
        data_dir: dir,
        max_sessions: 20,
        adapter_mode: AdapterMode::Fake,
        owner,
        require_session: None,
    })
    .await;
    match daemon {
        Ok(daemon) => daemon,
        Err(e) => panic!("fake daemon with owner: {e}"),
    }
}

async fn admin_token(daemon: &Daemon) -> String {
    match daemon.create_token(&Caller::Local, "admin", None) {
        Ok(token) => token,
        Err(e) => panic!("admin token: {e}"),
    }
}

async fn call(
    app: axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
    confirm: bool,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if confirm {
        builder = builder.header("x-whandlr-confirm", "true");
    }
    let request = match body {
        Some(value) => builder
            .header("content-type", "application/json")
            .body(Body::from(value.to_string())),
        None => builder.body(Body::empty()),
    };
    let request = match request {
        Ok(request) => request,
        Err(e) => panic!("build request: {e}"),
    };
    let response = match app.oneshot(request).await {
        Ok(response) => response,
        Err(e) => panic!("oneshot: {e}"),
    };
    let status = response.status();
    let bytes = match axum::body::to_bytes(response.into_body(), 1_048_576).await {
        Ok(bytes) => bytes,
        Err(e) => panic!("collect body: {e}"),
    };
    let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

/// Create and start session `id`, then wait until the fake fixtures
/// (3 incoming messages) are visible through the daemon.
async fn started_session(daemon: &Daemon, id: &str) {
    let session = match SessionId::new(id) {
        Ok(session) => session,
        Err(e) => panic!("session id: {e}"),
    };
    if let Err(e) = daemon.create_session(&Caller::Local, session.clone(), false) {
        panic!("create session: {e}");
    }
    if let Err(e) = daemon.start_session(&Caller::Local, &session).await {
        panic!("start session: {e}");
    }
    for _ in 0..50 {
        let groups = daemon.unread(&Caller::Local, &session, 10, 10);
        let total: usize = match &groups {
            Ok(groups) => groups.iter().map(|group| group.messages.len()).sum(),
            Err(_) => 0,
        };
        if total >= 3 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("fake fixtures never became visible for session {id}");
}

#[tokio::test]
async fn api_health_without_auth() {
    let daemon = fake_daemon("health").await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(app, Method::GET, "/v1/health", None, None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], json!(true));
    assert_eq!(body["data"]["status"], json!("ok"));
    assert_eq!(body["data"]["version"], json!(whandlr_core::VERSION));
    assert_eq!(
        body["data"]["features"],
        json!([
            whandlr_core::SESSION_REMOVE_KEEP_DIR_FEATURE,
            whandlr_core::SESSION_REMOVE_RETAINED_DIR_FEATURE
        ])
    );
}

#[tokio::test]
async fn api_sessions_require_token() {
    let daemon = fake_daemon("unauthorized").await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(app, Method::GET, "/v1/sessions", None, None, false).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["ok"], json!(false));
    assert_eq!(body["error"]["code"], json!("UNAUTHORIZED"));

    let app = router(Arc::clone(&daemon));
    let (status, _) = call(
        app,
        Method::GET,
        "/v1/sessions",
        Some("not-a-real-token"),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_admin_token_lists_sessions() {
    let daemon = fake_daemon("admin-list").await;
    started_session(&daemon, "alpha").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(app, Method::GET, "/v1/sessions", Some(&token), None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], json!(true));
    let sessions = body["data"]["items"]
        .as_array()
        .expect("sessions page items");
    assert_eq!(sessions.len(), 1);
    assert!(body["data"]["next_cursor"].is_null());
}

#[tokio::test]
async fn api_unread_returns_three_fake_messages() {
    let daemon = fake_daemon("unread").await;
    started_session(&daemon, "alpha").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/alpha/messages/unread",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let groups = body["data"].as_array().expect("unread groups");
    let total: usize = groups
        .iter()
        .map(|group| group["messages"].as_array().map_or(0, |m| m.len()))
        .sum();
    assert_eq!(total, 3, "fake adapter seeds exactly 3 unread messages");
}

#[tokio::test]
async fn api_send_needs_confirm_then_replay_does_not_duplicate() {
    let daemon = fake_daemon("send").await;
    started_session(&daemon, "alpha").await;
    let session = SessionId::new("alpha").expect("session id");
    let chat = Jid::parse(CHAT).expect("chat jid");
    daemon
        .set_allowlist(&Caller::Local, &session, vec![CHAT.to_owned()])
        .expect("set allowlist");
    daemon
        .set_writes_enabled(&Caller::Local, &session, true)
        .expect("enable writes");
    let token = admin_token(&daemon).await;
    let operation = OperationId::new_random();
    let payload = json!({
        "kind": "text",
        "chat_jid": CHAT,
        "text": "hello from the api test",
        "operation_id": operation.0,
    });

    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions/alpha/send",
        Some(&token),
        Some(payload.clone()),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::from_u16(428).expect("428"));
    assert_eq!(body["ok"], json!(false));

    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions/alpha/send",
        Some(&token),
        Some(payload.clone()),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "confirmed send: {body}");
    let first_message_id = body["data"]["message_id"].clone();
    assert!(first_message_id.is_string());

    let audit_before = daemon
        .audit_list(&Caller::Local, Some(&session), 100)
        .expect("audit before replay")
        .len();

    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions/alpha/send",
        Some(&token),
        Some(payload),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["data"]["message_id"], first_message_id,
        "replaying an operation returns the original outcome"
    );
    let audit_after = daemon
        .audit_list(&Caller::Local, Some(&session), 100)
        .expect("audit after replay")
        .len();
    assert_eq!(
        audit_before, audit_after,
        "replaying an operation must not add a second send"
    );
    let _ = chat;
}

#[tokio::test]
async fn api_session_token_rejected_on_other_session() {
    let daemon = fake_daemon("scope").await;
    started_session(&daemon, "alpha").await;
    started_session(&daemon, "beta").await;
    let alpha = SessionId::new("alpha").expect("session id");
    let token = daemon
        .create_token(&Caller::Local, "session", Some(&alpha))
        .expect("session token");

    let app = router(Arc::clone(&daemon));
    let (status, _) = call(
        app,
        Method::GET,
        "/v1/sessions/alpha/chats",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "own session is accessible");

    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/beta/chats",
        Some(&token),
        None,
        false,
    )
    .await;
    assert!(
        status == StatusCode::FORBIDDEN || status == StatusCode::NOT_FOUND,
        "other session must be rejected, got {status}: {body}"
    );
}

#[tokio::test]
async fn api_validation_error_on_bad_session_id() {
    let daemon = fake_daemon("validation").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/Bad%20Id/chats",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], json!("VALIDATION_ERROR"));
}

/// Call with a raw request body, for payloads that are not valid JSON
/// and so cannot go through the `Value` based `call` helper.
async fn call_raw(
    app: axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    raw_body: &str,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let request = match builder
        .header("content-type", "application/json")
        .body(Body::from(raw_body.to_owned()))
    {
        Ok(request) => request,
        Err(e) => panic!("build request: {e}"),
    };
    let response = match app.oneshot(request).await {
        Ok(response) => response,
        Err(e) => panic!("oneshot: {e}"),
    };
    let status = response.status();
    let bytes = match axum::body::to_bytes(response.into_body(), 1_048_576).await {
        Ok(bytes) => bytes,
        Err(e) => panic!("collect body: {e}"),
    };
    let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

fn assert_validation_envelope(status: StatusCode, body: &Value) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "status: {body}");
    assert_eq!(body["ok"], json!(false), "envelope ok flag: {body}");
    assert_eq!(
        body["error"]["code"],
        json!("VALIDATION_ERROR"),
        "envelope error code: {body}"
    );
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(!message.is_empty(), "envelope error message: {body}");
}

#[tokio::test]
async fn api_malformed_json_body_gets_validation_envelope() {
    let daemon = fake_daemon("malformed-body").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call_raw(
        app,
        Method::POST,
        "/v1/sessions",
        Some(&token),
        "{\"id\": \"alpha\",",
    )
    .await;
    assert_validation_envelope(status, &body);
}

#[tokio::test]
async fn api_wrong_type_json_body_gets_validation_envelope() {
    let daemon = fake_daemon("wrong-type-body").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions",
        Some(&token),
        Some(json!({ "id": 123 })),
        false,
    )
    .await;
    // The framework used to answer 422 with a plain text body here.
    assert_validation_envelope(status, &body);
}

#[tokio::test]
async fn api_wrong_type_query_gets_validation_envelope() {
    let daemon = fake_daemon("wrong-type-query").await;
    let token = admin_token(&daemon).await;
    for uri in [
        "/v1/sessions?limit=abc",
        "/v1/sessions/alpha/chats?only_unread=banana",
        "/v1/sessions/alpha/messages/wait-new?timeout_secs=abc",
    ] {
        let app = router(Arc::clone(&daemon));
        let (status, body) = call(app, Method::GET, uri, Some(&token), None, false).await;
        assert_validation_envelope(status, &body);
    }
}

fn assert_routing_envelope(
    status: StatusCode,
    body: &Value,
    want_status: StatusCode,
    want_code: &str,
) {
    assert_eq!(status, want_status, "status: {body}");
    assert_eq!(body["ok"], json!(false), "envelope ok flag: {body}");
    assert_eq!(
        body["error"]["code"],
        json!(want_code),
        "envelope error code: {body}"
    );
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(!message.is_empty(), "envelope error message: {body}");
}

#[tokio::test]
async fn api_unknown_route_gets_not_found_envelope() {
    let daemon = fake_daemon("unknown-route").await;
    let token = admin_token(&daemon).await;
    for uri in ["/v1/nope", "/nope"] {
        let app = router(Arc::clone(&daemon));
        let (status, body) = call(app, Method::GET, uri, Some(&token), None, false).await;
        assert_routing_envelope(status, &body, StatusCode::NOT_FOUND, "NOT_FOUND");
    }
}

#[tokio::test]
async fn api_wrong_method_gets_method_not_allowed_envelope() {
    let daemon = fake_daemon("wrong-method").await;
    let token = admin_token(&daemon).await;
    for (method, uri) in [
        (Method::POST, "/v1/health"),
        (Method::DELETE, "/v1/sessions"),
        (Method::PUT, "/v1/sessions/alpha/chats"),
    ] {
        let app = router(Arc::clone(&daemon));
        let (status, body) = call(app, method, uri, Some(&token), None, false).await;
        assert_routing_envelope(
            status,
            &body,
            StatusCode::METHOD_NOT_ALLOWED,
            "METHOD_NOT_ALLOWED",
        );
    }
}

// ---------------------------------------------------------------------------
// Expansion route tests (api_exp_*). These follow the same fake daemon
// helpers as the tests above.
// ---------------------------------------------------------------------------

const GROUP: &str = "120207000000000001@g.us";

async fn writable_session(daemon: &Daemon, id: &str, allowlist: Vec<&str>) {
    started_session(daemon, id).await;
    let session = SessionId::new(id).expect("session id");
    daemon
        .set_allowlist(
            &Caller::Local,
            &session,
            allowlist.iter().map(|entry| entry.to_string()).collect(),
        )
        .expect("set allowlist");
    daemon
        .set_writes_enabled(&Caller::Local, &session, true)
        .expect("enable writes");
}

#[tokio::test]
async fn api_exp_identity_own_info() {
    let daemon = fake_daemon("exp-identity").await;
    started_session(&daemon, "alpha").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/alpha/identity",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "identity: {body}");
    assert_eq!(body["ok"], json!(true));
    assert_eq!(
        body["data"]["configured_owner"],
        json!({ "status": "not_configured", "jid": null }),
        "identity without an owner configured: {body}"
    );
    assert_eq!(body["data"]["own_is_configured_owner"], json!(null));
}

#[tokio::test]
async fn api_identity_reports_configured_owner() {
    let daemon = fake_daemon_with_owner(
        "identity-owner",
        OwnerConfig::from_env_value(Some("15550100001@s.whatsapp.net")),
    )
    .await;
    started_session(&daemon, "alpha").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/alpha/identity",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "identity: {body}");
    assert_eq!(
        body["data"]["configured_owner"],
        json!({ "status": "configured", "jid": "15550100001@s.whatsapp.net" }),
        "identity with an owner configured: {body}"
    );
    assert_eq!(body["data"]["own_is_configured_owner"], json!(true));
}

#[tokio::test]
async fn api_identity_reports_invalid_owner_without_the_raw_value() {
    let daemon = fake_daemon_with_owner(
        "identity-owner-invalid",
        OwnerConfig::from_env_value(Some("bogus")),
    )
    .await;
    started_session(&daemon, "alpha").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/alpha/identity",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "identity: {body}");
    assert_eq!(
        body["data"]["configured_owner"],
        json!({ "status": "invalid", "jid": null })
    );
    assert!(
        !body.to_string().contains("bogus"),
        "the invalid raw value must not be echoed: {body}"
    );
}

#[tokio::test]
async fn api_group_participants_admins_only_filter() {
    let daemon = fake_daemon("group-admins-only").await;
    started_session(&daemon, "alpha").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app.clone(),
        Method::GET,
        &format!("/v1/sessions/alpha/groups/{GROUP}/participants"),
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "participants: {body}");
    assert_eq!(body["data"].as_array().map(Vec::len), Some(3));
    let (status, body) = call(
        app,
        Method::GET,
        &format!("/v1/sessions/alpha/groups/{GROUP}/participants?admins_only=true"),
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "admins only: {body}");
    let admins = body["data"].as_array().expect("admins array");
    assert_eq!(admins.len(), 1, "admins only: {body}");
    assert_eq!(admins[0]["jid"], json!("15550100001@s.whatsapp.net"));
    assert_eq!(admins[0]["is_admin"], json!(true));
    assert_eq!(admins[0]["is_super_admin"], json!(true));
}

#[tokio::test]
async fn api_exp_contact_check_registered() {
    let daemon = fake_daemon("exp-contact-check").await;
    started_session(&daemon, "alpha").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions/alpha/contacts/check",
        Some(&token),
        Some(json!({ "phone": "15550100002" })),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "contact check: {body}");
    assert_eq!(body["ok"], json!(true));
    assert_eq!(body["data"]["registered"], json!(true));
}

#[tokio::test]
async fn api_exp_chat_archive_and_get() {
    let daemon = fake_daemon("exp-chat-archive").await;
    writable_session(&daemon, "alpha", vec![CHAT]).await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        &format!("/v1/sessions/alpha/chats/{CHAT}/archive"),
        Some(&token),
        Some(json!({ "archived": true })),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "archive: {body}");
    assert_eq!(body["data"]["archived"], json!(true));

    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        &format!("/v1/sessions/alpha/chats/{CHAT}"),
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "chat get: {body}");
    assert_eq!(body["ok"], json!(true));
}

#[tokio::test]
async fn api_exp_util_calculate() {
    let daemon = fake_daemon("exp-calc").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/util/calculate",
        Some(&token),
        Some(json!({ "expression": "2+3*4" })),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "calculate: {body}");
    let result = body["data"]["result"].as_f64().expect("numeric result");
    assert_eq!(result, 14.0);
}

#[tokio::test]
async fn api_exp_util_datetime_default() {
    let daemon = fake_daemon("exp-datetime").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/util/datetime",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "datetime: {body}");
    assert_eq!(body["ok"], json!(true));
}

#[tokio::test]
async fn api_exp_wait_new_timeout_found_false() {
    let daemon = fake_daemon("exp-wait-new").await;
    started_session(&daemon, "alpha").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/alpha/messages/wait-new?timeout_secs=1",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "wait-new: {body}");
    assert_eq!(body["data"]["found"], json!(false));
}

#[tokio::test]
async fn api_exp_group_create_and_list() {
    let daemon = fake_daemon("exp-group").await;
    writable_session(&daemon, "alpha", vec![CHAT]).await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions/alpha/groups",
        Some(&token),
        Some(json!({ "subject": "api test group", "participants": [CHAT] })),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "group create: {body}");

    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/alpha/groups",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "group list: {body}");
    let groups = body["data"]["items"].as_array().expect("groups page items");
    assert!(!groups.is_empty(), "created group must be listed: {body}");
    assert!(
        body["data"].get("next_cursor").is_some(),
        "page envelope carries next_cursor: {body}"
    );
    let _ = GROUP;
}

/// Call with an explicit `x-whandlr-confirm` header value (or none).
async fn call_confirm(
    app: axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
    confirm: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some(value) = confirm {
        builder = builder.header("x-whandlr-confirm", value);
    }
    let request = match body {
        Some(value) => builder
            .header("content-type", "application/json")
            .body(Body::from(value.to_string())),
        None => builder.body(Body::empty()),
    };
    let request = match request {
        Ok(request) => request,
        Err(e) => panic!("build request: {e}"),
    };
    let response = match app.oneshot(request).await {
        Ok(response) => response,
        Err(e) => panic!("oneshot: {e}"),
    };
    let status = response.status();
    let bytes = match axum::body::to_bytes(response.into_body(), 1_048_576).await {
        Ok(bytes) => bytes,
        Err(e) => panic!("collect body: {e}"),
    };
    let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test]
async fn api_exp_chat_delete_requires_confirm() {
    let daemon = fake_daemon("exp-chat-delete").await;
    writable_session(&daemon, "alpha", vec![CHAT]).await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::DELETE,
        &format!("/v1/sessions/alpha/chats/{CHAT}"),
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::from_u16(428).expect("428"),
        "delete without confirm must be refused: {body}"
    );

    // The legacy value "true" no longer satisfies an L4 route.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call_confirm(
        app,
        Method::DELETE,
        &format!("/v1/sessions/alpha/chats/{CHAT}"),
        Some(&token),
        None,
        Some("true"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::from_u16(428).expect("428"),
        "delete with confirm true must be refused for L4: {body}"
    );

    // A wrong identifier is rejected as well.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call_confirm(
        app,
        Method::DELETE,
        &format!("/v1/sessions/alpha/chats/{CHAT}"),
        Some(&token),
        None,
        Some("99999999999@s.whatsapp.net"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::from_u16(428).expect("428"),
        "delete with a wrong confirm identifier must be refused: {body}"
    );

    // The exact chat JID succeeds.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call_confirm(
        app,
        Method::DELETE,
        &format!("/v1/sessions/alpha/chats/{CHAT}"),
        Some(&token),
        None,
        Some(CHAT),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "delete with exact jid confirm: {body}"
    );
}

#[tokio::test]
async fn api_l4_logout_requires_exact_session_id() {
    let daemon = fake_daemon("l4-logout").await;
    started_session(&daemon, "alpha").await;
    let token = admin_token(&daemon).await;
    for confirm in [Some("true"), Some("beta"), None] {
        let app = router(Arc::clone(&daemon));
        let (status, body) = call_confirm(
            app,
            Method::POST,
            "/v1/sessions/alpha/logout",
            Some(&token),
            None,
            confirm,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::from_u16(428).expect("428"),
            "logout with confirm {confirm:?} must be refused: {body}"
        );
    }
    let app = router(Arc::clone(&daemon));
    let (status, body) = call_confirm(
        app,
        Method::POST,
        "/v1/sessions/alpha/logout",
        Some(&token),
        None,
        Some("alpha"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "logout with exact session id: {body}"
    );
}

#[tokio::test]
async fn api_l4_remove_session_requires_exact_id_and_admin() {
    let daemon = fake_daemon("l4-remove").await;
    started_session(&daemon, "alpha").await;
    let session = SessionId::new("alpha").expect("session id");
    let session_token = daemon
        .create_token(&Caller::Local, "session", Some(&session))
        .expect("session token");
    // A session-scoped caller cannot remove a session even with the
    // exact identifier: the daemon requires an admin or local caller.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call_confirm(
        app,
        Method::DELETE,
        "/v1/sessions/alpha",
        Some(&session_token),
        None,
        Some("alpha"),
    )
    .await;
    assert!(
        status == StatusCode::FORBIDDEN || status == StatusCode::from_u16(428).expect("428"),
        "session token remove must be refused, got {status}: {body}"
    );

    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call_confirm(
        app,
        Method::DELETE,
        "/v1/sessions/alpha",
        Some(&token),
        None,
        Some("true"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::from_u16(428).expect("428"),
        "admin remove with confirm true must be refused: {body}"
    );

    let app = router(Arc::clone(&daemon));
    let (status, body) = call_confirm(
        app,
        Method::DELETE,
        "/v1/sessions/alpha",
        Some(&token),
        None,
        Some("alpha"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "admin remove with exact id: {body}");
}

#[tokio::test]
async fn api_remove_session_keep_dir_keeps_the_directory() {
    // A failed add over a pre-existing directory cleans up through
    // ?keep_dir=true: the registry row goes, the directory stays.
    let daemon = fake_daemon("keep-dir-remove").await;
    started_session(&daemon, "alpha").await;
    let dir = std::env::temp_dir()
        .join(format!(
            "whandlr-api-test-{}-keep-dir-remove",
            std::process::id()
        ))
        .join("sessions")
        .join("alpha");
    assert!(dir.is_dir(), "session dir exists while the session lives");
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call_confirm(
        app,
        Method::DELETE,
        "/v1/sessions/alpha?keep_dir=true",
        Some(&token),
        None,
        Some("alpha"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "admin remove with keep_dir: {body}");
    assert!(
        dir.is_dir(),
        "a keep-dir removal must leave the session directory"
    );
    let session = SessionId::new("alpha").expect("session id");
    assert!(
        daemon
            .store()
            .session(&session)
            .expect("session read")
            .is_none(),
        "a keep-dir removal must still drop the registry row"
    );
}

#[tokio::test]
async fn api_retained_dir_delete_after_keep_dir_deletes_the_directory() {
    // The retained directory left by ?keep_dir=true has a full
    // deletion path through its own route, but only when asked
    // for explicitly: DELETE .../retained-dir with the same
    // admin token and typed confirmation removes the directory
    // itself, while a plain DELETE of the gone id stays not
    // found and leaves the directory alone.
    let daemon = fake_daemon("keep-dir-then-delete").await;
    started_session(&daemon, "alpha").await;
    let dir = std::env::temp_dir()
        .join(format!(
            "whandlr-api-test-{}-keep-dir-then-delete",
            std::process::id()
        ))
        .join("sessions")
        .join("alpha");
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call_confirm(
        app,
        Method::DELETE,
        "/v1/sessions/alpha?keep_dir=true",
        Some(&token),
        None,
        Some("alpha"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "admin remove with keep_dir: {body}");
    assert!(dir.is_dir(), "the retained directory survives keep_dir");
    let app = router(Arc::clone(&daemon));
    let (status, body) = call_confirm(
        app,
        Method::DELETE,
        "/v1/sessions/alpha",
        Some(&token),
        None,
        Some("alpha"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "plain delete of a gone session stays not found: {body}"
    );
    assert!(
        dir.is_dir(),
        "a plain delete must not remove the retained directory"
    );
    let app = router(Arc::clone(&daemon));
    let (status, body) = call_confirm(
        app,
        Method::DELETE,
        "/v1/sessions/alpha/retained-dir?keep_dir=true",
        Some(&token),
        None,
        Some("alpha"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "keep_dir on the retained-dir route is a conflict: {body}"
    );
    assert!(dir.is_dir(), "a refused combination deletes nothing");
    let app = router(Arc::clone(&daemon));
    let (status, body) = call_confirm(
        app,
        Method::DELETE,
        "/v1/sessions/alpha/retained-dir",
        Some(&token),
        None,
        Some("alpha"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "retained-dir delete of the retained directory: {body}"
    );
    assert!(
        !dir.exists(),
        "the retained-dir delete must remove the retained directory"
    );
}

#[tokio::test]
async fn api_docs_page() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    let daemon = fake_daemon("docs").await;
    let app = router(Arc::clone(&daemon));
    let loopback: SocketAddr = "127.0.0.1:45678".parse().expect("loopback addr");
    let request = match Request::builder()
        .method(Method::GET)
        .uri("/docs")
        .extension(ConnectInfo(loopback))
        .body(Body::empty())
    {
        Ok(request) => request,
        Err(e) => panic!("build request: {e}"),
    };
    let response = match app.oneshot(request).await {
        Ok(response) => response,
        Err(e) => panic!("oneshot: {e}"),
    };
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = match axum::body::to_bytes(response.into_body(), 1_048_576).await {
        Ok(bytes) => bytes,
        Err(e) => panic!("collect body: {e}"),
    };
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.contains("openapi"),
        "docs page must link the OpenAPI document: {text}"
    );
    assert!(
        text.contains("whandlr docs"),
        "docs page must carry the title: {text}"
    );
    assert!(
        text.contains("mcp-tools.md"),
        "docs page must point at the offline tool list: {text}"
    );
}

#[tokio::test]
async fn api_pagination_chats_limit_cursor_and_clamp() {
    let daemon = fake_daemon("pagination").await;
    started_session(&daemon, "alpha").await;
    let token = admin_token(&daemon).await;
    // First page of chats with limit 1: the fake fixtures seed two chats.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/alpha/chats?limit=1",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "chats page 1: {body}");
    let items = body["data"]["items"].as_array().expect("page items");
    assert_eq!(items.len(), 1);
    let cursor = body["data"]["next_cursor"]
        .as_str()
        .expect("next_cursor present when more pages exist")
        .to_owned();
    let first_jid = items[0]["jid"].as_str().expect("chat jid").to_owned();
    // Second page through the cursor returns the other chat, then ends.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        &format!("/v1/sessions/alpha/chats?limit=1&cursor={cursor}"),
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "chats page 2: {body}");
    let items = body["data"]["items"].as_array().expect("page 2 items");
    assert_eq!(items.len(), 1);
    assert_ne!(
        items[0]["jid"].as_str(),
        Some(first_jid.as_str()),
        "no repeats across pages"
    );
    assert!(
        body["data"]["next_cursor"].is_null(),
        "last page has null next_cursor"
    );
    // A limit above the maximum is clamped, never an error.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/alpha/chats?limit=9999",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "clamped limit: {body}");
    assert_eq!(body["data"]["items"].as_array().expect("items").len(), 2);
    // Messages page through with limit and cursor as well.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        &format!("/v1/sessions/alpha/messages?chat={CHAT}&limit=1"),
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "messages page 1: {body}");
    assert_eq!(body["data"]["items"].as_array().expect("items").len(), 1);
    assert!(body["data"]["next_cursor"].is_string());
}

#[tokio::test]
async fn api_start_session_token_caller_requires_confirm_true() {
    let daemon = fake_daemon("start-confirm").await;
    let session = SessionId::new("alpha").expect("session id");
    daemon
        .create_session(&Caller::Local, session, false)
        .expect("create session");
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions/alpha/start",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::from_u16(428).expect("428"),
        "token start without confirm must be refused: {body}"
    );
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions/alpha/start",
        Some(&token),
        None,
        true,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "token start with confirm true: {body}"
    );
}

#[tokio::test]
async fn api_pair_is_admin_only_and_returns_payload_to_admin() {
    let daemon = fake_daemon("pair-gating").await;
    let session = SessionId::new("alpha").expect("session id");
    daemon
        .create_session(&Caller::Local, session.clone(), false)
        .expect("create session");
    let session_token = daemon
        .create_token(&Caller::Local, "session", Some(&session))
        .expect("session token");
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions/alpha/pair",
        Some(&session_token),
        Some(json!({ "method": "qr" })),
        false,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "pair with a session token must be refused: {body}"
    );

    // No token at all is refused before the daemon is touched.
    let app = router(Arc::clone(&daemon));
    let (status, _body) = call(
        app,
        Method::POST,
        "/v1/sessions/alpha/pair",
        None,
        Some(json!({ "method": "qr" })),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions/alpha/pair",
        Some(&token),
        Some(json!({ "method": "qr" })),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "admin pair by qr: {body}");
    assert_eq!(body["data"]["qr"], json!("FAKE-QR-PAYLOAD"));
    assert_eq!(body["data"]["code"], json!(null));
    assert_eq!(body["data"]["method"], json!("qr"));
    assert!(body["data"]["expires_unix"].as_i64().unwrap_or(0) > 0);
}

#[tokio::test]
async fn api_pair_by_phone_returns_code_and_status_never_leaks_payload() {
    let daemon = fake_daemon("pair-phone").await;
    let session = SessionId::new("alpha").expect("session id");
    daemon
        .create_session(&Caller::Local, session.clone(), false)
        .expect("create session");
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions/alpha/pair",
        Some(&token),
        Some(json!({ "method": "code", "phone": "15550100001" })),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "admin pair by phone: {body}");
    assert_eq!(body["data"]["code"], json!("FAKE1234"));
    assert_eq!(body["data"]["qr"], json!(null));

    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/alpha/pair/status",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "pair status: {body}");
    let text = body.to_string();
    assert!(!text.contains("FAKE1234"), "status leaked the code: {body}");
    assert!(
        !text.contains("FAKE-QR-PAYLOAD"),
        "status leaked the QR payload: {body}"
    );
    assert!(
        !text.contains("15550100001"),
        "status leaked the phone number: {body}"
    );

    // The wait form returns the terminal status once the fake links.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/alpha/pair/wait?timeout_secs=10",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "pair wait: {body}");
    assert_eq!(body["data"]["status"], json!("linked"));

    // The audit log rows for the session carry no secret either.
    let rows = daemon
        .store()
        .list_audit(Some(&session), 100)
        .expect("audit rows");
    let blob = format!("{rows:?}");
    assert!(!blob.contains("FAKE1234"), "audit leaked the code");
    assert!(!blob.contains("FAKE-QR-PAYLOAD"), "audit leaked the QR");
    assert!(!blob.contains("15550100001"), "audit leaked the phone");
}

#[tokio::test]
async fn api_pair_status_without_attempt_is_404_and_wait_validates_timeout() {
    let daemon = fake_daemon("pair-none").await;
    let session = SessionId::new("alpha").expect("session id");
    daemon
        .create_session(&Caller::Local, session, false)
        .expect("create session");
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/alpha/pair/status",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "status: {body}");
    assert_eq!(body["error"]["code"], json!("PAIRING_NOT_FOUND"));
    let app = router(Arc::clone(&daemon));
    let (status, _body) = call(
        app,
        Method::GET,
        "/v1/sessions/alpha/pair/wait?timeout_secs=0",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn api_docs_and_openapi_require_token_for_non_loopback_peer() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    let daemon = fake_daemon("docs-peer").await;
    let token = admin_token(&daemon).await;
    let remote: SocketAddr = "203.0.113.10:45678".parse().expect("remote addr");
    let loopback: SocketAddr = "127.0.0.1:45678".parse().expect("loopback addr");

    async fn raw_call(
        app: axum::Router,
        uri: &str,
        peer: SocketAddr,
        token: Option<&str>,
    ) -> (StatusCode, String) {
        let mut builder = Request::builder().method(Method::GET).uri(uri);
        builder = builder.extension(ConnectInfo(peer));
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let request = match builder.body(Body::empty()) {
            Ok(request) => request,
            Err(e) => panic!("build request: {e}"),
        };
        let response = match app.oneshot(request).await {
            Ok(response) => response,
            Err(e) => panic!("oneshot: {e}"),
        };
        let status = response.status();
        let bytes = match axum::body::to_bytes(response.into_body(), 1_048_576).await {
            Ok(bytes) => bytes,
            Err(e) => panic!("collect body: {e}"),
        };
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    for uri in ["/docs", "/v1/openapi.json"] {
        let app = router(Arc::clone(&daemon));
        let (status, _) = raw_call(app, uri, remote, None).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{uri} must require a token for a non-loopback peer"
        );
        let app = router(Arc::clone(&daemon));
        let (status, _) = raw_call(app, uri, remote, Some("not-a-real-token")).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{uri} must reject a bad token for a non-loopback peer"
        );
        let app = router(Arc::clone(&daemon));
        let (status, _) = raw_call(app, uri, remote, Some(&token)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{uri} must serve a valid token holder from any peer"
        );
        let app = router(Arc::clone(&daemon));
        let (status, _) = raw_call(app, uri, loopback, None).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{uri} must stay public for loopback peers"
        );
    }
    // Health stays public for every peer.
    let app = router(Arc::clone(&daemon));
    let (status, _) = raw_call(app, "/v1/health", remote, None).await;
    assert_eq!(status, StatusCode::OK, "health stays public");
}

#[test]
fn api_peer_is_loopback_predicate() {
    use std::net::SocketAddr;
    let v4: SocketAddr = "127.0.0.1:9000".parse().expect("addr");
    let v6: SocketAddr = "[::1]:9000".parse().expect("addr");
    let remote: SocketAddr = "203.0.113.10:9000".parse().expect("addr");
    assert!(whandlr_api::peer_is_loopback(Some(v4)));
    assert!(whandlr_api::peer_is_loopback(Some(v6)));
    assert!(!whandlr_api::peer_is_loopback(Some(remote)));
    // A missing peer address fails closed.
    assert!(!whandlr_api::peer_is_loopback(None));
}

#[tokio::test]
async fn api_docs_and_openapi_require_token_without_connect_info() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    let daemon = fake_daemon("docs-no-peer").await;
    let token = admin_token(&daemon).await;
    let loopback: SocketAddr = "127.0.0.1:45678".parse().expect("loopback addr");
    for uri in ["/docs", "/v1/openapi.json"] {
        // No ConnectInfo extension and no token: 401.
        let app = router(Arc::clone(&daemon));
        let (status, body) = call(app, Method::GET, uri, None, None, false).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{uri} without ConnectInfo must be token gated: {body}"
        );
        // No ConnectInfo but a valid token: served.
        let app = router(Arc::clone(&daemon));
        let (status, _) = call(app, Method::GET, uri, Some(&token), None, false).await;
        assert_eq!(status, StatusCode::OK, "{uri} with a valid token");
        // Loopback ConnectInfo and no token: public.
        let app = router(Arc::clone(&daemon));
        let request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .extension(ConnectInfo(loopback))
            .body(Body::empty())
            .expect("build request");
        let response = app.oneshot(request).await.expect("oneshot");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{uri} with a loopback peer stays public"
        );
    }
    // Health stays public even without ConnectInfo.
    let app = router(Arc::clone(&daemon));
    let (status, _) = call(app, Method::GET, "/v1/health", None, None, false).await;
    assert_eq!(status, StatusCode::OK, "health stays public");
}

#[tokio::test]
async fn api_openapi_paths_match_router_routes() {
    use std::collections::{BTreeMap, BTreeSet};
    let daemon = fake_daemon("openapi-paths").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/openapi.json",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "openapi document: {body}");
    let paths = body["paths"].as_object().expect("paths object");
    for key in paths.keys() {
        assert!(
            !key.contains(" ("),
            "path key must be a plain URI template, got: {key}"
        );
    }
    let actual: BTreeSet<&str> = paths.keys().map(String::as_str).collect();
    // Every route registered in whandlr_api::router, plus /v1/ws, which
    // the merged daemon app serves from whandlr-ws. The meta routes
    // /docs and /v1/openapi.json itself are not listed.
    let expected: BTreeSet<&str> = [
        "/v1/health",
        "/v1/sessions",
        "/v1/sessions/{id}",
        "/v1/sessions/{id}/retained-dir",
        "/v1/sessions/{id}/start",
        "/v1/sessions/{id}/stop",
        "/v1/sessions/{id}/logout",
        "/v1/sessions/{id}/pair",
        "/v1/sessions/{id}/pair/status",
        "/v1/sessions/{id}/pair/wait",
        "/v1/sessions/{id}/chats",
        "/v1/sessions/{id}/messages",
        "/v1/sessions/{id}/messages/unread",
        "/v1/sessions/{id}/messages/search",
        "/v1/sessions/{id}/send",
        "/v1/sessions/{id}/mark-read",
        "/v1/sessions/{id}/typing",
        "/v1/sessions/{id}/groups/{group_jid}",
        "/v1/sessions/{id}/business/profile",
        "/v1/sessions/{id}/business/catalog",
        "/v1/sessions/{id}/business/labels",
        "/v1/sessions/{id}/business/quick-replies",
        "/v1/sessions/{id}/allowlist",
        "/v1/sessions/{id}/writes-enabled",
        "/v1/sessions/{id}/audit",
        "/v1/daemon/status",
        "/v1/daemon/doctor",
        "/v1/util/weather",
        "/v1/util/datetime",
        "/v1/util/calculate",
        "/v1/sessions/{id}/health",
        "/v1/sessions/{id}/identity",
        "/v1/sessions/{id}/contacts",
        "/v1/sessions/{id}/contacts/check",
        "/v1/sessions/{id}/contacts/{jid}",
        "/v1/sessions/{id}/contacts/{jid}/about",
        "/v1/sessions/{id}/contacts/{jid}/picture",
        "/v1/sessions/{id}/contacts/{jid}/business",
        "/v1/sessions/{id}/contacts/{jid}/devices",
        "/v1/sessions/{id}/chats/{jid}",
        "/v1/sessions/{id}/chats/{jid}/archive",
        "/v1/sessions/{id}/chats/{jid}/pin",
        "/v1/sessions/{id}/chats/{jid}/mute",
        "/v1/sessions/{id}/chats/{jid}/lock",
        "/v1/sessions/{id}/chats/{jid}/mark-unread",
        "/v1/sessions/{id}/chats/{jid}/clear",
        "/v1/sessions/{id}/chats/{jid}/ephemeral",
        "/v1/sessions/{id}/messages/wait-new",
        "/v1/sessions/{id}/messages/{mid}",
        "/v1/sessions/{id}/messages/{mid}/media",
        "/v1/sessions/{id}/messages/{mid}/edit",
        "/v1/sessions/{id}/messages/{mid}/revoke",
        "/v1/sessions/{id}/messages/{mid}/pin",
        "/v1/sessions/{id}/messages/{mid}/star",
        "/v1/sessions/{id}/messages/{mid}/forward",
        "/v1/sessions/{id}/groups",
        "/v1/sessions/{id}/groups/join",
        "/v1/sessions/{id}/groups/{jid}/participants",
        "/v1/sessions/{id}/groups/{jid}/participants/remove",
        "/v1/sessions/{id}/groups/{jid}/promote",
        "/v1/sessions/{id}/groups/{jid}/demote",
        "/v1/sessions/{id}/groups/{jid}/name",
        "/v1/sessions/{id}/groups/{jid}/description",
        "/v1/sessions/{id}/groups/{jid}/picture",
        "/v1/sessions/{id}/groups/{jid}/invite-link",
        "/v1/sessions/{id}/groups/{jid}/invite-link/revoke",
        "/v1/sessions/{id}/groups/{jid}/leave",
        "/v1/sessions/{id}/groups/{jid}/announce",
        "/v1/sessions/{id}/groups/{jid}/locked",
        "/v1/sessions/{id}/presence",
        "/v1/sessions/{id}/presence/subscribe",
        "/v1/sessions/{id}/presence/recording",
        "/v1/sessions/{id}/business/catalog/{product_id}",
        "/v1/sessions/{id}/business/labels/{label_id}",
        "/v1/sessions/{id}/business/labels/{label_id}/assign",
        "/v1/sessions/{id}/business/quick-replies/{reply_id}",
        "/v1/sessions/{id}/status/text",
        "/v1/sessions/{id}/status/media",
        "/v1/sessions/{id}/newsletters",
        "/v1/sessions/{id}/newsletters/{jid}",
        "/v1/sessions/{id}/newsletters/{jid}/subscribe",
        "/v1/sessions/{id}/newsletters/{jid}/unsubscribe",
        "/v1/tokens",
        "/v1/ws",
    ]
    .into_iter()
    .collect();
    assert_eq!(actual, expected, "openapi path keys must match the router");
    let actual_methods: BTreeMap<&str, BTreeSet<&str>> = paths
        .iter()
        .map(|(path, item)| {
            let methods: BTreeSet<&str> = item
                .as_object()
                .expect("path item object")
                .keys()
                .map(String::as_str)
                .collect();
            (path.as_str(), methods)
        })
        .collect();
    // The HTTP methods registered for every route above, derived from
    // the router registrations in whandlr_api::router (including
    // chained handlers such as get(...).post(...)), plus the merged
    // /v1/ws GET route served by whandlr-ws.
    let expected_methods: BTreeMap<&str, BTreeSet<&str>> = [
        ("/v1/health", ["get"].into_iter().collect()),
        ("/v1/sessions", ["get", "post"].into_iter().collect()),
        ("/v1/sessions/{id}", ["delete", "get"].into_iter().collect()),
        (
            "/v1/sessions/{id}/retained-dir",
            ["delete"].into_iter().collect(),
        ),
        ("/v1/sessions/{id}/start", ["post"].into_iter().collect()),
        ("/v1/sessions/{id}/stop", ["post"].into_iter().collect()),
        ("/v1/sessions/{id}/logout", ["post"].into_iter().collect()),
        ("/v1/sessions/{id}/pair", ["post"].into_iter().collect()),
        (
            "/v1/sessions/{id}/pair/status",
            ["get"].into_iter().collect(),
        ),
        ("/v1/sessions/{id}/pair/wait", ["get"].into_iter().collect()),
        ("/v1/sessions/{id}/chats", ["get"].into_iter().collect()),
        ("/v1/sessions/{id}/messages", ["get"].into_iter().collect()),
        (
            "/v1/sessions/{id}/messages/unread",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/messages/search",
            ["get"].into_iter().collect(),
        ),
        ("/v1/sessions/{id}/send", ["post"].into_iter().collect()),
        (
            "/v1/sessions/{id}/mark-read",
            ["post"].into_iter().collect(),
        ),
        ("/v1/sessions/{id}/typing", ["post"].into_iter().collect()),
        (
            "/v1/sessions/{id}/groups/{group_jid}",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/business/profile",
            ["get", "put"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/business/catalog",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/business/labels",
            ["get", "post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/business/quick-replies",
            ["get", "post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/allowlist",
            ["get", "put"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/writes-enabled",
            ["put"].into_iter().collect(),
        ),
        ("/v1/sessions/{id}/audit", ["get"].into_iter().collect()),
        ("/v1/daemon/status", ["get"].into_iter().collect()),
        ("/v1/daemon/doctor", ["get"].into_iter().collect()),
        ("/v1/util/weather", ["get"].into_iter().collect()),
        ("/v1/util/datetime", ["get"].into_iter().collect()),
        ("/v1/util/calculate", ["post"].into_iter().collect()),
        ("/v1/sessions/{id}/health", ["get"].into_iter().collect()),
        ("/v1/sessions/{id}/identity", ["get"].into_iter().collect()),
        ("/v1/sessions/{id}/contacts", ["get"].into_iter().collect()),
        (
            "/v1/sessions/{id}/contacts/check",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/contacts/{jid}",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/contacts/{jid}/about",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/contacts/{jid}/picture",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/contacts/{jid}/business",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/contacts/{jid}/devices",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/chats/{jid}",
            ["delete", "get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/chats/{jid}/archive",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/chats/{jid}/pin",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/chats/{jid}/mute",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/chats/{jid}/lock",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/chats/{jid}/mark-unread",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/chats/{jid}/clear",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/chats/{jid}/ephemeral",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/messages/wait-new",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/messages/{mid}",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/messages/{mid}/media",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/messages/{mid}/edit",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/messages/{mid}/revoke",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/messages/{mid}/pin",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/messages/{mid}/star",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/messages/{mid}/forward",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups",
            ["get", "post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups/join",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups/{jid}/participants",
            ["get", "post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups/{jid}/participants/remove",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups/{jid}/promote",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups/{jid}/demote",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups/{jid}/name",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups/{jid}/description",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups/{jid}/picture",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups/{jid}/invite-link",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups/{jid}/invite-link/revoke",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups/{jid}/leave",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups/{jid}/announce",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/groups/{jid}/locked",
            ["post"].into_iter().collect(),
        ),
        ("/v1/sessions/{id}/presence", ["post"].into_iter().collect()),
        (
            "/v1/sessions/{id}/presence/subscribe",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/presence/recording",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/business/catalog/{product_id}",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/business/labels/{label_id}",
            ["delete"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/business/labels/{label_id}/assign",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/business/quick-replies/{reply_id}",
            ["delete"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/status/text",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/status/media",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/newsletters",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/newsletters/{jid}",
            ["get"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/newsletters/{jid}/subscribe",
            ["post"].into_iter().collect(),
        ),
        (
            "/v1/sessions/{id}/newsletters/{jid}/unsubscribe",
            ["post"].into_iter().collect(),
        ),
        ("/v1/tokens", ["post"].into_iter().collect()),
        ("/v1/ws", ["get"].into_iter().collect()),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        actual_methods, expected_methods,
        "openapi methods per path must match the router"
    );
}

#[tokio::test]
async fn api_openapi_operations_declare_envelope_responses() {
    let daemon = fake_daemon("openapi-responses").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/openapi.json",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "openapi document: {body}");
    // The envelope schemas are part of the document.
    let schemas = body["components"]["schemas"]
        .as_object()
        .expect("components.schemas object");
    assert!(schemas.contains_key("SuccessEnvelope"), "{body}");
    assert!(schemas.contains_key("ErrorEnvelope"), "{body}");
    // OpenAPI requires a responses object on every operation.
    let paths = body["paths"].as_object().expect("paths object");
    let mut operations = 0;
    for (path, item) in paths {
        for (method, operation) in item.as_object().expect("path item object") {
            operations += 1;
            let responses = operation["responses"].as_object().unwrap_or_else(|| {
                panic!("operation {method} {path} must declare responses: {operation}")
            });
            let success = &responses["2XX"]["content"]["application/json"]["schema"]["$ref"];
            assert_eq!(
                success, "#/components/schemas/SuccessEnvelope",
                "operation {method} {path}"
            );
            let failure = &responses["default"]["content"]["application/json"]["schema"]["$ref"];
            assert_eq!(
                failure, "#/components/schemas/ErrorEnvelope",
                "operation {method} {path}"
            );
        }
    }
    assert!(
        operations >= 90,
        "expected at least 90 operations, got {operations}"
    );
    // The shared parameters and the auth scheme are part of the document.
    let parameters = body["components"]["parameters"]
        .as_object()
        .expect("components.parameters object");
    for key in ["Limit", "Cursor", "ConfirmHeader", "BusinessJid"] {
        assert!(
            parameters.contains_key(key),
            "missing parameter {key}: {body}"
        );
    }
    assert!(
        body["components"]["securitySchemes"]["BearerAuth"].is_object(),
        "{body}"
    );
    // Health is the one public operation; everything else declares auth.
    let health = &body["paths"]["/v1/health"]["get"];
    assert!(health.get("security").is_none(), "health: {health}");
    let sessions = &body["paths"]["/v1/sessions"]["get"];
    assert_eq!(sessions["security"][0]["BearerAuth"], json!([]));
    // Paginated and search operations reference their query parameters.
    let search = &body["paths"]["/v1/sessions/{id}/messages/search"]["get"];
    let refs: Vec<&str> = search["parameters"]
        .as_array()
        .expect("search parameters")
        .iter()
        .filter_map(|param| param["$ref"].as_str())
        .collect();
    assert!(
        refs.contains(&"#/components/parameters/SearchText"),
        "search parameters: {refs:?}"
    );
    assert!(
        refs.contains(&"#/components/parameters/Limit"),
        "search parameters: {refs:?}"
    );
    // Mutating operations reference the confirmation header.
    let send = &body["paths"]["/v1/sessions/{id}/send"]["post"];
    let send_refs: Vec<&str> = send["parameters"]
        .as_array()
        .expect("send parameters")
        .iter()
        .filter_map(|param| param["$ref"].as_str())
        .collect();
    assert!(
        send_refs.contains(&"#/components/parameters/ConfirmHeader"),
        "send parameters: {send_refs:?}"
    );
}

#[tokio::test]
async fn api_openapi_declares_path_and_required_query_parameters() {
    let daemon = fake_daemon("openapi-params").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/openapi.json",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "openapi document: {body}");
    let components = &body["components"]["parameters"];
    let resolve = |param: &serde_json::Value| -> serde_json::Value {
        match param["$ref"].as_str() {
            Some(reference) => {
                let key = reference.rsplit('/').next().expect("ref key");
                components[key].clone()
            }
            None => param.clone(),
        }
    };
    let resolved_params = |operation: &serde_json::Value| -> Vec<serde_json::Value> {
        operation["parameters"]
            .as_array()
            .map(|params| params.iter().map(&resolve).collect())
            .unwrap_or_default()
    };
    let paths = body["paths"].as_object().expect("paths object");
    // (a) Every template variable in every path is declared as a
    // required string path parameter on every operation of that path.
    let mut templated = 0;
    for (path, item) in paths {
        let mut variables: Vec<String> = Vec::new();
        let mut rest = path.as_str();
        while let Some(start) = rest.find('{') {
            let end = rest[start..].find('}').expect("closing brace") + start;
            variables.push(rest[start + 1..end].to_string());
            rest = &rest[end + 1..];
        }
        if variables.is_empty() {
            continue;
        }
        templated += 1;
        for (method, operation) in item.as_object().expect("path item object") {
            let params = resolved_params(operation);
            for variable in &variables {
                let declared = params.iter().find(|param| {
                    param["name"] == serde_json::json!(variable) && param["in"] == "path"
                });
                let declared = declared.unwrap_or_else(|| {
                    panic!("{method} {path} must declare path parameter {variable}: {params:?}")
                });
                assert_eq!(declared["required"], true, "{method} {path} {variable}");
                assert_eq!(
                    declared["schema"]["type"], "string",
                    "{method} {path} {variable}"
                );
            }
        }
    }
    assert!(
        templated >= 70,
        "expected most paths templated, got {templated}"
    );
    // (b) wait-new declares both of its query parameters.
    let wait_new = &paths["/v1/sessions/{id}/messages/wait-new"]["get"];
    let wait_params = resolved_params(wait_new);
    let wait_names: Vec<&str> = wait_params
        .iter()
        .filter(|param| param["in"] == "query")
        .filter_map(|param| param["name"].as_str())
        .collect();
    assert!(
        wait_names.contains(&"chat"),
        "wait-new params: {wait_names:?}"
    );
    assert!(
        wait_names.contains(&"timeout_secs"),
        "wait-new params: {wait_names:?}"
    );
    // (c) Query parameters the handlers require are marked required.
    let required_cases: [(&str, &str); 4] = [
        ("/v1/sessions/{id}/messages/search", "q"),
        ("/v1/sessions/{id}/messages", "chat"),
        ("/v1/sessions/{id}/messages/{mid}", "chat"),
        ("/v1/sessions/{id}/messages/{mid}/media", "chat"),
    ];
    for (path, name) in required_cases {
        let params = resolved_params(&paths[path]["get"]);
        let declared = params
            .iter()
            .find(|param| param["name"] == name && param["in"] == "query")
            .unwrap_or_else(|| panic!("GET {path} must declare query parameter {name}"));
        assert_eq!(
            declared["required"], true,
            "GET {path} query parameter {name} must be required"
        );
    }
}

#[tokio::test]
async fn api_oversized_body_is_rejected_413() {
    let daemon = fake_daemon("body-limit").await;
    let token = admin_token(&daemon).await;
    let app = router(Arc::clone(&daemon));
    let big = "x".repeat(1_100_000);
    let (status, _) = call(
        app,
        Method::POST,
        "/v1/util/calculate",
        Some(&token),
        Some(json!({ "expression": big })),
        false,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "a body over 1 MiB must be rejected with 413"
    );
}

#[tokio::test]
async fn api_strict_create_conflicts_on_existing_session() {
    let daemon = fake_daemon("strict-create").await;
    let token = admin_token(&daemon).await;
    // First strict create succeeds.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions",
        Some(&token),
        Some(json!({ "id": "alpha", "strict": true })),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "first strict create: {body}");
    // Strict create on the existing id conflicts with SESSION_EXISTS.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions",
        Some(&token),
        Some(json!({ "id": "alpha", "strict": true })),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "strict repeat create: {body}");
    assert_eq!(body["ok"], json!(false));
    assert_eq!(body["error"]["code"], json!("SESSION_EXISTS"));
    // Non-strict repeat create stays idempotent, both with the flag
    // absent and explicitly false.
    for payload in [
        json!({ "id": "alpha" }),
        json!({ "id": "alpha", "strict": false }),
    ] {
        let app = router(Arc::clone(&daemon));
        let (status, body) = call(
            app,
            Method::POST,
            "/v1/sessions",
            Some(&token),
            Some(payload),
            false,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "non-strict repeat create: {body}"
        );
        assert_eq!(body["ok"], json!(true));
    }
}

#[tokio::test]
async fn api_rest_pre_gate_denials_are_audited_deny() {
    let daemon = fake_daemon("rest-pregate-deny").await;
    started_session(&daemon, "alpha").await;
    started_session(&daemon, "beta").await;
    let alpha = SessionId::new("alpha").expect("session id");
    let beta = SessionId::new("beta").expect("session id");
    let token = daemon
        .create_token(&Caller::Local, "session", Some(&alpha))
        .expect("session token");

    // A session token caller is rejected by the REST admin pre-gate
    // before the daemon runs, yet exactly one deny row must land on
    // the target session.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::PUT,
        "/v1/sessions/beta/allowlist",
        Some(&token),
        Some(json!({ "allowlist": [CHAT] })),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "allowlist pre-gate: {body}");
    assert_eq!(body["error"]["code"], json!("FORBIDDEN"));
    let audit = daemon
        .audit_list(&Caller::Local, Some(&beta), 100)
        .expect("audit beta");
    let deny_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny")
        .collect();
    assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
    assert_eq!(deny_rows[0].action, "set_allowlist");
    assert_eq!(deny_rows[0].result, "FORBIDDEN");
    assert_eq!(deny_rows[0].session, beta.as_str());
    assert_eq!(deny_rows[0].caller, "session:alpha");

    // The audit route pre-gate keeps its previous error for a foreign
    // session and likewise records exactly one deny row.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/beta/audit",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "audit pre-gate: {body}");
    assert_eq!(body["error"]["code"], json!("SESSION_NOT_FOUND"));
    let audit = daemon
        .audit_list(&Caller::Local, Some(&beta), 100)
        .expect("audit beta");
    let deny_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny")
        .collect();
    assert_eq!(deny_rows.len(), 2, "exactly two deny rows: {audit:?}");
    assert_eq!(
        deny_rows
            .iter()
            .filter(|entry| entry.action == "audit_list" && entry.result == "SESSION_NOT_FOUND")
            .count(),
        1,
        "one audit_list deny row: {audit:?}"
    );

    // Reading the allowlist is admin gated too: a session caller
    // reading a foreign session allowlist records one deny row on
    // that session.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/beta/allowlist",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "get allowlist pre-gate: {body}"
    );
    assert_eq!(body["error"]["code"], json!("FORBIDDEN"));
    let audit = daemon
        .audit_list(&Caller::Local, Some(&beta), 100)
        .expect("audit beta");
    let get_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny" && entry.action == "get_allowlist")
        .collect();
    assert_eq!(get_rows.len(), 1, "one get_allowlist deny row: {audit:?}");
    assert_eq!(get_rows[0].result, "FORBIDDEN");
    assert_eq!(get_rows[0].session, beta.as_str());
    assert_eq!(get_rows[0].caller, "session:alpha");

    // Minting a token scoped to a foreign session records the deny
    // row on the scoped session named in the body.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/tokens",
        Some(&token),
        Some(json!({ "scope": "session", "session_id": "beta" })),
        false,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "token create pre-gate: {body}"
    );
    assert_eq!(body["error"]["code"], json!("FORBIDDEN"));
    let audit = daemon
        .audit_list(&Caller::Local, Some(&beta), 100)
        .expect("audit beta");
    let token_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny" && entry.action == "token_create")
        .collect();
    assert_eq!(token_rows.len(), 1, "one token_create deny row: {audit:?}");
    assert_eq!(token_rows[0].result, "FORBIDDEN");
    assert_eq!(token_rows[0].session, beta.as_str());
    assert_eq!(token_rows[0].caller, "session:alpha");

    // Minting an admin token names no target session, so the deny
    // row keys to the caller own session instead.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/tokens",
        Some(&token),
        Some(json!({ "scope": "admin" })),
        false,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "admin token create pre-gate: {body}"
    );
    assert_eq!(body["error"]["code"], json!("FORBIDDEN"));
    let audit = daemon
        .audit_list(&Caller::Local, Some(&alpha), 100)
        .expect("audit alpha");
    let token_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny" && entry.action == "token_create")
        .collect();
    assert_eq!(
        token_rows.len(),
        1,
        "one own keyed token_create deny row: {audit:?}"
    );
    assert_eq!(token_rows[0].result, "FORBIDDEN");
    assert_eq!(token_rows[0].session, alpha.as_str());
    assert_eq!(token_rows[0].caller, "session:alpha");

    // The doctor route has no session in its path, so its deny row
    // also keys to the caller own session.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/daemon/doctor",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "doctor pre-gate: {body}");
    assert_eq!(body["error"]["code"], json!("FORBIDDEN"));
    let audit = daemon
        .audit_list(&Caller::Local, Some(&alpha), 100)
        .expect("audit alpha");
    let doctor_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny" && entry.action == "daemon_doctor")
        .collect();
    assert_eq!(
        doctor_rows.len(),
        1,
        "one daemon_doctor deny row: {audit:?}"
    );
    assert_eq!(doctor_rows[0].result, "FORBIDDEN");
    assert_eq!(doctor_rows[0].session, alpha.as_str());
    assert_eq!(doctor_rows[0].caller, "session:alpha");

    // Starting a session without the confirmation header is
    // refused with 428 before the daemon runs, and records exactly
    // one coded deny row on the session named in the path.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions/beta/start",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::from_u16(428).expect("428"),
        "start pre-gate: {body}"
    );
    assert_eq!(body["error"]["code"], json!("CONFIRMATION_REQUIRED"));
    let audit = daemon
        .audit_list(&Caller::Local, Some(&beta), 100)
        .expect("audit beta");
    let start_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny" && entry.action == "session_start")
        .collect();
    assert_eq!(start_rows.len(), 1, "one session_start deny row: {audit:?}");
    assert_eq!(start_rows[0].result, "CONFIRMATION_REQUIRED");
    assert_eq!(start_rows[0].session, beta.as_str());
    assert_eq!(start_rows[0].caller, "session:alpha");
}

#[tokio::test]
async fn api_audit_list_nonexistent_session_writes_no_deny_row() {
    let daemon = fake_daemon("audit-list-ghost").await;
    started_session(&daemon, "alpha").await;
    started_session(&daemon, "beta").await;
    let alpha = SessionId::new("alpha").expect("session id");
    let beta = SessionId::new("beta").expect("session id");
    let ghost = SessionId::new("ghost").expect("session id");
    let token = daemon
        .create_token(&Caller::Local, "session", Some(&alpha))
        .expect("session token");

    // A session token caller asking for the audit of a session that
    // does not exist gets the usual 404 SESSION_NOT_FOUND response.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/ghost/audit",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "audit ghost: {body}");
    assert_eq!(body["error"]["code"], json!("SESSION_NOT_FOUND"));

    // No deny row is keyed to the nonexistent session.
    let audit = daemon
        .audit_list(&Caller::Local, Some(&ghost), 100)
        .expect("audit ghost");
    let deny_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny")
        .collect();
    assert_eq!(deny_rows.len(), 0, "no deny rows for ghost: {audit:?}");

    // The same request for an existing foreign session presents the
    // same response and writes exactly one audit_list deny row.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/beta/audit",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "audit beta: {body}");
    assert_eq!(body["error"]["code"], json!("SESSION_NOT_FOUND"));
    let audit = daemon
        .audit_list(&Caller::Local, Some(&beta), 100)
        .expect("audit beta");
    let deny_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny" && entry.action == "audit_list")
        .collect();
    assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
    assert_eq!(deny_rows[0].result, "SESSION_NOT_FOUND");
    assert_eq!(deny_rows[0].session, beta.as_str());
    assert_eq!(deny_rows[0].caller, "session:alpha");
}

#[tokio::test]
async fn api_rest_pre_gate_denials_for_unparseable_targets_key_to_caller_session() {
    let daemon = fake_daemon("rest-pregate-deny-unparseable").await;
    started_session(&daemon, "alpha").await;
    started_session(&daemon, "beta").await;
    let alpha = SessionId::new("alpha").expect("session id");
    let beta = SessionId::new("beta").expect("session id");
    let token = daemon
        .create_token(&Caller::Local, "session", Some(&alpha))
        .expect("session token");
    let admin = admin_token(&daemon).await;

    // (a) A session caller presenting an unparseable target id on
    // an admin gate route is still denied, and the deny row keys
    // to the caller own session instead of vanishing.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/BAD_ID/allowlist",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "get allowlist BAD_ID: {body}"
    );
    assert_eq!(body["error"]["code"], json!("FORBIDDEN"));
    let audit = daemon
        .audit_list(&Caller::Local, Some(&alpha), 100)
        .expect("audit alpha");
    let rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny" && entry.action == "get_allowlist")
        .collect();
    assert_eq!(rows.len(), 1, "one own keyed get_allowlist row: {audit:?}");
    assert_eq!(rows[0].result, "FORBIDDEN");
    assert_eq!(rows[0].session, alpha.as_str());
    assert_eq!(rows[0].caller, "session:alpha");

    // The remaining admin gate routes follow the same fallback.
    let cases: Vec<(Method, &str, Option<Value>, &str)> = vec![
        (
            Method::POST,
            "/v1/sessions",
            Some(json!({ "id": "BAD_ID" })),
            "session_create",
        ),
        (
            Method::POST,
            "/v1/sessions/BAD_ID/pair",
            None,
            "session_pair",
        ),
        (
            Method::PUT,
            "/v1/sessions/BAD_ID/allowlist",
            Some(json!({ "allowlist": [CHAT] })),
            "set_allowlist",
        ),
        (
            Method::PUT,
            "/v1/sessions/BAD_ID/writes-enabled",
            Some(json!({ "enabled": true })),
            "set_writes_enabled",
        ),
    ];
    for (method, uri, payload, action) in cases {
        let app = router(Arc::clone(&daemon));
        let (status, body) = call(app, method, uri, Some(&token), payload, false).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{action} BAD_ID: {body}");
        assert_eq!(body["error"]["code"], json!("FORBIDDEN"));
        let audit = daemon
            .audit_list(&Caller::Local, Some(&alpha), 100)
            .expect("audit alpha");
        let rows: Vec<_> = audit
            .iter()
            .filter(|entry| entry.decision == "deny" && entry.action == action)
            .collect();
        assert_eq!(rows.len(), 1, "one own keyed {action} row: {audit:?}");
        assert_eq!(rows[0].result, "FORBIDDEN");
        assert_eq!(rows[0].session, alpha.as_str());
        assert_eq!(rows[0].caller, "session:alpha");
    }

    // (b) The confirmation gate fallback keeps its presented code.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions/BAD_ID/start",
        Some(&token),
        None,
        false,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::from_u16(428).expect("428"),
        "start BAD_ID: {body}"
    );
    assert_eq!(body["error"]["code"], json!("CONFIRMATION_REQUIRED"));
    let audit = daemon
        .audit_list(&Caller::Local, Some(&alpha), 100)
        .expect("audit alpha");
    let rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny" && entry.action == "session_start")
        .collect();
    assert_eq!(rows.len(), 1, "one own keyed session_start row: {audit:?}");
    assert_eq!(rows[0].result, "CONFIRMATION_REQUIRED");
    assert_eq!(rows[0].session, alpha.as_str());
    assert_eq!(rows[0].caller, "session:alpha");

    // No deny row for any of these actions landed on beta.
    let audit_beta = daemon
        .audit_list(&Caller::Local, Some(&beta), 100)
        .expect("audit beta");
    assert_eq!(
        audit_beta
            .iter()
            .filter(|entry| entry.decision == "deny")
            .count(),
        0,
        "no deny rows on beta: {audit_beta:?}"
    );

    // (c) An admin caller has no own session, so the fallback
    // records nothing. The admin caller passes the admin gate, so
    // the unparseable id surfaces as a validation error, and the
    // get_allowlist deny count across both sessions is unchanged.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::GET,
        "/v1/sessions/BAD_ID/allowlist",
        Some(&admin),
        None,
        false,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "admin get allowlist BAD_ID: {body}"
    );
    assert_eq!(body["error"]["code"], json!("VALIDATION_ERROR"));
    let mut total = 0;
    for session in [&alpha, &beta] {
        let audit = daemon
            .audit_list(&Caller::Local, Some(session), 100)
            .expect("audit");
        total += audit
            .iter()
            .filter(|entry| entry.decision == "deny" && entry.action == "get_allowlist")
            .count();
    }
    assert_eq!(total, 1, "admin call added no get_allowlist deny row");

    // On a gate that does deny an admin caller, the presented code
    // is unchanged and still no row is recorded anywhere.
    let app = router(Arc::clone(&daemon));
    let (status, body) = call(
        app,
        Method::POST,
        "/v1/sessions/BAD_ID/start",
        Some(&admin),
        None,
        false,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::from_u16(428).expect("428"),
        "admin start BAD_ID: {body}"
    );
    assert_eq!(body["error"]["code"], json!("CONFIRMATION_REQUIRED"));
    let mut total = 0;
    for session in [&alpha, &beta] {
        let audit = daemon
            .audit_list(&Caller::Local, Some(session), 100)
            .expect("audit");
        total += audit
            .iter()
            .filter(|entry| entry.decision == "deny" && entry.action == "session_start")
            .count();
    }
    assert_eq!(total, 1, "admin call added no session_start deny row");
}
