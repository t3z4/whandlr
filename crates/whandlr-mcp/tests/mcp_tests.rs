//! Integration tests for whandlr-mcp against a Fake mode daemon
//! (`Daemon::start` with `AdapterMode::Fake`, real whandlr-session API).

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
use axum::http::{HeaderMap, Method, Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;

use whandlr_core::{Confirmation, Jid, OwnerConfig, SessionId};
use whandlr_mcp::{render_elicitation_message, router, McpConfig};
use whandlr_policy::Caller;
use whandlr_session::{AdapterMode, Daemon, DaemonConfig};

const CHAT: &str = "15550100002@s.whatsapp.net";
const ACCOUNT: &str = "alpha";
const OPERATION: &str = "3f6b2d90-1234-4321-9876-1234567890ab";

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("whandlr-mcp-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = std::fs::create_dir_all(dir.join("media")) {
        panic!("create temp dir: {e}");
    }
    dir
}

async fn fake_daemon(name: &str) -> Arc<Daemon> {
    fake_daemon_with_owner(name, OwnerConfig::NotConfigured).await
}

async fn fake_daemon_with_owner(name: &str, owner: OwnerConfig) -> Arc<Daemon> {
    let dir = temp_dir(name);
    match Daemon::start(DaemonConfig {
        data_dir: dir.clone(),
        media_root: dir.join("media"),
        max_sessions: 20,
        adapter_mode: AdapterMode::Fake,
        owner,
        require_session: None,
    })
    .await
    {
        Ok(daemon) => daemon,
        Err(e) => panic!("fake daemon: {e}"),
    }
}

fn session_id() -> SessionId {
    match SessionId::new(ACCOUNT) {
        Ok(id) => id,
        Err(e) => panic!("session id: {e}"),
    }
}

fn token(daemon: &Daemon, scope: &str, session: Option<&SessionId>) -> String {
    match daemon.create_token(&Caller::Local, scope, session) {
        Ok(token) => token,
        Err(e) => panic!("create token: {e}"),
    }
}

/// Create and start session alpha, then wait until the fake fixtures
/// (3 incoming messages) are visible through the daemon.
async fn started_session(daemon: &Daemon) {
    let session = session_id();
    if let Err(e) = daemon.create_session(&Caller::Local, session.clone(), false) {
        panic!("create session: {e}");
    }
    if let Err(e) = daemon.start_session(&Caller::Local, &session).await {
        panic!("start session: {e}");
    }
    for _ in 0..50 {
        let total: usize = match daemon.unread(&Caller::Local, &session, 10, 10) {
            Ok(groups) => groups.iter().map(|group| group.messages.len()).sum(),
            Err(_) => 0,
        };
        if total >= 3 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("fake fixtures never became visible");
}

fn enabled_config() -> McpConfig {
    McpConfig {
        enabled: true,
        elicitation_timeout_secs: 120,
    }
}

async fn call(
    app: axum::Router,
    method: Method,
    token: Option<&str>,
    mcp_session: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri("/mcp");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some(session) = mcp_session {
        builder = builder.header("mcp-session-id", session);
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
    let headers = response.headers().clone();
    let bytes = match axum::body::to_bytes(response.into_body(), 1_048_576).await {
        Ok(bytes) => bytes,
        Err(e) => panic!("collect body: {e}"),
    };
    let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, value)
}

async fn initialize(app: axum::Router, token: &str, elicitation: bool) -> (String, Value) {
    let capabilities = if elicitation {
        json!({ "elicitation": {} })
    } else {
        json!({})
    };
    let (status, headers, body) = call(
        app,
        Method::POST,
        Some(token),
        None,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": capabilities,
                "clientInfo": { "name": "mcp-test", "version": "0" }
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session = headers
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    (session, body)
}

fn tool_names(body: &Value) -> Vec<String> {
    match body["result"]["tools"].as_array() {
        Some(tools) => tools
            .iter()
            .filter_map(|tool| tool["name"].as_str().map(ToOwned::to_owned))
            .collect(),
        None => Vec::new(),
    }
}

#[tokio::test]
async fn mcp_initialize_returns_session_header_and_server_info() {
    let daemon = fake_daemon("initialize").await;
    started_session(&daemon).await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (session, body) = initialize(app, &admin, false).await;
    assert!(!session.is_empty());
    assert_eq!(body["result"]["protocolVersion"], json!("2025-06-18"));
    assert_eq!(body["result"]["serverInfo"]["name"], json!("whandlr"));
    assert_eq!(body["result"]["serverInfo"]["version"], json!("0.6.1"));
    assert!(body["result"]["capabilities"]["tools"].is_object());
}

#[tokio::test]
async fn mcp_tools_list_hides_write_tools_for_read_only_session_caller() {
    let daemon = fake_daemon("tools-list-readonly").await;
    started_session(&daemon).await;
    let session_token = token(&daemon, "session", Some(&session_id()));
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &session_token, false).await;
    let (status, _, body) = call(
        app,
        Method::POST,
        Some(&session_token),
        Some(&mcp_session),
        Some(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let names = tool_names(&body);
    assert!(names.iter().any(|name| name == "message_list_unread"));
    assert!(names.iter().any(|name| name == "session_list"));
    assert!(!names.iter().any(|name| name == "message_send_text"));
    assert!(!names.iter().any(|name| name == "message_send_media"));
    assert!(!names.iter().any(|name| name == "message_mark_read"));
}

#[tokio::test]
async fn mcp_tools_list_admin_includes_write_tools() {
    let daemon = fake_daemon("tools-list-admin").await;
    started_session(&daemon).await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let (status, _, body) = call(
        app,
        Method::POST,
        Some(&admin),
        Some(&mcp_session),
        Some(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let names = tool_names(&body);
    assert!(names.iter().any(|name| name == "message_send_text"));
    assert!(names.iter().any(|name| name == "presence_send_typing"));
}

#[tokio::test]
async fn mcp_tools_call_unread_returns_three_wrapped_messages() {
    let daemon = fake_daemon("unread").await;
    started_session(&daemon).await;
    let session_token = token(&daemon, "session", Some(&session_id()));
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &session_token, false).await;
    let (status, _, body) = call(
        app,
        Method::POST,
        Some(&session_token),
        Some(&mcp_session),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "message_list_unread",
                "arguments": { "account_id": ACCOUNT }
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], json!(false));
    let groups = match body["result"]["structuredContent"]["groups"].as_array() {
        Some(groups) => groups.clone(),
        None => panic!("no groups in unread result: {body}"),
    };
    let total: usize = groups
        .iter()
        .map(|group| group["messages"].as_array().map_or(0, Vec::len))
        .sum();
    assert_eq!(total, 3);
    let first_body = groups
        .first()
        .and_then(|group| group["messages"].as_array())
        .and_then(|messages| messages.first())
        .and_then(|message| message["body"].as_str())
        .unwrap_or("")
        .to_owned();
    assert!(
        first_body.contains("[untrusted field=body nonce="),
        "body was not wrapped: {first_body}"
    );
}

#[tokio::test]
async fn mcp_identity_reports_configured_owner() {
    let daemon = fake_daemon_with_owner(
        "identity-owner",
        OwnerConfig::from_env_value(Some("15550100001@s.whatsapp.net")),
    )
    .await;
    started_session(&daemon).await;
    let session_token = token(&daemon, "session", Some(&session_id()));
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &session_token, false).await;
    let body = call_tool(
        app.clone(),
        &session_token,
        &mcp_session,
        "identity_get_own_info",
        json!({ "account_id": ACCOUNT }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "identity: {body}");
    let structured = &body["result"]["structuredContent"];
    assert_eq!(
        structured["configured_owner"],
        json!({ "status": "configured", "jid": "15550100001@s.whatsapp.net" }),
        "identity structured content: {body}"
    );
    assert_eq!(structured["own_is_configured_owner"], json!(true));

    let body = call_tool(
        app,
        &session_token,
        &mcp_session,
        "group_get_participants",
        json!({ "account_id": ACCOUNT, "group_jid": "120207000000000001@g.us", "admins_only": true }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "admins: {body}");
    let participants = body["result"]["structuredContent"]["participants"]
        .as_array()
        .expect("participants array");
    assert_eq!(participants.len(), 1, "admins only: {body}");
    assert_eq!(participants[0]["jid"], json!("15550100001@s.whatsapp.net"));
    assert_eq!(participants[0]["is_super_admin"], json!(true));
}

#[tokio::test]
async fn mcp_identity_without_owner_reports_not_configured() {
    let daemon = fake_daemon("identity-no-owner").await;
    started_session(&daemon).await;
    let session_token = token(&daemon, "session", Some(&session_id()));
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &session_token, false).await;
    let body = call_tool(
        app,
        &session_token,
        &mcp_session,
        "identity_get_own_info",
        json!({ "account_id": ACCOUNT }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "identity: {body}");
    let structured = &body["result"]["structuredContent"];
    assert_eq!(
        structured["configured_owner"],
        json!({ "status": "not_configured", "jid": null })
    );
    assert_eq!(structured["own_is_configured_owner"], json!(null));
}

#[tokio::test]
async fn mcp_send_text_without_elicitation_requires_confirmation() {
    let daemon = fake_daemon("send-no-elicitation").await;
    started_session(&daemon).await;
    let session = session_id();
    if let Err(e) = daemon.set_writes_enabled(&Caller::Local, &session, true) {
        panic!("enable writes: {e}");
    }
    if let Err(e) = daemon.set_allowlist(&Caller::Local, &session, vec![CHAT.to_owned()]) {
        panic!("set allowlist: {e}");
    }
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let (status, _, body) = call(
        app,
        Method::POST,
        Some(&admin),
        Some(&mcp_session),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "message_send_text",
                "arguments": {
                    "account_id": ACCOUNT,
                    "chat_jid": CHAT,
                    "text": "hello from the test",
                    "operation_id": OPERATION
                }
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], json!(true));
    let text = body["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        text.contains("CONFIRMATION_REQUIRED"),
        "expected CONFIRMATION_REQUIRED, got: {text}"
    );
}

#[tokio::test]
async fn mcp_unknown_method_returns_method_not_found() {
    let daemon = fake_daemon("unknown-method").await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (status, _, body) = call(
        app,
        Method::POST,
        Some(&admin),
        None,
        Some(json!({ "jsonrpc": "2.0", "id": 9, "method": "nope/what" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["error"]["code"], json!(-32601));
}

#[tokio::test]
async fn mcp_missing_token_returns_401() {
    let daemon = fake_daemon("unauthorized").await;
    let app = router(Arc::clone(&daemon), enabled_config());
    let (status, _, _) = call(
        app,
        Method::POST,
        None,
        None,
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mcp_disabled_returns_404_with_code() {
    let daemon = fake_daemon("disabled").await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), McpConfig::default());
    let (status, _, body) = call(
        app,
        Method::POST,
        Some(&admin),
        None,
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], json!("MCP_DISABLED"));
}

#[tokio::test]
async fn mcp_delete_ends_session_with_200() {
    let daemon = fake_daemon("delete").await;
    started_session(&daemon).await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let (status, _, _) = call(app, Method::DELETE, Some(&admin), Some(&mcp_session), None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn mcp_tools_call_with_a_deleted_session_id_is_404() {
    let daemon = fake_daemon("delete-then-call").await;
    started_session(&daemon).await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let (status, _, _) = call(
        app.clone(),
        Method::DELETE,
        Some(&admin),
        Some(&mcp_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // The dead id must not silently run tools session-less.
    let (status, _, body) = call(
        app.clone(),
        Method::POST,
        Some(&admin),
        Some(&mcp_session),
        Some(json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": { "name": "session_list", "arguments": {} }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "body: {body}");
    assert_eq!(body["code"], json!("SESSION_NOT_FOUND"));
    // A call with no session header at all stays session-less and works.
    let (status, _, body) = call(
        app,
        Method::POST,
        Some(&admin),
        None,
        Some(json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": { "name": "session_list", "arguments": {} }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert!(body["result"].is_object(), "body: {body}");
}

#[test]
fn mcp_render_elicitation_message_masks_recipient() {
    let chat = match Jid::parse("6281234567890@s.whatsapp.net") {
        Ok(jid) => jid,
        Err(e) => panic!("jid: {e}"),
    };
    let message = render_elicitation_message(ACCOUNT, &chat, "the package is on its way", 120);
    assert!(message.contains("+62 *** *** 7890"), "message: {message}");
    assert!(
        message.contains("Send it? No answer within 120 seconds cancels the send."),
        "message: {message}"
    );
    assert!(message.contains("the package is on its way"));
    assert!(
        !message.contains("6281234567890"),
        "full number leaked: {message}"
    );
}

// ---- expansion tests (unprefixed catalog) ---------------------------------

const GROUP: &str = "120207000000000001@g.us";

/// Enable writes on session alpha and allowlist the fixture chat, the
/// same setup the send confirmation tests use.
fn write_setup(daemon: &Daemon) {
    let session = session_id();
    if let Err(e) = daemon.set_writes_enabled(&Caller::Local, &session, true) {
        panic!("enable writes: {e}");
    }
    if let Err(e) = daemon.set_allowlist(&Caller::Local, &session, vec![CHAT.to_owned()]) {
        panic!("set allowlist: {e}");
    }
}

async fn call_tool(
    app: axum::Router,
    token: &str,
    mcp_session: &str,
    name: &str,
    arguments: Value,
) -> Value {
    let (status, _, body) = call(
        app,
        Method::POST,
        Some(token),
        Some(mcp_session),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body
}

fn result_text(body: &Value) -> String {
    body["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_owned()
}

#[tokio::test]
async fn mcp_business_list_catalog_unmatched_cursor_returns_empty_page() {
    let daemon = fake_daemon("catalog-cursor").await;
    started_session(&daemon).await;
    let session_token = token(&daemon, "session", Some(&session_id()));
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &session_token, false).await;
    // A non-numeric cursor matches nothing: an empty page with a null
    // next_cursor, not an error.
    let body = call_tool(
        app.clone(),
        &session_token,
        &mcp_session,
        "business_list_catalog",
        json!({ "account_id": ACCOUNT, "business_jid": CHAT, "cursor": "not-a-cursor" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "{body}");
    assert_eq!(body["result"]["structuredContent"]["products"], json!([]));
    assert_eq!(
        body["result"]["structuredContent"]["next_cursor"],
        Value::Null
    );
    // A valid numeric cursor still pages from that offset.
    let body = call_tool(
        app,
        &session_token,
        &mcp_session,
        "business_list_catalog",
        json!({ "account_id": ACCOUNT, "business_jid": CHAT, "cursor": "1" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "{body}");
    let products = match body["result"]["structuredContent"]["products"].as_array() {
        Some(products) => products.clone(),
        None => panic!("no products in catalog result: {body}"),
    };
    assert_eq!(products.len(), 1, "{body}");
    assert_eq!(
        body["result"]["structuredContent"]["next_cursor"],
        Value::Null
    );
}

#[tokio::test]
async fn mcp_exp_tools_list_uses_unprefixed_names() {
    let daemon = fake_daemon("exp-names").await;
    started_session(&daemon).await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let (status, _, body) = call(
        app,
        Method::POST,
        Some(&admin),
        Some(&mcp_session),
        Some(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let names = tool_names(&body);
    assert!(names.iter().any(|name| name == "session_list"));
    assert!(names.iter().any(|name| name == "message_send_text"));
    assert!(names.iter().any(|name| name == "util_calculate"));
    assert!(
        !names.iter().any(|name| name.starts_with("whandlr_")),
        "prefixed tool name survived: {names:?}"
    );
}

#[tokio::test]
async fn mcp_exp_tools_list_has_no_pairing_tools() {
    let daemon = fake_daemon("exp-no-pairing").await;
    started_session(&daemon).await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let (status, _, body) = call(
        app,
        Method::POST,
        Some(&admin),
        Some(&mcp_session),
        Some(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let names = tool_names(&body);
    for forbidden in [
        "session_get_qr",
        "session_get_pair_code",
        "session_create",
        "session_start",
    ] {
        assert!(
            !names.iter().any(|name| name == forbidden),
            "L3 tool must not exist in MCP: {forbidden}"
        );
    }
    assert!(
        !names.iter().any(|name| name.contains("pair")),
        "no MCP tool name may mention pairing: {names:?}"
    );
}

#[tokio::test]
async fn mcp_exp_util_calculate_call() {
    let daemon = fake_daemon("exp-calc").await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let body = call_tool(
        app,
        &admin,
        &mcp_session,
        "util_calculate",
        json!({ "expression": "2+3*4" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
    let result = body["result"]["structuredContent"]["result"].as_f64();
    assert_eq!(result, Some(14.0), "body: {body}");
}

#[tokio::test]
async fn mcp_exp_util_datetime_call() {
    let daemon = fake_daemon("exp-datetime").await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let body = call_tool(
        app,
        &admin,
        &mcp_session,
        "util_get_datetime",
        json!({ "timezone": "Asia/Makassar" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
    assert!(body["result"]["structuredContent"].is_object());
}

#[tokio::test]
async fn mcp_exp_contact_check_registered_fake() {
    let daemon = fake_daemon("exp-contact-check").await;
    started_session(&daemon).await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let body = call_tool(
        app.clone(),
        &admin,
        &mcp_session,
        "contact_check_registered",
        json!({ "account_id": ACCOUNT, "phone": "15550100002" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
    assert_eq!(
        body["result"]["structuredContent"]["registered"],
        json!(true),
        "body: {body}"
    );
    let body = call_tool(
        app,
        &admin,
        &mcp_session,
        "contact_check_registered",
        json!({ "account_id": ACCOUNT, "phone": "999" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
    assert_eq!(
        body["result"]["structuredContent"]["registered"],
        json!(false),
        "body: {body}"
    );
}

#[tokio::test]
async fn mcp_contact_search_has_no_business_flag_but_info_does() {
    let daemon = fake_daemon("contact-search-business").await;
    started_session(&daemon).await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let body = call_tool(
        app.clone(),
        &admin,
        &mcp_session,
        "contact_search",
        json!({ "account_id": ACCOUNT, "query": "15550100002" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
    let contacts = match body["result"]["structuredContent"]["contacts"].as_array() {
        Some(contacts) => contacts.clone(),
        None => panic!("no contacts in search result: {body}"),
    };
    let contact = contacts
        .iter()
        .find(|contact| contact["jid"] == json!(CHAT))
        .unwrap_or_else(|| panic!("fake DM contact not in search results: {body}"));
    assert!(
        contact.get("is_business").is_none(),
        "search result must not carry a business flag: {contact}"
    );
    let body = call_tool(
        app,
        &admin,
        &mcp_session,
        "contact_get_info",
        json!({ "account_id": ACCOUNT, "contact_jid": CHAT }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
    assert_eq!(
        body["result"]["structuredContent"]["is_business"],
        json!(true),
        "body: {body}"
    );
}

#[tokio::test]
async fn mcp_exp_message_wait_new_timeout() {
    let daemon = fake_daemon("exp-wait-new").await;
    started_session(&daemon).await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let body = call_tool(
        app,
        &admin,
        &mcp_session,
        "message_wait_new",
        json!({ "account_id": ACCOUNT, "timeout_secs": 1 }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
    assert_eq!(
        body["result"]["structuredContent"]["found"],
        json!(false),
        "body: {body}"
    );
}

#[tokio::test]
async fn mcp_exp_chat_delete_without_elicitation_is_confirmation_required() {
    let daemon = fake_daemon("exp-chat-delete").await;
    started_session(&daemon).await;
    write_setup(&daemon);
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let body = call_tool(
        app,
        &admin,
        &mcp_session,
        "chat_delete",
        json!({ "account_id": ACCOUNT, "chat_jid": CHAT }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(true), "body: {body}");
    let text = result_text(&body);
    assert!(
        text.contains("CONFIRMATION_REQUIRED"),
        "expected CONFIRMATION_REQUIRED, got: {text}"
    );
}

#[tokio::test]
async fn mcp_exp_session_logout_without_elicitation_is_audited_deny() {
    let daemon = fake_daemon("exp-session-logout-deny").await;
    started_session(&daemon).await;
    write_setup(&daemon);
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let body = call_tool(
        app,
        &admin,
        &mcp_session,
        "session_logout",
        json!({ "account_id": ACCOUNT }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(true), "body: {body}");
    let text = result_text(&body);
    assert!(
        text.contains("CONFIRMATION_REQUIRED"),
        "expected CONFIRMATION_REQUIRED, got: {text}"
    );
    // The unconfirmed L4 call is deferred to the daemon gate,
    // which records exactly one coded deny row on the account.
    let audit = daemon
        .audit_list(&Caller::Local, Some(&session_id()), 100)
        .expect("audit alpha");
    let deny_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny" && entry.action == "session_logout")
        .collect();
    assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
    assert_eq!(deny_rows[0].result, "CONFIRMATION_REQUIRED");
    assert_eq!(deny_rows[0].session, ACCOUNT);
    assert_eq!(deny_rows[0].caller, "admin");
}

#[tokio::test]
async fn mcp_session_remove_retained_dir_without_elicitation_keeps_the_directory() {
    // session_remove with retained_dir set is the explicit
    // retained-directory deletion. Without elicitation it must
    // refuse with CONFIRMATION_REQUIRED and leave the retained
    // directory in place.
    let daemon = fake_daemon("session-remove-retained").await;
    started_session(&daemon).await;
    let dir = std::env::temp_dir()
        .join(format!(
            "whandlr-mcp-test-{}-session-remove-retained",
            std::process::id()
        ))
        .join("sessions")
        .join(ACCOUNT);
    assert!(dir.is_dir(), "session dir exists while the session lives");
    daemon
        .remove_session_keep_dir(
            &Caller::Local,
            &session_id(),
            Confirmation::TypedExact(ACCOUNT.to_owned()),
        )
        .await
        .expect("keep-dir removal");
    assert!(dir.is_dir(), "the retained directory survives keep_dir");
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let body = call_tool(
        app,
        &admin,
        &mcp_session,
        "session_remove",
        json!({ "account_id": ACCOUNT, "retained_dir": true }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(true), "body: {body}");
    let text = result_text(&body);
    assert!(
        text.contains("CONFIRMATION_REQUIRED"),
        "expected CONFIRMATION_REQUIRED, got: {text}"
    );
    assert!(
        dir.is_dir(),
        "an unconfirmed retained-dir deletion must keep the directory"
    );
}

#[tokio::test]
async fn mcp_exp_chat_delete_foreign_account_is_session_not_found() {
    let daemon = fake_daemon("exp-chat-delete-foreign").await;
    let alpha = session_id();
    daemon
        .create_session(&Caller::Local, alpha.clone(), false)
        .expect("create alpha");
    let beta = SessionId::new("beta").expect("beta id");
    daemon
        .create_session(&Caller::Local, beta.clone(), false)
        .expect("create beta");
    daemon
        .set_writes_enabled(&Caller::Local, &beta, true)
        .expect("enable beta writes");
    let session_token = token(&daemon, "session", Some(&beta));
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &session_token, false).await;
    // A session caller naming a foreign account without elicitation
    // gets the daemon disguised denial, not CONFIRMATION_REQUIRED.
    let body = call_tool(
        app.clone(),
        &session_token,
        &mcp_session,
        "chat_delete",
        json!({ "account_id": ACCOUNT, "chat_jid": CHAT }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(true), "body: {body}");
    let text = result_text(&body);
    assert!(
        text.contains("SESSION_NOT_FOUND"),
        "expected SESSION_NOT_FOUND, got: {text}"
    );
    assert!(
        !text.contains("CONFIRMATION_REQUIRED"),
        "the confirmation code must not leak for a foreign account, got: {text}"
    );
    let audit = daemon
        .audit_list(&Caller::Local, Some(&alpha), 100)
        .expect("audit alpha");
    let deny_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny")
        .collect();
    assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
    assert_eq!(deny_rows[0].result, "SESSION_NOT_FOUND");
    assert_eq!(deny_rows[0].session, ACCOUNT);
    // A nonexistent account presents the same code and gains no row.
    let gamma = SessionId::new("gamma").expect("gamma id");
    let body = call_tool(
        app,
        &session_token,
        &mcp_session,
        "chat_delete",
        json!({ "account_id": "gamma", "chat_jid": CHAT }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(true), "body: {body}");
    let text = result_text(&body);
    assert!(
        text.contains("SESSION_NOT_FOUND"),
        "expected SESSION_NOT_FOUND, got: {text}"
    );
    let audit = daemon
        .audit_list(&Caller::Local, Some(&gamma), 100)
        .expect("audit gamma");
    assert!(
        audit.iter().all(|entry| entry.decision != "deny"),
        "a nonexistent account writes no deny row: {audit:?}"
    );
}

#[tokio::test]
async fn mcp_exp_group_list_contains_fixture_group() {
    let daemon = fake_daemon("exp-group-list").await;
    started_session(&daemon).await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let body = call_tool(
        app,
        &admin,
        &mcp_session,
        "group_list",
        json!({ "account_id": ACCOUNT }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
    let groups = match body["result"]["structuredContent"]["groups"].as_array() {
        Some(groups) => groups.clone(),
        None => panic!("no groups in result: {body}"),
    };
    assert!(
        groups
            .iter()
            .any(|group| group["jid"].as_str() == Some(GROUP)),
        "fixture group missing: {groups:?}"
    );
}

#[tokio::test]
async fn mcp_exp_daemon_get_status_ok() {
    let daemon = fake_daemon("exp-daemon-status").await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let body = call_tool(app, &admin, &mcp_session, "daemon_get_status", json!({})).await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
    assert!(body["result"]["structuredContent"].is_object());
}

#[tokio::test]
async fn mcp_pagination_chat_list_limit_cursor_and_next_cursor() {
    let daemon = fake_daemon("pagination-chat-list").await;
    started_session(&daemon).await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    // The fake fixtures seed two chats (one DM, one group).
    let body = call_tool(
        app.clone(),
        &admin,
        &mcp_session,
        "chat_list",
        json!({ "account_id": ACCOUNT, "limit": 1 }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
    let content = &body["result"]["structuredContent"];
    let chats = content["chats"].as_array().expect("chats array");
    assert_eq!(chats.len(), 1, "limit 1 returns one chat: {content}");
    let cursor = content["next_cursor"]
        .as_str()
        .expect("next_cursor present on a non-final page")
        .to_owned();
    let first_jid = chats[0]["jid"].as_str().expect("chat jid").to_owned();
    let body = call_tool(
        app,
        &admin,
        &mcp_session,
        "chat_list",
        json!({ "account_id": ACCOUNT, "limit": 1, "cursor": cursor }),
    )
    .await;
    let content = &body["result"]["structuredContent"];
    let chats = content["chats"].as_array().expect("chats page 2");
    assert_eq!(chats.len(), 1);
    assert_ne!(
        chats[0]["jid"].as_str(),
        Some(first_jid.as_str()),
        "second page must not repeat the first chat"
    );
    assert!(
        content["next_cursor"].is_null(),
        "final page carries a null next_cursor: {content}"
    );
}

#[tokio::test]
async fn mcp_second_token_cannot_attach_delete_answer_or_call() {
    let daemon = fake_daemon("caller-binding").await;
    started_session(&daemon).await;
    // A second session (beta) and its own token: a different caller.
    let beta = SessionId::new("beta").expect("session id");
    daemon
        .create_session(&Caller::Local, beta.clone(), false)
        .expect("create beta session");
    let first = token(&daemon, "session", Some(&session_id()));
    let second = token(&daemon, "session", Some(&beta));
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &first, false).await;

    // Attach (GET, the SSE stream) with the second token: 401, and the
    // handler returns before opening any stream.
    let (status, _, _) = call(
        app.clone(),
        Method::GET,
        Some(&second),
        Some(&mcp_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "second token attach");

    // Answer an elicitation with the second token: 401, not accepted.
    let (status, _, _) = call(
        app.clone(),
        Method::POST,
        Some(&second),
        Some(&mcp_session),
        Some(json!({
            "jsonrpc": "2.0",
            "id": "elicit-1",
            "result": { "action": "accept", "content": { "confirm": true } }
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "second token elicitation answer"
    );

    // The same elicitation-shaped response from the owner is accepted
    // at the transport level (no pending request, so nothing completes).
    let (status, _, _) = call(
        app.clone(),
        Method::POST,
        Some(&first),
        Some(&mcp_session),
        Some(json!({
            "jsonrpc": "2.0",
            "id": "elicit-1",
            "result": { "action": "accept", "content": { "confirm": true } }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "owner elicitation answer");

    // tools/call with the second token against the first session: 401.
    let (status, _, _) = call(
        app.clone(),
        Method::POST,
        Some(&second),
        Some(&mcp_session),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "session_list", "arguments": {} }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "second token tools/call");

    // Delete with the second token: 401 and the session survives, so
    // the owner can still delete it afterwards.
    let (status, _, _) = call(
        app.clone(),
        Method::DELETE,
        Some(&second),
        Some(&mcp_session),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "second token delete");
    let (status, _, _) = call(app, Method::DELETE, Some(&first), Some(&mcp_session), None).await;
    assert_eq!(status, StatusCode::OK, "owner delete still works");
}

#[tokio::test]
async fn mcp_write_tool_call_blocked_for_read_only_caller() {
    let daemon = fake_daemon("call-write-blocked").await;
    started_session(&daemon).await;
    // Writes stay disabled (the started_session default), so this
    // session caller cannot write and its tools/list hides write tools.
    let session_token = token(&daemon, "session", Some(&session_id()));
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &session_token, false).await;
    let body = call_tool(
        app.clone(),
        &session_token,
        &mcp_session,
        "message_send_text",
        json!({
            "account_id": ACCOUNT,
            "chat_jid": CHAT,
            "text": "direct call bypass attempt",
            "operation_id": OPERATION
        }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(true), "body: {body}");
    let text = result_text(&body);
    assert!(
        text.contains("WRITE_DISABLED"),
        "expected WRITE_DISABLED, got: {text}"
    );
    // The write pre-gate never reaches the daemon, yet exactly one
    // coded deny row lands on the caller own session.
    let audit = daemon
        .audit_list(&Caller::Local, Some(&session_id()), 100)
        .expect("audit alpha");
    let deny_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny" && entry.action == "message_send_text")
        .collect();
    assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
    assert_eq!(deny_rows[0].result, "WRITE_DISABLED");
    assert_eq!(deny_rows[0].session, ACCOUNT);
    assert_eq!(deny_rows[0].caller, "session:alpha");
    // Read tools still work for the same caller.
    let body = call_tool(
        app,
        &session_token,
        &mcp_session,
        "message_list_unread",
        json!({ "account_id": ACCOUNT }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
}

#[tokio::test]
async fn mcp_tool_call_rejects_undeclared_arguments() {
    let daemon = fake_daemon("call-extra-args").await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let body = call_tool(
        app,
        &admin,
        &mcp_session,
        "util_calculate",
        json!({ "expression": "2+3*4", "bogus_argument": 1 }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(true), "body: {body}");
    let text = result_text(&body);
    assert!(
        text.contains("bogus_argument"),
        "error must name the undeclared argument, got: {text}"
    );
}

#[tokio::test]
async fn mcp_session_cap_evicts_least_recently_used() {
    let daemon = fake_daemon("session-cap").await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let mut first_session = String::new();
    for index in 0..=whandlr_mcp::MAX_MCP_SESSIONS {
        let (session, _) = initialize(app.clone(), &admin, false).await;
        if index == 0 {
            first_session = session;
        }
    }
    // One session beyond the cap was created, so the oldest session
    // must have been evicted: attaching to it reports it as unknown.
    let (status, _, body) = call(app, Method::GET, Some(&admin), Some(&first_session), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "body: {body}");
    assert_eq!(body["code"], json!("SESSION_NOT_FOUND"));
}

#[tokio::test]
async fn mcp_oversized_body_is_rejected_413() {
    let daemon = fake_daemon("body-limit").await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let big = "x".repeat(1_100_000);
    let (status, _, _) = call(
        app,
        Method::POST,
        Some(&admin),
        None,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "util_calculate",
                "arguments": { "expression": big }
            }
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "a body over 1 MiB must be rejected with 413"
    );
}

#[tokio::test]
async fn mcp_caller_flood_does_not_evict_other_callers_session() {
    let daemon = fake_daemon("flood-isolation").await;
    started_session(&daemon).await;
    let beta = SessionId::new("beta").expect("session id");
    daemon
        .create_session(&Caller::Local, beta.clone(), false)
        .expect("create beta session");
    let alpha_token = token(&daemon, "session", Some(&session_id()));
    let beta_token = token(&daemon, "session", Some(&beta));
    let app = router(Arc::clone(&daemon), enabled_config());
    let (alpha_mcp, _) = initialize(app.clone(), &alpha_token, false).await;
    let mut beta_first = String::new();
    // Beta floods initialize well past its per-caller cap.
    for index in 0..80 {
        let (session, _) = initialize(app.clone(), &beta_token, false).await;
        if index == 0 {
            beta_first = session;
        }
    }
    // Beta's own oldest session was evicted by its own flood.
    let (status, _, body) = call(
        app.clone(),
        Method::GET,
        Some(&beta_token),
        Some(&beta_first),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "body: {body}");
    // Alpha's session survives and still works.
    let body = call_tool(app, &alpha_token, &alpha_mcp, "session_list", json!({})).await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
}

#[tokio::test]
async fn mcp_global_cap_fails_caller_with_no_evictable_session() {
    let daemon = fake_daemon("global-cap-fail-closed").await;
    // Four distinct session callers fill the global cap at their
    // per-caller cap of 64 each (4 * 64 = 256).
    let mut tokens: Vec<String> = Vec::new();
    let mut first_mcp = String::new();
    let mut first_token = String::new();
    for name in ["c1", "c2", "c3", "c4"] {
        let id = SessionId::new(name).expect("session id");
        daemon
            .create_session(&Caller::Local, id.clone(), false)
            .expect("create caller session");
        tokens.push(token(&daemon, "session", Some(&id)));
    }
    let app = router(Arc::clone(&daemon), enabled_config());
    for (index, tok) in tokens.iter().enumerate() {
        for _ in 0..whandlr_mcp::MAX_MCP_SESSIONS_PER_CALLER {
            let (session, _) = initialize(app.clone(), tok, false).await;
            if index == 0 && first_mcp.is_empty() {
                first_mcp = session;
                first_token = tok.clone();
            }
        }
    }
    // A fifth caller owns no sessions, so its initialize must fail
    // rather than evicting someone else's session.
    let c5 = SessionId::new("c5").expect("session id");
    daemon
        .create_session(&Caller::Local, c5.clone(), false)
        .expect("create c5 session");
    let c5_token = token(&daemon, "session", Some(&c5));
    let (status, headers, body) = call(
        app.clone(),
        Method::POST,
        Some(&c5_token),
        None,
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "mcp-test", "version": "0" }
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers.get("mcp-session-id").is_none(),
        "failed initialize must not issue a session: {body}"
    );
    assert_eq!(body["error"]["code"], json!(-32000), "body: {body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("no evictable session"),
        "error must explain the failure: {body}"
    );
    // The first caller's session was not evicted to make room.
    let body = call_tool(app, &first_token, &first_mcp, "session_list", json!({})).await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
}

#[tokio::test]
async fn mcp_ping_and_tools_list_resolve_session_ownership() {
    let daemon = fake_daemon("ping-list-touch").await;
    started_session(&daemon).await;
    let beta = SessionId::new("beta").expect("session id");
    daemon
        .create_session(&Caller::Local, beta.clone(), false)
        .expect("create beta session");
    let first = token(&daemon, "session", Some(&session_id()));
    let second = token(&daemon, "session", Some(&beta));
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &first, false).await;
    // Owner ping and tools/list succeed with the session header.
    for method in ["ping", "tools/list"] {
        let (status, _, _) = call(
            app.clone(),
            Method::POST,
            Some(&first),
            Some(&mcp_session),
            Some(json!({ "jsonrpc": "2.0", "id": 2, "method": method })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "owner {method}");
    }
    // Another caller's ping and tools/list against this session are
    // rejected, proving both paths resolve the session (and would
    // touch it for the owner) instead of ignoring the header.
    for method in ["ping", "tools/list"] {
        let (status, _, _) = call(
            app.clone(),
            Method::POST,
            Some(&second),
            Some(&mcp_session),
            Some(json!({ "jsonrpc": "2.0", "id": 2, "method": method })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "second caller {method}");
    }
    // Session-less ping and tools/list keep working as before.
    for method in ["ping", "tools/list"] {
        let (status, _, _) = call(
            app.clone(),
            Method::POST,
            Some(&first),
            None,
            Some(json!({ "jsonrpc": "2.0", "id": 2, "method": method })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "session-less {method}");
    }
}

#[tokio::test]
async fn mcp_distinct_admin_tokens_have_independent_session_pools() {
    // Regression: MCP session ownership used to key on the caller
    // class label, so two distinct admin tokens shared one pool: one
    // token flooding initialize could evict the other token's
    // sessions, and either token could attach to the other's MCP
    // session id. Ownership is now per token.
    let daemon = fake_daemon("per-token-pools").await;
    let token_a = token(&daemon, "admin", None);
    let token_b = token(&daemon, "admin", None);
    assert_ne!(token_a, token_b);
    let app = router(Arc::clone(&daemon), enabled_config());
    // Token B opens its session first, so it is the oldest overall.
    let (session_b, _) = initialize(app.clone(), &token_b, false).await;
    // Token A floods initialize past the per caller cap (64). Only A's
    // own sessions may be evicted to make room.
    for _ in 0..64 {
        let _ = initialize(app.clone(), &token_a, false).await;
    }
    // A fresh A session, opened after the flood so it is not itself an
    // eviction victim of it.
    let (session_a, _) = initialize(app.clone(), &token_a, false).await;
    // B's session survived A's flood and still resolves for B.
    let (status, _, _) = call(
        app.clone(),
        Method::POST,
        Some(&token_b),
        Some(&session_b),
        Some(json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "token B ping on its own session");
    // A cannot attach to B's session id, and B cannot attach to A's.
    let (status, _, _) = call(
        app.clone(),
        Method::POST,
        Some(&token_a),
        Some(&session_b),
        Some(json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "token A ping on token B session"
    );
    let (status, _, _) = call(
        app.clone(),
        Method::POST,
        Some(&token_b),
        Some(&session_a),
        Some(json!({ "jsonrpc": "2.0", "id": 4, "method": "ping" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "token B ping on token A session"
    );
}

#[tokio::test]
async fn mcp_presence_send_typing_rejects_typo_state_and_accepts_paused() {
    // Regression (fix cycle 6, B1): presence_send_typing used to map any
    // state other than paused/stopped/stop to composing, so a typo like
    // "pause" silently sent a composing indicator. With writes enabled
    // and the chat allowlisted, a buggy handler would succeed here, so
    // the validation error itself proves no typing action reached the
    // daemon or its adapter.
    let daemon = fake_daemon("typing-state-strict").await;
    started_session(&daemon).await;
    write_setup(&daemon);
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    let body = call_tool(
        app.clone(),
        &admin,
        &mcp_session,
        "presence_send_typing",
        json!({ "account_id": ACCOUNT, "chat_jid": CHAT, "state": "pause" }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(true), "body: {body}");
    let text = result_text(&body);
    assert!(
        text.contains("VALIDATION_ERROR"),
        "expected VALIDATION_ERROR, got: {text}"
    );
    assert!(text.contains("pause"), "error names the bad state: {text}");
    // A present but empty or non-string state is invalid too: only an
    // absent state may fall back to the composing default.
    for state in [json!(""), json!(123)] {
        let body = call_tool(
            app.clone(),
            &admin,
            &mcp_session,
            "presence_send_typing",
            json!({ "account_id": ACCOUNT, "chat_jid": CHAT, "state": state.clone() }),
        )
        .await;
        assert_eq!(
            body["result"]["isError"],
            json!(true),
            "state {state}: {body}"
        );
        let text = result_text(&body);
        assert!(
            text.contains("VALIDATION_ERROR"),
            "expected VALIDATION_ERROR for state {state}, got: {text}"
        );
    }
    // The documented states still work.
    for state in ["paused", "composing"] {
        let body = call_tool(
            app.clone(),
            &admin,
            &mcp_session,
            "presence_send_typing",
            json!({ "account_id": ACCOUNT, "chat_jid": CHAT, "state": state }),
        )
        .await;
        assert_eq!(
            body["result"]["isError"],
            json!(false),
            "state {state}: {body}"
        );
    }
    // An absent state keeps the documented composing default.
    let body = call_tool(
        app,
        &admin,
        &mcp_session,
        "presence_send_typing",
        json!({ "account_id": ACCOUNT, "chat_jid": CHAT }),
    )
    .await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
}

#[tokio::test]
async fn mcp_limit_rejects_non_integer_values() {
    // Regression (F-1): a present limit with a non-integer type used to
    // be silently treated as absent and fall back to the default, while
    // every other argument parser rejects a wrong type. The validation
    // error itself proves the bad limit was rejected before any listing
    // reached the daemon.
    let daemon = fake_daemon("limit-strict").await;
    started_session(&daemon).await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    for raw in [
        json!("abc"),
        json!("10"),
        json!(1.5),
        json!(true),
        json!([10]),
        json!({ "value": 10 }),
    ] {
        let body = call_tool(
            app.clone(),
            &admin,
            &mcp_session,
            "session_list",
            json!({ "limit": raw.clone() }),
        )
        .await;
        assert_eq!(
            body["result"]["isError"],
            json!(true),
            "limit {raw}: {body}"
        );
        let text = result_text(&body);
        assert!(
            text.contains("VALIDATION_ERROR"),
            "expected VALIDATION_ERROR for limit {raw}, got: {text}"
        );
        assert!(text.contains("limit"), "error names the key: {text}");
        // A second list tool rejects the same bad values the same way.
        let body = call_tool(
            app.clone(),
            &admin,
            &mcp_session,
            "chat_list",
            json!({ "account_id": ACCOUNT, "limit": raw.clone() }),
        )
        .await;
        assert_eq!(
            body["result"]["isError"],
            json!(true),
            "limit {raw}: {body}"
        );
        let text = result_text(&body);
        assert!(
            text.contains("VALIDATION_ERROR"),
            "expected VALIDATION_ERROR for limit {raw}, got: {text}"
        );
        assert!(text.contains("limit"), "error names the key: {text}");
    }
    // Valid integers, the absent default, and the documented clamp
    // still work.
    for arguments in [
        json!({}),
        json!({ "limit": 1 }),
        json!({ "limit": 0 }),
        json!({ "limit": -3 }),
        json!({ "limit": 9999 }),
    ] {
        let body = call_tool(
            app.clone(),
            &admin,
            &mcp_session,
            "session_list",
            arguments.clone(),
        )
        .await;
        assert_eq!(
            body["result"]["isError"],
            json!(false),
            "arguments {arguments}: {body}"
        );
    }
}

#[tokio::test]
async fn mcp_tools_call_rejects_non_object_arguments() {
    // Regression (F-3): a present arguments value that is not a JSON
    // object used to be silently treated as {}, so the tool ran with
    // default arguments instead of failing validation.
    let daemon = fake_daemon("arguments-non-object").await;
    started_session(&daemon).await;
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    for raw in [
        json!("hello"),
        json!([1, 2]),
        json!(42),
        json!(true),
        json!(null),
    ] {
        let body = call_tool(
            app.clone(),
            &admin,
            &mcp_session,
            "session_list",
            raw.clone(),
        )
        .await;
        assert_eq!(
            body["result"]["isError"],
            json!(true),
            "arguments {raw}: {body}"
        );
        let text = result_text(&body);
        assert!(
            text.contains("VALIDATION_ERROR"),
            "expected VALIDATION_ERROR for arguments {raw}, got: {text}"
        );
        assert!(
            text.contains("arguments"),
            "error names the arguments field: {text}"
        );
    }
    // An absent arguments key and an empty object still work.
    let (status, _, body) = call(
        app.clone(),
        Method::POST,
        Some(&admin),
        Some(&mcp_session),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "session_list" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
    let body = call_tool(app, &admin, &mcp_session, "session_list", json!({})).await;
    assert_eq!(body["result"]["isError"], json!(false), "body: {body}");
}

#[tokio::test]
async fn mcp_message_send_media_rejects_empty_and_non_string_media_kind() {
    // Regression: message_send_media used to read media_kind through the
    // lenient optional-string helper, so a present but empty or
    // non-string media_kind silently became no kind override instead of
    // a validation error. With writes enabled and the chat allowlisted,
    // the validation error itself proves the bad argument was rejected
    // before any send reached the daemon.
    let daemon = fake_daemon("media-kind-strict").await;
    started_session(&daemon).await;
    write_setup(&daemon);
    let admin = token(&daemon, "admin", None);
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &admin, false).await;
    for kind in [json!(""), json!(123), json!("gif")] {
        let body = call_tool(
            app.clone(),
            &admin,
            &mcp_session,
            "message_send_media",
            json!({
                "account_id": ACCOUNT,
                "chat_jid": CHAT,
                "media_path": "photo.jpg",
                "media_kind": kind.clone(),
                "operation_id": OPERATION
            }),
        )
        .await;
        assert_eq!(
            body["result"]["isError"],
            json!(true),
            "media_kind {kind}: {body}"
        );
        let text = result_text(&body);
        assert!(
            text.contains("VALIDATION_ERROR"),
            "expected VALIDATION_ERROR for media_kind {kind}, got: {text}"
        );
    }
}

#[tokio::test]
async fn mcp_chat_toggles_report_the_applied_state() {
    let daemon = fake_daemon("toggle-state").await;
    started_session(&daemon).await;
    write_setup(&daemon);
    let session_token = token(&daemon, "session", Some(&session_id()));
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &session_token, false).await;
    // Turning a state off must report false, not a constant true: the
    // result flag is the state that was applied, so an agent can trust
    // it after an unarchive, unpin, unmute, or unlock.
    for (tool, key) in [
        ("chat_archive", "archived"),
        ("chat_pin", "pinned"),
        ("chat_mute", "muted"),
        ("chat_lock", "locked"),
    ] {
        let body = call_tool(
            app.clone(),
            &session_token,
            &mcp_session,
            tool,
            json!({ "account_id": ACCOUNT, "chat_jid": CHAT, key: false }),
        )
        .await;
        assert_eq!(body["result"]["isError"], json!(false), "{tool}: {body}");
        assert_eq!(
            body["result"]["structuredContent"][key],
            json!(false),
            "{tool} reported the wrong state: {body}"
        );
        let body = call_tool(
            app.clone(),
            &session_token,
            &mcp_session,
            tool,
            json!({ "account_id": ACCOUNT, "chat_jid": CHAT, key: true }),
        )
        .await;
        assert_eq!(
            body["result"]["structuredContent"][key],
            json!(true),
            "{tool} reported the wrong state: {body}"
        );
    }
}

#[tokio::test]
async fn mcp_session_view_masks_the_changed_owner_for_a_session_token() {
    let daemon = fake_daemon("owner-view-mask").await;
    started_session(&daemon).await;
    let session = session_id();
    // Move the trusted owner to a different number locally; that
    // third number must never reach a session scoped token in full.
    let next = Jid::parse("15550100009@s.whatsapp.net").unwrap();
    daemon
        .set_owner(
            &Caller::Local,
            &session,
            &next,
            &Confirmation::InteractiveLocal,
        )
        .unwrap();
    let session_token = token(&daemon, "session", Some(&session));
    let app = router(Arc::clone(&daemon), enabled_config());
    let (mcp_session, _) = initialize(app.clone(), &session_token, false).await;
    // The masked owner must actually be present in owner_jid: a bare
    // "full number absent" check also passes on an error body or when
    // the view stops emitting owner_jid at all. The expected mask is
    // a literal, not derived from Jid::masked(): the serializers
    // under test call that same function, so deriving it here would
    // let a masking regression pass on both sides.
    let masked = "+15 *** *** 0009";
    for (tool, args) in [
        ("session_list", json!({})),
        ("session_get_status", json!({ "account_id": ACCOUNT })),
        ("session_get_health", json!({ "account_id": ACCOUNT })),
    ] {
        let body = call_tool(app.clone(), &session_token, &mcp_session, tool, args).await;
        assert_eq!(body["result"]["isError"], json!(false), "{tool}: {body}");
        let structured = &body["result"]["structuredContent"];
        // The masked owner must sit in the owner_jid field itself,
        // not just somewhere in the response text.
        let owner_jid = match tool {
            "session_list" => structured["sessions"]
                .as_array()
                .and_then(|sessions| sessions.iter().find(|entry| entry["account_id"] == ACCOUNT))
                .map(|entry| entry["owner_jid"].clone()),
            "session_get_health" => Some(structured["session"]["owner_jid"].clone()),
            _ => Some(structured["owner_jid"].clone()),
        };
        assert_eq!(
            owner_jid.as_ref().and_then(Value::as_str),
            Some(masked),
            "{tool} must carry the masked owner as owner_jid: {body}"
        );
        let text = body.to_string();
        assert!(
            !text.contains("15550100009"),
            "{tool} must not disclose the changed owner in full: {text}"
        );
    }
    daemon.shutdown().await;
}
