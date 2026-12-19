//! End to end tests for the whandlr surfaces.
//!
//! Each test spawns a fake-adapter daemon in-process, serves the merged
//! REST, WebSocket, and MCP routers on an ephemeral port, and drives them
//! with real HTTP, WebSocket, and JSON-RPC clients.
//!
//! Daemon API (whandlr-session): `Daemon::start` is async and returns
//! `Arc<Daemon>`, `create_token(&Caller, scope, session)` returns the raw
//! token string, and `fake_handle(&SessionId)` returns
//! `Option<FakeHandle>`. REST shape (whandlr-api): `/v1` prefix,
//! `{"ok":true,"data":...}` envelope, one `/send` endpoint keyed by a
//! `kind` field, sends confirmed with the `x-whandlr-confirm: true` header
//! and an `operation_id` field. WebSocket subscribe frames use
//! `{"type":"subscribe","session":"<id>","since_seq":0}` (whandlr-ws).
//! MCP tool arguments name the session `account_id` (whandlr-mcp).

use std::error::Error;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use whandlr_core::{Jid, OperationId, SessionId};
use whandlr_policy::Caller;
use whandlr_session::{AdapterMode, Daemon, DaemonConfig};

const SESSION: &str = "second-number";
const FAKE_DM_JID: &str = "15550100002@s.whatsapp.net";
const CONFIRM_HEADER: &str = "x-whandlr-confirm";

type TestResult = Result<(), Box<dyn Error>>;

fn bx<E: std::fmt::Display>(e: E) -> Box<dyn Error> {
    e.to_string().into()
}

fn expect(condition: bool, message: &str) -> TestResult {
    if condition {
        Ok(())
    } else {
        Err(message.to_owned().into())
    }
}

struct TestServer {
    daemon: std::sync::Arc<Daemon>,
    base: String,
    token: String,
}

async fn start_server() -> Result<TestServer, Box<dyn Error>> {
    let unique = format!(
        "whandlr-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    );
    let data_dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&data_dir)?;
    let daemon = Daemon::start(DaemonConfig {
        data_dir: data_dir.clone(),
        media_root: data_dir.join("media"),
        max_sessions: whandlr_core::DEFAULT_MAX_SESSIONS,
        adapter_mode: AdapterMode::Fake,
        owner: whandlr_core::OwnerConfig::NotConfigured,
        require_session: None,
    })
    .await
    .map_err(bx)?;
    let token = daemon
        .create_token(&Caller::Local, "admin", None)
        .map_err(bx)?;
    let app = whandlr_api::router(std::sync::Arc::clone(&daemon))
        .merge(whandlr_ws::router(std::sync::Arc::clone(&daemon)))
        .merge(whandlr_mcp::router(
            std::sync::Arc::clone(&daemon),
            whandlr_mcp::McpConfig {
                enabled: true,
                elicitation_timeout_secs: 5,
            },
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(TestServer {
        daemon,
        base: format!("http://{addr}"),
        token,
    })
}

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

fn data_of(value: &Value) -> Value {
    match value.get("data") {
        Some(data) => data.clone(),
        None => value.clone(),
    }
}

fn find_array(value: &Value) -> Vec<Value> {
    match value {
        Value::Array(items) => items.clone(),
        Value::Object(map) => {
            for key in [
                "chats", "messages", "results", "entries", "sessions", "items",
            ] {
                if let Some(found) = map.get(key) {
                    let items = find_array(found);
                    if !items.is_empty() {
                        return items;
                    }
                }
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

fn find_key<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(map) => {
            if let Some(found) = map.get(key) {
                return Some(found);
            }
            for child in map.values() {
                if let Some(found) = find_key(child, key) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => {
            for child in items {
                if let Some(found) = find_key(child, key) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

async fn get_json(server: &TestServer, path: &str) -> Result<Value, Box<dyn Error>> {
    let response = client()
        .get(format!("{}{path}", server.base))
        .header("authorization", format!("Bearer {}", server.token))
        .send()
        .await?;
    let status = response.status();
    let text = response.text().await?;
    expect(
        status.is_success(),
        &format!("GET {path} returned {status}: {text}"),
    )?;
    Ok(serde_json::from_str(&text)?)
}

async fn post_json(
    server: &TestServer,
    path: &str,
    body: Value,
) -> Result<(reqwest::StatusCode, Value), Box<dyn Error>> {
    post_json_confirm(server, path, body, None).await
}

async fn post_json_confirm(
    server: &TestServer,
    path: &str,
    body: Value,
    confirm: Option<&str>,
) -> Result<(reqwest::StatusCode, Value), Box<dyn Error>> {
    let mut request = client()
        .post(format!("{}{path}", server.base))
        .header("authorization", format!("Bearer {}", server.token));
    if let Some(value) = confirm {
        request = request.header("x-whandlr-confirm", value);
    }
    let response = request.json(&body).send().await?;
    let status = response.status();
    let text = response.text().await?;
    let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
    Ok((status, parsed))
}

/// Create the fixture session through REST, pair it (fake adapter), start
/// it, and wait until it reports online.
async fn start_fixture_session(server: &TestServer) -> TestResult {
    let (status, body) = post_json(
        server,
        "/v1/sessions",
        json!({ "id": SESSION, "autostart": false }),
    )
    .await?;
    expect(
        status.is_success(),
        &format!("create session returned {status}: {body}"),
    )?;
    let (status, body) =
        post_json(server, &format!("/v1/sessions/{SESSION}/pair"), json!({})).await?;
    expect(
        status.is_success(),
        &format!("pair returned {status}: {body}"),
    )?;
    let pair_text = body.to_string();
    expect(
        pair_text.contains("FAKE-QR-PAYLOAD"),
        "admin rest pairing must return the QR payload in the start response",
    )?;
    expect(
        pair_text.contains("\"status\""),
        "pair response should carry the attempt status",
    )?;
    let (status, body) = post_json_confirm(
        server,
        &format!("/v1/sessions/{SESSION}/start"),
        json!({}),
        Some("true"),
    )
    .await?;
    expect(
        status.is_success(),
        &format!("start returned {status}: {body}"),
    )?;
    for _ in 0..50 {
        let status_body = get_json(server, &format!("/v1/sessions/{SESSION}")).await?;
        let text = data_of(&status_body).to_string();
        if text.contains("online") {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err("session did not come online in time".into())
}

fn unread_total(unread_data: &Value) -> usize {
    match find_key(unread_data, "total_unread") {
        Some(Value::Number(num)) => match num.as_u64() {
            Some(n) => usize::try_from(n).unwrap_or(0),
            None => 0,
        },
        _ => find_array(unread_data)
            .iter()
            .map(|group| match group.get("messages") {
                Some(Value::Array(messages)) => messages.len(),
                _ => 0,
            })
            .sum(),
    }
}

/// Poll the unread endpoint until the fake fixtures have been ingested.
async fn wait_unread_total(server: &TestServer, want: usize) -> Result<usize, Box<dyn Error>> {
    let mut total = 0;
    for _ in 0..50 {
        let unread = get_json(server, &format!("/v1/sessions/{SESSION}/messages/unread")).await?;
        total = unread_total(&data_of(&unread));
        if total == want {
            return Ok(total);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(total)
}

async fn audit_len(server: &TestServer) -> Result<usize, Box<dyn Error>> {
    let body = get_json(server, &format!("/v1/sessions/{SESSION}/audit?limit=200")).await?;
    Ok(find_array(&data_of(&body)).len())
}

#[tokio::test]
async fn e2e_daemon_pairing_by_phone_code_and_wait() -> TestResult {
    let server = start_server().await?;
    let (status, body) = post_json(
        &server,
        "/v1/sessions",
        json!({ "id": SESSION, "autostart": false }),
    )
    .await?;
    expect(
        status.is_success(),
        &format!("create session returned {status}: {body}"),
    )?;
    let (status, body) = post_json(
        &server,
        &format!("/v1/sessions/{SESSION}/pair"),
        json!({ "method": "code", "phone": "15550100001" }),
    )
    .await?;
    expect(
        status.is_success(),
        &format!("pair by phone returned {status}: {body}"),
    )?;
    expect(
        body.to_string().contains("FAKE1234"),
        "pair by phone must return the pairing code to the admin caller",
    )?;
    let waited = get_json(
        &server,
        &format!("/v1/sessions/{SESSION}/pair/wait?timeout_secs=10"),
    )
    .await?;
    expect(
        data_of(&waited).to_string().contains("linked"),
        "the wait form must report linked once the fake completes pairing",
    )?;
    let status_body = get_json(&server, &format!("/v1/sessions/{SESSION}/pair/status")).await?;
    let status_text = status_body.to_string();
    expect(
        !status_text.contains("FAKE1234") && !status_text.contains("FAKE-QR-PAYLOAD"),
        "pair status must never return a pairing payload",
    )?;
    Ok(())
}

/// Agent simulation of the documented QR connect flow. An agent with
/// only REST access starts a QR pairing attempt, receives the payload
/// string, renders it into a QR image for the user (proven here by
/// encoding the payload with a standard QR encoder, the same crate the
/// CLI wizard renders with), blocks on the wait endpoint until the
/// fake adapter, playing the phone, completes the link, then connects
/// the session and confirms it reports online. The user side of this
/// flow is a single scan on the phone; nothing here needs a terminal.
#[tokio::test]
async fn e2e_agent_qr_pairing_flow_renders_payload_and_links() -> TestResult {
    let server = start_server().await?;
    let session = "agent-qr";
    let (status, body) = post_json(
        &server,
        "/v1/sessions",
        json!({ "id": session, "autostart": false }),
    )
    .await?;
    expect(
        status.is_success(),
        &format!("create session returned {status}: {body}"),
    )?;
    let (status, body) = post_json(
        &server,
        &format!("/v1/sessions/{session}/pair"),
        json!({ "method": "qr" }),
    )
    .await?;
    expect(
        status.is_success(),
        &format!("pair by qr returned {status}: {body}"),
    )?;
    let data = data_of(&body);
    let payload = data
        .get("qr")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    expect(
        !payload.is_empty(),
        "the qr start response must carry the QR payload string",
    )?;
    expect(
        data.get("code").is_some_and(Value::is_null),
        "the qr method must not also return a pairing code",
    )?;
    expect(
        !payload.chars().any(char::is_whitespace),
        "the QR payload must be one string without whitespace",
    )?;
    // The agent renders the payload into a QR image to show the user.
    // The payload is a standard QR string, so a plain QR encoder must
    // accept it and produce a renderable matrix.
    let code = qrcode::QrCode::new(payload.as_bytes()).map_err(bx)?;
    let rendered = code.render::<qrcode::render::unicode::Dense1x2>().build();
    expect(
        rendered.lines().count() > 10 && rendered.contains('█'),
        "the QR payload must render into a QR image",
    )?;
    let waited = get_json(
        &server,
        &format!("/v1/sessions/{session}/pair/wait?timeout_secs=10"),
    )
    .await?;
    expect(
        data_of(&waited)
            .get("status")
            .is_some_and(|s| s == "linked"),
        "the wait form must report linked once pairing completes",
    )?;
    let status_body = get_json(&server, &format!("/v1/sessions/{session}/pair/status")).await?;
    expect(
        !status_body.to_string().contains(&payload),
        "pair status must never return the QR payload",
    )?;
    let (status, body) = post_json_confirm(
        &server,
        &format!("/v1/sessions/{session}/start"),
        json!({}),
        Some("true"),
    )
    .await?;
    expect(
        status.is_success(),
        &format!("start returned {status}: {body}"),
    )?;
    for _ in 0..50 {
        let session_body = get_json(&server, &format!("/v1/sessions/{session}")).await?;
        if data_of(&session_body).to_string().contains("online") {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err("session did not come online after the QR pairing flow".into())
}

#[tokio::test]
async fn e2e_health_sessions_pairing_unread_and_search() -> TestResult {
    let server = start_server().await?;

    let health = get_json(&server, "/v1/health").await?;
    expect(
        find_key(&health, "version").is_some() || health.to_string().contains("ok"),
        "health response should report ok or a version",
    )?;

    let sessions = get_json(&server, "/v1/sessions").await?;
    expect(
        find_array(&data_of(&sessions)).is_empty(),
        "a fresh daemon should list zero sessions",
    )?;

    start_fixture_session(&server).await?;

    let total = wait_unread_total(&server, 3).await?;
    expect(
        total == 3,
        "the fake adapter seeds exactly 3 unread messages",
    )?;

    let search = get_json(
        &server,
        &format!("/v1/sessions/{SESSION}/messages/search?q=invoice"),
    )
    .await?;
    let results = find_array(&data_of(&search));
    expect(
        results.len() == 1,
        "searching for invoice should find 1 message",
    )?;
    Ok(())
}

#[tokio::test]
async fn e2e_send_confirmation_replay_and_audit() -> TestResult {
    let server = start_server().await?;
    start_fixture_session(&server).await?;

    // Writes need the recipient on the allowlist and writes enabled.
    let allowlist = client()
        .put(format!("{}/v1/sessions/{SESSION}/allowlist", server.base))
        .header("authorization", format!("Bearer {}", server.token))
        .json(&json!({ "allowlist": [FAKE_DM_JID] }))
        .send()
        .await?;
    expect(
        allowlist.status().is_success(),
        "setting the allowlist should succeed for an admin token",
    )?;
    let writes = client()
        .put(format!(
            "{}/v1/sessions/{SESSION}/writes-enabled",
            server.base
        ))
        .header("authorization", format!("Bearer {}", server.token))
        .json(&json!({ "enabled": true }))
        .send()
        .await?;
    expect(
        writes.status().is_success(),
        "enabling writes should succeed for an admin token",
    )?;

    let audit_before = audit_len(&server).await?;
    let operation_id = OperationId::new_random().0;
    let send_body = json!({
        "kind": "text",
        "chat_jid": FAKE_DM_JID,
        "text": "hello from the e2e test",
        "operation_id": operation_id,
    });
    let send_path = format!("/v1/sessions/{SESSION}/send");

    let (status, body) = post_json(&server, &send_path, send_body.clone()).await?;
    expect(
        status.as_u16() == 428,
        &format!("send without the confirm header should return 428, got {status}: {body}"),
    )?;

    let response = client()
        .post(format!("{}{send_path}", server.base))
        .header("authorization", format!("Bearer {}", server.token))
        .header(CONFIRM_HEADER, "true")
        .json(&send_body)
        .send()
        .await?;
    let status = response.status();
    let text = response.text().await?;
    expect(
        status.as_u16() == 200,
        &format!("confirmed send should return 200, got {status}: {text}"),
    )?;
    let sent: Value = serde_json::from_str(&text)?;
    let message_id = find_key(&sent, "message_id")
        .map(|value| value.to_string())
        .unwrap_or_default();
    expect(
        !message_id.is_empty(),
        "confirmed send should return a message_id",
    )?;

    let response = client()
        .post(format!("{}{send_path}", server.base))
        .header("authorization", format!("Bearer {}", server.token))
        .header(CONFIRM_HEADER, "true")
        .json(&send_body)
        .send()
        .await?;
    let status = response.status();
    let text = response.text().await?;
    expect(
        status.as_u16() == 200,
        &format!("replayed send should return 200, got {status}: {text}"),
    )?;
    let replayed: Value = serde_json::from_str(&text)?;
    let replay_id = find_key(&replayed, "message_id")
        .map(|value| value.to_string())
        .unwrap_or_default();
    expect(
        replay_id == message_id,
        "replaying the same operation_id should return the same message_id",
    )?;

    let audit_after = audit_len(&server).await?;
    expect(
        audit_after > audit_before,
        "the audit log should grow after a send",
    )?;
    Ok(())
}

#[tokio::test]
async fn e2e_ws_subscribe_receives_injected_message() -> TestResult {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let server = start_server().await?;
    start_fixture_session(&server).await?;

    let ws_url = format!("{}/v1/ws", server.base.replacen("http://", "ws://", 1));
    let mut request = ws_url.as_str().into_client_request().map_err(bx)?;
    let header =
        reqwest::header::HeaderValue::from_str(&format!("Bearer {}", server.token)).map_err(bx)?;
    request.headers_mut().insert("authorization", header);
    let (mut socket, _response) = tokio_tungstenite::connect_async(request)
        .await
        .map_err(bx)?;
    let sid = SessionId::new(SESSION).map_err(bx)?;
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text(
            json!({ "type": "subscribe", "session": sid.as_str(), "since_seq": 0 }).to_string(),
        ))
        .await
        .map_err(bx)?;

    // Wait for the server's subscribed ack before injecting: the event
    // stream is live only, so an event published before the subscription
    // is registered would be missed by design.
    let ack_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut acked = false;
    while tokio::time::Instant::now() < ack_deadline && !acked {
        let next = tokio::time::timeout(Duration::from_secs(1), socket.next()).await;
        if let Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Text(text)))) = next {
            if text.contains("subscribed") {
                acked = true;
            }
        }
    }
    expect(acked, "the websocket should ack the subscription")?;

    let chat = Jid::parse(FAKE_DM_JID).map_err(bx)?;
    let handle = server
        .daemon
        .fake_handle(&sid)
        .ok_or_else(|| -> Box<dyn Error> {
            "fake handle missing for the started session".into()
        })?;
    handle.inject_incoming(&chat, &chat, "hello over the websocket");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut received: Option<Value> = None;
    while tokio::time::Instant::now() < deadline {
        let next = tokio::time::timeout(Duration::from_secs(2), socket.next()).await;
        let frame = match next {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(_) => continue,
        };
        let message = frame.map_err(bx)?;
        if let tokio_tungstenite::tungstenite::Message::Text(text) = message {
            if text.contains("message_new") || text.contains("message.new") {
                received = serde_json::from_str(&text).ok();
                if received.is_some() {
                    break;
                }
            }
        }
    }
    let event = received.ok_or_else(|| -> Box<dyn Error> {
        "no message_new event arrived over the websocket".into()
    })?;
    let seq = find_key(&event, "seq")
        .and_then(|value| value.as_u64())
        .unwrap_or(0);
    expect(seq > 0, "the message_new event should carry a seq above 0")?;
    Ok(())
}

fn parse_rpc_body(text: &str) -> Result<Value, Box<dyn Error>> {
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        return Ok(serde_json::from_str(trimmed)?);
    }
    for line in trimmed.lines() {
        let payload = line.trim().strip_prefix("data:");
        if let Some(payload) = payload {
            let payload = payload.trim();
            if payload.starts_with('{') {
                return Ok(serde_json::from_str(payload)?);
            }
        }
    }
    Err(format!("no JSON-RPC payload found in MCP response: {trimmed}").into())
}

fn rpc_content_text(rpc: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(Value::Array(content)) = find_key(rpc, "content") {
        for item in content {
            if let Some(Value::String(text)) = item.get("text") {
                parts.push(text.clone());
            }
        }
    }
    parts.join("\n")
}

async fn mcp_call(
    server: &TestServer,
    mcp_session: Option<&str>,
    payload: Value,
) -> Result<(reqwest::StatusCode, Option<String>, Value), Box<dyn Error>> {
    let mut builder = client()
        .post(format!("{}/mcp", server.base))
        .header("authorization", format!("Bearer {}", server.token))
        .header("accept", "application/json, text/event-stream")
        .json(&payload);
    if let Some(session) = mcp_session {
        builder = builder.header("mcp-session-id", session);
    }
    let response = builder.send().await?;
    let status = response.status();
    let session_header = response
        .headers()
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_owned());
    let text = response.text().await?;
    let parsed = if text.trim().is_empty() {
        Value::Null
    } else {
        parse_rpc_body(&text)?
    };
    Ok((status, session_header, parsed))
}

#[tokio::test]
async fn e2e_mcp_initialize_tools_and_confirmation_gate() -> TestResult {
    let server = start_server().await?;
    start_fixture_session(&server).await?;

    let (status, session_header, init) = mcp_call(
        &server,
        None,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "whandlr-cli-e2e", "version": "0.6.1" }
            }
        }),
    )
    .await?;
    expect(
        status.is_success(),
        &format!("MCP initialize should succeed, got {status}: {init}"),
    )?;
    let mcp_session = session_header.ok_or_else(|| -> Box<dyn Error> {
        "initialize should return an Mcp-Session-Id header".into()
    })?;

    let _ = mcp_call(
        &server,
        Some(&mcp_session),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;

    let (_, _, list) = mcp_call(
        &server,
        Some(&mcp_session),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await?;
    let tools = find_key(&list, "tools").cloned().unwrap_or(Value::Null);
    let names: Vec<String> = find_array(&tools)
        .iter()
        .filter_map(|tool| match tool.get("name") {
            Some(Value::String(name)) => Some(name.clone()),
            _ => None,
        })
        .collect();
    expect(
        names.iter().any(|name| name == "message_list_unread"),
        "tools/list should include message_list_unread",
    )?;

    let (_, _, unread) = mcp_call(
        &server,
        Some(&mcp_session),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "message_list_unread",
                "arguments": { "account_id": SESSION }
            }
        }),
    )
    .await?;
    let unread_text = rpc_content_text(&unread);
    expect(
        unread_text.contains("untrusted"),
        "unread tool output should wrap message content as untrusted",
    )?;

    // Writes enabled plus an allowlisted recipient, so the only remaining
    // gate for the MCP send is the missing human confirmation.
    let allowlist = client()
        .put(format!("{}/v1/sessions/{SESSION}/allowlist", server.base))
        .header("authorization", format!("Bearer {}", server.token))
        .json(&json!({ "allowlist": [FAKE_DM_JID] }))
        .send()
        .await?;
    expect(
        allowlist.status().is_success(),
        "setting the allowlist should succeed",
    )?;
    let writes = client()
        .put(format!(
            "{}/v1/sessions/{SESSION}/writes-enabled",
            server.base
        ))
        .header("authorization", format!("Bearer {}", server.token))
        .json(&json!({ "enabled": true }))
        .send()
        .await?;
    expect(
        writes.status().is_success(),
        "enabling writes should succeed",
    )?;

    let (_, _, send) = mcp_call(
        &server,
        Some(&mcp_session),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "message_send_text",
                "arguments": {
                    "account_id": SESSION,
                    "chat_jid": FAKE_DM_JID,
                    "text": "this must not be sent without confirmation",
                    "operation_id": OperationId::new_random().0
                }
            }
        }),
    )
    .await?;
    let is_error = find_key(&send, "isError")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    let send_text = rpc_content_text(&send);
    expect(
        is_error,
        "send_text without elicitation should be an error result",
    )?;
    expect(
        send_text.contains("CONFIRMATION_REQUIRED")
            || send.to_string().contains("CONFIRMATION_REQUIRED"),
        "send_text without elicitation should report CONFIRMATION_REQUIRED",
    )?;
    Ok(())
}
