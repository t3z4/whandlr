//! Tests for whandlr-ws: pure control parsing and subscribe
//! authorization, plus upgrade rejection at the HTTP layer.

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
use serde_json::Value;
use tower::ServiceExt;

use whandlr_core::SessionId;
use whandlr_policy::Caller;
use whandlr_session::Daemon;
use whandlr_ws::{can_subscribe, parse_control, router, Control};

fn sid(raw: &str) -> SessionId {
    match SessionId::new(raw) {
        Ok(id) => id,
        Err(e) => panic!("session id {raw}: {e}"),
    }
}

#[test]
fn ws_parse_subscribe_with_and_without_since_seq() {
    let parsed = parse_control(r#"{"type":"subscribe","session":"alpha","since_seq":42}"#);
    assert_eq!(
        parsed,
        Ok(Control::Subscribe {
            session: sid("alpha"),
            since_seq: Some(42),
        })
    );
    let parsed = parse_control(r#"{"type":"subscribe","session":"alpha"}"#);
    assert_eq!(
        parsed,
        Ok(Control::Subscribe {
            session: sid("alpha"),
            since_seq: None,
        })
    );
}

#[test]
fn ws_parse_unsubscribe_and_ping() {
    assert_eq!(
        parse_control(r#"{"type":"unsubscribe","session":"beta"}"#),
        Ok(Control::Unsubscribe {
            session: sid("beta"),
        })
    );
    assert_eq!(parse_control(r#"{"type":"ping"}"#), Ok(Control::Ping));
}

#[test]
fn ws_parse_rejects_garbage() {
    assert!(parse_control("not json").is_err());
    assert!(parse_control(r#"{"type":"explode","session":"alpha"}"#).is_err());
    assert!(parse_control(r#"{"type":"subscribe"}"#).is_err());
    assert!(parse_control(r#"{"type":"subscribe","session":"Bad Id"}"#).is_err());
    if let Err((code, _)) = parse_control("not json") {
        assert_eq!(code, "VALIDATION_ERROR");
    }
}

#[test]
fn ws_can_subscribe_scope_matrix() {
    let alpha = sid("alpha");
    let beta = sid("beta");
    assert!(can_subscribe(&Caller::Admin, &alpha));
    assert!(can_subscribe(&Caller::Admin, &beta));
    assert!(can_subscribe(&Caller::Local, &alpha));
    assert!(can_subscribe(&Caller::Local, &beta));
    assert!(can_subscribe(&Caller::Session(alpha.clone()), &alpha));
    assert!(!can_subscribe(&Caller::Session(alpha), &beta));
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("whandlr-ws-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        panic!("create temp dir: {e}");
    }
    dir
}

async fn fake_daemon(name: &str) -> Arc<Daemon> {
    match Daemon::new_fake(&temp_dir(name)).await {
        Ok(daemon) => daemon,
        Err(e) => panic!("fake daemon: {e}"),
    }
}

fn upgrade_request(uri: &str) -> Request<Body> {
    let built = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Body::empty());
    match built {
        Ok(request) => request,
        Err(e) => panic!("build request: {e}"),
    }
}

#[tokio::test]
async fn ws_upgrade_rejected_without_token() {
    let daemon = fake_daemon("no-token").await;
    let app = router(daemon);
    let response = app
        .oneshot(upgrade_request("/v1/ws"))
        .await
        .expect("oneshot");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let bytes = axum::body::to_bytes(response.into_body(), 1_048_576)
        .await
        .expect("collect");
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    assert_eq!(body["error"]["code"], serde_json::json!("UNAUTHORIZED"));
}

#[tokio::test]
async fn ws_subscribe_foreign_session_is_audited_deny() {
    use futures_util::{SinkExt, StreamExt};
    use serde_json::json;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let daemon = fake_daemon("subscribe-deny").await;
    let alpha = sid("alpha");
    let beta = sid("beta");
    daemon
        .create_session(&Caller::Local, alpha.clone(), false)
        .expect("create alpha");
    daemon
        .create_session(&Caller::Local, beta.clone(), false)
        .expect("create beta");
    let token = daemon
        .create_token(&Caller::Local, "session", Some(&alpha))
        .expect("session token");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let app = router(Arc::clone(&daemon));
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let mut request = format!("ws://{addr}/v1/ws")
        .as_str()
        .into_client_request()
        .expect("client request");
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {token}").parse().expect("header value"),
    );
    let (mut socket, _response) = tokio_tungstenite::connect_async(request)
        .await
        .expect("connect");
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text(
            r#"{"type":"subscribe","session":"beta"}"#.to_owned(),
        ))
        .await
        .expect("send subscribe");
    let frame = tokio::time::timeout(Duration::from_secs(10), socket.next())
        .await
        .expect("frame within timeout")
        .expect("stream open")
        .expect("frame ok");
    let text = match frame {
        tokio_tungstenite::tungstenite::Message::Text(text) => text,
        other => panic!("expected a text frame, got: {other:?}"),
    };
    let value: Value = serde_json::from_str(&text).expect("frame json");
    assert_eq!(value["type"], json!("error"), "frame: {value}");
    assert_eq!(value["code"], json!("SESSION_NOT_FOUND"), "frame: {value}");
    socket.close(None).await.expect("close socket");
    server.abort();

    // The refused subscribe records exactly one deny row on the
    // target session.
    let audit = daemon
        .audit_list(&Caller::Local, Some(&beta), 100)
        .expect("audit beta");
    let deny_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny" && entry.action == "ws_subscribe")
        .collect();
    assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
    assert_eq!(deny_rows[0].result, "SESSION_NOT_FOUND");
    assert_eq!(deny_rows[0].session, beta.as_str());
    assert_eq!(deny_rows[0].caller, "session:alpha");
}

#[tokio::test]
async fn ws_subscribe_nonexistent_session_writes_no_deny_row() {
    use futures_util::{SinkExt, StreamExt};
    use serde_json::json;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let daemon = fake_daemon("subscribe-ghost").await;
    let alpha = sid("alpha");
    let beta = sid("beta");
    let ghost = sid("ghost");
    daemon
        .create_session(&Caller::Local, alpha.clone(), false)
        .expect("create alpha");
    daemon
        .create_session(&Caller::Local, beta.clone(), false)
        .expect("create beta");
    let token = daemon
        .create_token(&Caller::Local, "session", Some(&alpha))
        .expect("session token");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let app = router(Arc::clone(&daemon));
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let mut request = format!("ws://{addr}/v1/ws")
        .as_str()
        .into_client_request()
        .expect("client request");
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {token}").parse().expect("header value"),
    );
    let (mut socket, _response) = tokio_tungstenite::connect_async(request)
        .await
        .expect("connect");

    // Subscribing to a session that does not exist presents the same
    // SESSION_NOT_FOUND frame as a foreign session.
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text(
            r#"{"type":"subscribe","session":"ghost"}"#.to_owned(),
        ))
        .await
        .expect("send subscribe ghost");
    let frame = tokio::time::timeout(Duration::from_secs(10), socket.next())
        .await
        .expect("frame within timeout")
        .expect("stream open")
        .expect("frame ok");
    let text = match frame {
        tokio_tungstenite::tungstenite::Message::Text(text) => text,
        other => panic!("expected a text frame, got: {other:?}"),
    };
    let value: Value = serde_json::from_str(&text).expect("frame json");
    assert_eq!(value["type"], json!("error"), "frame: {value}");
    assert_eq!(value["code"], json!("SESSION_NOT_FOUND"), "frame: {value}");

    // Subscribing to an existing foreign session presents the same
    // frame and does record its denial.
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text(
            r#"{"type":"subscribe","session":"beta"}"#.to_owned(),
        ))
        .await
        .expect("send subscribe beta");
    let frame = tokio::time::timeout(Duration::from_secs(10), socket.next())
        .await
        .expect("frame within timeout")
        .expect("stream open")
        .expect("frame ok");
    let text = match frame {
        tokio_tungstenite::tungstenite::Message::Text(text) => text,
        other => panic!("expected a text frame, got: {other:?}"),
    };
    let value: Value = serde_json::from_str(&text).expect("frame json");
    assert_eq!(value["type"], json!("error"), "frame: {value}");
    assert_eq!(value["code"], json!("SESSION_NOT_FOUND"), "frame: {value}");
    socket.close(None).await.expect("close socket");
    server.abort();

    // The nonexistent session gained no deny row at all.
    let audit = daemon
        .audit_list(&Caller::Local, Some(&ghost), 100)
        .expect("audit ghost");
    let deny_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny")
        .collect();
    assert_eq!(deny_rows.len(), 0, "no deny rows for ghost: {audit:?}");

    // The existing foreign session gained exactly one deny row.
    let audit = daemon
        .audit_list(&Caller::Local, Some(&beta), 100)
        .expect("audit beta");
    let deny_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny" && entry.action == "ws_subscribe")
        .collect();
    assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
    assert_eq!(deny_rows[0].result, "SESSION_NOT_FOUND");
    assert_eq!(deny_rows[0].session, beta.as_str());
    assert_eq!(deny_rows[0].caller, "session:alpha");
}

#[tokio::test]
async fn ws_connection_cap_denial_is_audited_for_session_caller() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let daemon = fake_daemon("connect-cap-deny").await;
    let alpha = sid("alpha");
    daemon
        .create_session(&Caller::Local, alpha.clone(), false)
        .expect("create alpha");
    let token = daemon
        .create_token(&Caller::Local, "session", Some(&alpha))
        .expect("session token");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let app = router(Arc::clone(&daemon));
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    // Hold the per owner cap of simultaneous connections for alpha.
    let mut held = Vec::new();
    for _ in 0..64 {
        let mut request = format!("ws://{addr}/v1/ws")
            .as_str()
            .into_client_request()
            .expect("client request");
        request.headers_mut().insert(
            "authorization",
            format!("Bearer {token}").parse().expect("header value"),
        );
        let (socket, _response) = tokio_tungstenite::connect_async(request)
            .await
            .expect("connect within cap");
        held.push(socket);
    }

    // The next connection is rejected before the upgrade, so a raw
    // HTTP request surfaces the status directly.
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("tcp connect");
    let request = format!(
        "GET /v1/ws HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {token}\r\nconnection: upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let mut response: Vec<u8> = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut chunk = [0_u8; 1024];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    response.extend_from_slice(&chunk[..n]);
                    if response.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(e) => panic!("read response: {e}"),
            }
        }
    })
    .await
    .expect("response within timeout");
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 429"),
        "65th connection must be rejected with 429, got: {text}"
    );

    drop(held);
    server.abort();

    // The rejected connection records exactly one deny row on alpha.
    let audit = daemon
        .audit_list(&Caller::Local, Some(&alpha), 100)
        .expect("audit alpha");
    let deny_rows: Vec<_> = audit
        .iter()
        .filter(|entry| entry.decision == "deny" && entry.action == "ws_connect")
        .collect();
    assert_eq!(deny_rows.len(), 1, "exactly one deny row: {audit:?}");
    assert_eq!(deny_rows[0].result, "RATE_LIMITED");
    assert_eq!(deny_rows[0].session, alpha.as_str());
    assert_eq!(deny_rows[0].caller, "session:alpha");
}

#[tokio::test]
async fn ws_query_token_rejected() {
    let daemon = fake_daemon("query-token").await;
    let app = router(daemon);
    let response = app
        .oneshot(upgrade_request("/v1/ws?token=abc123"))
        .await
        .expect("oneshot");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let bytes = axum::body::to_bytes(response.into_body(), 1_048_576)
        .await
        .expect("collect");
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let message = body["error"]["message"].as_str().unwrap_or("");
    assert!(
        message.contains("Authorization header"),
        "query token rejection must explain the header rule, got: {message}"
    );
}

#[tokio::test]
async fn ws_oversized_frame_closes_the_connection() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let daemon = fake_daemon("oversized-frame").await;
    let alpha = sid("alpha");
    daemon
        .create_session(&Caller::Local, alpha.clone(), false)
        .expect("create alpha");
    let token = daemon
        .create_token(&Caller::Local, "session", Some(&alpha))
        .expect("session token");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let app = router(Arc::clone(&daemon));
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });

    let mut request = format!("ws://{addr}/v1/ws")
        .as_str()
        .into_client_request()
        .expect("client request");
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {token}").parse().expect("header value"),
    );
    let (mut socket, _response) = tokio_tungstenite::connect_async(request)
        .await
        .expect("connect");
    // One text frame above the explicit 256 KiB frame limit: the
    // server must drop the connection at the protocol level instead
    // of reading the frame and answering it as control input.
    let oversized = "x".repeat(300 * 1024);
    let _ = socket
        .send(tokio_tungstenite::tungstenite::Message::Text(oversized))
        .await;
    let outcome = tokio::time::timeout(Duration::from_secs(10), socket.next()).await;
    match outcome {
        Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_)))) | Ok(None) => {}
        Ok(Some(Err(_))) => {}
        other => panic!("expected the server to close the connection, got: {other:?}"),
    }
    server.abort();
}
