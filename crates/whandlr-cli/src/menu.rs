//! Interactive line-based main menu for whandlr.
//!
//! This is deliberately not a TUI: no framework, no alternate screen,
//! just numbered menus read from stdin and printed to stdout, styled
//! through [`crate::style`]. The data side is the [`MenuData`] trait so
//! the whole loop can be driven by scripted input and a fake data source
//! in tests; the production implementation is [`RestMenuData`], a thin
//! client over the daemon REST API plus a local `settings.json` file for
//! the settings that have no daemon endpoint yet (expose, port, MCP).
//! Side effects that leave the data layer (the pairing wizard, deleting
//! a session, opening a browser, stopping the daemon) go through the
//! [`MenuActions`] trait, which main.rs implements in production.

use std::io::{BufRead, Write};
use std::path::PathBuf;
#[cfg(test)]
use std::sync::Mutex;

use serde_json::{json, Value};

use whandlr_core::{Jid, JidKind};

use crate::style::{Style, BULLET, CHECK};

/// Product version shown in the menu header.
pub const MENU_VERSION: &str = "0.6.1";

/// MCP tool categories, shown in the MCP submenu. Static: the category
/// list is part of the product contract (see docs/mcp-tools.md).
pub const MCP_TOOL_CATEGORIES: [&str; 11] = [
    "session",
    "daemon",
    "contact",
    "chat",
    "message",
    "group",
    "presence",
    "business",
    "status",
    "newsletter",
    "util",
];

/// Default maximum number of sessions.
pub const DEFAULT_MAX_SESSIONS: usize = 20;
/// Default API port when nothing else says otherwise.
pub const DEFAULT_PORT: u16 = 9741;

/// One session as the menu needs it: name, state word, masked number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuSession {
    pub name: String,
    pub state: String,
    pub number_masked: String,
}

/// Settings shown and edited in the Settings submenu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuSettings {
    pub lan: bool,
    pub port: u16,
    pub api_url: String,
    pub max_sessions: usize,
}

impl Default for MenuSettings {
    fn default() -> Self {
        Self {
            lan: false,
            port: DEFAULT_PORT,
            api_url: format!("http://127.0.0.1:{DEFAULT_PORT}"),
            max_sessions: DEFAULT_MAX_SESSIONS,
        }
    }
}

/// Facts about the daemon shown in the main menu header line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderInfo {
    pub api_url: String,
    pub lan: bool,
    pub mcp_on: bool,
    /// SHA-256 fingerprint of the daemon TLS certificate, shown in LAN
    /// mode so the user can pin it on other clients.
    pub tls_fingerprint: Option<String>,
}

/// Data source for the menu. Production: [`RestMenuData`]. Tests: a fake.
///
/// Methods that change settings with no daemon endpoint return a short
/// note for the user (for example that the change applies on the next
/// daemon start) or an error message.
pub trait MenuData: Send + Sync {
    /// All sessions visible to the caller.
    async fn sessions(&self) -> Vec<MenuSession>;
    /// Unread counts as `(session name, unread)` pairs.
    async fn unread_by_session(&self) -> Vec<(String, usize)>;
    /// Total unread across all sessions.
    async fn unread_total(&self) -> usize {
        self.unread_by_session()
            .await
            .iter()
            .map(|(_, count)| *count)
            .sum()
    }
    /// Up to 10 recent message lines for one session, each already
    /// formatted as `chat | sender | preview`.
    async fn recent_messages(&self, session: &str) -> Vec<String>;
    /// Disconnect (stop) one session.
    async fn disconnect(&self, name: &str) -> Result<String, String>;
    /// Whether the MCP surface is enabled.
    async fn mcp_enabled(&self) -> bool;
    /// SHA-256 fingerprint of the daemon TLS certificate, when the
    /// daemon serves HTTPS (LAN mode).
    async fn tls_fingerprint(&self) -> Option<String> {
        None
    }
    /// Enable or disable the MCP surface; returns a note for the user.
    async fn set_mcp(&self, enabled: bool) -> Result<String, String>;
    /// Doctor check lines; lines starting with `ok:` render as success,
    /// everything else as failure.
    async fn doctor(&self) -> Vec<String>;
    /// Current settings.
    async fn settings(&self) -> MenuSettings;
    /// Set LAN exposure; returns a note for the user.
    async fn set_expose(&self, lan: bool) -> Result<String, String>;
    /// Set the API port; returns a note for the user.
    async fn set_port(&self, port: u16) -> Result<String, String>;
}

/// Actions the menu triggers that are not pure data reads or writes.
///
/// Implemented by main.rs in production and by [`FakeActions`] in tests.
pub trait MenuActions: Send + Sync {
    /// Run the add-session pairing wizard (L3). Returns an exit code.
    fn add_session(&self) -> i32;
    /// Connect one stored session by name.
    fn connect_session(&self, name: &str);
    /// Delete one session by name. The menu runs the L4 type-to-confirm
    /// gate before calling this, so implementations may delete directly.
    fn delete_session(&self, name: &str);
    /// Open the docs page in the user browser.
    fn open_docs(&self);
    /// The last log lines for Doctor & logs.
    fn tail_logs(&self) -> Vec<String>;
    /// Stop the daemon. Returns 0 when the stop was delivered
    /// (SIGTERM sent) or the daemon was not running, and the stop
    /// error's code when the stop was refused and the daemon may
    /// still be running, so the menu can tell the operator the
    /// stop did not go through instead of exiting as if it
    /// worked. Zero here means the request went out, not that
    /// shutdown has finished: the daemon can still be winding
    /// down when the menu exits.
    fn stop_daemon(&self) -> i32;
}

/// A [`MenuActions`] double that records every call instead of acting.
///
/// Used by the menu tests; also handy for dry runs.
#[cfg(test)]
#[derive(Default)]
pub struct FakeActions {
    calls: Mutex<Vec<String>>,
    logs: Vec<String>,
    /// The exit code `stop_daemon` returns: 0 for a clean stop, the
    /// stop error's code for a refusal (for example a daemon that is
    /// running but whose recorded pid does not hold its lock).
    stop_code: i32,
}

#[cfg(test)]
impl FakeActions {
    /// A fake whose `tail_logs` returns `logs`.
    pub fn with_logs(logs: Vec<String>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            logs,
            stop_code: 0,
        }
    }

    /// A fake whose `stop_daemon` returns `code`.
    pub fn with_stop_code(mut self, code: i32) -> Self {
        self.stop_code = code;
        self
    }

    /// Every recorded call, in order, as `name` or `name:argument`.
    pub fn recorded(&self) -> Vec<String> {
        match self.calls.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => Vec::new(),
        }
    }

    /// How many times `call` (exact recorded string) happened.
    pub fn count(&self, call: &str) -> usize {
        self.recorded()
            .iter()
            .filter(|entry| entry.as_str() == call)
            .count()
    }

    fn record(&self, entry: String) {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push(entry);
        }
    }
}

#[cfg(test)]
impl MenuActions for FakeActions {
    fn add_session(&self) -> i32 {
        self.record("add_session".to_owned());
        0
    }

    fn connect_session(&self, name: &str) {
        self.record(format!("connect_session:{name}"));
    }

    fn delete_session(&self, name: &str) {
        self.record(format!("delete_session:{name}"));
    }

    fn open_docs(&self) {
        self.record("open_docs".to_owned());
    }

    fn tail_logs(&self) -> Vec<String> {
        self.record("tail_logs".to_owned());
        self.logs.clone()
    }

    fn stop_daemon(&self) -> i32 {
        self.record("stop_daemon".to_owned());
        self.stop_code
    }
}

/// Open `url` in the default browser with the platform opener command.
///
/// Production helper for `MenuActions::open_docs` implementations.
pub fn open_browser(url: &str) -> Result<(), String> {
    let (program, args): (&str, Vec<&str>) = if cfg!(target_os = "macos") {
        ("open", vec![url])
    } else if cfg!(target_os = "windows") {
        ("cmd", vec!["/C", "start", "", url])
    } else {
        ("xdg-open", vec![url])
    };
    let status = std::process::Command::new(program)
        .args(&args)
        .status()
        .map_err(|e| format!("opening the browser failed: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "opening the browser failed: {program} exited with {status}"
        ))
    }
}

/// The docs URL for an API base URL.
pub fn docs_url(api_url: &str) -> String {
    format!("{}/docs", api_url.trim_end_matches('/'))
}

/// Ask the first-run expose question: local only or LAN.
///
/// Prints both choices plus a one-time security warning when LAN is
/// picked. An empty answer (plain Enter) and any unrecognized answer
/// default to local only. Returns true when LAN was chosen.
pub fn choose_expose_prompt(input: &mut impl BufRead, out: &mut impl Write, style: &Style) -> bool {
    let _ = writeln!(out, "Expose the API on:");
    let _ = writeln!(out, "1) Local only (127.0.0.1)");
    let _ = writeln!(out, "2) LAN (0.0.0.0, HTTPS, token required)");
    let _ = write!(out, "Choose [1]: ");
    let _ = out.flush();
    let line = read_line(input).unwrap_or_default();
    if line.trim() == "2" {
        let _ = writeln!(
            out,
            "{}",
            style.warn(
                "warning: LAN exposure makes the API reachable from your local network. \
                 It is served over HTTPS with a self-signed certificate; the daemon prints \
                 its SHA-256 fingerprint at start so clients can verify it. Only use LAN \
                 mode on a trusted network. A token is required for every call; keep it secret."
            )
        );
        let _ = out.flush();
        true
    } else {
        false
    }
}

/// Read one line, returning `None` on end of input or read error.
fn read_line(input: &mut impl BufRead) -> Option<String> {
    let mut line = String::new();
    match input.read_line(&mut line) {
        Ok(0) => None,
        Ok(_) => Some(line.trim_end_matches(['\n', '\r']).to_owned()),
        Err(_) => None,
    }
}

/// The header line: version, daemon state, API URL and exposure, MCP.
/// In LAN mode the TLS certificate fingerprint is appended so the user
/// can compare it with what other clients see.
pub fn header_text(header: &HeaderInfo) -> String {
    let exposure = if header.lan { "lan" } else { "local" };
    let mcp = if header.mcp_on { "on" } else { "off" };
    let tls = match &header.tls_fingerprint {
        Some(fingerprint) => format!(" | tls sha256: {fingerprint}"),
        None => String::new(),
    };
    format!(
        "whandlr v{MENU_VERSION} | daemon: running | api: {} ({exposure}) | mcp: {mcp}{tls}",
        header.api_url
    )
}

/// The full main menu text, exactly as the loop prints it.
///
/// In plain mode the output contains no escape codes; snapshot tests
/// pin this text.
pub fn main_menu_text(
    style: &Style,
    header: &HeaderInfo,
    sessions: usize,
    unread: usize,
) -> String {
    let mut out = String::new();
    out.push_str(&style.bold(&header_text(header)));
    out.push('\n');
    out.push_str(&format!("1. Sessions ({sessions})\n"));
    out.push_str("2. Documentation\n");
    out.push_str(&format!("3. Messages ({unread})\n"));
    out.push_str("4. MCP\n");
    out.push_str("5. Settings\n");
    out.push_str("6. Doctor & logs\n");
    out.push_str("7. Exit\n");
    out
}

/// Render the session list as a light left-aligned table: padded name,
/// colored status word, masked number. Pure helper, also used by tests.
pub fn render_sessions_list(style: &Style, sessions: &[MenuSession]) -> String {
    if sessions.is_empty() {
        return "no sessions".to_owned();
    }
    // The status word is styled first and padded by its visible width,
    // so escape codes never disturb the column layout.
    let mut lines = Vec::new();
    for session in sessions {
        let word = style.status_word(&session.state);
        let visible = session.state.chars().count();
        let status = if visible < 10 {
            format!("{word}{}", " ".repeat(10 - visible))
        } else {
            word
        };
        lines.push(format!(
            "{} {}  {}",
            style.pad(&session.name, 16),
            status,
            session.number_masked
        ));
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// Production data source: the daemon REST API plus a local settings file.
// ---------------------------------------------------------------------------

/// Percent-encode a path segment.
fn url_encode(raw: &str) -> String {
    let mut out = String::new();
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Pull the payload out of the standard `{"ok":true,"data":...}` envelope.
fn data_of(value: &Value) -> Value {
    match value.get("data") {
        Some(data) => data.clone(),
        None => value.clone(),
    }
}

/// Items of a list response. The payload is either a bare array or a
/// page object carrying an `items` array (see docs/pagination.md);
/// any other object is a single-item list. An error envelope is not
/// a list at all: it yields no items, so a failed request (for
/// example a 401 before any token exists) renders as an empty list,
/// never as one phantom entry.
fn list_items(value: &Value) -> Vec<Value> {
    if value.get("error").is_some() {
        return Vec::new();
    }
    match data_of(value) {
        Value::Array(items) => items,
        Value::Object(map) => match map.get("items") {
            Some(Value::Array(items)) => items.clone(),
            _ => vec![Value::Object(map)],
        },
        _ => Vec::new(),
    }
}

fn field_str(value: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(found) = value.get(key) {
            match found {
                Value::String(text) => return Some(text.clone()),
                Value::Number(num) => return Some(num.to_string()),
                Value::Bool(flag) => return Some(flag.to_string()),
                _ => {}
            }
        }
    }
    None
}

fn field_usize(value: &Value, keys: &[&str]) -> Option<usize> {
    for key in keys {
        if let Some(found) = value.get(key) {
            match found {
                Value::Number(num) => {
                    if let Some(n) = num.as_u64() {
                        return usize::try_from(n).ok();
                    }
                }
                Value::String(text) => {
                    if let Ok(n) = text.parse::<usize>() {
                        return Some(n);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

/// Extract a session state name from a plain string or a state object.
fn state_name(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Object(_) => {
            if let Some(state) = value.get("state") {
                return state_name(state);
            }
            if let Some(status) = value.get("status") {
                return state_name(status);
            }
            None
        }
        _ => None,
    }
}

/// Mask a JID or phone for display: keep the first 4 and last 3
/// characters of the user part, hide the middle. A JID that is not
/// a phone number (user) JID has no presentable number, not even
/// masked, so it masks to `-`: its digits are not a phone number.
fn mask_number(raw: &str) -> String {
    let user_owned: String = if raw.contains('@') {
        match Jid::parse(raw) {
            Ok(jid) if jid.kind() == JidKind::User => jid
                .user_part()
                .split(':')
                .next()
                .unwrap_or_default()
                .to_owned(),
            _ => return "-".to_owned(),
        }
    } else {
        raw.split(':').next().unwrap_or_default().to_owned()
    };
    let user = user_owned.as_str();
    let chars: Vec<char> = user.chars().collect();
    if chars.len() > 7 {
        let head: String = chars.iter().take(4).collect();
        let tail: String = chars.iter().skip(chars.len() - 3).collect();
        format!("{head}***{tail}")
    } else if chars.len() > 2 {
        let tail: String = chars.iter().skip(chars.len() - 2).collect();
        format!("***{tail}")
    } else if chars.is_empty() {
        "-".to_owned()
    } else {
        "***".to_owned()
    }
}

/// The production [`MenuData`]: REST calls to the running daemon, plus a
/// `settings.json` file in the data directory for the settings that have
/// no daemon endpoint (expose, port, MCP). Those changes are saved to
/// the file and apply on the next daemon start; the returned note says
/// exactly that.
pub struct RestMenuData {
    base_url: String,
    token: Option<String>,
    client: reqwest::Client,
    settings_path: PathBuf,
}

impl RestMenuData {
    /// Build a client for the daemon at `base_url` (for example
    /// `http://127.0.0.1:9741`), with an optional bearer token, reading
    /// and writing local settings at `settings_path`. For an `https://`
    /// base URL the daemon self-signed certificate stored next to the
    /// settings file is pinned as a trust root.
    pub fn new(base_url: String, token: Option<String>, settings_path: PathBuf) -> Self {
        let base_url = base_url.trim_end_matches('/').to_owned();
        let client = build_menu_client(&base_url, &settings_path);
        Self {
            base_url,
            token,
            client,
            settings_path,
        }
    }

    async fn get_json(&self, path: &str) -> Option<Value> {
        let url = format!("{}{path}", self.base_url);
        let mut builder = self.client.get(&url);
        if let Some(token) = &self.token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        match builder.send().await {
            Ok(response) => match response.text().await {
                Ok(text) => serde_json::from_str(&text).ok(),
                Err(_) => None,
            },
            Err(_) => None,
        }
    }

    async fn post_json(&self, path: &str) -> Result<Value, String> {
        let url = format!("{}{path}", self.base_url);
        let mut builder = self.client.post(&url);
        if let Some(token) = &self.token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let response = builder
            .send()
            .await
            .map_err(|e| format!("cannot reach the daemon at {}: {e}", self.base_url))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|e| format!("reading the daemon response failed: {e}"))?;
        if status.is_success() {
            match serde_json::from_str(&text) {
                Ok(value) => Ok(value),
                Err(_) => Ok(Value::String(text)),
            }
        } else {
            Err(format!("daemon returned {status}: {text}"))
        }
    }

    async fn sessions_raw(&self) -> Vec<Value> {
        match self.get_json("/v1/sessions").await {
            Some(value) => list_items(&value),
            None => Vec::new(),
        }
    }

    fn read_settings_file(&self) -> Value {
        match crate::read_file_guarded(&self.settings_path) {
            Ok(raw) => match serde_json::from_str(&raw) {
                Ok(value) => value,
                Err(_) => json!({}),
            },
            Err(_) => json!({}),
        }
    }

    fn write_settings_file(&self, updates: Value) -> Result<(), String> {
        let mut current = self.read_settings_file();
        if !current.is_object() {
            current = json!({});
        }
        if let (Value::Object(map), Value::Object(new)) = (&mut current, updates) {
            for (key, value) in new {
                map.insert(key, value);
            }
        }
        if let Some(parent) = self.settings_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let text = match serde_json::to_string_pretty(&current) {
            Ok(text) => text,
            Err(e) => return Err(format!("encoding settings failed: {e}")),
        };
        crate::write_file_guarded(&self.settings_path, text.as_bytes(), 0o600)
    }

    fn port_from_base_url(&self) -> u16 {
        let after_scheme = self.base_url.split("://").nth(1).unwrap_or(&self.base_url);
        let host_port = after_scheme.split('/').next().unwrap_or_default();
        match host_port.rsplit(':').next() {
            Some(raw) => raw.parse::<u16>().unwrap_or(DEFAULT_PORT),
            None => DEFAULT_PORT,
        }
    }
}

/// The reqwest client for the menu: plain for `http://` URLs, and for
/// `https://` URLs pinned to the daemon certificate found in the data
/// dir (the settings file's directory). When the certificate cannot be
/// loaded the plain client is used and calls simply fail to connect.
fn build_menu_client(base_url: &str, settings_path: &std::path::Path) -> reqwest::Client {
    let mut builder = reqwest::Client::builder();
    if base_url.starts_with("https://") {
        if let Some(dir) = settings_path.parent() {
            if let Some(pem) = crate::tls::load_cert_pem(dir) {
                if let Ok(cert) = reqwest::Certificate::from_pem(pem.as_bytes()) {
                    builder = builder.add_root_certificate(cert);
                }
            }
        }
    }
    builder.build().unwrap_or_else(|_| reqwest::Client::new())
}

impl MenuData for RestMenuData {
    async fn tls_fingerprint(&self) -> Option<String> {
        if !self.base_url.starts_with("https://") {
            return None;
        }
        let dir = self.settings_path.parent()?;
        let pem = crate::tls::load_cert_pem(dir)?;
        crate::tls::fingerprint_of_pem(&pem).ok()
    }

    async fn sessions(&self) -> Vec<MenuSession> {
        self.sessions_raw()
            .await
            .iter()
            .map(|item| {
                let name = field_str(item, &["id", "session_id"]).unwrap_or_else(|| "?".to_owned());
                let state = state_name(item).unwrap_or_else(|| "?".to_owned());
                let number_masked = match field_str(item, &["own_jid"]) {
                    Some(jid) => mask_number(&jid),
                    None => "-".to_owned(),
                };
                MenuSession {
                    name,
                    state,
                    number_masked,
                }
            })
            .collect()
    }

    async fn unread_by_session(&self) -> Vec<(String, usize)> {
        let raw = self.sessions_raw().await;
        let mut out = Vec::new();
        for item in &raw {
            let name = field_str(item, &["id", "session_id"]).unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            if let Some(count) = field_usize(item, &["unread_count", "unread"]) {
                out.push((name, count));
                continue;
            }
            let path = format!("/v1/sessions/{}/messages/unread", url_encode(&name));
            let count = match self.get_json(&path).await {
                Some(value) => match data_of(&value) {
                    Value::Array(groups) => groups
                        .iter()
                        .map(|group| match group.get("messages") {
                            Some(Value::Array(messages)) => messages.len(),
                            _ => field_usize(group, &["unread_count"]).unwrap_or(0),
                        })
                        .sum(),
                    _ => 0,
                },
                None => 0,
            };
            out.push((name, count));
        }
        out
    }

    async fn recent_messages(&self, session: &str) -> Vec<String> {
        let path = format!(
            "/v1/sessions/{}/messages/unread?limit=10",
            url_encode(session)
        );
        let mut lines = Vec::new();
        if let Some(value) = self.get_json(&path).await {
            if let Value::Array(groups) = data_of(&value) {
                for group in &groups {
                    let chat_obj = group.get("chat").unwrap_or(group);
                    let chat = field_str(chat_obj, &["jid", "chat_jid", "name"])
                        .unwrap_or_else(|| "?".to_owned());
                    if let Some(Value::Array(messages)) = group.get("messages") {
                        for message in messages {
                            let sender = field_str(message, &["sender_jid", "sender"])
                                .unwrap_or_else(|| "?".to_owned());
                            let preview = field_str(message, &["body", "text"])
                                .unwrap_or_else(|| "(no text)".to_owned());
                            lines.push(format!("{chat} | {sender} | {preview}"));
                            if lines.len() >= 10 {
                                return lines;
                            }
                        }
                    }
                }
            }
        }
        lines
    }

    async fn disconnect(&self, name: &str) -> Result<String, String> {
        let path = format!("/v1/sessions/{}/stop", url_encode(name));
        self.post_json(&path)
            .await
            .map(|_| format!("session {name} stopped"))
    }

    async fn mcp_enabled(&self) -> bool {
        let file = self.read_settings_file();
        match file.get("mcp_enabled") {
            Some(Value::Bool(flag)) => *flag,
            _ => true,
        }
    }

    async fn set_mcp(&self, enabled: bool) -> Result<String, String> {
        self.write_settings_file(json!({ "mcp_enabled": enabled }))?;
        Ok("mcp setting saved; applies on next daemon start".to_owned())
    }

    async fn doctor(&self) -> Vec<String> {
        match self.get_json("/v1/daemon/doctor").await {
            Some(value) => match data_of(&value) {
                Value::Array(checks) => checks
                    .iter()
                    .map(|check| {
                        let name = field_str(check, &["name"]).unwrap_or_else(|| "?".to_owned());
                        let detail = field_str(check, &["detail"]).unwrap_or_default();
                        let ok = matches!(check.get("ok"), Some(Value::Bool(true)));
                        if ok {
                            format!("ok: {name} {detail}").trim_end().to_owned()
                        } else {
                            format!("fail: {name} {detail}").trim_end().to_owned()
                        }
                    })
                    .collect(),
                _ => vec!["fail: doctor returned an unexpected shape".to_owned()],
            },
            None => vec![format!("fail: daemon unreachable at {}", self.base_url)],
        }
    }

    async fn settings(&self) -> MenuSettings {
        let file = self.read_settings_file();
        let lan = matches!(file.get("lan"), Some(Value::Bool(true)));
        let port = match file.get("port") {
            Some(Value::Number(num)) => match num.as_u64() {
                Some(n) => u16::try_from(n).unwrap_or_else(|_| self.port_from_base_url()),
                None => self.port_from_base_url(),
            },
            _ => self.port_from_base_url(),
        };
        let max_sessions = match file.get("max_sessions") {
            Some(Value::Number(num)) => match num.as_u64() {
                Some(n) => usize::try_from(n).unwrap_or(DEFAULT_MAX_SESSIONS),
                None => DEFAULT_MAX_SESSIONS,
            },
            _ => DEFAULT_MAX_SESSIONS,
        };
        MenuSettings {
            lan,
            port,
            api_url: self.base_url.clone(),
            max_sessions,
        }
    }

    async fn set_expose(&self, lan: bool) -> Result<String, String> {
        self.write_settings_file(json!({ "lan": lan }))?;
        Ok("expose setting saved; applies on next daemon start".to_owned())
    }

    async fn set_port(&self, port: u16) -> Result<String, String> {
        self.write_settings_file(json!({ "port": port }))?;
        Ok("port setting saved; applies on next daemon start".to_owned())
    }
}

// ---------------------------------------------------------------------------
// The menu loop and its submenus.
// ---------------------------------------------------------------------------

fn print_invalid(out: &mut impl Write, style: &Style) {
    let _ = writeln!(out, "{}", style.err("invalid choice"));
    let _ = out.flush();
}

fn prompt(out: &mut impl Write, text: &str) {
    let _ = write!(out, "{text}");
    let _ = out.flush();
}

/// Run the interactive main menu until the user exits. Returns 0,
/// or the stop failure code when the user asked to stop the daemon
/// and the stop was refused. Zero after a stop means the signal
/// was delivered or nothing was running, not that shutdown has
/// finished: the daemon can still be winding down when the menu
/// exits.
///
/// Input is read line by line; end of input at the main menu exits
/// quietly with the daemon left running.
pub async fn run_menu<D: MenuData>(
    data: &D,
    input: impl BufRead,
    out: impl Write,
    style: Style,
    actions: &dyn MenuActions,
) -> i32 {
    let mut input = input;
    let mut out = out;
    loop {
        let sessions = data.sessions().await;
        let unread = data.unread_total().await;
        let settings = data.settings().await;
        let header = HeaderInfo {
            api_url: settings.api_url.clone(),
            lan: settings.lan,
            mcp_on: data.mcp_enabled().await,
            tls_fingerprint: data.tls_fingerprint().await,
        };
        let _ = write!(
            out,
            "{}",
            main_menu_text(&style, &header, sessions.len(), unread)
        );
        prompt(&mut out, "Choose: ");
        let line = match read_line(&mut input) {
            Some(line) => line,
            None => return 0,
        };
        match line.trim() {
            "1" => sessions_menu(data, &mut input, &mut out, &style, actions).await,
            "2" => docs_menu(data, &mut input, &mut out, &style, actions).await,
            "3" => messages_menu(data, &mut input, &mut out, &style).await,
            "4" => mcp_menu(data, &mut input, &mut out, &style).await,
            "5" => settings_menu(data, &mut input, &mut out, &style).await,
            "6" => doctor_menu(data, &mut out, &style, actions).await,
            "7" => {
                prompt(&mut out, "Leave the daemon running? [Y/n] ");
                let answer = read_line(&mut input).unwrap_or_default();
                if answer.trim() == "n" || answer.trim() == "N" {
                    let code = actions.stop_daemon();
                    if code != 0 {
                        let _ = writeln!(
                            out,
                            "{}",
                            style.err("the daemon may still be running; stop it with Ctrl-C in its terminal or retry `whandlr daemon stop`")
                        );
                        return code;
                    }
                }
                return 0;
            }
            _ => print_invalid(&mut out, &style),
        }
    }
}

async fn sessions_menu<D: MenuData>(
    data: &D,
    input: &mut impl BufRead,
    out: &mut impl Write,
    style: &Style,
    actions: &dyn MenuActions,
) {
    loop {
        let sessions = data.sessions().await;
        let _ = writeln!(out, "{}", style.bold("Sessions"));
        let _ = writeln!(out, "{}", render_sessions_list(style, &sessions));
        let _ = writeln!(out, "1 List/Inspect");
        let _ = writeln!(out, "2 Add");
        let _ = writeln!(out, "3 Connect");
        let _ = writeln!(out, "4 Disconnect");
        let _ = writeln!(out, "5 Delete");
        let _ = writeln!(out, "0 Back");
        prompt(out, "Choose: ");
        let line = match read_line(input) {
            Some(line) => line,
            None => return,
        };
        match line.trim() {
            "0" => return,
            "1" => {
                prompt(out, "Session name: ");
                let name = read_line(input).unwrap_or_default();
                let name = name.trim();
                match sessions.iter().find(|s| s.name == name) {
                    Some(session) => {
                        let _ = writeln!(out, "name: {}", session.name);
                        let _ = writeln!(out, "state: {}", style.status_word(&session.state));
                        let _ = writeln!(out, "number: {}", session.number_masked);
                    }
                    None => {
                        let _ = writeln!(out, "{}", style.err("session not found"));
                    }
                }
            }
            "2" => {
                let _ = actions.add_session();
            }
            "3" => {
                prompt(out, "Session name: ");
                let name = read_line(input).unwrap_or_default();
                actions.connect_session(name.trim());
            }
            "4" => {
                prompt(out, "Session name: ");
                let name = read_line(input).unwrap_or_default();
                match data.disconnect(name.trim()).await {
                    Ok(note) => {
                        let _ = writeln!(out, "{} {note}", style.ok(CHECK));
                    }
                    Err(e) => {
                        let _ = writeln!(out, "{}", style.err(&e));
                    }
                }
            }
            "5" => {
                prompt(out, "Session name: ");
                let name = read_line(input).unwrap_or_default();
                let name = name.trim().to_owned();
                if name.is_empty() {
                    let _ = writeln!(out, "{}", style.err("cancelled: no session named"));
                    continue;
                }
                prompt(out, "Type the session name to confirm: ");
                let typed = read_line(input).unwrap_or_default();
                if typed.trim() == name {
                    actions.delete_session(&name);
                    let _ = writeln!(out, "{} session {name} deleted", style.ok(CHECK));
                } else {
                    let _ = writeln!(
                        out,
                        "{}",
                        style.err("cancelled: the typed name did not match")
                    );
                }
            }
            _ => print_invalid(out, style),
        }
        let _ = out.flush();
    }
}

async fn docs_menu<D: MenuData>(
    data: &D,
    input: &mut impl BufRead,
    out: &mut impl Write,
    style: &Style,
    actions: &dyn MenuActions,
) {
    let settings = data.settings().await;
    let url = docs_url(&settings.api_url);
    let _ = writeln!(out, "{}", style.bold("Documentation"));
    let _ = writeln!(out, "Online docs: {url}");
    let _ = writeln!(out, "Offline docs: docs/mcp-tools.md");
    let _ = writeln!(out, "press o to open in browser, anything else to go back");
    prompt(out, "> ");
    let line = read_line(input).unwrap_or_default();
    if line.trim() == "o" {
        actions.open_docs();
    }
}

async fn messages_menu<D: MenuData>(
    data: &D,
    input: &mut impl BufRead,
    out: &mut impl Write,
    style: &Style,
) {
    let sessions = data.sessions().await;
    let unread = data.unread_by_session().await;
    let _ = writeln!(out, "{}", style.bold("Messages"));
    if sessions.is_empty() {
        let _ = writeln!(out, "no sessions");
        return;
    }
    for (index, session) in sessions.iter().enumerate() {
        let count = unread
            .iter()
            .find(|(name, _)| name == &session.name)
            .map(|(_, count)| *count)
            .unwrap_or(0);
        let _ = writeln!(out, "{}. {} ({count} unread)", index + 1, session.name);
    }
    prompt(out, "Session number (0 back): ");
    let line = read_line(input).unwrap_or_default();
    let picked: usize = match line.trim().parse() {
        Ok(n) => n,
        Err(_) => {
            print_invalid(out, style);
            return;
        }
    };
    if picked == 0 {
        return;
    }
    let session = match sessions.get(picked - 1) {
        Some(session) => session,
        None => {
            print_invalid(out, style);
            return;
        }
    };
    let messages = data.recent_messages(&session.name).await;
    if messages.is_empty() {
        let _ = writeln!(out, "no recent messages");
    } else {
        for line in messages.iter().take(10) {
            let _ = writeln!(out, "{BULLET} {line}");
        }
    }
    let _ = out.flush();
}

async fn mcp_menu<D: MenuData>(
    data: &D,
    input: &mut impl BufRead,
    out: &mut impl Write,
    style: &Style,
) {
    let on = data.mcp_enabled().await;
    let _ = writeln!(out, "{}", style.bold("MCP"));
    let _ = writeln!(out, "status: {}", if on { "on" } else { "off" });
    let _ = writeln!(out, "tool categories:");
    for category in MCP_TOOL_CATEGORIES {
        let _ = writeln!(out, "{BULLET} {category}");
    }
    let _ = writeln!(
        out,
        "tokens: create one with `whandlr token create --scope admin`; tokens are never shown here"
    );
    prompt(out, "e enable, d disable, anything else to go back: ");
    let line = read_line(input).unwrap_or_default();
    let target = match line.trim() {
        "e" => Some(true),
        "d" => Some(false),
        _ => None,
    };
    if let Some(enabled) = target {
        match data.set_mcp(enabled).await {
            Ok(note) => {
                let _ = writeln!(out, "{} {note}", style.ok(CHECK));
            }
            Err(e) => {
                let _ = writeln!(out, "{}", style.err(&e));
            }
        }
    }
    let _ = out.flush();
}

async fn settings_menu<D: MenuData>(
    data: &D,
    input: &mut impl BufRead,
    out: &mut impl Write,
    style: &Style,
) {
    let settings = data.settings().await;
    let _ = writeln!(out, "{}", style.bold("Settings"));
    let _ = writeln!(
        out,
        "expose: {}",
        if settings.lan {
            "LAN (0.0.0.0, HTTPS self-signed)"
        } else {
            "local only (127.0.0.1)"
        }
    );
    let _ = writeln!(out, "port: {}", settings.port);
    let _ = writeln!(out, "api: {}", settings.api_url);
    let _ = writeln!(out, "max sessions: {}", settings.max_sessions);
    let _ = writeln!(out, "1 Change expose");
    let _ = writeln!(out, "2 Change port");
    let _ = writeln!(out, "0 Back");
    prompt(out, "Choose: ");
    let line = read_line(input).unwrap_or_default();
    match line.trim() {
        "1" => {
            let lan = choose_expose_prompt(input, out, style);
            match data.set_expose(lan).await {
                Ok(note) => {
                    let _ = writeln!(out, "{} {note}", style.ok(CHECK));
                }
                Err(e) => {
                    let _ = writeln!(out, "{}", style.err(&e));
                }
            }
        }
        "2" => {
            prompt(out, "Port (1 to 65535): ");
            let raw = read_line(input).unwrap_or_default();
            match raw.trim().parse::<u32>() {
                Ok(n) if (1..=65535).contains(&n) => {
                    let port = u16::try_from(n).unwrap_or(DEFAULT_PORT);
                    match data.set_port(port).await {
                        Ok(note) => {
                            let _ = writeln!(out, "{} {note}", style.ok(CHECK));
                        }
                        Err(e) => {
                            let _ = writeln!(out, "{}", style.err(&e));
                        }
                    }
                }
                _ => {
                    let _ = writeln!(out, "{}", style.err("invalid port"));
                }
            }
        }
        "0" => {}
        _ => print_invalid(out, style),
    }
    let _ = out.flush();
}

async fn doctor_menu<D: MenuData>(
    data: &D,
    out: &mut impl Write,
    style: &Style,
    actions: &dyn MenuActions,
) {
    let _ = writeln!(out, "{}", style.bold("Doctor & logs"));
    let lines = data.doctor().await;
    if lines.is_empty() {
        let _ = writeln!(out, "no doctor results");
    }
    for line in &lines {
        if line.starts_with("ok:") {
            let _ = writeln!(out, "{} {line}", style.ok(CHECK));
        } else {
            let _ = writeln!(out, "{} {line}", style.err(BULLET));
        }
    }
    let logs = actions.tail_logs();
    let _ = writeln!(out, "recent logs:");
    if logs.is_empty() {
        let _ = writeln!(out, "no logs");
    }
    for line in logs.iter().rev().take(20).rev() {
        let _ = writeln!(out, "{}", style.dim(line));
    }
    let _ = out.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn mask_number_only_masks_a_phone_number_jid() {
        assert_eq!(mask_number("6281234567890@s.whatsapp.net"), "6281***890");
        assert_eq!(mask_number("6281234567890:5@s.whatsapp.net"), "6281***890");
        assert_eq!(mask_number("6281234567890"), "6281***890");
        // A non phone number identity has no presentable number,
        // not even masked: its digits are not a phone number.
        assert_eq!(mask_number("27170734866654@lid"), "-");
        assert_eq!(mask_number("120207012345678901@g.us"), "-");
        assert_eq!(mask_number("6281234567890@newsletter"), "-");
        assert_eq!(mask_number("6281234567890@broadcast"), "-");
    }

    struct FakeMenuData {
        recorded: Mutex<Vec<String>>,
        settings_value: MenuSettings,
    }

    impl FakeMenuData {
        fn new() -> Self {
            Self {
                recorded: Mutex::new(Vec::new()),
                settings_value: MenuSettings::default(),
            }
        }

        fn record(&self, entry: String) {
            if let Ok(mut guard) = self.recorded.lock() {
                guard.push(entry);
            }
        }
    }

    impl MenuData for FakeMenuData {
        async fn sessions(&self) -> Vec<MenuSession> {
            vec![
                MenuSession {
                    name: "alpha".to_owned(),
                    state: "online".to_owned(),
                    number_masked: "6281***890".to_owned(),
                },
                MenuSession {
                    name: "beta".to_owned(),
                    state: "offline".to_owned(),
                    number_masked: "6281***111".to_owned(),
                },
            ]
        }

        async fn unread_by_session(&self) -> Vec<(String, usize)> {
            vec![("alpha".to_owned(), 3), ("beta".to_owned(), 2)]
        }

        async fn recent_messages(&self, session: &str) -> Vec<String> {
            vec![format!("chat-a | sender-a | hello from {session}")]
        }

        async fn disconnect(&self, name: &str) -> Result<String, String> {
            self.record(format!("disconnect:{name}"));
            Ok(format!("session {name} stopped"))
        }

        async fn mcp_enabled(&self) -> bool {
            true
        }

        async fn set_mcp(&self, enabled: bool) -> Result<String, String> {
            self.record(format!("set_mcp:{enabled}"));
            Ok("mcp setting saved; applies on next daemon start".to_owned())
        }

        async fn doctor(&self) -> Vec<String> {
            vec![
                "ok: store_open fine".to_owned(),
                "fail: adapter down".to_owned(),
            ]
        }

        async fn settings(&self) -> MenuSettings {
            self.settings_value.clone()
        }

        async fn set_expose(&self, lan: bool) -> Result<String, String> {
            self.record(format!("set_expose:{lan}"));
            Ok("expose setting saved; applies on next daemon start".to_owned())
        }

        async fn set_port(&self, port: u16) -> Result<String, String> {
            self.record(format!("set_port:{port}"));
            Ok("port setting saved; applies on next daemon start".to_owned())
        }
    }

    async fn run_script(script: &str) -> (i32, String, FakeActions, FakeMenuData) {
        run_script_with_actions(
            script,
            FakeActions::with_logs(vec!["log line one".to_owned()]),
        )
        .await
    }

    async fn run_script_with_actions(
        script: &str,
        actions: FakeActions,
    ) -> (i32, String, FakeActions, FakeMenuData) {
        let data = FakeMenuData::new();
        let input = Cursor::new(script.as_bytes().to_vec());
        let mut out: Cursor<Vec<u8>> = Cursor::new(Vec::new());
        let code = run_menu(&data, input, &mut out, Style::plain(), &actions).await;
        let text = String::from_utf8(out.get_ref().clone()).unwrap_or_default();
        (code, text, actions, data)
    }

    async fn run_script_with_stop_code(script: &str, stop_code: i32) -> (i32, String, FakeActions) {
        let data = FakeMenuData::new();
        let actions = FakeActions::default().with_stop_code(stop_code);
        let input = Cursor::new(script.as_bytes().to_vec());
        let mut out: Cursor<Vec<u8>> = Cursor::new(Vec::new());
        let code = run_menu(&data, input, &mut out, Style::plain(), &actions).await;
        let text = String::from_utf8(out.get_ref().clone()).unwrap_or_default();
        (code, text, actions)
    }

    #[tokio::test]
    async fn menu_scripted_navigation_sessions_inspect_and_back() {
        let (code, text, _, _) = run_script("1\n1\nalpha\n0\n7\n\n").await;
        assert_eq!(code, 0);
        assert!(text.contains("alpha"), "session list missing alpha: {text}");
        assert!(text.contains("6281***890"), "masked number missing: {text}");
        assert!(text.contains("Sessions (2)"), "main menu missing: {text}");
    }

    #[tokio::test]
    async fn menu_delete_requires_exact_name() {
        let (_, text, actions, _) = run_script("1\n5\nalpha\nwrong\n0\n7\n\n").await;
        assert_eq!(actions.count("delete_session:alpha"), 0);
        assert!(text.contains("cancelled"), "expected cancellation: {text}");

        let (_, _, actions, _) = run_script("1\n5\nalpha\nalpha\n0\n7\n\n").await;
        assert_eq!(actions.count("delete_session:alpha"), 1);
    }

    #[tokio::test]
    async fn menu_exit_leaves_daemon_running() {
        let (_, _, actions, _) = run_script("7\n\n").await;
        assert_eq!(actions.count("stop_daemon"), 0);

        let (_, _, actions, _) = run_script("7\nn\n").await;
        assert_eq!(actions.count("stop_daemon"), 1);
    }

    #[tokio::test]
    async fn menu_exit_reports_a_refused_daemon_stop() {
        let actions = FakeActions::with_logs(vec!["log line one".to_owned()]).with_stop_code(1);
        let (code, text, actions, _) = run_script_with_actions("7\nn\n", actions).await;
        assert_eq!(actions.count("stop_daemon"), 1);
        assert_ne!(code, 0, "a refused stop must not exit as if it worked");
        assert!(
            text.contains("may still be running"),
            "the menu must tell the operator the daemon may still be running: {text}"
        );

        let (code, _, _, _) = run_script("7\nn\n").await;
        assert_eq!(code, 0, "a stop that succeeds still exits 0");
    }

    #[tokio::test]
    async fn menu_stop_refusal_is_not_a_clean_exit() {
        // A refused stop reports the general error code (1), as a
        // PidNotLockHolder daemon stop does: the menu must return
        // that code instead of 0, so the operator is not told the
        // daemon stopped when it is still running.
        let (code, _, actions) = run_script_with_stop_code("7\nn\n", 1).await;
        assert_eq!(actions.count("stop_daemon"), 1);
        assert_eq!(code, 1, "a refused stop must not exit 0");

        // A clean stop still exits 0.
        let (code, _, _) = run_script_with_stop_code("7\nn\n", 0).await;
        assert_eq!(code, 0);
    }

    #[test]
    fn list_items_unwraps_the_page_envelope() {
        // The live shape of GET /v1/sessions: data is a page object.
        let page = json!({
            "ok": true,
            "data": {
                "items": [{ "id": "alpha" }, { "id": "beta" }],
                "next_cursor": null,
            },
        });
        let items = list_items(&page);
        assert_eq!(items.len(), 2);
        let first = items.first().and_then(|item| field_str(item, &["id"]));
        assert_eq!(first.as_deref(), Some("alpha"));
        let second = items.get(1).and_then(|item| field_str(item, &["id"]));
        assert_eq!(second.as_deref(), Some("beta"));
        // A bare array payload still works.
        let bare = json!({ "ok": true, "data": [{ "id": "alpha" }] });
        assert_eq!(list_items(&bare).len(), 1);
        // A single object payload is one item; scalars yield nothing.
        let single = json!({ "ok": true, "data": { "id": "alpha" } });
        assert_eq!(list_items(&single).len(), 1);
        // An error envelope yields no items, not one phantom entry.
        let error = json!({
            "ok": false,
            "error": { "code": "UNAUTHORIZED", "message": "invalid bearer <redacted>" },
        });
        assert!(list_items(&error).is_empty());
        let scalar = json!({ "ok": true, "data": 42 });
        assert!(list_items(&scalar).is_empty());
    }

    #[test]
    fn menu_dynamic_counts_in_labels() {
        let header = HeaderInfo {
            api_url: "http://127.0.0.1:9741".to_owned(),
            lan: false,
            mcp_on: true,
            tls_fingerprint: None,
        };
        let text = main_menu_text(&Style::plain(), &header, 2, 5);
        assert!(text.contains("Sessions (2)"), "text: {text}");
        assert!(text.contains("Messages (5)"), "text: {text}");
    }

    #[test]
    fn menu_header_shows_the_tls_fingerprint_in_lan_mode() {
        let header = HeaderInfo {
            api_url: "https://127.0.0.1:9741".to_owned(),
            lan: true,
            mcp_on: true,
            tls_fingerprint: Some("AB:CD".to_owned()),
        };
        let text = header_text(&header);
        assert!(
            text.contains("api: https://127.0.0.1:9741 (lan)"),
            "text: {text}"
        );
        assert!(text.contains("tls sha256: AB:CD"), "text: {text}");
    }

    #[test]
    fn menu_snapshot_main_menu_plain() {
        let header = HeaderInfo {
            api_url: "http://127.0.0.1:9741".to_owned(),
            lan: false,
            mcp_on: true,
            tls_fingerprint: None,
        };
        let text = main_menu_text(&Style::plain(), &header, 2, 5);
        let expected =
            "whandlr v0.6.1 | daemon: running | api: http://127.0.0.1:9741 (local) | mcp: on\n\
                        1. Sessions (2)\n\
                        2. Documentation\n\
                        3. Messages (5)\n\
                        4. MCP\n\
                        5. Settings\n\
                        6. Doctor & logs\n\
                        7. Exit\n";
        assert_eq!(text, expected);
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn menu_snapshot_sessions_list_color() {
        let style = Style::with_truecolor(crate::style::ColorMode::Color, true);
        let sessions = vec![MenuSession {
            name: "alpha".to_owned(),
            state: "online".to_owned(),
            number_masked: "6281***890".to_owned(),
        }];
        let text = render_sessions_list(&style, &sessions);
        assert!(
            text.contains("\u{1b}[38;2;33;192;99m"),
            "online must carry the truecolor accent code: {text:?}"
        );
        assert!(text.contains("alpha"));
        let plain = render_sessions_list(&Style::plain(), &sessions);
        assert!(!plain.contains('\u{1b}'));
    }

    #[test]
    fn menu_expose_prompt_default_local() {
        let style = Style::plain();
        let mut input = Cursor::new(b"\n".to_vec());
        let mut out: Vec<u8> = Vec::new();
        let lan = choose_expose_prompt(&mut input, &mut out, &style);
        assert!(!lan, "plain Enter must default to local only");

        let mut input = Cursor::new(b"2\n".to_vec());
        let mut out: Vec<u8> = Vec::new();
        let lan = choose_expose_prompt(&mut input, &mut out, &style);
        assert!(lan, "choice 2 must select LAN");
        let text = String::from_utf8(out).unwrap_or_default();
        assert!(
            text.contains("warning") || text.contains("LAN"),
            "LAN choice must show the security note: {text}"
        );
        assert!(
            text.contains("HTTPS") && text.contains("self-signed"),
            "the LAN note must state the HTTPS self-signed transport: {text}"
        );
        assert!(
            text.contains("trusted network"),
            "the LAN note must keep the trusted network warning: {text}"
        );
    }

    #[tokio::test]
    async fn menu_invalid_choice_reprompts() {
        let (code, text, _, _) = run_script("x\n7\n\n").await;
        assert_eq!(code, 0);
        assert!(text.contains("invalid choice"), "text: {text}");
    }
}
