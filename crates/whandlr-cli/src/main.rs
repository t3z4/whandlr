//! whandlr command line interface.
//!
//! A thin client over the daemon REST and WebSocket surfaces, with a small
//! set of in-process fallbacks (session registry and token management) that
//! operate directly on the local store when no daemon is running.
//!
//! Exit codes: 0 ok, 1 general error, 2 validation, 3 daemon unreachable,
//! 4 rejected (auth, policy, or missing confirmation).
//!
//! Daemon and surface APIs (whandlr-session, whandlr-api, whandlr-ws,
//! whandlr-mcp):
//! - `Daemon::start(DaemonConfig)` is async and returns `Arc<Daemon>`; the
//!   surface routers each take that `Arc`. Local in-process calls use
//!   `Caller::Local`.
//! - REST lives under `/v1` (health, sessions, chats, messages, a single
//!   `/send` endpoint keyed by a `kind` body field, mark-read, allowlist,
//!   writes-enabled, audit) and confirmed sends carry the
//!   `x-whandlr-confirm: true` header plus an `operation_id` body field.
//! - The WebSocket at `/v1/ws` accepts a JSON subscribe message of the form
//!   `{"type":"subscribe","session":"...","since_seq":0}`.

use std::io::{IsTerminal, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::serve::ListenerExt as _;
use clap::{Parser, Subcommand, ValueEnum};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use whandlr_core::{Confirmation, Jid, JidKind, OperationId, OwnInfo, SessionId};
use whandlr_policy::Caller;
use whandlr_session::{
    audit_content_hash, AdapterMode, Daemon, DaemonConfig, OfflineOwnerChange, PairingMethod,
    SessionError,
};
use whandlr_store::{hash_token, AuditEntry, PreviousOwnerRead, Store};

mod menu;
mod spinner;
mod style;
mod tls;
mod update;
mod wizard;

const EXIT_GENERAL: i32 = 1;
const EXIT_VALIDATION: i32 = 2;
const EXIT_NO_DAEMON: i32 = 3;
const EXIT_REJECTED: i32 = 4;

const CONFIRM_HEADER: &str = "x-whandlr-confirm";
const DEFAULT_BIND: &str = "127.0.0.1:9741";
const DEFAULT_API_URL: &str = "http://127.0.0.1:9741";
const PAIR_TIMEOUT_SECS: u64 = 120;

#[derive(Debug)]
struct CliError {
    code: i32,
    message: String,
    // Whether the top-level error report must use a bounded
    // stderr write: only the owner-set cancellation rejection
    // needs it, because a stalled stderr must not block the
    // command's exit after the denial audit. Other errors
    // keep the synchronous write, so a validation failure
    // still explains itself before exiting. Unix-only: the
    // reader and the tests that use it are Unix-only, and a
    // field no Windows path reads would be dead code there.
    #[cfg(unix)]
    bounded: bool,
}

impl CliError {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            #[cfg(unix)]
            bounded: false,
        }
    }
    fn general(message: impl Into<String>) -> Self {
        Self::new(EXIT_GENERAL, message)
    }
    fn validation(message: impl Into<String>) -> Self {
        Self::new(EXIT_VALIDATION, message)
    }
    fn no_daemon(message: impl Into<String>) -> Self {
        Self::new(EXIT_NO_DAEMON, message)
    }
    fn rejected(message: impl Into<String>) -> Self {
        Self::new(EXIT_REJECTED, message)
    }
    /// A rejection whose top-level report uses a bounded
    /// stderr write: the owner-set cancellation, where a
    /// stalled stderr must not block the exit after the audit.
    fn rejected_bounded(message: impl Into<String>) -> Self {
        Self {
            code: EXIT_REJECTED,
            message: message.into(),
            #[cfg(unix)]
            bounded: true,
        }
    }
    /// Mark an existing rejection as bounded: used when a
    /// Ctrl-C is recorded after the rejection was created
    /// but before the guard is dropped, so the top-level
    /// report still uses a bounded write.
    #[cfg(unix)]
    fn bounded(mut self) -> Self {
        self.bounded = true;
        self
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

type CliResult<T> = Result<T, CliError>;

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Adapter {
    Fake,
    Upstream,
}

impl Adapter {
    fn to_mode(self) -> AdapterMode {
        match self {
            Self::Fake => AdapterMode::Fake,
            Self::Upstream => AdapterMode::Upstream,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum TokenScope {
    Admin,
    Session,
}

#[derive(Parser)]
#[command(name = "whandlr", version, about = "WhatsApp backend for AI agents")]
struct Cli {
    /// Print machine readable JSON instead of a human summary.
    #[arg(long, global = true)]
    json: bool,
    /// Data directory (default: $WHANDLR_DATA_DIR or ~/.local/state/whandlr).
    #[arg(long, global = true, value_name = "PATH")]
    data_dir: Option<PathBuf>,
    /// Base URL of the running daemon.
    #[arg(long, global = true)]
    api_url: Option<String>,
    /// Bearer token (default: $WHANDLR_TOKEN or <data-dir>/cli.token).
    #[arg(long, global = true)]
    token: Option<String>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run, stop, or inspect the daemon.
    Daemon {
        #[command(subcommand)]
        action: DaemonCommand,
    },
    /// Pair a session in-process (for a running daemon use `session pair`).
    Pair {
        #[arg(long)]
        session: String,
        #[arg(long, value_enum, default_value = "upstream")]
        adapter: Adapter,
    },
    /// Manage sessions.
    Session {
        #[command(subcommand)]
        action: SessionCommand,
    },
    /// Create or revoke API tokens.
    Token {
        #[command(subcommand)]
        action: TokenCommand,
    },
    /// List chats.
    Chats {
        #[command(subcommand)]
        action: ChatsCommand,
    },
    /// Read and search messages.
    Messages {
        #[command(subcommand)]
        action: MessagesCommand,
    },
    /// List groups.
    Groups {
        #[command(subcommand)]
        action: GroupsCommand,
    },
    /// List contacts.
    Contacts {
        #[command(subcommand)]
        action: ContactsCommand,
    },
    /// Send messages (writes are confirmed and allowlist checked).
    Send {
        #[command(subcommand)]
        action: SendCommand,
    },
    /// Stream live events for a session over WebSocket.
    Events {
        #[arg(long)]
        session: String,
    },
    /// Check local state and daemon health.
    Doctor,
    /// Update the whandlr binary to the latest GitHub release.
    Update,
    /// Read or replace the per-session write allowlist.
    Allowlist {
        #[command(subcommand)]
        action: AllowlistCommand,
    },
    /// Read the audit log.
    Audit {
        #[command(subcommand)]
        action: AuditCommand,
    },
    /// Small daemon utilities: weather, date and time, calculator.
    Util {
        #[command(subcommand)]
        action: UtilCommand,
    },
}

#[derive(Subcommand)]
enum DaemonCommand {
    /// Start the daemon in the foreground.
    #[command(alias = "start")]
    Serve {
        #[arg(long)]
        bind: Option<String>,
        #[arg(long, value_enum, default_value = "upstream")]
        adapter: Adapter,
        // Accepts a bare flag (on) and the explicit =true / =false
        // forms; the menu autostart passes =false when the setting
        // is off.
        #[arg(
            long,
            num_args = 0..=1,
            require_equals = true,
            default_value_t = true,
            default_missing_value = "true",
            value_parser = clap::value_parser!(bool)
        )]
        mcp_enabled: bool,
    },
    /// Stop the daemon started by `daemon serve` (SIGTERM via pid file).
    Stop,
    /// Show daemon health.
    Status,
}

#[derive(Subcommand)]
enum SessionCommand {
    /// Register a new session with the interactive pairing wizard (L3).
    Add {
        id: String,
        #[arg(long)]
        autostart: bool,
    },
    /// Connect a stored, offline session and wait until it is online.
    Connect { id: String },
    /// Re-run the pairing wizard for an existing session (L3).
    Pair { id: String },
    /// List registered sessions.
    List {
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Start a session.
    Start { id: String },
    /// Stop a session.
    Stop { id: String },
    /// Log a session out (requires re-pairing, L4 type-to-confirm).
    Logout {
        id: String,
        #[arg(long)]
        yes: bool,
    },
    /// Remove a session and its local data.
    Remove {
        id: String,
        #[arg(long)]
        yes: bool,
        /// Delete a retained session directory whose session is
        /// already gone, instead of removing a live session.
        #[arg(long)]
        retained_dir: bool,
    },
    /// Show one session.
    Status { id: String },
    /// Show the session identity and the configured owner.
    Identity { id: String },
    /// Show the trusted owner principal bound to a session at pairing time.
    Owner { id: String },
    /// Change the trusted owner principal (local only, L4: type the
    /// new number back to confirm).
    OwnerSet {
        id: String,
        /// The new trusted owner number, international format digits.
        phone: String,
    },
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Create a token. The raw token is printed exactly once.
    Create {
        #[arg(long, value_enum)]
        scope: TokenScope,
        #[arg(long)]
        session: Option<String>,
        /// Also save the token as the local CLI token
        /// (<data-dir>/cli.token, mode 0600), so later CLI commands
        /// authenticate without --token or WHANDLR_TOKEN.
        #[arg(long)]
        save_cli: bool,
    },
    /// Revoke a token given its raw value.
    Revoke {
        /// The raw token value to revoke.
        raw_token: String,
    },
}

#[derive(Subcommand)]
enum ChatsCommand {
    List {
        #[arg(long)]
        session: String,
        #[arg(long)]
        only_unread: bool,
        #[arg(long)]
        query: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        cursor: Option<String>,
    },
}

#[derive(Subcommand)]
enum GroupsCommand {
    List {
        #[arg(long)]
        session: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// List the participants of one group, with their admin flags.
    Participants {
        #[arg(long)]
        session: String,
        #[arg(long)]
        group: String,
        /// Only list the group admins.
        #[arg(long)]
        admins_only: bool,
    },
}

#[derive(Subcommand)]
enum ContactsCommand {
    List {
        #[arg(long)]
        session: String,
        #[arg(long)]
        query: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        cursor: Option<String>,
    },
}

#[derive(Subcommand)]
enum MessagesCommand {
    List {
        #[arg(long)]
        session: String,
        #[arg(long)]
        chat: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        cursor: Option<String>,
    },
    Unread {
        #[arg(long)]
        session: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    Search {
        #[arg(long)]
        session: String,
        #[arg(long)]
        query: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        cursor: Option<String>,
    },
    MarkRead {
        #[arg(long)]
        session: String,
        #[arg(long)]
        chat: String,
    },
    /// Wait for the next new message (standby mode for agents).
    WaitNew {
        #[arg(long)]
        session: String,
        #[arg(long)]
        chat: Option<String>,
        #[arg(long, default_value_t = 30)]
        timeout_secs: u64,
    },
}

#[derive(Subcommand)]
enum SendCommand {
    Text {
        #[arg(long)]
        session: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        text: String,
        /// Confirm the send without an interactive prompt.
        #[arg(long)]
        yes: bool,
    },
    Media {
        #[arg(long)]
        session: String,
        #[arg(long)]
        to: String,
        /// File path relative to the daemon media root.
        #[arg(long)]
        file: String,
        #[arg(long)]
        caption: Option<String>,
        /// Confirm the send without an interactive prompt.
        #[arg(long)]
        yes: bool,
    },
    React {
        #[arg(long)]
        session: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        message: String,
        #[arg(long)]
        emoji: String,
    },
}

#[derive(Subcommand)]
enum UtilCommand {
    /// Weather for a location name or for coordinates.
    Weather {
        #[arg(long)]
        location: Option<String>,
        #[arg(long)]
        lat: Option<f64>,
        #[arg(long)]
        lon: Option<f64>,
    },
    /// Current date and time, optionally in an IANA timezone.
    Datetime {
        #[arg(long)]
        tz: Option<String>,
    },
    /// Evaluate an arithmetic expression.
    Calc {
        /// The expression, for example "2+3*4".
        expression: String,
    },
}

#[derive(Subcommand)]
enum AllowlistCommand {
    List {
        #[arg(long)]
        session: String,
    },
    Set {
        #[arg(long)]
        session: String,
        /// Chat JIDs to allow writes to (replaces the current list).
        entries: Vec<String>,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    List {
        #[arg(long)]
        session: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

fn data_dir(cli: &Cli) -> PathBuf {
    resolve_data_dir(cli.data_dir.as_ref(), |key| std::env::var(key).ok())
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.is_empty())
}

fn resolve_data_dir(
    explicit: Option<&PathBuf>,
    get_env: impl Fn(&str) -> Option<String>,
) -> PathBuf {
    if let Some(dir) = explicit {
        return dir.clone();
    }
    if let Some(dir) = non_empty(get_env("WHANDLR_DATA_DIR")) {
        return PathBuf::from(dir);
    }
    if let Some(home) = non_empty(get_env("HOME")) {
        return PathBuf::from(home).join(".local/state/whandlr");
    }
    // Windows does not set HOME by default; USERPROFILE is its home base.
    if let Some(profile) = non_empty(get_env("USERPROFILE")) {
        return PathBuf::from(profile).join(".local/state/whandlr");
    }
    PathBuf::from(".whandlr")
}

#[cfg(test)]
mod data_dir_tests {
    use super::resolve_data_dir;
    use std::collections::HashMap;
    use std::path::PathBuf;

    fn env_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        move |key| map.get(key).cloned()
    }

    fn state_dir(base: &str) -> PathBuf {
        PathBuf::from(base).join(".local/state/whandlr")
    }

    #[test]
    fn explicit_dir_and_env_override_win_first() {
        let explicit = PathBuf::from("/explicit");
        let env = env_from(&[
            ("WHANDLR_DATA_DIR", "/from-env"),
            ("HOME", "/home/user"),
            ("USERPROFILE", "/users/user"),
        ]);
        assert_eq!(
            resolve_data_dir(Some(&explicit), &env),
            PathBuf::from("/explicit")
        );
        assert_eq!(resolve_data_dir(None, &env), PathBuf::from("/from-env"));
    }

    #[test]
    fn home_wins_over_userprofile() {
        let env = env_from(&[("HOME", "/home/user"), ("USERPROFILE", "/users/user")]);
        assert_eq!(resolve_data_dir(None, &env), state_dir("/home/user"));
    }

    #[test]
    fn userprofile_used_when_home_is_absent() {
        let env = env_from(&[("USERPROFILE", "/users/user")]);
        assert_eq!(resolve_data_dir(None, &env), state_dir("/users/user"));
    }

    #[test]
    fn userprofile_used_when_home_is_empty() {
        let env = env_from(&[("HOME", ""), ("USERPROFILE", "/users/user")]);
        assert_eq!(resolve_data_dir(None, &env), state_dir("/users/user"));
    }

    #[test]
    fn falls_back_to_relative_dir_when_no_home_is_set() {
        let env = env_from(&[]);
        assert_eq!(resolve_data_dir(None, &env), PathBuf::from(".whandlr"));
    }

    #[test]
    fn falls_back_to_relative_dir_when_home_values_are_empty() {
        let env = env_from(&[("HOME", ""), ("USERPROFILE", "")]);
        assert_eq!(resolve_data_dir(None, &env), PathBuf::from(".whandlr"));
    }
}

fn cli_token(cli: &Cli) -> Option<String> {
    if let Some(token) = &cli.token {
        return Some(token.clone());
    }
    if let Ok(token) = std::env::var("WHANDLR_TOKEN") {
        if !token.is_empty() {
            return Some(token);
        }
    }
    let file = data_dir(cli).join("cli.token");
    match read_file_guarded(&file) {
        Ok(raw) => {
            let trimmed = raw.trim().to_owned();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        Err(_) => None,
    }
}

/// Reads a file inside the data dir without ever blocking on or
/// following a plant. A symlink, FIFO, or other non-regular file at
/// a predictable data dir path must not redirect the read or hang
/// the CLI: the metadata check refuses links and non-regular files
/// up front, the open carries O_NOFOLLOW plus O_NONBLOCK from libc
/// so a FIFO swapped in after the check fails instead of blocking,
/// and the opened handle is verified to be a regular file before
/// any byte is read. A missing file is an ordinary error, exactly
/// like `fs::read_to_string`, so callers keep their old fallback.
#[cfg(unix)]
fn read_file_guarded(path: &Path) -> Result<String, String> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("reading {} failed: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "refusing to read {}: the path is a link or not a regular file",
            path.display()
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options
        .open(path)
        .map_err(|e| format!("reading {} failed: {e}", path.display()))?;
    let handle_meta = file
        .metadata()
        .map_err(|e| format!("reading {} failed: {e}", path.display()))?;
    if !handle_meta.is_file() {
        return Err(format!(
            "refusing to read {}: the opened file is not a regular file",
            path.display()
        ));
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|e| format!("reading {} failed: {e}", path.display()))?;
    Ok(raw)
}

#[cfg(not(unix))]
fn read_file_guarded(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("reading {} failed: {e}", path.display()))
}

/// Write the local CLI token file (`<data-dir>/cli.token`). On Unix
/// the file is created with mode 0600, and an existing file is
/// tightened to 0600 as well, because it holds a bearer token.
/// Writes `bytes` to `path` with exactly `mode` permissions,
/// refusing to write through anything that is not a plain regular
/// file owned by this path alone. A symlink or hardlink planted at
/// the path would otherwise redirect the write onto the file it
/// names; a planted FIFO would block the write forever. The
/// destination itself is never opened: an existing destination is
/// refused up front when it is a link, has extra hardlinks, or is
/// not a regular file, and the bytes go to a uniquely named temp
/// file in the same directory, created exclusively with `mode`,
/// verified on its handle, written, and synced. Only then does a
/// rename move the temp file onto the path. Rename replaces the
/// directory entry itself, never the inode a link points at, so a
/// link or hardlink swapped in between the check and the rename
/// cannot receive the bytes or lose its own contents, and a plain
/// regular file that was already there is simply replaced.
/// Every sensitive file the CLI writes goes through here: the CLI
/// token, the daemon pid file, the TLS material, and settings.
#[cfg(unix)]
fn write_file_guarded(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() || meta.nlink() > 1 {
            return Err(format!(
                "refusing to write {}: the path is a link or not a regular file; remove it and retry",
                path.display()
            ));
        }
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_owned());
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        NEXT_TMP.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    options.mode(mode);
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options
        .open(&tmp_path)
        .map_err(|e| format!("writing {} failed: {e}", path.display()))?;
    let written = (|| -> Result<(), String> {
        let handle_meta = file
            .metadata()
            .map_err(|e| format!("checking {} failed: {e}", path.display()))?;
        if !handle_meta.is_file() || handle_meta.nlink() > 1 {
            return Err(format!(
                "refusing to write {}: the opened file is a link or not a regular file",
                path.display()
            ));
        }
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("setting permissions on {} failed: {e}", path.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("writing {} failed: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("writing {} failed: {e}", path.display()))
    })();
    drop(file);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("writing {} failed: {e}", path.display())
    })
}

#[cfg(not(unix))]
fn write_file_guarded(path: &Path, bytes: &[u8], _mode: u32) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("writing {} failed: {e}", path.display()))
}

/// Open `path` as a directory handle bound to the verified inode:
/// O_DIRECTORY plus O_NOFOLLOW, so a symlink at the path fails the
/// open instead of being followed, and the handle keeps naming the
/// same directory no matter how the path is swapped afterwards.
#[cfg(unix)]
fn open_dir_anchored(path: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    options.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            format!("{} is a symlink; refusing to use it", path.display())
        } else {
            format!("opening {} failed: {e}", path.display())
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("checking {} failed: {e}", path.display()))?;
    if !meta.is_dir() {
        return Err(format!(
            "{} is not a directory; refusing to use it",
            path.display()
        ));
    }
    Ok(file)
}

/// Open the subdirectory named by `cname` through the parent
/// directory handle `parent_fd`: openat with O_DIRECTORY plus
/// O_NOFOLLOW, verified to be a directory on its handle. Every
/// operation binds to the parent handle's inode, so a swap of the
/// subdirectory path cannot redirect the result. `Ok(None)` means
/// the subdirectory does not exist.
#[cfg(unix)]
fn open_subdir_at(
    parent_fd: &std::fs::File,
    parent: &Path,
    name: &str,
    cname: &std::ffi::CString,
) -> Result<Option<std::fs::File>, String> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let display = parent.join(name);
    let fd = unsafe {
        libc::openat(
            parent_fd.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        if e.raw_os_error() == Some(libc::ELOOP) {
            return Err(format!(
                "{} is a symlink; refusing to use it",
                display.display()
            ));
        }
        return Err(format!("opening {} failed: {e}", display.display()));
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .map_err(|e| format!("checking {} failed: {e}", display.display()))?;
    if !meta.is_dir() {
        return Err(format!(
            "{} is not a directory; refusing to use it",
            display.display()
        ));
    }
    Ok(Some(file))
}

/// Open the subdirectory `name` of `parent` anchored on the parent
/// directory handle (see `open_subdir_at`). `Ok(None)` means the
/// parent or the subdirectory does not exist.
#[cfg(unix)]
fn open_anchored_subdir(parent: &Path, name: &str) -> Result<Option<std::fs::File>, String> {
    let parent_fd = match open_dir_anchored(parent) {
        Ok(file) => file,
        Err(e) => {
            if std::fs::symlink_metadata(parent).is_err() {
                return Ok(None);
            }
            return Err(e);
        }
    };
    let cname =
        std::ffi::CString::new(name).map_err(|_| format!("invalid directory name {name}"))?;
    open_subdir_at(&parent_fd, parent, name, &cname)
}

/// Create the subdirectory `name` of `parent` when missing and open
/// it anchored on the parent directory handle: mkdirat relative to
/// the handle (an existing entry is fine), then the anchored open
/// of `open_subdir_at`. Operations done through the returned handle
/// bind to its inode, so a later swap of the subdirectory path
/// cannot redirect them outside the parent.
#[cfg(unix)]
fn ensure_anchored_subdir(parent: &Path, name: &str) -> Result<std::fs::File, String> {
    use std::os::unix::io::AsRawFd;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("creating {} failed: {e}", parent.display()))?;
    let parent_fd = open_dir_anchored(parent)?;
    let cname =
        std::ffi::CString::new(name).map_err(|_| format!("invalid directory name {name}"))?;
    let rc = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), cname.as_ptr(), 0o777) };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EEXIST) {
            return Err(format!(
                "creating {} failed: {e}",
                parent.join(name).display()
            ));
        }
    }
    match open_subdir_at(&parent_fd, parent, name, &cname)? {
        Some(file) => Ok(file),
        None => Err(format!(
            "creating {} failed: the directory vanished while it was being opened",
            parent.join(name).display()
        )),
    }
}

/// Write `bytes` to the file `name` inside the anchored directory
/// handle `dir`, with the same discipline as `write_file_guarded`
/// (a planted link, hardlink, or non-regular leaf is refused, and
/// the bytes land in an exclusive temp file that is verified on
/// its handle, written, synced, and renamed over the leaf), except
/// that every step is relative to the directory handle: the leaf
/// check, the temp file, and the rename all bind to the handle's
/// inode, so a swap of the directory path cannot redirect the
/// write outside the anchored directory.
#[cfg(unix)]
fn write_file_in_dir(
    dir: &std::fs::File,
    name: &str,
    display: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), String> {
    use std::ffi::CString;
    use std::io::Write as _;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let dir_fd = dir.as_raw_fd();
    let cname = CString::new(name).map_err(|_| format!("invalid file name {name}"))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(dir_fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc == 0 {
        if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_nlink > 1 {
            return Err(format!(
                "refusing to write {}: the path is a link or not a regular file; remove it and retry",
                display.display()
            ));
        }
    } else {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::ENOENT) {
            return Err(format!("checking {} failed: {e}", display.display()));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
    let tmp_name = format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        NEXT_TMP.fetch_add(1, Ordering::Relaxed)
    );
    let ctmp = CString::new(tmp_name).map_err(|_| "invalid temp file name".to_owned())?;
    let fd = unsafe {
        libc::openat(
            dir_fd,
            ctmp.as_ptr(),
            libc::O_WRONLY
                | libc::O_CREAT
                | libc::O_EXCL
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(format!("writing {} failed: {e}", display.display()));
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let written = (|| -> Result<(), String> {
        let handle_meta = file
            .metadata()
            .map_err(|e| format!("checking {} failed: {e}", display.display()))?;
        if !handle_meta.is_file() || handle_meta.nlink() > 1 {
            return Err(format!(
                "refusing to write {}: the opened file is a link or not a regular file",
                display.display()
            ));
        }
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("setting permissions on {} failed: {e}", display.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("writing {} failed: {e}", display.display()))?;
        file.sync_all()
            .map_err(|e| format!("writing {} failed: {e}", display.display()))
    })();
    drop(file);
    if let Err(e) = written {
        unsafe { libc::unlinkat(dir_fd, ctmp.as_ptr(), 0) };
        return Err(e);
    }
    let rc = unsafe { libc::renameat(dir_fd, ctmp.as_ptr(), dir_fd, cname.as_ptr()) };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::unlinkat(dir_fd, ctmp.as_ptr(), 0) };
        return Err(format!("writing {} failed: {e}", display.display()));
    }
    Ok(())
}

/// Read the file `name` inside the anchored directory handle
/// `dir`, with the same discipline as `read_file_guarded`: the
/// leaf is opened with openat relative to the handle, with
/// O_NOFOLLOW plus O_NONBLOCK so a link or FIFO planted at the
/// leaf fails instead of being followed or blocking, and the
/// opened handle is verified to be a regular file before any byte
/// is read. `Ok(None)` means the leaf does not exist.
#[cfg(unix)]
fn read_file_in_dir(
    dir: &std::fs::File,
    name: &str,
    display: &Path,
) -> Result<Option<String>, String> {
    use std::ffi::CString;
    use std::io::Read as _;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let cname = CString::new(name).map_err(|_| format!("invalid file name {name}"))?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        if e.raw_os_error() == Some(libc::ELOOP) {
            return Err(format!(
                "refusing to read {}: the path is a link or not a regular file",
                display.display()
            ));
        }
        return Err(format!("reading {} failed: {e}", display.display()));
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let handle_meta = file
        .metadata()
        .map_err(|e| format!("reading {} failed: {e}", display.display()))?;
    if !handle_meta.is_file() {
        return Err(format!(
            "refusing to read {}: the opened file is not a regular file",
            display.display()
        ));
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|e| format!("reading {} failed: {e}", display.display()))?;
    Ok(Some(raw))
}

fn write_cli_token_file(dir: &Path, raw: &str) -> CliResult<PathBuf> {
    std::fs::create_dir_all(dir)
        .map_err(|e| CliError::general(format!("creating the data dir failed: {e}")))?;
    let path = dir.join("cli.token");
    // The file holds a bearer token: never write through a link.
    write_file_guarded(&path, format!("{raw}\n").as_bytes(), 0o600).map_err(CliError::general)?;
    Ok(path)
}

fn parse_session(raw: &str) -> CliResult<SessionId> {
    SessionId::new(raw).map_err(|e| CliError::validation(e.to_string()))
}

fn parse_jid(raw: &str) -> CliResult<Jid> {
    Jid::parse(raw).map_err(|e| CliError::validation(e.to_string()))
}

fn url_encode(raw: &str) -> String {
    let mut out = String::new();
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => {
                out.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    out
}

fn value_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Pull the payload out of the standard `{"ok":true,"data":...}` envelope.
fn data_of(value: &Value) -> Value {
    match value.get("data") {
        Some(data) => data.clone(),
        None => value.clone(),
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

fn deep_find_str(value: &Value, keys: &[&str]) -> Option<String> {
    match value {
        Value::Object(map) => {
            for key in keys {
                if let Some(Value::String(text)) = map.get(*key) {
                    return Some(text.clone());
                }
            }
            for child in map.values() {
                if let Some(found) = deep_find_str(child, keys) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => {
            for child in items {
                if let Some(found) = deep_find_str(child, keys) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

/// Extract a session state name from either a plain state string, a
/// `SessionState` JSON object (`{"state":"online", ...}`), or a status
/// object wrapping one.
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

#[derive(Clone)]
struct Rest {
    http: std::sync::Arc<std::sync::OnceLock<reqwest::Client>>,
    base: String,
    token: Option<String>,
    api_url: String,
    data_dir: PathBuf,
}

/// Build the HTTP client for the configured API URL. For an `https://`
/// URL the daemon self-signed certificate from the data dir is added as
/// the only extra trust root; when that file is missing the client
/// refuses with guidance instead of silently trusting any certificate.
fn build_http_client_for(api_url: &str, dir: &Path) -> CliResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder();
    if api_url.starts_with("https://") {
        match tls::load_cert_pem(dir) {
            Some(pem) => {
                let cert = reqwest::Certificate::from_pem(pem.as_bytes()).map_err(|e| {
                    CliError::general(format!(
                        "parsing the daemon TLS certificate at {} failed: {e}",
                        tls::cert_path(dir).display()
                    ))
                })?;
                builder = builder.add_root_certificate(cert);
            }
            None => {
                return Err(CliError::general(format!(
                    "the API URL {api_url} uses HTTPS but no daemon certificate was found at {}; \
                     start the daemon in LAN mode first so it creates one, or check --data-dir",
                    tls::cert_path(dir).display()
                )));
            }
        }
    }
    builder
        .build()
        .map_err(|e| CliError::general(format!("building the HTTP client failed: {e}")))
}

impl Rest {
    /// Build a REST handle. Construction never touches the network or
    /// the TLS material: the HTTP client is built lazily on the first
    /// REST use (see `client`), so a local-only command dispatches
    /// without it and a REST command still gets the exact build
    /// refusal at its first use. The `CliResult` return is kept so
    /// existing call sites do not change; it always succeeds.
    fn new(cli: &Cli) -> CliResult<Self> {
        Ok(Self {
            http: std::sync::Arc::new(std::sync::OnceLock::new()),
            base: configured_api_url(cli).trim_end_matches('/').to_owned(),
            token: cli_token(cli),
            api_url: configured_api_url(cli).to_owned(),
            data_dir: data_dir(cli),
        })
    }

    /// The HTTP client, built on first use. A successful build is
    /// cached; a failed build is not, so the next use retries it:
    /// the daemon can create its certificate after the first
    /// attempt (the menu autostart waits on exactly that), and a
    /// command must see the fresh outcome instead of a stale refusal.
    fn client(&self) -> CliResult<&reqwest::Client> {
        if let Some(client) = self.http.get() {
            return Ok(client);
        }
        match build_http_client_for(&self.api_url, &self.data_dir) {
            Ok(client) => Ok(self.http.get_or_init(|| client)),
            Err(err) => Err(err),
        }
    }

    async fn health_ok(&self) -> bool {
        self.request(reqwest::Method::GET, "/v1/health", None, false)
            .await
            .is_ok()
    }

    /// Probe daemon reachability, reporting a down daemon distinctly
    /// from an unknown one: callers that fall back to the local
    /// registry need to know whether the daemon is known to be down
    /// or its state is unknown, and the outcome is computed once so
    /// the fallback warning reports the error that selected the
    /// fallback instead of retrying the build. Only a refused
    /// connection means down; any other failure (a client that
    /// could not be built, a TLS handshake against a running
    /// daemon, a non-success status) leaves the state unknown.
    async fn health(&self) -> RestHealth {
        let client = match self.client() {
            Ok(client) => client,
            Err(err) => return RestHealth::Unknown(err.message),
        };
        let url = format!("{}/v1/health", self.base);
        match client.get(&url).send().await {
            Ok(response) if response.status().is_success() => RestHealth::Up,
            Ok(response) => RestHealth::Unknown(format!("daemon returned {}", response.status())),
            Err(err) if connection_refused(&err) => RestHealth::Down,
            Err(err) => {
                RestHealth::Unknown(format!("cannot reach the daemon at {}: {err}", self.base))
            }
        }
    }

    async fn require_daemon(&self) -> CliResult<()> {
        // Surface a client build failure (for example a missing
        // daemon certificate for an HTTPS URL) with its own error,
        // instead of reporting the daemon as down: the daemon may be
        // up, only the client cannot be built.
        self.client()?;
        if self.health_ok().await {
            Ok(())
        } else {
            Err(CliError::no_daemon(format!(
                "daemon is not running (no answer at {}); start it with: whandlr daemon serve",
                self.base
            )))
        }
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        confirmed: bool,
    ) -> CliResult<Value> {
        let confirm_value = if confirmed { Some("true") } else { None };
        self.request_with_confirm_value(method, path, body, confirm_value)
            .await
    }

    /// Like `request`, but the `x-whandlr-confirm` header carries an exact
    /// value instead of the boolean form. L4 REST calls must carry the
    /// exact target id (the session id, or the chat JID for chat level
    /// actions); the `"true"` form is only valid for L2 sends and for
    /// session start.
    async fn request_with_confirm_value(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        confirm_value: Option<&str>,
    ) -> CliResult<Value> {
        let url = format!("{}{path}", self.base);
        let mut builder = self.client()?.request(method, &url);
        if let Some(token) = &self.token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        if let Some(value) = confirm_value {
            builder = builder.header(CONFIRM_HEADER, value);
        }
        if let Some(body) = body {
            builder = builder.json(&body);
        }
        let response = builder.send().await.map_err(|e| {
            if e.is_connect() {
                CliError::no_daemon(format!("cannot reach the daemon at {}: {e}", self.base))
            } else {
                CliError::general(format!("request to {url} failed: {e}"))
            }
        })?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|e| CliError::general(format!("reading the daemon response failed: {e}")))?;
        let parsed: Value = match serde_json::from_str(&text) {
            Ok(value) => value,
            Err(_) => Value::String(text.clone()),
        };
        if status.is_success() {
            return Ok(parsed);
        }
        let detail =
            deep_find_str(&parsed, &["message", "error", "detail"]).unwrap_or_else(|| text.clone());
        // Keep the machine readable error code (for example
        // SESSION_EXISTS) in the message: callers such as the wizard's
        // strict create map on it, and it is lost otherwise because the
        // envelope nests it beside the human readable message.
        let detail = match deep_find_str(&parsed, &["code"]) {
            Some(code) if !detail.contains(&code) => format!("{code}: {detail}"),
            _ => detail,
        };
        let message = format!("daemon returned {status}: {detail}");
        match status.as_u16() {
            401 => Err(CliError::rejected(format!(
                "{message}. Hint: create a token with `whandlr token create --scope admin` \
                 and pass it with --token or WHANDLR_TOKEN."
            ))),
            403 | 428 => Err(CliError::rejected(message)),
            400 | 422 => Err(CliError::validation(message)),
            _ => Err(CliError::general(message)),
        }
    }

    /// Whether the daemon honours `?keep_dir=true` on session
    /// removal, from the feature flags in its public health
    /// response. A daemon that predates the flag, or one whose
    /// health response cannot be read, reads as not supporting
    /// it, so the caller refuses rather than risking a full
    /// deletion.
    async fn daemon_supports_keep_dir(&self) -> bool {
        match self.get("/v1/health").await {
            Ok(health) => health_supports_keep_dir(&health),
            Err(_) => false,
        }
    }

    /// Whether the daemon serves the retained-dir deletion route,
    /// from the same health feature flags. A daemon that predates
    /// the flag reads as not supporting it, so the caller refuses
    /// with the upgrade path instead of a bare not found.
    async fn daemon_supports_retained_dir_delete(&self) -> bool {
        match self.get("/v1/health").await {
            Ok(health) => {
                health_supports_feature(&health, whandlr_core::SESSION_REMOVE_RETAINED_DIR_FEATURE)
            }
            Err(_) => false,
        }
    }

    async fn get(&self, path: &str) -> CliResult<Value> {
        self.request(reqwest::Method::GET, path, None, false).await
    }

    async fn post(&self, path: &str, body: Option<Value>, confirmed: bool) -> CliResult<Value> {
        self.request(reqwest::Method::POST, path, body, confirmed)
            .await
    }

    async fn put(&self, path: &str, body: Value) -> CliResult<Value> {
        self.request(reqwest::Method::PUT, path, Some(body), false)
            .await
    }

    async fn post_with_confirm_value(
        &self,
        path: &str,
        body: Option<Value>,
        confirm_value: &str,
    ) -> CliResult<Value> {
        self.request_with_confirm_value(reqwest::Method::POST, path, body, Some(confirm_value))
            .await
    }

    async fn delete_with_confirm_value(&self, path: &str, confirm_value: &str) -> CliResult<Value> {
        self.request_with_confirm_value(reqwest::Method::DELETE, path, None, Some(confirm_value))
            .await
    }
}

/// Whether a `GET /v1/health` body advertises keep-dir session
/// removal: the `data.features` array must contain the flag.
/// Anything else, a missing array, a missing data object, or a
/// non-string entry, reads as unsupported, so a daemon older
/// than the flag is never sent a preservation request it would
/// carry out as a full deletion.
fn health_supports_keep_dir(health: &Value) -> bool {
    health_supports_feature(health, whandlr_core::SESSION_REMOVE_KEEP_DIR_FEATURE)
}

/// Whether a `GET /v1/health` body advertises one feature flag:
/// the `data.features` array must contain it. Anything else, a
/// missing array, a missing data object, or a non-string entry,
/// reads as unsupported.
fn health_supports_feature(health: &Value, flag: &str) -> bool {
    health
        .get("data")
        .and_then(|data| data.get("features"))
        .and_then(Value::as_array)
        .map(|features| {
            features
                .iter()
                .any(|feature| feature.as_str() == Some(flag))
        })
        .unwrap_or(false)
}

fn print_value(cli: &Cli, value: &Value, render: fn(&Value) -> String) {
    if cli.json {
        match serde_json::to_string_pretty(value) {
            Ok(text) => println!("{text}"),
            Err(_) => println!("{value}"),
        }
    } else {
        println!("{}", render(&data_of(value)));
    }
}

fn render_generic(data: &Value) -> String {
    match data {
        Value::String(text) => text.clone(),
        Value::Null => "ok".to_owned(),
        other => match serde_json::to_string_pretty(other) {
            Ok(text) => text,
            Err(_) => other.to_string(),
        },
    }
}

/// The items of a page envelope (`{items, next_cursor}`), or a plain
/// array payload for older shapes.
fn page_items<'a>(data: &'a Value, key: &str) -> Option<Vec<&'a Value>> {
    match data {
        Value::Array(items) => Some(items.iter().collect()),
        Value::Object(_) => match data.get("items").or_else(|| data.get(key)) {
            Some(Value::Array(items)) => Some(items.iter().collect()),
            _ => None,
        },
        _ => None,
    }
}

fn next_cursor_line(data: &Value) -> Option<String> {
    match data.get("next_cursor") {
        Some(Value::String(cursor)) => Some(format!("next cursor: {cursor}")),
        _ => None,
    }
}

fn render_sessions(data: &Value) -> String {
    let items: Vec<&Value> = match page_items(data, "sessions") {
        Some(items) => items,
        None => match data {
            Value::Object(_) => vec![data],
            _ => return render_generic(data),
        },
    };
    if items.is_empty() {
        return "no sessions".to_owned();
    }
    let mut lines = Vec::new();
    for item in items {
        let id = field_str(item, &["id", "session_id"]).unwrap_or_else(|| "?".to_owned());
        let state = state_name(item)
            .or_else(|| field_str(item, &["state"]))
            .unwrap_or_else(|| "?".to_owned());
        let own = field_str(item, &["own_jid"]).unwrap_or_else(|| "-".to_owned());
        let autostart = field_str(item, &["autostart"]).unwrap_or_else(|| "false".to_owned());
        let writes = field_str(item, &["writes_enabled"]).unwrap_or_else(|| "false".to_owned());
        lines.push(format!(
            "{id}  state={state}  own={own}  autostart={autostart}  writes={writes}"
        ));
    }
    if let Some(line) = next_cursor_line(data) {
        lines.push(line);
    }
    lines.join("\n")
}

fn render_chats(data: &Value) -> String {
    let items: Vec<&Value> = match page_items(data, "chats") {
        Some(items) => items,
        None => return render_generic(data),
    };
    if items.is_empty() {
        return "no chats".to_owned();
    }
    let mut lines = Vec::new();
    for item in items {
        let jid = field_str(item, &["jid", "chat_jid"]).unwrap_or_else(|| "?".to_owned());
        let name = field_str(item, &["name", "display_name"]).unwrap_or_else(|| "-".to_owned());
        let unread = field_str(item, &["unread_count"]).unwrap_or_else(|| "0".to_owned());
        let preview = field_str(item, &["last_preview"]).unwrap_or_default();
        lines.push(format!("{jid}  {name}  unread={unread}  {preview}"));
    }
    if let Some(line) = next_cursor_line(data) {
        lines.push(line);
    }
    lines.join("\n")
}

fn render_contacts(data: &Value) -> String {
    let items: Vec<&Value> = match page_items(data, "contacts") {
        Some(items) => items,
        None => return render_generic(data),
    };
    if items.is_empty() {
        return "no contacts".to_owned();
    }
    let mut lines = Vec::new();
    for item in items {
        let jid = field_str(item, &["jid"]).unwrap_or_else(|| "?".to_owned());
        let name = field_str(item, &["display_name", "name"]).unwrap_or_else(|| "-".to_owned());
        lines.push(format!("{jid}  {name}"));
    }
    if let Some(line) = next_cursor_line(data) {
        lines.push(line);
    }
    lines.join("\n")
}

fn render_one_message(item: &Value) -> String {
    let ts = field_str(item, &["timestamp_unix", "ts"]).unwrap_or_else(|| "?".to_owned());
    let sender = field_str(item, &["sender_jid", "sender"]).unwrap_or_else(|| "?".to_owned());
    let body = field_str(item, &["body", "text"]).unwrap_or_else(|| "(no text)".to_owned());
    format!("[{ts}] {sender}: {body}")
}

fn render_messages(data: &Value) -> String {
    let items: Vec<&Value> = match page_items(data, "messages") {
        Some(items) => items,
        None => return render_generic(data),
    };
    if items.is_empty() {
        return "no messages".to_owned();
    }
    let mut lines: Vec<String> = items.iter().map(|item| render_one_message(item)).collect();
    if let Some(line) = next_cursor_line(data) {
        lines.push(line);
    }
    lines.join("\n")
}

fn render_unread(data: &Value) -> String {
    let groups: Vec<&Value> = match data {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => match data.get("chats").or_else(|| data.get("groups")) {
            Some(Value::Array(items)) => items.iter().collect(),
            _ => return render_generic(data),
        },
        _ => return render_generic(data),
    };
    let total = field_str(data, &["total_unread", "total"]);
    let mut lines = Vec::new();
    if let Some(total) = total {
        lines.push(format!("total unread: {total}"));
    }
    for group in groups {
        let chat = group.get("chat").unwrap_or(group);
        let jid = field_str(chat, &["jid", "chat_jid"]).unwrap_or_else(|| "?".to_owned());
        let unread = field_str(chat, &["unread_count"]).unwrap_or_else(|| "?".to_owned());
        lines.push(format!("{jid}  unread={unread}"));
        if let Some(Value::Array(messages)) = group.get("messages") {
            for message in messages {
                lines.push(format!("  {}", render_one_message(message)));
            }
        }
    }
    if lines.is_empty() {
        return "no unread messages".to_owned();
    }
    lines.join("\n")
}

fn render_allowlist(data: &Value) -> String {
    let items: Vec<&Value> = match data {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => match data.get("chats").or_else(|| data.get("allowlist")) {
            Some(Value::Array(items)) => items.iter().collect(),
            _ => return render_generic(data),
        },
        _ => return render_generic(data),
    };
    if items.is_empty() {
        return "allowlist is empty (all writes are refused)".to_owned();
    }
    items
        .iter()
        .map(|item| value_text(item))
        .collect::<Vec<String>>()
        .join("\n")
}

fn render_audit(data: &Value) -> String {
    let items: Vec<&Value> = match data {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => match data.get("entries") {
            Some(Value::Array(items)) => items.iter().collect(),
            _ => return render_generic(data),
        },
        _ => return render_generic(data),
    };
    if items.is_empty() {
        return "no audit entries".to_owned();
    }
    let mut lines = Vec::new();
    for item in items {
        let ts = field_str(item, &["ts_unix", "timestamp_unix"]).unwrap_or_else(|| "?".to_owned());
        let caller = field_str(item, &["caller"]).unwrap_or_else(|| "?".to_owned());
        let action = field_str(item, &["action"]).unwrap_or_else(|| "?".to_owned());
        let target = field_str(item, &["target"]).unwrap_or_else(|| "-".to_owned());
        let decision = field_str(item, &["decision"]).unwrap_or_else(|| "?".to_owned());
        let result = field_str(item, &["result"]).unwrap_or_else(|| "?".to_owned());
        lines.push(format!(
            "[{ts}] {caller} {action} -> {target} decision={decision} result={result}"
        ));
    }
    lines.join("\n")
}

/// Ask for interactive confirmation. Returns `false` without prompting when
/// stdin is not a terminal, so scripted callers must opt in explicitly.
fn confirm_prompt(prompt: &str) -> CliResult<bool> {
    if !std::io::stdin().is_terminal() {
        return Ok(false);
    }
    print!("{prompt}");
    std::io::stdout()
        .flush()
        .map_err(|e| CliError::general(format!("writing the prompt failed: {e}")))?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| CliError::general(format!("reading confirmation failed: {e}")))?;
    let answer = line.trim();
    Ok(answer == "y" || answer == "Y" || answer.eq_ignore_ascii_case("yes"))
}

/// Gate a write behind `--yes` or an interactive prompt. Anything else is a
/// rejection (exit 4), never a silent send.
fn require_confirmation(yes: bool, prompt: &str) -> CliResult<()> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err(CliError::rejected(
            "confirmation required: re-run with --yes to confirm this send",
        ));
    }
    if confirm_prompt(prompt)? {
        Ok(())
    } else {
        Err(CliError::rejected("send cancelled by user"))
    }
}

fn session_record_json(record: &whandlr_store::SessionRecord) -> Value {
    json!({
        "id": record.id.as_str(),
        "own_jid": record.own_jid.as_ref().map(|j| j.as_str()),
        "state": record.state,
        "autostart": record.autostart,
        "writes_enabled": record.writes_enabled,
        "created_unix": record.created_unix,
    })
}

fn open_store(cli: &Cli) -> CliResult<Store> {
    let dir = data_dir(cli);
    std::fs::create_dir_all(&dir)
        .map_err(|e| CliError::general(format!("creating {} failed: {e}", dir.display())))?;
    Store::open(&dir.join("whandlr.db"))
        .map_err(|e| CliError::general(format!("opening the local store failed: {e}")))
}

fn daemon_config(cli: &Cli, adapter: Adapter) -> DaemonConfig {
    let dir = data_dir(cli);
    DaemonConfig {
        data_dir: dir.clone(),
        media_root: dir.join("media"),
        max_sessions: whandlr_core::DEFAULT_MAX_SESSIONS,
        adapter_mode: adapter.to_mode(),
        owner: whandlr_core::OwnerConfig::from_env_value(
            std::env::var("WHANDLR_OWNER_JID").ok().as_deref(),
        ),
        require_session: None,
    }
}

/// Resolves when the daemon should shut down gracefully: Ctrl+C, or
/// on Unix SIGTERM, which is what `daemon stop` and service managers
/// send. Listening only for Ctrl+C left the graceful path (pid file
/// removal, orderly session shutdown) unreachable for a daemon that
/// was stopped instead of interrupted.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match terminate.as_mut() {
                    Some(stream) => {
                        stream.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Create the daemon media root under `dir`, refusing a planted
/// symlink at the media path: creating through it and tightening
/// its mode by path would otherwise land on a directory outside
/// the data dir. On unix the create and the mode tightening bind
/// to an anchored directory handle (see `ensure_anchored_subdir`),
/// so a swap of the media path cannot redirect the chmod onto the
/// link target. The non-unix fallback keeps the path checks, which
/// run before and after the create; a swap landing between the
/// final check and the chmod can still beat those.
#[cfg(unix)]
fn ensure_media_root(dir: &Path) -> CliResult<PathBuf> {
    let media = dir.join("media");
    let handle = ensure_anchored_subdir(dir, "media").map_err(CliError::general)?;
    use std::os::unix::fs::PermissionsExt;
    let _ = handle.set_permissions(std::fs::Permissions::from_mode(0o700));
    Ok(media)
}

#[cfg(not(unix))]
fn ensure_media_root(dir: &Path) -> CliResult<PathBuf> {
    let media = dir.join("media");
    let refuse_symlink = |media: &Path| -> CliResult<()> {
        if let Ok(meta) = std::fs::symlink_metadata(media) {
            if meta.file_type().is_symlink() {
                return Err(CliError::general(format!(
                    "the media root {} is a symlink; refusing to use it",
                    media.display()
                )));
            }
        }
        Ok(())
    };
    refuse_symlink(&media)?;
    std::fs::create_dir_all(&media)
        .map_err(|e| CliError::general(format!("creating the media root failed: {e}")))?;
    refuse_symlink(&media)?;
    Ok(media)
}

async fn cmd_daemon_serve(
    cli: &Cli,
    bind: &str,
    adapter: Adapter,
    mcp_enabled: bool,
) -> CliResult<()> {
    tracing_subscriber::fmt::init();
    let dir = data_dir(cli);
    ensure_media_root(&dir)?;
    let daemon = Daemon::start(daemon_config(cli, adapter))
        .await
        .map_err(|e| CliError::general(format!("starting the daemon failed: {e}")))?;
    let pid_path = dir.join("daemon.pid");
    if let Err(e) = write_file_guarded(&pid_path, std::process::id().to_string().as_bytes(), 0o600)
    {
        tracing::warn!("could not write {}: {e}", pid_path.display());
    }
    // One shutdown broadcast for every long lived surface: when the
    // shutdown signal arrives, the MCP router terminates its SSE
    // sessions and every WebSocket handler closes its socket, so
    // the graceful server shutdown below completes in bounded time
    // instead of waiting for streaming clients to disconnect.
    let (shutdown_tx, _) = tokio::sync::broadcast::channel::<()>(1);
    let app = whandlr_api::router(std::sync::Arc::clone(&daemon))
        .merge(whandlr_ws::router_with_shutdown(
            std::sync::Arc::clone(&daemon),
            shutdown_tx.clone(),
        ))
        .merge(whandlr_mcp::router_with_shutdown(
            std::sync::Arc::clone(&daemon),
            whandlr_mcp::McpConfig {
                enabled: mcp_enabled,
                elicitation_timeout_secs: whandlr_core::CONFIRMATION_TIMEOUT_SECS,
            },
            shutdown_tx.clone(),
        ));
    let signal_tx = shutdown_tx.clone();
    let graceful = async move {
        shutdown_signal().await;
        let _ = signal_tx.send(());
    };
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| CliError::general(format!("binding {bind} failed: {e}")))?;
    let make_service = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
    let served = if tls::serve_scheme(bind) == "http" {
        println!("whandlr {} listening on {bind}", whandlr_core::VERSION);
        axum::serve(listener, make_service)
            .with_graceful_shutdown(graceful)
            .await
            .map_err(|e| CliError::general(format!("serving failed: {e}")))
    } else {
        // LAN binds never serve plaintext: bearer tokens cross the
        // network on every call, so the daemon terminates TLS with its
        // self-signed certificate and prints the fingerprint to pin.
        let material = tls::ensure_tls_material(&dir, bind).map_err(CliError::general)?;
        let config = tls::server_config(&material).map_err(CliError::general)?;
        println!(
            "whandlr {} listening on {bind} (HTTPS, self-signed certificate)",
            whandlr_core::VERSION
        );
        println!("tls certificate: {}", tls::cert_path(&dir).display());
        println!("tls sha256 fingerprint: {}", material.fingerprint);
        axum::serve(
            tls::TlsListener::new(listener, config).tap_io(|_| {}),
            make_service,
        )
        .with_graceful_shutdown(graceful)
        .await
        .map_err(|e| CliError::general(format!("serving failed: {e}")))
    };
    let _ = std::fs::remove_file(&pid_path);
    daemon.shutdown().await;
    served
}

/// What `daemon stop` may do with the pid recorded on disk.
///
/// The pid file survives daemon crashes, and pids are recycled, so the
/// pid alone never authorizes a signal: a pid may only be signalled
/// when the daemon lock for the same data dir is held, which proves a
/// local daemon is actually running, and the pid holds that lock,
/// which proves the recorded pid is the running daemon rather than a
/// stale record left behind while a replacement is still starting.
/// This decision is the unit the regression tests exercise; no test
/// ever signals a real process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DaemonStopDecision {
    /// The lock is held and the pid file names a plausible pid: signal it.
    Signal(i32),
    /// The lock is free, so the pid file is stale: remove it and report
    /// the daemon as not running. Nothing is signalled.
    StalePidFile,
    /// No pid file and no held lock: the daemon is not running.
    NotRunning,
    /// The pid parses but is not positive. A zero or negative pid passed
    /// to `kill` has broadcast semantics, so this is always a refusal.
    CorruptPidFile,
    /// The lock is held but the pid file is missing or unparseable:
    /// report the situation and signal nothing.
    LockHeldWithoutUsablePid,
    /// The lock is held but the pid could not be verified as the
    /// daemon or not, or the lock itself could not be judged:
    /// signal nothing and keep the pid file, so a later stop can
    /// retry once process visibility is restored. An unverified
    /// pid is not proof that the daemon is gone.
    CannotVerify,
    /// The pid file named a different pid by the time stop went to
    /// remove it: a daemon may have started since, so the record
    /// is kept and nothing is reported as not running. The menu
    /// reports this as a refusal, with the retry instructions,
    /// rather than exiting as if the daemon were stopped.
    PidFileReplaced,
    /// The lock is held but the recorded pid does not hold it: a stale
    /// pid file from a previous daemon, or a replacement that has not
    /// published its pid yet. The recorded pid may have been recycled
    /// to an unrelated process, so signal nothing.
    PidNotLockHolder,
}

/// Decide what `daemon stop` may do from the raw pid file contents and
/// whether the daemon lock is held. Pure: no filesystem, no signals.
fn daemon_stop_decision(pid_raw: Option<&str>, lock_held: bool) -> DaemonStopDecision {
    match pid_raw {
        None => {
            if lock_held {
                DaemonStopDecision::LockHeldWithoutUsablePid
            } else {
                DaemonStopDecision::NotRunning
            }
        }
        Some(raw) => match raw.trim().parse::<i32>() {
            Ok(pid) if pid <= 0 => DaemonStopDecision::CorruptPidFile,
            Ok(pid) => {
                if lock_held {
                    DaemonStopDecision::Signal(pid)
                } else {
                    DaemonStopDecision::StalePidFile
                }
            }
            Err(_) => {
                if lock_held {
                    DaemonStopDecision::LockHeldWithoutUsablePid
                } else {
                    DaemonStopDecision::StalePidFile
                }
            }
        },
    }
}

/// Whether `pid` holds the daemon lock for `dir` open, judged
/// strictly: `Some(true)` when a descriptor of the pid names the
/// lock file, `Some(false)` when the pid is readable and none of
/// its descriptors does, and `None` when the check cannot be told
/// (no lock file, no `/proc`, an unreadable descriptor, or a
/// non-Linux target). Only `Some(false)` is a refusal: `None`
/// falls back to the command-line identity check, which is how a
/// pid that cannot be verified is refused without mistaking an
/// unreadable `/proc` for proof the daemon is gone.
///
/// On Linux this inspects `/proc/<pid>/fd` for an entry naming the
/// lock file. Other Unix systems have no `/proc`, so they cannot
/// tell and always yield `None`.
#[cfg(target_os = "linux")]
fn pid_holds_daemon_lock_strict(dir: &std::path::Path, pid: i32) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    let lock_meta = match std::fs::metadata(dir.join("daemon.lock")) {
        Ok(meta) => meta,
        Err(_) => return None,
    };
    let fds = match std::fs::read_dir(format!("/proc/{pid}/fd")) {
        Ok(fds) => fds,
        Err(_) => return None,
    };
    for entry in fds.flatten() {
        match std::fs::metadata(entry.path()) {
            Ok(meta) => {
                if meta.dev() == lock_meta.dev() && meta.ino() == lock_meta.ino() {
                    return Some(true);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // The descriptor closed while we were scanning; it
                // cannot be the lock, so skip it.
            }
            Err(_) => {
                // An unreadable descriptor must not make a live
                // daemon look unlocked: the check cannot tell.
                return None;
            }
        }
    }
    Some(false)
}

/// The same strict holder check on targets without `/proc`: it
/// cannot be told there, so the caller falls back to the
/// command-line identity check.
#[cfg(not(target_os = "linux"))]
fn pid_holds_daemon_lock_strict(_dir: &std::path::Path, _pid: i32) -> Option<bool> {
    None
}

/// A held daemon lock. Dropping it unlocks explicitly instead of
/// only closing the descriptor: flock rides the open file
/// description, so a child forked while the lock is held inherits
/// a duplicate descriptor that would keep a close-only release
/// locked until that child execs or exits, while an explicit
/// unlock releases the lock at once. The descriptor is also
/// close-on-exec (std sets that on every open; the lock opens
/// below name it), so an execed child never carries the lock.
struct DaemonLockGuard(std::fs::File);

impl Drop for DaemonLockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Hold the daemon lock for `dir` without blocking, so stale-record
/// cleanup serializes with daemon startup: while stop holds the lock,
/// a successor cannot take it and publish its pid. Returns the guard
/// while the lock is held; dropping it releases the lock. A
/// missing lock file is created by the open, exactly as the guarded
/// daemon open creates it.
///
/// The open follows the same guarded discipline the CLI writer and
/// the session crate's `open_lock_file_guarded` use: an existing
/// plant that is a symlink, a non-regular file, or a hardlink is
/// refused from the path metadata before any open, the open itself
/// carries O_NOFOLLOW plus O_NONBLOCK so a FIFO swapped in after
/// the check fails instead of blocking the opener forever, and the
/// opened handle is verified regular with exactly one link before
/// the caller may flock it. The file is created with mode 0600 at
/// open time, and an existing file is tightened to 0600 as well:
/// on Linux an exclusive flock can be taken on a read-only
/// descriptor, and a later chmod does not revoke that descriptor,
/// so a lock file left behind with default permissions in a
/// traversable data directory could let another local account hold
/// the daemon's lock and refuse its startup.
#[cfg(unix)]
fn hold_daemon_lock(dir: &std::path::Path) -> Option<DaemonLockGuard> {
    use fs2::FileExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let lock_path = dir.join("daemon.lock");
    if let Ok(meta) = std::fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() || !meta.is_file() || meta.nlink() > 1 {
            return None;
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    options.mode(0o600);
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = options.open(&lock_path).ok()?;
    let handle_meta = file.metadata().ok()?;
    if !handle_meta.is_file() || handle_meta.nlink() > 1 {
        return None;
    }
    let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    file.try_lock_exclusive()
        .ok()
        .map(|()| DaemonLockGuard(file))
}

#[cfg(not(unix))]
fn hold_daemon_lock(dir: &std::path::Path) -> Option<DaemonLockGuard> {
    use fs2::FileExt;
    let lock_path = dir.join("daemon.lock");
    // The same discipline as the Unix open above: refuse a
    // link or other reparse point before opening, and verify
    // the opened handle is a regular file before locking it,
    // or a link in the data directory would redirect the lock
    // to another file. The link count is not exposed by std
    // on Windows, so it is not checked here.
    if let Ok(meta) = std::fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return None;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            // FILE_ATTRIBUTE_REPARSE_POINT: junctions and
            // other reparse points are links too.
            if meta.file_attributes() & 0x400 != 0 {
                return None;
            }
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: open the entry itself,
        // so a link swapped in after the check above cannot be
        // followed to its target.
        options.custom_flags(0x0020_0000);
    }
    let file = options.open(lock_path).ok()?;
    let handle_meta = match file.metadata() {
        Ok(meta) => meta,
        Err(_) => return None,
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT: the opened entry is a
        // link or junction, not the daemon's lock file.
        if handle_meta.file_attributes() & 0x400 != 0 {
            return None;
        }
    }
    if handle_meta.is_file() && file.try_lock_exclusive().is_ok() {
        Some(DaemonLockGuard(file))
    } else {
        None
    }
}

/// Read the local daemon state for `dir` and apply the side effect the
/// decision calls for before any signal: a stale pid file is removed.
/// The removal holds the daemon lock across it, so a successor that
/// takes the lock and publishes its pid in between cannot lose its
/// record to this pathname removal; when the lock cannot be held, the
/// state is re-read instead of deleting a record that may be the
/// successor's. Returns the decision; the caller only signals on
/// [`DaemonStopDecision::Signal`].
fn daemon_stop_plan(dir: &std::path::Path) -> DaemonStopDecision {
    daemon_stop_plan_with(dir, daemon_lock_state, |pid| daemon_pid_identity(dir, pid))
}

/// The stop plan with its two local observations injected, so tests
/// can script them: the daemon lock state, and what a pid
/// identifies as. A signal needs both: a lock that is still held a
/// short delay later, which is how a display probe holding the lock
/// for a moment is told apart from a daemon holding it for its
/// lifetime, and a pid that identifies as the daemon, which is how
/// a stale pid file naming a recycled pid, or a daemon for another
/// dir, is told apart from the daemon itself. A pid that identifies
/// as not the daemon retires the pid file; a pid that cannot be
/// verified keeps it, so refusing an unverified signal and
/// retiring the record stay separate decisions. A lock that cannot
/// be judged never proves the lock is free, so it refuses too.
///
/// Where the lock hold can be told, the recorded pid holding the
/// lock is checked first: a replacement daemon holds the lock
/// while the pid file still names the previous daemon, so a pid
/// that verifiably does not hold it is refused as
/// [`DaemonStopDecision::PidNotLockHolder`] and the record is
/// kept, instead of the identity check retiring it as stale. A pid
/// that verifiably holds the lock is the daemon, so it signals
/// without the command-line check. When the hold cannot be told
/// (no lock file, an unreadable `/proc`, a non-Linux target), the
/// identity check decides, as before.
fn daemon_stop_plan_with(
    dir: &std::path::Path,
    lock_state: impl for<'a> Fn(&'a std::path::Path) -> DaemonLockState,
    pid_identity: impl Fn(i32) -> DaemonIdentity,
) -> DaemonStopDecision {
    let pid_path = dir.join("daemon.pid");
    let raw = read_file_guarded(&pid_path).ok();
    let state = match lock_state(dir) {
        DaemonLockState::Held => {
            std::thread::sleep(std::time::Duration::from_millis(10));
            lock_state(dir)
        }
        other => other,
    };
    let mut decision = match state {
        DaemonLockState::Indeterminate => DaemonStopDecision::CannotVerify,
        DaemonLockState::Held => daemon_stop_decision(raw.as_deref(), true),
        DaemonLockState::Free => daemon_stop_decision(raw.as_deref(), false),
    };
    if let DaemonStopDecision::Signal(pid) = decision {
        match pid_holds_daemon_lock_strict(dir, pid) {
            Some(true) => {}
            Some(false) => decision = DaemonStopDecision::PidNotLockHolder,
            None => {
                decision = match pid_identity(pid) {
                    DaemonIdentity::IsDaemon => DaemonStopDecision::Signal(pid),
                    DaemonIdentity::NotDaemon => DaemonStopDecision::StalePidFile,
                    DaemonIdentity::Unknown => DaemonStopDecision::CannotVerify,
                };
            }
        }
    }
    if decision == DaemonStopDecision::StalePidFile {
        if let Some(raw) = raw.as_deref() {
            // The removal is decided by the same read that gates
            // it: if the record changed since the plan read it, a
            // daemon may have started since, so the plan refuses
            // rather than reporting that no daemon is running.
            // A record that is already gone needs no removal.
            match remove_pid_file_if_unchanged(dir, raw) {
                PidFileRemoval::Removed | PidFileRemoval::Missing => {}
                PidFileRemoval::Replaced => {
                    decision = DaemonStopDecision::PidFileReplaced;
                }
            }
        }
    }
    decision
}

/// What removing the pid file did: it held `expected` and was
/// removed, it was already gone, or it named a different pid by
/// then, or the removal could not be carried out, and was kept.
/// Only a confirmed absence reads as missing: any other read
/// failure keeps the record, so a pid file replaced by a
/// directory, or unreadable for another reason, is never
/// reported as a removed stale record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PidFileRemoval {
    Removed,
    Missing,
    Replaced,
}

/// Remove the pid file only if it still holds `expected`: a new
/// daemon may have published its own pid there since the plan read
/// it, and unlinking then would orphan the new daemon's record.
/// The reread and the unlink run under the daemon lock, so a
/// daemon starting between them cannot publish a record that the
/// unlink then destroys: it blocks on the lock until the removal
/// is done, and its start retries briefly. If the lock cannot be
/// held, the record is left in place. Returns what happened, so
/// the caller can tell a retired record from one that was kept.
fn remove_pid_file_if_unchanged(dir: &std::path::Path, expected: &str) -> PidFileRemoval {
    let pid_path = dir.join("daemon.pid");
    // The lock is the guarded daemon-lock acquisition, not a plain
    // open: a lock path replaced by a symlink between the plan's
    // probe and this cleanup must not lend another file's lock as
    // authority to retire the record. A refused lock keeps it.
    let Some(lock_file) = hold_daemon_lock(dir) else {
        return PidFileRemoval::Replaced;
    };
    let outcome = match read_file_guarded(&pid_path) {
        Ok(current) if current.trim() == expected.trim() => {
            if std::fs::remove_file(&pid_path).is_ok() {
                PidFileRemoval::Removed
            } else {
                PidFileRemoval::Replaced
            }
        }
        Ok(_) => PidFileRemoval::Replaced,
        Err(_) => match std::fs::symlink_metadata(&pid_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PidFileRemoval::Missing,
            _ => PidFileRemoval::Replaced,
        },
    };
    drop(lock_file);
    outcome
}

/// What a failed signal to the daemon established: the process
/// is gone, the process is alive but the caller may not signal
/// it, or the signal failed for another reason. Only absence
/// proves the pid file is stale; any other failure keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(unix)]
enum SignalFailure {
    Absent,
    Denied,
    Other(i32),
}

/// Whether a `kill` errno proves the target is gone, proves it is
/// alive but unsignallable, or says neither: `ESRCH` is absence,
/// `EPERM` is a live process the caller may not signal.
#[cfg(unix)]
fn signal_failure_for_errno(errno: i32) -> SignalFailure {
    if errno == libc::ESRCH {
        SignalFailure::Absent
    } else if errno == libc::EPERM {
        SignalFailure::Denied
    } else {
        SignalFailure::Other(errno)
    }
}

/// Deliver `SIGTERM` to the daemon, classifying a failure by its
/// errno: a process the caller cannot signal is still running.
#[cfg(unix)]
fn daemon_send_sigterm(pid: i32) -> Result<(), SignalFailure> {
    let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
    if rc == 0 {
        return Ok(());
    }
    Err(signal_failure_for_errno(
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
    ))
}

/// The error for a signal that proved the recorded daemon is
/// gone, from what removing its pid file did: a record replaced
/// since the plan read it means a daemon may have started since,
/// so the stop is refused with retry guidance instead of
/// reporting that no daemon is running. The menu maps only the
/// confirmed-absence error to a zero exit. Unix only: the signal
/// path that calls it does not exist on other platforms.
#[cfg(unix)]
fn daemon_stop_absent_error(pid: i32, removal: PidFileRemoval) -> CliError {
    match removal {
        PidFileRemoval::Replaced => CliError::general(
            "the pid file changed while stop was checking it, so it was kept; a daemon may have started since, retry `whandlr daemon stop`",
        ),
        PidFileRemoval::Removed => CliError::no_daemon(format!(
            "daemon process {pid} is not running (removed the stale pid file)"
        )),
        PidFileRemoval::Missing => {
            CliError::no_daemon(format!("daemon process {pid} is not running"))
        }
    }
}

fn cmd_daemon_stop(cli: &Cli) -> CliResult<()> {
    let dir = data_dir(cli);
    let pid_path = dir.join("daemon.pid");
    match daemon_stop_plan(&dir) {
        DaemonStopDecision::Signal(pid) => {
            #[cfg(unix)]
            {
                match daemon_send_sigterm(pid) {
                    Ok(()) => {
                        println!("sent SIGTERM to the whandlr daemon (pid {pid})");
                        Ok(())
                    }
                    Err(SignalFailure::Absent) => {
                        let removal = remove_pid_file_if_unchanged(&dir, &pid.to_string());
                        Err(daemon_stop_absent_error(pid, removal))
                    }
                    Err(SignalFailure::Denied) => Err(CliError::general(format!(
                        "cannot signal the daemon (pid {pid}): permission denied; it is still running, stop it with Ctrl-C in its terminal"
                    ))),
                    Err(SignalFailure::Other(errno)) => Err(CliError::general(format!(
                        "could not signal the daemon (pid {pid}): kill failed ({errno}); the pid file was kept"
                    ))),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = pid;
                Err(CliError::general(
                    "daemon stop is only supported on unix in 0.6.1; stop the daemon with Ctrl-C instead",
                ))
            }
        }
        DaemonStopDecision::StalePidFile => Err(CliError::no_daemon(
            "daemon is not running (the pid file was stale)",
        )),
        DaemonStopDecision::NotRunning => Err(CliError::no_daemon(
            "daemon is not running (no pid file found; it may have been started outside `whandlr daemon serve`)",
        )),
        DaemonStopDecision::CorruptPidFile => Err(CliError::general(format!(
            "pid file {} is corrupt",
            pid_path.display()
        ))),
        DaemonStopDecision::LockHeldWithoutUsablePid => Err(CliError::general(
            "a daemon appears to be running (its lock is held) but the pid file is missing or corrupt, so no process was signalled; stop the daemon with Ctrl-C in its terminal",
        )),
        DaemonStopDecision::CannotVerify => Err(CliError::general(
            "a daemon appears to be running (its lock is held) but its process could not be verified, so no process was signalled and the pid file was kept; stop the daemon with Ctrl-C in its terminal",
        )),
        DaemonStopDecision::PidFileReplaced => Err(CliError::general(
            "the pid file changed while stop was checking it, so it was kept; a daemon may have started since, retry `whandlr daemon stop`",
        )),
        DaemonStopDecision::PidNotLockHolder => Err(CliError::general(
            "a daemon appears to be running (its lock is held) but the recorded pid does not hold the lock, so no process was signalled; try again once the daemon has finished starting, or stop it with Ctrl-C in its terminal",
        )),
    }
}

async fn cmd_daemon_status(cli: &Cli, rest: &Rest) -> CliResult<()> {
    // Keep the client build refusal: `daemon status` reports on the
    // daemon over REST, so a missing daemon certificate is its error,
    // not a "daemon is not running" line.
    rest.client()?;
    match rest.get("/v1/health").await {
        Ok(value) => {
            if cli.json {
                print_value(cli, &value, render_generic);
            } else {
                println!("daemon is running at {}", configured_api_url(cli));
                println!("{}", render_generic(&data_of(&value)));
            }
            Ok(())
        }
        Err(_) => Err(CliError::no_daemon(format!(
            "daemon is not running (no answer at {})",
            configured_api_url(cli)
        ))),
    }
}

async fn cmd_pair(cli: &Cli, session: &str, adapter: Adapter) -> CliResult<()> {
    // Same gates as the pairing wizard (`session add` / `session pair`):
    // pairing is L3 session sensitive, local and interactive only, and
    // pairing payloads are never handed out in JSON mode.
    if wizard::wizard_rejects_json(cli.json) {
        return Err(CliError::rejected(
            "the pairing wizard does not support --json; run it in an interactive terminal",
        ));
    }
    wizard::ensure_interactive(std::io::stdin().is_terminal()).map_err(CliError::rejected)?;
    let sid = parse_session(session)?;
    let daemon = Daemon::start(daemon_config(cli, adapter))
        .await
        .map_err(|e| {
            CliError::rejected(format!(
                "could not start an in-process daemon ({e}). If the main daemon is already \
             running it holds the session lock; pair through it with \
             `whandlr session pair <name>`, or stop it first and run pair again."
            ))
        })?;
    if daemon.session_status(&Caller::Local, &sid).is_err() {
        daemon
            .create_session(&Caller::Local, sid.clone(), false)
            .map_err(|e| CliError::general(format!("creating session {sid} failed: {e}")))?;
    }
    let start = daemon
        .pair_session(&Caller::Local, &sid)
        .await
        .map_err(|e| CliError::general(format!("pairing session {sid} failed: {e}")))?;
    // The caller is local, so the pairing payload must be present.
    let info = start.pairing.ok_or_else(|| {
        CliError::general(format!(
            "pairing session {sid} returned no pairing payload for a local caller"
        ))
    })?;
    match &info.qr {
        Some(qr) => {
            let rendered = wizard::render_qr_ascii(qr).map_err(CliError::general)?;
            println!("Scan this QR code with WhatsApp on your phone:");
            println!("{rendered}");
        }
        None => println!("QR payload: (none reported by the adapter)"),
    }
    match &info.code {
        Some(code) => println!("Pairing code: {code}"),
        None => println!("Pairing code: (none reported by the adapter)"),
    }
    println!("waiting up to {PAIR_TIMEOUT_SECS}s for session {sid} to come online");
    // This wait is not the wizard's, so it owns its own Ctrl-C handling:
    // the select on ctrl_c below is the single listener here and it
    // produces the same Cancelled outcome `wait_online` callers use.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(PAIR_TIMEOUT_SECS);
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut outcome = WaitOutcome::TimedOut;
    while tokio::time::Instant::now() < deadline {
        if let Ok(view) = daemon.session_status(&Caller::Local, &sid) {
            if view.state.name() == "online" {
                outcome = WaitOutcome::Online;
                break;
            }
        }
        tokio::select! {
            _ = &mut ctrl_c => {
                outcome = WaitOutcome::Cancelled;
                break;
            }
            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
    }
    daemon.shutdown().await;
    match outcome {
        WaitOutcome::Online => {
            println!("session {sid} is online");
            Ok(())
        }
        WaitOutcome::TimedOut => Err(CliError::general(format!(
            "session {sid} did not come online within {PAIR_TIMEOUT_SECS}s"
        ))),
        WaitOutcome::Cancelled => Err(CliError::rejected("pairing cancelled")),
    }
}

fn prompt_line(prompt: &str) -> CliResult<String> {
    print!("{prompt}");
    std::io::stdout()
        .flush()
        .map_err(|e| CliError::general(format!("writing the prompt failed: {e}")))?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| CliError::general(format!("reading input failed: {e}")))?;
    Ok(line)
}

/// `prompt_line` against an explicit line source instead of the
/// process stdin. Multi prompt flows (the pairing wizard) read every
/// answer through one shared reader, and tests script the answers
/// through a cursor instead of a terminal.
fn prompt_line_from(input: &mut impl std::io::BufRead, prompt: &str) -> CliResult<String> {
    print!("{prompt}");
    std::io::stdout()
        .flush()
        .map_err(|e| CliError::general(format!("writing the prompt failed: {e}")))?;
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|e| CliError::general(format!("reading input failed: {e}")))?;
    Ok(line)
}

/// L4 gate: `--yes`, or typing the exact session name in a terminal.
/// Anything else is a rejection (exit 4), never a silent destructive run.
fn require_type_name_confirmation(yes: bool, name: &str, label: &str) -> CliResult<()> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err(CliError::rejected(format!(
            "{label} is L4 destructive: re-run with --yes or confirm by typing \
             the session name in an interactive terminal"
        )));
    }
    let line = prompt_line("Type the session name to confirm: ")?;
    if wizard::confirm_type_name(&line, name) {
        Ok(())
    } else {
        Err(CliError::rejected("cancelled"))
    }
}

fn session_dir_path(cli: &Cli, sid: &SessionId) -> PathBuf {
    data_dir(cli).join("sessions").join(sid.as_str())
}

#[cfg(unix)]
fn set_session_db_private(cli: &Cli, sid: &SessionId) {
    let db = session_dir_path(cli, sid).join("session.db");
    chmod_session_db_private(&db);
}

#[cfg(unix)]
fn chmod_session_db_private(db: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let meta = match std::fs::symlink_metadata(db) {
        Ok(meta) => meta,
        Err(_) => return false,
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        eprintln!(
            "warning: skipping permissions change for {}: the path is a link or not a regular file",
            db.display()
        );
        return false;
    }
    std::fs::set_permissions(db, std::fs::Permissions::from_mode(0o600)).is_ok()
}

#[cfg(not(unix))]
fn set_session_db_private(cli: &Cli, sid: &SessionId) {
    let _ = (cli, sid);
}

/// Whether the local daemon lock for `dir` is currently held. This is
/// the same lock `Daemon::start` takes on `<data dir>/daemon.lock`:
/// probing it with a non blocking exclusive lock succeeds only when no
/// daemon holds it. The probe file is opened without creating it, so a
/// missing lock file simply means no daemon ever started for this data
/// dir. Probing never touches the network, so an unrelated service
/// answering on the configurable API URL cannot false positive here.
fn daemon_lock_held(dir: &std::path::Path) -> bool {
    use fs2::FileExt;
    let lock_path = dir.join("daemon.lock");
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
    {
        Ok(file) => file,
        Err(_) => return false,
    };
    match file.try_lock_exclusive() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(_) => true,
    }
}

/// The daemon lock state for `dir`, in three values instead of the
/// boolean `daemon_lock_held` gives its other callers. `Held` and
/// `Indeterminate` both mean a caller must not proceed as if no
/// daemon were involved, but they are kept distinct so the reason
/// stays visible: `Indeterminate` is a lock file that exists yet
/// cannot be judged, because it is a link, is multiply hard
/// linked, or is not a regular file (the shapes the guarded
/// daemon open refuses), or because opening it fails for a
/// reason other than simple absence. Only a missing lock file,
/// or a lock that probes free, is `Free`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonLockState {
    Held,
    Free,
    Indeterminate,
}

fn daemon_lock_state(dir: &std::path::Path) -> DaemonLockState {
    use fs2::FileExt;
    let lock_path = dir.join("daemon.lock");
    match std::fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return DaemonLockState::Indeterminate;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 {
                    return DaemonLockState::Indeterminate;
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return DaemonLockState::Free;
        }
        Err(_) => return DaemonLockState::Indeterminate,
    }
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return DaemonLockState::Free;
        }
        Err(_) => return DaemonLockState::Indeterminate,
    };
    match file.try_lock_exclusive() {
        Ok(()) => {
            let _ = file.unlock();
            DaemonLockState::Free
        }
        Err(_) => DaemonLockState::Held,
    }
}

/// Whether the pid recorded in `<data dir>/daemon.pid` names a live
/// process. A stale pid file (dead pid, corrupt contents, missing file)
/// is not a running daemon.
fn daemon_pid_alive(dir: &std::path::Path) -> bool {
    let raw = match read_file_guarded(&dir.join("daemon.pid")) {
        Ok(raw) => raw,
        Err(_) => return false,
    };
    let pid: i32 = match raw.trim().parse() {
        Ok(pid) => pid,
        Err(_) => return false,
    };
    #[cfg(unix)]
    {
        // A direct signal check, not a subprocess: the caller may
        // hold the daemon lock while asking, and a spawned `kill`
        // waits without a timeout, so a stalled spawn could eat
        // the startup retry budget. Only a delivered signal (0)
        // counts as alive, matching the old `kill -0` exit status.
        unsafe { libc::kill(pid, 0) == 0 }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Whether a process command line identifies a whandlr daemon
/// serve invocation: after skipping the global options the CLI
/// accepts before its subcommand, the next two arguments are
/// `daemon` and `serve` (or its `start` alias). The menu starts
/// the daemon with global options first, and the global options
/// may also sit between `daemon` and `serve`, because clap
/// accepts them at any level, so both positions are skipped with
/// the same rules. The option list here must match the global
/// options on [`Cli`]: `--json` takes no value, while
/// `--data-dir`, `--api-url`, and `--token` take one, either
/// separate or as an `=value` form.
fn daemon_args_are_daemon_serve(args: &[String]) -> bool {
    let mut args = args.iter();
    // The binary itself.
    if args.next().is_none() {
        return false;
    }
    let mut args = args.peekable();
    skip_global_options(&mut args);
    if !matches!(args.next().map(String::as_str), Some("daemon")) {
        return false;
    }
    skip_global_options(&mut args);
    matches!(
        args.next().map(String::as_str),
        Some("serve") | Some("start")
    )
}

/// Skip the leading global options of [`Cli`] in an argument
/// list: `--json` takes no value, `--data-dir`, `--api-url`, and
/// `--token` take one, either separate or as an `=value` form.
/// Stops at the first argument that is not a global option, or
/// when the list runs out, including when a value-taking option
/// has no value after it.
fn skip_global_options(args: &mut std::iter::Peekable<std::slice::Iter<'_, String>>) {
    loop {
        match args.peek().map(|arg| arg.as_str()) {
            Some("--json") => {
                args.next();
            }
            Some("--data-dir") | Some("--api-url") | Some("--token") => {
                args.next();
                if args.next().is_none() {
                    return;
                }
            }
            Some(arg)
                if arg.starts_with("--data-dir=")
                    || arg.starts_with("--api-url=")
                    || arg.starts_with("--token=") =>
            {
                args.next();
            }
            _ => break,
        }
    }
}

/// Parse a KERN_PROCARGS2 buffer into argument strings: a native
/// endian int argc, then the saved executable path and its NUL
/// padding, then that many NUL terminated argument strings. The
/// environment block follows the arguments and is ignored. The
/// path and padding are skipped exactly as Apple's `ps` does in
/// `getproclline`: without that step the path and the padding
/// read as arguments and a live daemon is not recognised. Only
/// macOS fills such a buffer, but the parser stays ungated so its
/// tests run on every platform.
#[cfg(any(target_os = "macos", test))]
fn daemon_parse_procargs2(buffer: &[u8]) -> Option<Vec<String>> {
    let first = buffer.get(..4)?;
    let argc = i32::from_ne_bytes(first.try_into().ok()?);
    if argc <= 0 {
        return None;
    }
    let mut rest = buffer.get(4..)?;
    // Skip the saved executable path, up to and past its NUL.
    let path_end = rest.iter().position(|byte| *byte == 0)?;
    rest = rest.get(path_end + 1..)?;
    // Skip the NUL padding between the path and argv.
    let first_arg = rest.iter().position(|byte| *byte != 0)?;
    rest = rest.get(first_arg..)?;
    let mut args = Vec::with_capacity(argc as usize);
    for _ in 0..argc {
        let end = rest.iter().position(|byte| *byte == 0)?;
        args.push(String::from_utf8_lossy(rest.get(..end)?).into_owned());
        rest = rest.get(end + 1..)?;
    }
    Some(args)
}

/// The command line of `pid` on macOS, from KERN_PROCARGS2 via
/// sysctl: the only native source that keeps argument boundaries,
/// which `ps` output cannot, so a data dir with a space in it
/// still reads as one value. Returns `None` when the process
/// cannot be read.
#[cfg(target_os = "macos")]
fn daemon_cmdline_args_macos(pid: i32) -> Option<Vec<String>> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as libc::c_int];
    let mib_len = mib.len() as libc::c_uint;
    let mut size: libc::size_t = 0;
    // First call with no buffer learns the size needed.
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib_len,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    let mut buffer = vec![0u8; size];
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib_len,
            buffer.as_mut_ptr().cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    buffer.truncate(size);
    daemon_parse_procargs2(&buffer)
}

/// Split a Linux /proc/<pid>/cmdline buffer into argument
/// strings: the kernel NUL-terminates every argument including
/// the last, so only that trailing terminator is dropped and
/// interior empty arguments keep their positions. An explicit
/// empty option value such as `--token ""` must still read as a
/// value, or the daemon serve after it is not recognised.
#[cfg(target_os = "linux")]
fn daemon_parse_cmdline(cmdline: &[u8]) -> Vec<String> {
    let bytes: &[u8] = cmdline.strip_suffix(&[0]).unwrap_or(cmdline);
    if bytes.is_empty() {
        return Vec::new();
    }
    bytes
        .split(|byte| *byte == 0)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect()
}

/// The command line of `pid`, as argument strings. On Linux it
/// comes from /proc, where arguments are NUL separated and exact;
/// on macOS it comes from KERN_PROCARGS2, which also keeps
/// argument boundaries; elsewhere on Unix it comes from `ps`,
/// which joins arguments with spaces, so a value with a space in
/// it cannot be recovered there. Returns `None` when the process
/// cannot be read.
#[cfg(unix)]
fn daemon_cmdline_args(pid: i32) -> Option<Vec<String>> {
    #[cfg(target_os = "linux")]
    {
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        Some(daemon_parse_cmdline(&cmdline))
    }
    #[cfg(target_os = "macos")]
    {
        daemon_cmdline_args_macos(pid)
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    {
        let output = std::process::Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "args="])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let args = text.lines().next()?;
        Some(args.split_whitespace().map(str::to_owned).collect())
    }
}

/// What the lock-holder inspection establishes for `pid` on
/// Linux: the pid holds the exclusive flock on the daemon lock
/// file for `dir` (IsDaemon), it holds no flock at all
/// (NotDaemon), or the inspection could not tell (Unknown). The
/// exact match compares device and inode from /proc/locks
/// (device numbers there are hex, the inode decimal). When no
/// entry matches yet the pid holds a flock write elsewhere, the
/// device mapping itself may be off, Btrfs subvolumes report a
/// different device from stat than the lock table does, so the
/// holder's open descriptors are checked as well. Neither fact
/// alone binds the holder: a stale pid naming another daemon can
/// hold the target file open without locking it, while a
/// different process holds the target flock. Only a flock entry
/// naming this file's inode, on a descriptor that names this
/// file, identifies the daemon; a flock elsewhere with no such
/// descriptor is not the daemon, and anything else stays unknown.
#[cfg(target_os = "linux")]
fn daemon_pid_lock_identity(dir: &std::path::Path, pid: i32) -> DaemonIdentity {
    use std::os::unix::fs::MetadataExt;
    let meta = match std::fs::metadata(dir.join("daemon.lock")) {
        Ok(meta) => meta,
        Err(_) => return DaemonIdentity::Unknown,
    };
    let locks = match std::fs::read_to_string("/proc/locks") {
        Ok(locks) => locks,
        Err(_) => return DaemonIdentity::Unknown,
    };
    let want_major = u64::from(libc::major(meta.dev()));
    let want_minor = u64::from(libc::minor(meta.dev()));
    let want_ino = meta.ino();
    if daemon_locks_hold_pid(&locks, pid, want_major, want_minor, want_ino) {
        DaemonIdentity::IsDaemon
    } else if daemon_locks_pid_holds_flock(&locks, pid) {
        let flock_on_target = daemon_locks_pid_flock_ino(&locks, pid, want_ino);
        match (
            flock_on_target,
            daemon_pid_has_fd_for(pid, &dir.join("daemon.lock")),
        ) {
            (true, Some(true)) => DaemonIdentity::IsDaemon,
            (_, Some(false)) => DaemonIdentity::NotDaemon,
            _ => DaemonIdentity::Unknown,
        }
    } else {
        DaemonIdentity::NotDaemon
    }
}

/// Whether any open descriptor of `pid` names the file at
/// `path`, by the descriptor's own target path. Returns `None`
/// when the descriptor list cannot be read, or when a descriptor
/// names the file with a deleted marker, so a file unlinked
/// since the descriptor was opened never counts as a match.
#[cfg(target_os = "linux")]
fn daemon_pid_has_fd_for(pid: i32, path: &std::path::Path) -> Option<bool> {
    let target = std::fs::canonicalize(path).ok()?;
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
    let mut found = false;
    for fd in fds.flatten() {
        let link = match std::fs::read_link(fd.path()) {
            Ok(link) => link,
            Err(_) => continue,
        };
        let link = link.to_string_lossy();
        if let Some(base) = link.strip_suffix(" (deleted)") {
            if base == target.to_string_lossy() {
                return None;
            }
        } else if link == target.to_string_lossy() {
            found = true;
        }
    }
    Some(found)
}

/// Whether the lock table holds any FLOCK WRITE entry for `pid`,
/// whatever file it is on. Pure, so the fallback is testable
/// without a live lock holder.
#[cfg(target_os = "linux")]
fn daemon_locks_pid_holds_flock(locks: &str, pid: i32) -> bool {
    locks.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.get(1) != Some(&"FLOCK") || fields.get(3) != Some(&"WRITE") {
            return false;
        }
        matches!(
            fields.get(4).and_then(|pid| pid.parse::<i32>().ok()),
            Some(lock_pid) if lock_pid == pid
        )
    })
}

/// Whether the lock table holds a FLOCK WRITE entry for `pid`
/// whose inode is `want_ino`, whatever device it reports. Pure,
/// so the inode binding is testable without a live lock holder.
/// The inode alone never identifies a file across devices, so
/// callers pair it with the descriptor check.
#[cfg(target_os = "linux")]
fn daemon_locks_pid_flock_ino(locks: &str, pid: i32, want_ino: u64) -> bool {
    locks.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.get(1) != Some(&"FLOCK") || fields.get(3) != Some(&"WRITE") {
            return false;
        }
        let lock_pid = match fields.get(4).and_then(|pid| pid.parse::<i32>().ok()) {
            Some(lock_pid) => lock_pid,
            None => return false,
        };
        if lock_pid != pid {
            return false;
        }
        let ino = fields
            .get(5)
            .and_then(|ids| ids.rsplit(':').next())
            .and_then(|ino| ino.parse::<u64>().ok());
        matches!(ino, Some(ino) if ino == want_ino)
    })
}

/// Whether the lock table holds a FLOCK WRITE entry for `pid` on
/// the file with this device and inode: a lock entry matches when
/// its type is a FLOCK WRITE, its pid is `pid`, and its device and
/// inode are the lock file's (device numbers in /proc/locks are
/// hex, the inode decimal). Pure, so the matching is testable
/// without a live lock holder.
#[cfg(target_os = "linux")]
fn daemon_locks_hold_pid(
    locks: &str,
    pid: i32,
    want_major: u64,
    want_minor: u64,
    want_ino: u64,
) -> bool {
    locks.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.get(1) != Some(&"FLOCK") || fields.get(3) != Some(&"WRITE") {
            return false;
        }
        let lock_pid = match fields.get(4).and_then(|pid| pid.parse::<i32>().ok()) {
            Some(lock_pid) => lock_pid,
            None => return false,
        };
        if lock_pid != pid {
            return false;
        }
        let mut ids = match fields.get(5) {
            Some(ids) => ids.split(':'),
            None => return false,
        };
        let major = ids.next().and_then(|id| u64::from_str_radix(id, 16).ok());
        let minor = ids.next().and_then(|id| u64::from_str_radix(id, 16).ok());
        let ino = ids.next().and_then(|id| id.parse::<u64>().ok());
        matches!((major, minor, ino), (Some(major), Some(minor), Some(ino))
            if major == want_major && minor == want_minor && ino == want_ino)
    })
}

/// What the identity check of a pid establishes: the pid is the
/// daemon for the data dir, it is not that daemon, or it could not
/// be verified at all. Only the first authorizes a signal, only
/// the second retires the pid file, and the third keeps it: an
/// unverified pid is not proof that the daemon is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DaemonIdentity {
    IsDaemon,
    NotDaemon,
    Unknown,
}

/// What a command line that does not start a daemon serve
/// establishes: on targets with exact argument boundaries it is
/// a refusal, but where the command line is a lossy rendering,
/// the `ps` fallback on Unix without /proc or KERN_PROCARGS2,
/// it may be a daemon whose option value held a space, so it is
/// unknown, not proof the pid file is stale. Unix only: the
/// identity check that calls it does not exist on other
/// platforms.
#[cfg(unix)]
fn daemon_identity_for_unmatched_args(lossy_cmdline: bool) -> DaemonIdentity {
    if lossy_cmdline {
        DaemonIdentity::Unknown
    } else {
        DaemonIdentity::NotDaemon
    }
}

/// Whether the process named by `pid` is the daemon for `dir`:
/// its command line starts a daemon serve, and on Linux it also
/// holds the lock for this data dir. A command line that cannot
/// be read is unknown, not a refusal: the process may have died
/// between the lock check and the read, or the reader may lack
/// permission, and neither proves the pid file is stale. A lock
/// inspection that cannot be read is unknown for the same reason,
/// and so is a pid that holds a flock write on another file: the
/// device mapping may disagree, as on Btrfs subvolumes, so a
/// failed match there is not a refusal either. Lock
/// contention alone never proves identity, and a stale pid file
/// can name any process the pid was recycled to, so the stop path
/// only signals a pid that passes this check. On Unix without
/// /proc the command line comes from KERN_PROCARGS2 on macOS,
/// which keeps argument boundaries, and from `ps` elsewhere,
/// which does not, so the check is the command line alone there.
/// That leaves a narrow residual on non-Linux Unix: a stale pid
/// naming a daemon serve for another data dir, paired with a
/// display probe stalled while holding the lock, could still be
/// signaled. Refusing to signal there would disable `daemon
/// stop` on macOS entirely, and the only robust native holder
/// check, enumerating the pid's open files, cannot be verified
/// without a macOS runner, so the command-line check plus the
/// persistent-lock re-check stand as the check on those targets.
/// On other platforms there is no process to verify, and the stop
/// command refuses to signal there anyway, so the check passes
/// the pid through unchanged.
#[cfg(unix)]
fn daemon_pid_identity(dir: &std::path::Path, pid: i32) -> DaemonIdentity {
    let args = match daemon_cmdline_args(pid) {
        Some(args) => args,
        None => return DaemonIdentity::Unknown,
    };
    if !daemon_args_are_daemon_serve(&args) {
        return daemon_identity_for_unmatched_args(cfg!(all(
            unix,
            not(any(target_os = "linux", target_os = "macos"))
        )));
    }
    #[cfg(target_os = "linux")]
    {
        daemon_pid_lock_identity(dir, pid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        DaemonIdentity::IsDaemon
    }
}

#[cfg(not(unix))]
fn daemon_pid_identity(_dir: &std::path::Path, _pid: i32) -> DaemonIdentity {
    DaemonIdentity::IsDaemon
}

/// Whether a daemon for this machine's data dir is running, judged
/// purely from local state: the daemon lock is held, or the pid file
/// names a live process.
fn local_daemon_running(dir: &std::path::Path) -> bool {
    daemon_lock_held(dir) || daemon_pid_alive(dir)
}

/// The phone number the local wizard presents as the paired
/// account's own number. An explicit phone from the adapter wins.
/// Without one, only a phone number (user) JID may stand in for it:
/// a non-PN JID (for example a LID) has digits that are not a phone
/// number, and presenting them as the trusted owner number would
/// state a wrong principal while nothing is bound to it, so the
/// fallback refuses instead.
/// The phone number presented for a JID string read back from a
/// daemon response, or `None` when it is not a phone number (user)
/// JID. Only a user JID's digits are a phone number: a LID or group
/// JID's digits must never be presented as the trusted owner
/// number, so those yield `None` and the caller falls back to its
/// "could not be read" presentation.
fn phone_from_jid_str(raw: &str) -> Option<String> {
    let jid = Jid::parse(raw).ok()?;
    if jid.kind() != JidKind::User {
        return None;
    }
    let digits = jid
        .user_part()
        .split(':')
        .next()
        .unwrap_or_default()
        .to_owned();
    if digits.is_empty() {
        None
    } else {
        Some(digits)
    }
}

/// The number presented by `session connect`: an explicit phone
/// wins, otherwise the number is derived from the identity JID
/// through the same kind checked helper as the wizard paths, so
/// only a phone number (user) JID yields a number and every other
/// identity yields an empty string, which the caller presents as
/// `(unknown)`.
fn connect_number(phone: Option<String>, jid: Option<String>) -> String {
    match phone {
        Some(phone) => phone,
        None => jid
            .and_then(|jid| phone_from_jid_str(&jid))
            .unwrap_or_default(),
    }
}

/// The bare account number for a number that may carry a device
/// suffix, as `UpstreamAdapter::own_info` supplies it through
/// `jid.user_part()` (for example `6285553332222:5` for device 5).
/// The suffix names one linked device, not part of the account
/// number, so it is removed before the number is compared,
/// masked, or shown, the same device suffix removal `pn_form`
/// performs store side. A value in JID string form goes through
/// `phone_from_jid_str`, so only a phone number JID yields a
/// number there.
fn bare_paired_number(raw: &str) -> String {
    if raw.contains('@') {
        return phone_from_jid_str(raw).unwrap_or_default();
    }
    raw.split(':').next().unwrap_or_default().to_owned()
}

fn local_owner_phone(info: &OwnInfo) -> CliResult<String> {
    if let Some(phone) = &info.phone {
        return Ok(bare_paired_number(phone));
    }
    // Route through the same helper as the daemon response
    // fallbacks, so a device suffixed JID presents its bare number
    // and a non phone number identity is refused.
    phone_from_jid_str(info.jid.as_str()).ok_or_else(|| {
        CliError::general(
            "the paired account reported a non phone number identity and no phone number, \
             so its number cannot be shown as the trusted owner"
                .to_owned(),
        )
    })
}

/// Pairing backend for the wizard. With the daemon stopped the
/// wizard pairs in-process (`Local`); with the daemon running it
/// drives the daemon pairing endpoints (`Rest`), which return the
/// pairing payload to admin token callers.
#[derive(Clone)]
#[allow(dead_code)]
enum PairBackend {
    Rest(Rest),
    Local(std::sync::Arc<Daemon>),
}

impl PairBackend {
    async fn exists(&self, sid: &SessionId) -> bool {
        match self {
            Self::Rest(rest) => rest
                .get(&format!("/v1/sessions/{}", sid.as_str()))
                .await
                .is_ok(),
            Self::Local(daemon) => {
                matches!(daemon.store().session(sid), Ok(Some(_)))
            }
        }
    }

    /// Strict creation for the wizard: fails when the session id is
    /// already taken, so two racing wizards cannot both proceed.
    async fn create_strict(&self, sid: &SessionId, autostart: bool) -> CliResult<()> {
        match self {
            Self::Rest(rest) => {
                // No exists-then-create check: the REST create route is
                // idempotent by default, so the pre-check raced and could
                // never observe a conflict. Send `strict: true` instead;
                // the route then answers 409 SESSION_EXISTS when the id
                // is taken, which maps to the local branch's error below.
                rest.post(
                    "/v1/sessions",
                    Some(json!({
                        "id": sid.as_str(),
                        "autostart": autostart,
                        "strict": true,
                    })),
                    false,
                )
                .await
                .map_err(|e| {
                    if e.message.contains("SESSION_EXISTS") || e.message.contains("already exists")
                    {
                        CliError::validation(format!("session {sid} already exists"))
                    } else {
                        e
                    }
                })?;
                Ok(())
            }
            Self::Local(daemon) => daemon
                .create_session_strict(&Caller::Local, sid.clone(), autostart)
                .map(|_| ())
                .map_err(|e| {
                    if e.to_string().contains("SESSION_EXISTS")
                        || e.to_string().contains("already exists")
                    {
                        CliError::validation(format!("session {sid} already exists"))
                    } else {
                        CliError::general(format!("creating session {sid} failed: {e}"))
                    }
                }),
        }
    }

    async fn pair(
        &self,
        sid: &SessionId,
        use_qr: bool,
        phone: Option<&str>,
    ) -> CliResult<(Option<String>, Option<String>)> {
        match self {
            Self::Rest(rest) => {
                let value = rest
                    .post(
                        &format!("/v1/sessions/{}/pair", sid.as_str()),
                        Some(json!({
                            "method": if use_qr { "qr" } else { "code" },
                            "phone": phone,
                        })),
                        false,
                    )
                    .await?;
                let data = data_of(&value);
                Ok((field_str(&data, &["qr"]), field_str(&data, &["code"])))
            }
            Self::Local(daemon) => {
                // Use the same method-and-phone-aware start as the
                // REST path: pair_session alone always runs QR
                // pairing and would silently drop the phone number
                // the wizard collected for the code method.
                let method = if use_qr {
                    PairingMethod::Qr
                } else {
                    PairingMethod::Code
                };
                let start = daemon
                    .start_pairing(&Caller::Local, sid, method, phone)
                    .await
                    .map_err(|e| CliError::general(format!("pairing session {sid} failed: {e}")))?;
                Ok((start.qr, start.code))
            }
        }
    }

    /// The session state, its own JID, and the bound owner as
    /// the status response reports it. The REST surface reports
    /// the bound owner masked in `owner_jid`; the local view
    /// carries the owner JID in full, so it is masked here to
    /// match. Callers that only need the state ignore the rest.
    async fn status(&self, sid: &SessionId) -> CliResult<(String, Option<String>, Option<String>)> {
        match self {
            Self::Rest(rest) => {
                let value = rest.get(&format!("/v1/sessions/{}", sid.as_str())).await?;
                let data = data_of(&value);
                let state = state_name(&data).unwrap_or_else(|| "?".to_owned());
                Ok((
                    state,
                    field_str(&data, &["own_jid"]),
                    field_str(&data, &["owner_jid"]),
                ))
            }
            Self::Local(daemon) => {
                let view = daemon
                    .session_status(&Caller::Local, sid)
                    .map_err(|e| CliError::general(format!("reading session {sid} failed: {e}")))?;
                Ok((
                    view.state.name().to_owned(),
                    view.own_jid.map(|j| j.as_str().to_owned()),
                    view.owner_jid.map(|j| j.masked()),
                ))
            }
        }
    }

    async fn own_identity(&self, sid: &SessionId) -> CliResult<(String, String)> {
        match self {
            Self::Rest(rest) => {
                let value = rest
                    .get(&format!("/v1/sessions/{}/identity", sid.as_str()))
                    .await?;
                let data = data_of(&value);
                let phone = match field_str(&data, &["phone"]) {
                    Some(phone) => bare_paired_number(&phone),
                    None => match field_str(&data, &["jid", "own_jid"]) {
                        Some(jid) => phone_from_jid_str(&jid).unwrap_or_default(),
                        None => String::new(),
                    },
                };
                let name = field_str(&data, &["name", "push_name"]).unwrap_or_default();
                Ok((phone, name))
            }
            Self::Local(daemon) => {
                let info = daemon
                    .own_info(&Caller::Local, sid)
                    .await
                    .map_err(|e| CliError::general(format!("reading own info failed: {e}")))?;
                let phone = local_owner_phone(&info)?;
                Ok((phone, info.name.clone().unwrap_or_default()))
            }
        }
    }

    /// Read back the trusted owner bound to this session after
    /// the pairing bind attempt, relative to the account that just
    /// paired (`paired_number`). The store bind is first bind
    /// wins, so a re-pair with a different account leaves the
    /// earlier owner bound; this read is what keeps the wizard
    /// statement truthful in that case. The local backend reads
    /// the principal in full, so its comparison is exact. The
    /// REST surface only ever reports the bound owner masked, so
    /// there the classification goes through
    /// `wizard::bound_owner_from_masked`: a matching mask never
    /// proves the paired account there, because the read back and
    /// the bind are not serialized and another pairing can bind a
    /// different account that shares the mask in between.
    /// `status_owner` is the masked bound owner a status
    /// response the caller already received reported, or `None`
    /// when no such response carried one. The REST branch
    /// classifies strictly from it, with no extra session read:
    /// the save is mandatory and the statement is informational,
    /// so the wizard must never spend a read the mandatory
    /// post-yes save recheck may need. A `None` therefore maps
    /// to `BoundOwner::Unknown` for that run (through
    /// `bound_owner_from_masked` with no current owner), and the
    /// statement degrades to the could not be read back form.
    /// The local branch ignores it: its comparison is the exact
    /// in-process store read below, never the masked form, and
    /// it spends no rate limited read.
    async fn bound_owner(
        &self,
        sid: &SessionId,
        paired_number: &str,
        status_owner: Option<String>,
    ) -> wizard::BoundOwner {
        let paired_digits: String = paired_number
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        match self {
            Self::Rest(_) => {
                let current_masked = status_owner;
                let paired_masked = if paired_digits.is_empty() {
                    None
                } else {
                    Jid::parse(&format!("{paired_digits}@s.whatsapp.net"))
                        .map(|jid| jid.masked())
                        .ok()
                };
                wizard::bound_owner_from_masked(paired_masked.as_deref(), current_masked.as_deref())
            }
            Self::Local(daemon) => {
                let (owner, _) = match daemon.owner_principal(sid) {
                    Ok(pair) => pair,
                    Err(_) => return wizard::BoundOwner::Unknown,
                };
                let Some(owner) = owner else {
                    return wizard::BoundOwner::Unknown;
                };
                match phone_from_jid_str(owner.as_str()) {
                    Some(digits) => {
                        if paired_digits.is_empty() {
                            // The paired account number could not
                            // be read, so no sameness claim either
                            // way: name the bound owner as read.
                            wizard::BoundOwner::Known(format!("+{digits}"))
                        } else if digits == paired_digits {
                            wizard::BoundOwner::PairedAccount
                        } else {
                            wizard::BoundOwner::Earlier(format!("+{digits}"))
                        }
                    }
                    // The bound owner is recorded in phone number
                    // form; a value of any other kind is only ever
                    // shown masked, never as digits.
                    None => wizard::BoundOwner::Known(owner.masked()),
                }
            }
        }
    }

    async fn stop(&self, sid: &SessionId) {
        match self {
            Self::Rest(rest) => {
                let _ = rest
                    .post(&format!("/v1/sessions/{}/stop", sid.as_str()), None, false)
                    .await;
            }
            Self::Local(daemon) => {
                let _ = daemon.stop_session(&Caller::Local, sid).await;
            }
        }
    }

    async fn remove(&self, sid: &SessionId, keep_dir: bool) {
        match self {
            Self::Rest(rest) => {
                // A failed add over a pre-existing directory cleans
                // up with keep_dir, so the remote removal drops
                // only the registry row: the directory may be the
                // same one this machine keeps, and must survive.
                // A daemon older than the preservation option
                // ignores the flag and deletes the whole directory,
                // so the request goes out only when the daemon
                // advertises the capability in its health response.
                // Refusing leaves the registry row in place: the
                // operator upgrades the daemon or removes the
                // session locally instead of losing the directory.
                if keep_dir && !rest.daemon_supports_keep_dir().await {
                    eprintln!(
                        "refusing to remove session {} with directory preservation: the daemon at {} predates keep_dir support, so it would delete the whole session directory instead of preserving it; upgrade the daemon or remove the session locally",
                        sid.as_str(),
                        rest.base
                    );
                    return;
                }
                let path = if keep_dir {
                    format!("/v1/sessions/{}?keep_dir=true", sid.as_str())
                } else {
                    format!("/v1/sessions/{}", sid.as_str())
                };
                let _ = rest.delete_with_confirm_value(&path, sid.as_str()).await;
            }
            Self::Local(daemon) => {
                if keep_dir {
                    let _ = daemon
                        .remove_session_keep_dir(
                            &Caller::Local,
                            sid,
                            Confirmation::InteractiveLocal,
                        )
                        .await;
                } else {
                    let _ = daemon
                        .remove_session(&Caller::Local, sid, Confirmation::InteractiveLocal)
                        .await;
                }
            }
        }
    }

    async fn shutdown(&self) {
        if let Self::Local(daemon) = self {
            daemon.shutdown().await;
        }
    }
}

enum WaitOutcome {
    Online,
    TimedOut,
    Cancelled,
}

/// Poll a session until it is online or the timeout passes. The
/// second return value is the last state a poll observed, so a caller
/// timing out can name what it waited for and what it last saw. The
/// third is the masked bound owner the status response that reported
/// the session online carried, or `None` when it carried none (or
/// the wait never saw the session online): the pairing wizard's
/// trusted owner statement classifies from it instead of spending
/// another rate limited session read on the owner read back.
///
/// This helper deliberately has no Ctrl-C handling of its own. Its only
/// caller is the pairing wizard (`complete_pairing`), whose global Ctrl-C
/// handler is the single owner of cancellation and cleanup there; a
/// second listener here fired on the same Ctrl-C and ran the cleanup
/// twice concurrently. Non-wizard callers that need a wait like this
/// must wrap the call site in their own `tokio::select!` on
/// `tokio::signal::ctrl_c()` and translate that into `WaitOutcome::Cancelled`
/// themselves (see `cmd_pair` for the pattern in its own wait loop).
async fn wait_online(
    backend: &PairBackend,
    sid: &SessionId,
    interval: Duration,
    timeout: Duration,
) -> (WaitOutcome, Option<String>, Option<String>) {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_state: Option<String> = None;
    loop {
        if let Ok((state, _, owner)) = backend.status(sid).await {
            if state == "online" {
                return (WaitOutcome::Online, Some(state), owner);
            }
            last_state = Some(state);
        }
        if tokio::time::Instant::now() >= deadline {
            return (WaitOutcome::TimedOut, last_state, None);
        }
        tokio::time::sleep(interval).await;
    }
}

/// How many answers the save confirmation reads before giving up. A
/// first answer that is not an exact `yes` no longer aborts the
/// wizard: a stray empty line (an Enter pressed during the link wait,
/// or a driving harness that sends a newline ahead of the answer) is
/// asked again instead of throwing away a session whose device has
/// already linked.
const SAVE_CONFIRM_ATTEMPTS: u32 = 3;

/// How long the save step re-polls the session state after the typed
/// `yes`, riding out a brief reconnect flap before it saves.
const SAVE_VERIFY_INTERVAL: Duration = Duration::from_millis(500);
const SAVE_VERIFY_TIMEOUT: Duration = Duration::from_secs(30);

fn not_saved_suffix(is_add: bool) -> &'static str {
    if is_add {
        ", nothing was saved"
    } else {
        ""
    }
}

/// The step 3 save gate: read the typed confirmation, then re-check
/// the linked state by polling before the caller saves the session.
///
/// Every failure names what actually happened: the input ending
/// before an answer, the bounded answers running out (with the last
/// answer shown, debug escaped so whitespace is visible), or the
/// state never polling back to online (with the last state seen).
/// The bare "session not confirmed" this replaces hid all three,
/// including the case where the device had linked fine and only the
/// confirmation read went wrong.
async fn confirm_session_save(
    backend: &PairBackend,
    sid: &SessionId,
    is_add: bool,
    input: &mut impl std::io::BufRead,
    verify_interval: Duration,
    verify_timeout: Duration,
) -> CliResult<()> {
    let mut attempt = 0_u32;
    loop {
        attempt += 1;
        let answer = prompt_line_from(input, "Type yes to save this session: ")?;
        if answer.is_empty() {
            // Zero bytes read: the input ended before an answer
            // arrived on this attempt (a real empty line reads as
            // "\n", not as an empty string).
            return Err(CliError::rejected(format!(
                "session not confirmed: the input ended before 'yes' was typed{}",
                not_saved_suffix(is_add)
            )));
        }
        if wizard::confirm_typed_yes(&answer) {
            break;
        }
        if attempt >= SAVE_CONFIRM_ATTEMPTS {
            let last = answer.trim_end_matches(['\n', '\r']);
            let last: String = last.chars().take(40).collect();
            return Err(CliError::rejected(format!(
                "session not confirmed: no exact 'yes' after {SAVE_CONFIRM_ATTEMPTS} \
                 attempts (last answer: {last:?}){}",
                not_saved_suffix(is_add)
            )));
        }
        println!("That answer was not an exact 'yes'. Type exactly: yes");
    }
    let (outcome, last_state, _) = wait_online(backend, sid, verify_interval, verify_timeout).await;
    match outcome {
        WaitOutcome::Online => Ok(()),
        WaitOutcome::TimedOut | WaitOutcome::Cancelled => Err(CliError::rejected(format!(
            "session not confirmed: waited {}s for the session to be online after \
             the 'yes' (last seen state: '{}'){}",
            verify_timeout.as_secs(),
            last_state.as_deref().unwrap_or("unknown"),
            not_saved_suffix(is_add)
        ))),
    }
}

/// The trusted owner statement the pairing wizard prints at its
/// save step. The pairing bind is first bind wins, so the
/// statement is decided from the bound owner read back from the
/// session after the bind attempt, not from the account that just
/// paired alone: re-pairing a session whose owner is already bound
/// to a different account must not present the just paired account
/// as the trusted owner. Extracted from `complete_pairing` so
/// tests can drive the exact statement the wizard path produces.
/// `status_owner` is the masked bound owner carried by the
/// status response that reported the session online, threaded
/// from `wait_online` by `complete_pairing`. The REST branch
/// classifies strictly from it and performs no owner read back:
/// when it is `Some` the statement classifies from it, and when
/// it is `None` the statement degrades to the unknown form for
/// that run, because the save is mandatory, the statement is
/// informational, and the wizard must never spend a read the
/// mandatory post-yes save recheck may need. The local branch
/// reads the owner in process and is unaffected.
async fn wizard_owner_statement(
    backend: &PairBackend,
    sid: &SessionId,
    paired_number: &str,
    status_owner: Option<String>,
) -> String {
    // Normalize the paired number once, here at the entry to the
    // statement flow: a device suffixed number (from a device
    // JID's user part) must reach every downstream comparison,
    // mask construction, and display as the bare account number,
    // while the comparisons themselves stay exact.
    let paired_number = bare_paired_number(paired_number);
    // The classification is bounded: a stalled local read must
    // not hold the wizard before its save prompt, and a timed
    // out classification is unknown, never a claim about the
    // bound owner.
    let bound = match tokio::time::timeout(
        Duration::from_secs(5),
        backend.bound_owner(sid, &paired_number, status_owner),
    )
    .await
    {
        Ok(bound) => bound,
        Err(_) => wizard::BoundOwner::Unknown,
    };
    wizard::trusted_owner_statement_decided(&paired_number, &bound)
}

async fn complete_pairing(
    cli: &Cli,
    backend: &PairBackend,
    sid: &SessionId,
    is_add: bool,
    use_qr: bool,
    pairing: (Option<String>, Option<String>),
    input: &mut impl std::io::BufRead,
) -> CliResult<()> {
    let (qr, code) = pairing;
    if use_qr {
        let payload =
            qr.ok_or_else(|| CliError::general("the adapter did not provide a QR payload"))?;
        let rendered = wizard::render_qr_ascii(&payload).map_err(CliError::general)?;
        println!("Scan this QR code with WhatsApp on your phone:");
        println!("{rendered}");
    } else {
        let code =
            code.ok_or_else(|| CliError::general("the adapter did not provide a pairing code"))?;
        println!("{}", wizard::pairing_code_instructions(&code));
    }
    let (wait_outcome, _, status_owner) = wait_online(
        backend,
        sid,
        Duration::from_secs(2),
        Duration::from_secs(120),
    )
    .await;
    match wait_outcome {
        WaitOutcome::Online => {}
        WaitOutcome::TimedOut => {
            return Err(CliError::rejected(if is_add {
                "pairing timed out, nothing was saved"
            } else {
                "pairing timed out"
            }));
        }
        WaitOutcome::Cancelled => {
            return Err(CliError::rejected(if is_add {
                "pairing cancelled, nothing was saved"
            } else {
                "pairing cancelled"
            }));
        }
    }
    println!("Step 3 of 3: verify account");
    let (number, name) = match backend.own_identity(sid).await {
        Ok(identity) => identity,
        Err(_) => match backend.status(sid).await {
            Ok((_, Some(own_jid), _)) => (
                phone_from_jid_str(&own_jid).unwrap_or_default(),
                String::new(),
            ),
            _ => (String::new(), String::new()),
        },
    };
    if number.is_empty() {
        println!("Number: (unknown)");
    } else {
        println!("Number: {number}");
    }
    if name.is_empty() {
        println!("Name: -");
    } else {
        println!("Name: {name}");
    }
    // State the trusted owner plainly before the typed yes (see
    // the security model in docs/auth-model.md).
    println!(
        "{}",
        wizard_owner_statement(backend, sid, &number, status_owner).await
    );
    confirm_session_save(
        backend,
        sid,
        is_add,
        input,
        SAVE_VERIFY_INTERVAL,
        SAVE_VERIFY_TIMEOUT,
    )
    .await?;
    set_session_db_private(cli, sid);
    println!("Session saved: {sid}");
    println!("Number: {number}");
    println!("Status: Online");
    Ok(())
}

/// A session created by the pairing wizard, registered so a Ctrl-C at
/// any prompt can run the same cleanup as the wizard error path (stop,
/// remove, delete the session dir) instead of leaving the half paired
/// session registered.
struct WizardCleanup {
    backend: PairBackend,
    sid: SessionId,
    session_dir: PathBuf,
    /// Whether the local session directory already existed before
    /// this wizard run created the session: only a directory the
    /// wizard itself made may be removed on cleanup. A REST
    /// backend creates the session on the remote daemon, so a
    /// local directory it finds is pre-existing, and deleting it
    /// would destroy a local session the wizard never owned.
    session_dir_preexisted: bool,
}

type WizardCleanupState = std::sync::Arc<std::sync::Mutex<Option<WizardCleanup>>>;

fn new_wizard_cleanup_state() -> WizardCleanupState {
    std::sync::Arc::new(std::sync::Mutex::new(None))
}

fn set_wizard_cleanup(state: &WizardCleanupState, cleanup: WizardCleanup) {
    let mut guard = match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    *guard = Some(cleanup);
}

fn clear_wizard_cleanup(state: &WizardCleanupState) {
    let mut guard = match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    *guard = None;
}

fn take_wizard_cleanup(state: &WizardCleanupState) -> Option<WizardCleanup> {
    let mut guard = match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.take()
}

async fn run_wizard_cleanup(cleanup: WizardCleanup) {
    cleanup.backend.stop(&cleanup.sid).await;
    // A pre-existing directory survives the cleanup: only the
    // registry row the run created goes, through keep_dir on
    // both backends, and the explicit removal below is skipped
    // for it as well.
    cleanup
        .backend
        .remove(&cleanup.sid, cleanup.session_dir_preexisted)
        .await;
    if !cleanup.session_dir_preexisted {
        let _ = std::fs::remove_dir_all(&cleanup.session_dir);
    }
}

/// Spawn the wizard Ctrl-C handler. On Ctrl-C it runs the registered
/// cleanup, if any, and exits the process with code 130, the usual
/// SIGINT exit code. The returned handle is aborted when the wizard
/// finishes normally.
fn spawn_wizard_ctrl_c_handler(state: &WizardCleanupState) -> tokio::task::JoinHandle<()> {
    let state = std::sync::Arc::clone(state);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        if let Some(cleanup) = take_wizard_cleanup(&state) {
            run_wizard_cleanup(cleanup).await;
        }
        std::process::exit(130);
    })
}

async fn pairing_wizard_inner(
    cli: &Cli,
    backend: &PairBackend,
    sid: &SessionId,
    autostart: bool,
    is_add: bool,
    cleanup_state: &WizardCleanupState,
) -> CliResult<()> {
    // Every wizard answer is read through this one reader, so no
    // prompt can swallow a line a later prompt was meant to read.
    let mut input = StdinLineReader::stdin();
    println!("Step 1 of 3: session name");
    if is_add {
        if backend.exists(sid).await {
            return Err(CliError::validation(format!(
                "session {sid} already exists"
            )));
        }
        println!("Session name: {sid}");
    } else if !backend.exists(sid).await {
        return Err(CliError::general(format!("session {sid} not found")));
    }
    println!("Step 2 of 3: link a device");
    println!("1) Pairing code  2) QR code");
    let choice = prompt_line_from(&mut input, "Choose pairing method [1/2]: ")?;
    let use_qr = match choice.trim() {
        "1" => false,
        "2" => true,
        _ => {
            return Err(CliError::validation(
                "choose 1 for pairing code or 2 for QR code",
            ));
        }
    };
    let phone = if use_qr {
        None
    } else {
        let line = prompt_line("Phone number (international format, digits only): ")?;
        let trimmed = line.trim().to_owned();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    };
    // Whether the local session directory pre-existed this run:
    // set below when adding, read by the error path, so cleanup
    // only removes a directory the wizard itself made.
    let mut session_dir_preexisted = false;
    if is_add {
        // Whether the local session directory already exists is
        // judged before the backend creates the session: a REST
        // backend creates it remotely, so a local directory found
        // here is pre-existing and must survive cleanup.
        session_dir_preexisted = session_dir_path(cli, sid).exists();
        backend.create_strict(sid, autostart).await?;
        // From here on a Ctrl-C must not leave the created session
        // behind: register it with the Ctrl-C handler, and clear the
        // registration once pairing completes successfully.
        set_wizard_cleanup(
            cleanup_state,
            WizardCleanup {
                backend: backend.clone(),
                sid: sid.clone(),
                session_dir: session_dir_path(cli, sid),
                session_dir_preexisted,
            },
        );
    }
    let pairing = backend.pair(sid, use_qr, phone.as_deref()).await;
    let result = match pairing {
        Ok(pairing) => {
            complete_pairing(cli, backend, sid, is_add, use_qr, pairing, &mut input).await
        }
        Err(err) => Err(err),
    };
    if result.is_err() {
        backend.stop(sid).await;
        if is_add {
            // The cleanup removes only what the run created: a
            // pre-existing directory survives, through keep_dir
            // on both backends, and the explicit removal below
            // is skipped for it as well.
            backend.remove(sid, session_dir_preexisted).await;
            if !session_dir_preexisted {
                let _ = std::fs::remove_dir_all(session_dir_path(cli, sid));
            }
            clear_wizard_cleanup(cleanup_state);
        }
    } else {
        clear_wizard_cleanup(cleanup_state);
    }
    result
}

async fn cmd_pairing_wizard(cli: &Cli, id: &str, autostart: bool, is_add: bool) -> CliResult<()> {
    if wizard::wizard_rejects_json(cli.json) {
        return Err(CliError::rejected(
            "the pairing wizard does not support --json; run it in an interactive terminal",
        ));
    }
    wizard::ensure_interactive(std::io::stdin().is_terminal()).map_err(CliError::rejected)?;
    let sid = parse_session(id)?;
    // With the daemon running, the wizard drives the daemon pairing
    // endpoints over REST (the stored CLI token is an admin token).
    // With it stopped, pairing runs in-process as before. The running
    // check is local only (daemon lock and pid file for this data
    // dir): an unrelated service answering on the API URL must not
    // switch the wizard onto the REST path.
    // An offline owner read holds daemon.lock briefly while it
    // decides whether to mask the owner; that transient hold must
    // not make the wizard choose the REST backend for whatever
    // answers at the configured API URL. A live pid in this
    // directory's pid file is a daemon for this directory, so REST
    // is selected at once. A lock held with no live pid may be a
    // display probe holding it briefly, or a daemon that has not
    // published its pid yet: wait for it to free, up to half a
    // second, and only then trust the lock. A probe releases it
    // at once; a real daemon holds it. The health check runs once,
    // in require_daemon below: a daemon that answered it must not
    // have to answer again before pairing starts.
    let mut daemon_running = local_daemon_running(&data_dir(cli));
    if daemon_running && !daemon_pid_alive(&data_dir(cli)) {
        let mut waited = 0;
        while daemon_lock_held(&data_dir(cli)) && waited < 50 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            waited += 1;
        }
        daemon_running = local_daemon_running(&data_dir(cli));
    }
    let backend = if daemon_running {
        let rest = Rest::new(cli)?;
        rest.require_daemon().await?;
        PairBackend::Rest(rest)
    } else {
        match Daemon::start(daemon_config(cli, Adapter::Upstream)).await {
            Ok(daemon) => PairBackend::Local(daemon),
            Err(e) => {
                return Err(CliError::rejected(format!(
                    "could not start an in-process daemon ({e}). If the main daemon is \
                     already running it holds the session lock; stop it first, then \
                     run the wizard again."
                )));
            }
        }
    };
    let cleanup_state = new_wizard_cleanup_state();
    let ctrl_c_handler = spawn_wizard_ctrl_c_handler(&cleanup_state);
    let result = pairing_wizard_inner(cli, &backend, &sid, autostart, is_add, &cleanup_state).await;
    ctrl_c_handler.abort();
    clear_wizard_cleanup(&cleanup_state);
    backend.shutdown().await;
    result
}

async fn cmd_session_connect(cli: &Cli, rest: &Rest, id: &str) -> CliResult<()> {
    let sid = parse_session(id)?;
    rest.require_daemon().await?;
    let existing = rest.get(&format!("/v1/sessions/{}", sid.as_str())).await;
    if let Err(err) = existing {
        return Err(match err.code {
            EXIT_GENERAL => CliError::general(format!("session {sid} not found")),
            _ => err,
        });
    }
    rest.post_with_confirm_value(
        &format!("/v1/sessions/{}/start", sid.as_str()),
        None,
        "true",
    )
    .await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let interactive = std::io::stdout().is_terminal();
    let mut last_status: Option<Value> = None;
    let online = loop {
        if let Ok(value) = rest.get(&format!("/v1/sessions/{}", sid.as_str())).await {
            let data = data_of(&value);
            let state = state_name(&data).unwrap_or_else(|| "?".to_owned());
            if interactive {
                print!("\rstatus: {state}   ");
                let _ = std::io::stdout().flush();
            } else {
                println!("status: {state}");
            }
            last_status = Some(value);
            if state == "online" {
                break true;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            break false;
        }
        let cancelled = tokio::select! {
            _ = &mut ctrl_c => true,
            _ = tokio::time::sleep(Duration::from_secs(1)) => false,
        };
        if cancelled {
            if interactive {
                println!();
            }
            return Err(CliError::rejected("connect cancelled"));
        }
    };
    if interactive {
        println!();
    }
    if !online {
        return Err(CliError::general(format!(
            "session {sid} did not come online within 60s"
        )));
    }
    let (number, name) = match rest
        .get(&format!("/v1/sessions/{}/identity", sid.as_str()))
        .await
    {
        Ok(value) => {
            let data = data_of(&value);
            let number = connect_number(
                field_str(&data, &["phone"]),
                field_str(&data, &["jid", "own_jid"]),
            );
            (
                number,
                field_str(&data, &["name", "push_name"]).unwrap_or_default(),
            )
        }
        Err(_) => {
            let own = match &last_status {
                Some(value) => field_str(&data_of(value), &["own_jid"]),
                None => None,
            };
            match own {
                Some(jid) => (connect_number(None, Some(jid)), String::new()),
                None => (String::new(), String::new()),
            }
        }
    };
    let shown = if interactive {
        number.clone()
    } else {
        wizard::mask_phone(&number)
    };
    println!("Session connected: {sid}");
    if !name.is_empty() {
        println!("Name: {name}");
    }
    if shown.is_empty() {
        println!("Number: (unknown)");
    } else {
        println!("Number: {shown}");
    }
    println!("Status: Online");
    let _ = cli;
    Ok(())
}

/// The digits of a `session owner-set` phone argument, or the
/// reason it is not a phone number. A JID in any form is not a
/// phone number: the digit filter used to turn `27170734866654@lid`
/// into the digits `27170734866654` and bind them as a phone number
/// principal, so the `@` suffix (and anything else that is not part
/// of a written phone number) is refused here, before the
/// confirmation prompt, instead of being silently stripped. A
/// leading `+`, spaces, dashes, and parentheses are still accepted,
/// the same written forms the digit filter accepted before, and the
/// length rule is unchanged.
fn owner_set_phone_digits(phone: &str) -> Result<String, CliError> {
    let trimmed = phone.trim();
    let rest = trimmed.strip_prefix('+').unwrap_or(trimmed);
    if !rest
        .chars()
        .all(|c| c.is_ascii_digit() || c == ' ' || c == '-' || c == '(' || c == ')')
    {
        return Err(CliError::validation(
            "the trusted owner must be a phone number in international format, \
             not a JID such as 27170734866654@lid",
        ));
    }
    let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
    if !(7..=15).contains(&digits.len()) {
        return Err(CliError::validation(
            "the trusted owner number must be 7 to 15 digits in international format",
        ));
    }
    Ok(digits)
}

/// Write the denial audit row for a `session owner-set` attempt
/// rejected before the confirmation prompt because the phone
/// argument is not a phone number. A rejected attempt is still a
/// refused owner change, so it is audited in the same shape as a
/// cancelled one (B15/B17) when the input names a number that can
/// be recorded: the digits of a LID, for example, name the number
/// the input would have bound. When the input names no number at
/// all there is nothing to record and no row is written, the same
/// as the existing too-short rejection.
fn audit_rejected_owner_set_input(dir: &Path, sid: &SessionId, phone: &str) {
    let digits: String = phone.chars().filter(|c| c.is_ascii_digit()).collect();
    if !(7..=15).contains(&digits.len()) {
        return;
    }
    let Ok(new_owner) = Jid::parse(&format!("{digits}@s.whatsapp.net")) else {
        return;
    };
    audit_owner_set_cancelled(dir, sid, &new_owner);
}

/// Change a session's trusted owner principal. Changing the owner
/// is an L4 class, local-only operation: it changes the owner
/// straight against the local store as `Caller::Local`, without
/// starting a daemon, and the operator confirms by typing the new
/// number back exactly. The change takes the daemon lock, so the
/// daemon must be stopped first. No token caller can do this over
/// REST or MCP; the daemon gate refuses them.
async fn cmd_session_owner_set(cli: &Cli, id: &str, phone: &str) -> CliResult<()> {
    if wizard::wizard_rejects_json(cli.json) {
        return Err(CliError::rejected(
            "changing the trusted owner does not support --json; run it in an interactive terminal",
        ));
    }
    wizard::ensure_interactive(std::io::stdin().is_terminal()).map_err(CliError::rejected)?;
    let sid = parse_session(id)?;
    let digits = match owner_set_phone_digits(phone) {
        Ok(digits) => digits,
        Err(err) => {
            audit_rejected_owner_set_input(&data_dir(cli), &sid, phone);
            return Err(err);
        }
    };
    let new_owner = Jid::parse(&format!("{digits}@s.whatsapp.net"))
        .map_err(|e| CliError::validation(format!("invalid owner number: {e}")))?;
    // The SIGINT guard covers the prompt header, the prompt,
    // and the audit that follows them: the header prints
    // through the prompt's cancellable output path, so a
    // Ctrl-C while a stalled stdout blocks the header write
    // still cancels with a denial row instead of killing the
    // process unaudited, and a second Ctrl-C during the denial
    // write must not kill the process before the row is
    // written. The guard is dropped before the owner change
    // itself, so SIGINT during the change keeps its default
    // behaviour.
    #[cfg(unix)]
    let guard = OwnerPromptSigintGuard::install();
    #[cfg(unix)]
    let prompt_result = prompt_owner_confirmation(
        &format!(
            "Session: {sid}\nNew trusted owner: +{digits}\n\
             Type the new owner number to confirm: "
        ),
        &guard,
    );
    #[cfg(not(unix))]
    let prompt_result = {
        println!("Session: {sid}");
        println!("New trusted owner: +{digits}");
        prompt_owner_confirmation("Type the new owner number to confirm: ")
    };
    #[cfg(unix)]
    let outcome = dispatch_owner_set_prompt(
        &data_dir(cli),
        &sid,
        &new_owner,
        &digits,
        prompt_result,
        guard,
    );
    #[cfg(not(unix))]
    let outcome =
        dispatch_owner_set_prompt(&data_dir(cli), &sid, &new_owner, &digits, prompt_result);
    outcome?;
    ensure_owner_set_session_exists(&data_dir(cli), &sid)?;
    set_owner_without_daemon(&data_dir(cli), &sid, &new_owner)?;
    println!("trusted owner for {sid} is now +{digits}");
    Ok(())
}

/// Dispatch the owner-set prompt result to its outcome: an
/// interrupted prompt cancels with the interruption rejection,
/// a typed line goes through the mismatch check, and a prompt
/// error still lets a late Ctrl-C reach the audit. The guard
/// is taken by value and dropped once the audit (if any) has
/// returned, so SIGINT stays covered through it.
#[cfg(unix)]
fn dispatch_owner_set_prompt(
    dir: &Path,
    sid: &SessionId,
    new_owner: &Jid,
    digits: &str,
    prompt_result: CliResult<Option<String>>,
    guard: OwnerPromptSigintGuard,
) -> CliResult<()> {
    let line = match prompt_result {
        Ok(Some(line)) => line,
        Ok(None) => {
            let result = owner_set_interrupted(dir, sid, new_owner);
            #[cfg(unix)]
            drop(guard);
            return result;
        }
        Err(e) => {
            // Check after dropping the guard: a signal recorded
            // while the guard is being dropped must still reach
            // the audit instead of the output error. When the
            // flag is already set, the audit runs under SIGINT
            // coverage first; the drop waits for in-flight
            // handlers, so a second read catches a Ctrl-C that
            // arrived between the first read and the drop.
            #[cfg(unix)]
            {
                if OwnerPromptSigintGuard::interrupted() {
                    let result = owner_set_interrupted(dir, sid, new_owner);
                    drop(guard);
                    return result;
                }
                drop(guard);
                if OwnerPromptSigintGuard::interrupted() {
                    // A Ctrl-C recorded while the guard was being
                    // dropped still reaches the audit, under a
                    // fresh guard so a further Ctrl-C cannot kill
                    // the process before the row is written.
                    let late_guard = OwnerPromptSigintGuard::install();
                    let result = owner_set_interrupted(dir, sid, new_owner);
                    drop(late_guard);
                    return result;
                }
            }
            return Err(e);
        }
    };
    let outcome = confirm_owner_set(dir, sid, new_owner, digits, &line);
    // A Ctrl-C recorded after the prompt's last flag check must
    // cancel the change instead of letting a matching answer
    // proceed: route it to the denial audit before the owner
    // changes or the daemon starts. A mismatched answer already
    // wrote its own denial row, so it keeps its outcome and the
    // attempt still writes at most one row.
    {
        if outcome.is_ok() && OwnerPromptSigintGuard::interrupted() {
            let result = owner_set_interrupted(dir, sid, new_owner);
            drop(guard);
            return result;
        }
        drop(guard);
        if outcome.is_ok() && OwnerPromptSigintGuard::interrupted() {
            // As above: a late signal still reaches the audit,
            // under a fresh guard.
            let late_guard = OwnerPromptSigintGuard::install();
            let result = owner_set_interrupted(dir, sid, new_owner);
            drop(late_guard);
            return result;
        }
        // A Ctrl-C recorded after mismatch_rejection()
        // sampled the flag but before the guard was dropped:
        // the rejection was created synchronous, so mark it
        // bounded here. The denial row is already written,
        // so no second denial is appended.
        match outcome {
            Err(err) if OwnerPromptSigintGuard::interrupted() => Err(err.bounded()),
            other => other,
        }
    }
}
/// The same dispatch without a SIGINT guard: no prompt
/// interruption is covered on this platform, so an
/// interrupted prompt and a typed line take the same two
/// branches as above, minus the late-Ctrl-C handling.
#[cfg(not(unix))]
fn dispatch_owner_set_prompt(
    dir: &Path,
    sid: &SessionId,
    new_owner: &Jid,
    digits: &str,
    prompt_result: CliResult<Option<String>>,
) -> CliResult<()> {
    let line = match prompt_result {
        Ok(Some(line)) => line,
        Ok(None) => return owner_set_interrupted(dir, sid, new_owner),
        Err(e) => return Err(e),
    };
    confirm_owner_set(dir, sid, new_owner, digits, &line)
}

/// The Ctrl-C path of `session owner-set`: the operator interrupted
/// the confirmation prompt instead of typing the number. The change
/// is cancelled exactly like a typed mismatch, so the denial audit
/// row is written before the rejection returns.
fn owner_set_interrupted(dir: &Path, sid: &SessionId, new_owner: &Jid) -> CliResult<()> {
    audit_owner_set_cancelled(dir, sid, new_owner);
    Err(CliError::rejected_bounded(
        "owner change cancelled: interrupted",
    ))
}

/// Read the owner-set confirmation line with SIGINT covered: a
/// Ctrl-C during the prompt cancels the change and audits the
/// denial, instead of killing the process before any audit row is
/// written. Returns `Ok(None)` when the prompt was interrupted.
///
/// On Unix the prompt installs a SIGINT handler that only records
/// the interruption and wakes the reader through a self-pipe, and
/// reads stdin directly: a signal arriving while the reader waits
/// in `poll` either fails the wait with EINTR or leaves a byte in
/// the pipe, so the wait ends at once instead of blocking until
/// more input arrives, whichever thread handled the signal. The
/// handler is installed just for the prompt and the audit that
/// follows it, and the previous handler is restored once the
/// audit has returned, so SIGINT anywhere else in the CLI keeps
/// its default behaviour. A SIGINT recorded while the handler
/// was installed is checked once more after the handler is
/// restored, so Ctrl-C always wins over a line typed at the
/// same moment. The caller installs the guard and passes it in,
/// so the guard stays alive through the audit: a second Ctrl-C
/// during the denial write is recorded instead of killing the
/// process before the row is written. When the inherited SIGINT
/// disposition is SIG_IGN, no handler is installed at all, so a
/// launcher that deliberately ignores SIGINT keeps that policy.
/// EOF and an empty line still return a line, so they take the
/// existing mismatch path in `confirm_owner_set`.
/// Other confirmation prompts keep using `prompt_line`: they do
/// not audit a cancellation, so a handler there would have nothing
/// to record.
/// Write the prompt and flush stdout on a helper thread and
/// wait for it, or for a recorded SIGINT: a stalled stdout must
/// not stop the prompt answering a cancellation. The write and
/// the flush run in the worker holding stdout's lock across
/// both, so no prompt bytes can stay buffered on the main
/// thread: at process exit, stdio cleanup skips the flush when
/// the worker holds the lock, and has nothing to flush when it
/// never started. Returns `None` when interrupted (the worker
/// is abandoned; the command exits right after the prompt),
/// otherwise the write-and-flush result. When no thread can be
/// started, write and flush directly instead.
#[cfg(unix)]
fn flush_prompt_output(
    guard: &OwnerPromptSigintGuard,
    prompt: &str,
) -> Option<std::io::Result<()>> {
    let prompt = prompt.to_string();
    let worker_prompt = prompt.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .spawn(move || {
            use std::io::Write as _;
            // A worker delayed past the cancellation must not
            // publish a prompt nobody reads: once an
            // interruption is recorded, confirmation is
            // abandoned, so there is nothing to write.
            let result = if OwnerPromptSigintGuard::interrupted() {
                Ok(())
            } else {
                // Attempt the write directly, without waiting
                // for stdout to report writability first: a
                // pipe can accept a short write into the free
                // space of its only buffer slot while poll
                // reports no POLLOUT, and waiting for it would
                // hang when the launcher waits for the prompt
                // before draining the pipe. A genuinely blocked
                // write stays in the worker, and the caller can
                // abandon it on Ctrl-C; a broken pipe returns
                // EPIPE from the write itself, as the merge base
                // did.
                let mut locked = std::io::stdout().lock();
                locked
                    .write_all(worker_prompt.as_bytes())
                    .and_then(|_| locked.flush())
            };
            let _ = tx.send(result);
        })
        .is_ok();
    if !spawned {
        if OwnerPromptSigintGuard::interrupted() {
            return None;
        }
        // No synchronous write here: a stalled stdout would block
        // the command under the SIGINT guard with no wake pipe
        // being polled, so the denial could not be audited until
        // stdout drains. Report the failure instead; the caller
        // still gives a recorded interruption precedence over it.
        return Some(Err(std::io::Error::other(
            "could not start the prompt output worker",
        )));
    }
    loop {
        if OwnerPromptSigintGuard::interrupted() {
            return None;
        }
        if let Ok(result) = rx.try_recv() {
            return Some(result);
        }
        let mut wake = libc::pollfd {
            fd: guard.wake_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if guard.wake_fd() < 0 {
            wake.fd = -1;
            wake.events = 0;
        }
        let ready = unsafe { libc::poll(&mut wake, 1, 100) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            continue;
        }
        if ready > 0 && wake.revents & libc::POLLIN != 0 {
            return None;
        }
    }
}

#[cfg(unix)]
fn prompt_owner_confirmation(
    prompt: &str,
    guard: &OwnerPromptSigintGuard,
) -> CliResult<Option<String>> {
    match flush_prompt_output(guard, prompt) {
        // The flush thread is abandoned: it stays blocked in
        // the write while holding stdout's lock, but the
        // command exits right after the prompt, so nothing
        // else can wait on it.
        None => return Ok(None),
        Some(Err(e)) => {
            return Err(CliError::general(format!("writing the prompt failed: {e}")));
        }
        Some(Ok(())) => {}
    };
    // The prompt reads through the cancellable blocking reader
    // on inherited stdin: a blocking read applies the terminal
    // mode in effect when the read begins, while a nonblocking
    // read can complete a line below a threshold set between
    // the last mode check and the read (digits after Ctrl-D,
    // then a lone newline once the terminal switches to
    // VMIN=7, for example). A further mode check would only
    // narrow that gap, not close it. The reader never changes
    // the inherited descriptor's flags, and a signal recorded
    // while it waits still cancels through the wake pipe. The
    // reader is the only prompt reader now: the direct
    // fixtures drive it on a noncanonical terminal.
    let outcome = guard.read_line_blocking(libc::STDIN_FILENO, Vec::new());
    // The caller owns the guard and keeps SIGINT covered
    // through the audit that follows the prompt, so a second
    // Ctrl-C cannot kill the process before the denial row is
    // written. A recorded interruption still wins over a typed
    // line or a read error here.
    if OwnerPromptSigintGuard::interrupted() {
        return Ok(None);
    }
    outcome
}

#[cfg(not(unix))]
fn prompt_owner_confirmation(prompt: &str) -> CliResult<Option<String>> {
    prompt_line(prompt).map(Some)
}

#[cfg(unix)]
static OWNER_PROMPT_INTERRUPTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Write end of the prompt guard's self-pipe, or -1 when no guard
/// is installed. The signal handler writes one byte here so the
/// reader waiting in `poll` wakes at once.
#[cfg(unix)]
static OWNER_PROMPT_WAKE_WRITE: std::sync::atomic::AtomicI32 =
    std::sync::atomic::AtomicI32::new(-1);

/// Handlers currently running: the handler increments this before
/// touching the wake descriptor and decrements it when done, so the
/// guard's teardown can wait until no handler holds the descriptor
/// before closing it. Without the wait, a handler preempted between
/// loading the descriptor and writing could write its byte into a
/// descriptor the prompt already closed and another file reopened.
#[cfg(unix)]
static OWNER_PROMPT_HANDLER_IN_FLIGHT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(unix)]
extern "C" fn owner_prompt_sigint_handler(_signal: libc::c_int) {
    OWNER_PROMPT_HANDLER_IN_FLIGHT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    OWNER_PROMPT_INTERRUPTED.store(true, std::sync::atomic::Ordering::SeqCst);
    let fd = OWNER_PROMPT_WAKE_WRITE.load(std::sync::atomic::Ordering::SeqCst);
    if fd >= 0 {
        let byte = [1u8; 1];
        unsafe {
            libc::write(fd, byte.as_ptr().cast(), byte.len());
        }
    }
    OWNER_PROMPT_HANDLER_IN_FLIGHT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
}

/// Create the guard's self-pipe: `pipe2` where libc declares it,
/// plain `pipe` with the flags set by hand on Apple targets, where
/// the locked libc does not declare `pipe2` and the release matrix
/// still builds the CLI. Returns `None` when the pipe cannot be
/// created, and the prompt falls back to the flag alone.
#[cfg(unix)]
fn create_wake_pipe() -> Option<(libc::c_int, libc::c_int)> {
    let mut fds = [-1; 2];
    #[cfg(not(target_vendor = "apple"))]
    {
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
            return None;
        }
    }
    #[cfg(target_vendor = "apple")]
    {
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return None;
        }
        for fd in &fds {
            if !set_wake_pipe_flags(*fd) {
                for fd in &fds {
                    unsafe {
                        libc::close(*fd);
                    }
                }
                return None;
            }
        }
    }
    let [read, write] = fds;
    Some((read, write))
}

/// Set O_NONBLOCK and FD_CLOEXEC on one wake pipe descriptor.
/// Apple-only: the other platforms get both atomically from
/// `pipe2`.
#[cfg(target_vendor = "apple")]
fn set_wake_pipe_flags(fd: libc::c_int) -> bool {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return false;
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return false;
    }
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return false;
    }
    (unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) }) >= 0
}

/// RAII guard for the owner-set prompt window: installs the
/// recording SIGINT handler on creation and restores the previous
/// handler on drop, so the handler never outlives the prompt. It
/// also owns the self-pipe the handler writes to: the read end is
/// what the prompt read polls on, so a signal recorded on any
/// thread wakes the reader.
#[cfg(unix)]
struct OwnerPromptSigintGuard {
    previous: libc::sigaction,
    wake_read: libc::c_int,
    wake_write: libc::c_int,
    installed: bool,
    // Whether the blocking reader helper is currently blocked
    // in its read: the helper sets this immediately before each
    // read and clears it when the read returns, so a caller can
    // tell the reader is in the read it intends to cancel
    // before delivering a signal.
    reader_blocked: std::sync::Arc<std::sync::atomic::AtomicBool>,
    // Whether the blocking reader helper's read has returned
    // data at least once: the helper sets this when a read
    // returns bytes, so a test can wait until a first batch of
    // input was consumed before sending the next batch.
    // `reader_blocked` is set before the read, so it does not
    // establish that a read started or completed.
    #[cfg(test)]
    reader_read_once: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(unix)]
impl OwnerPromptSigintGuard {
    fn install() -> Self {
        OWNER_PROMPT_INTERRUPTED.store(false, std::sync::atomic::Ordering::SeqCst);
        let mut wake_read = -1;
        let mut wake_write = -1;
        if let Some((read, write)) = create_wake_pipe() {
            wake_read = read;
            wake_write = write;
            OWNER_PROMPT_WAKE_WRITE.store(wake_write, std::sync::atomic::Ordering::SeqCst);
        }
        let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigaction(libc::SIGINT, std::ptr::null(), &mut current);
        }
        if current.sa_sigaction == libc::SIG_IGN {
            // A launcher that deliberately ignores SIGINT keeps
            // that policy during the prompt: installing a handler
            // would turn an ignored signal into a cancellation
            // the launcher never requested.
            return Self {
                previous: current,
                wake_read,
                wake_write,
                installed: false,
                reader_blocked: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                #[cfg(test)]
                reader_read_once: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            };
        }
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = owner_prompt_sigint_handler as *const () as libc::sighandler_t;
        // No SA_RESTART: a SIGINT arriving while the prompt read
        // waits must fail the wait with EINTR, so the interruption
        // is noticed instead of the wait resuming.
        action.sa_flags = 0;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
        }
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigaction(libc::SIGINT, &action, &mut previous);
        }
        Self {
            previous,
            wake_read,
            wake_write,
            installed: true,
            reader_blocked: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(test)]
            reader_read_once: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Whether the blocking reader helper is currently blocked
    /// in its read. Only the tests need to observe this, to
    /// wait until the reader is in the read they cancel.
    #[cfg(test)]
    fn reader_is_blocked(&self) -> bool {
        self.reader_blocked
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether the blocking reader helper's read has returned
    /// data at least once. Only the tests need to observe this,
    /// to wait until a first batch of input was consumed before
    /// sending the next batch.
    #[cfg(test)]
    fn reader_read_once(&self) -> bool {
        self.reader_read_once
            .load(std::sync::atomic::Ordering::Acquire)
    }

    fn interrupted() -> bool {
        OWNER_PROMPT_INTERRUPTED.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The read end of the self-pipe, or -1 when no pipe was
    /// created: a wait that must wake on a recorded SIGINT
    /// polls this descriptor.
    fn wake_fd(&self) -> libc::c_int {
        self.wake_read
    }

    /// Read one line from `fd` without changing its flags, in a
    /// helper thread, so a SIGINT recorded while the read waits
    /// still cancels the prompt: the waiter polls the wake pipe
    /// and stops the blocked reader instead of waiting for the
    /// next keypress. The reader is signalled and joined before
    /// the waiter returns, so a line typed while the command
    /// audits the denial is not consumed and discarded by a
    /// reader nobody waits for. The command exits right after
    /// the prompt, so the reader never outlives the process.
    fn read_line_blocking(
        &self,
        fd: std::os::unix::io::RawFd,
        initial: Vec<u8>,
    ) -> CliResult<Option<String>> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let (tx, rx) = std::sync::mpsc::channel::<Result<Vec<u8>, String>>();
        // The helper records its thread id here so the waiter
        // can signal it out of a blocked read on cancellation.
        let helper_thread = Arc::new(AtomicUsize::new(0));
        let helper_thread_in = Arc::clone(&helper_thread);
        let reader_blocked = std::sync::Arc::clone(&self.reader_blocked);
        #[cfg(test)]
        let reader_read_once = std::sync::Arc::clone(&self.reader_read_once);
        let spawned = std::thread::Builder::new().spawn(move || {
            helper_thread_in.store(unsafe { libc::pthread_self() } as usize, Ordering::Release);
            // Bytes already read by the caller are carried
            // in, so a partial line is returned as the timed
            // EOF instead of waiting for more input.
            let mut line: Vec<u8> = initial;
            // Read in the same 8 KiB chunks as Rust's buffered
            // stdin read: a smaller chunk can strand a completed
            // line below a high VMIN threshold.
            let mut chunk = [0u8; 8192];
            loop {
                // Do not start a read after an interruption was
                // recorded: a signal that arrived before this
                // read would otherwise block until input arrives.
                if Self::interrupted() {
                    return;
                }
                reader_blocked.store(true, std::sync::atomic::Ordering::Release);
                let read = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
                reader_blocked.store(false, std::sync::atomic::Ordering::Release);
                if read < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        // A signal other than the recorded
                        // interruption only retries the read;
                        // once the interruption is recorded, the
                        // reader stops instead of reading on.
                        if Self::interrupted() {
                            return;
                        }
                        continue;
                    }
                    if err.raw_os_error() == Some(libc::EBADF) {
                        // An unreadable descriptor reads as EOF,
                        // as Rust's stdin reader does: the empty
                        // line then reaches the mismatch path and
                        // its denial audit instead of failing the
                        // command with no audit row.
                        let _ = tx.send(Ok(line));
                        return;
                    }
                    let _ = tx.send(Err(format!("reading input failed: {err}")));
                    return;
                }
                if read == 0 {
                    let _ = tx.send(Ok(line));
                    return;
                }
                // A read that returned bytes consumed a batch
                // of input: record it so a test can wait until
                // the first batch was consumed before sending
                // the next one, instead of relying on a sleep.
                #[cfg(test)]
                reader_read_once.store(true, std::sync::atomic::Ordering::Release);
                let Some(bytes) = chunk.get(..read as usize) else {
                    let _ = tx.send(Err(
                        "reading input failed: the prompt read returned an unexpected byte count"
                            .to_string(),
                    ));
                    return;
                };
                let mut complete = false;
                for byte in bytes {
                    line.push(*byte);
                    if *byte == b'\n' {
                        complete = true;
                        break;
                    }
                }
                if complete {
                    let _ = tx.send(Ok(line));
                    return;
                }
            }
        });
        // A failed spawn must be a normal error, not a panic:
        // the merge-base prompt read the same terminal directly,
        // so the command must report the failure instead of
        // crashing after the prompt is printed.
        let mut helper = match spawned {
            Ok(helper) => Some(helper),
            Err(e) => {
                return Err(CliError::general(format!(
                    "reading input failed: could not start the prompt reader thread ({e})"
                )));
            }
        };
        loop {
            if Self::interrupted() {
                if let Some(helper) = helper.take() {
                    Self::stop_blocking_reader(helper, &helper_thread);
                }
                return Ok(None);
            }
            if let Ok(result) = rx.try_recv() {
                return match result {
                    Ok(line) => Self::finish_line(line),
                    Err(message) => Err(CliError::general(message)),
                };
            }
            let mut wake = libc::pollfd {
                fd: self.wake_read,
                events: libc::POLLIN,
                revents: 0,
            };
            if self.wake_read < 0 {
                wake.fd = -1;
                wake.events = 0;
            }
            let ready = unsafe { libc::poll(&mut wake, 1, 100) };
            if ready < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                continue;
            }
            if ready > 0 && wake.revents & libc::POLLIN != 0 {
                if let Some(helper) = helper.take() {
                    Self::stop_blocking_reader(helper, &helper_thread);
                }
                return Ok(None);
            }
        }
    }

    /// Stop a blocking prompt reader after cancellation: signal
    /// its thread so the blocked read ends, then wait until the
    /// reader is confirmed finished, so a line typed while the
    /// command audits the denial is not consumed and discarded.
    /// The signal is retried until shutdown is confirmed: a
    /// single signal can land in the interval between the
    /// helper's interruption check and its read, and be
    /// consumed before the read starts, leaving the helper
    /// blocked. Retrying guarantees a signal lands while the
    /// helper is in the read, where it ends the read with
    /// EINTR. There is no deadline: returning before the reader
    /// is confirmed finished would reopen the same window for a
    /// helper delayed past it. The signal is the same SIGINT
    /// the guard records, delivered to the helper thread alone,
    /// so no other thread is disturbed.
    fn stop_blocking_reader(
        helper: std::thread::JoinHandle<()>,
        thread: &std::sync::atomic::AtomicUsize,
    ) {
        use std::sync::atomic::Ordering;
        while !helper.is_finished() {
            // The helper records its thread id as its first
            // action; until it appears, there is nothing to
            // signal yet.
            let id = thread.load(Ordering::Acquire);
            if id != 0 {
                let _ = unsafe { libc::pthread_kill(id as libc::pthread_t, libc::SIGINT) };
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // Confirm shutdown: join the helper once it finished.
        let _ = helper.join();
    }

    /// A completed read becomes a line only when no interruption
    /// was recorded, so Ctrl-C always wins over a line typed at
    /// the same moment.
    fn finish_line(line: Vec<u8>) -> CliResult<Option<String>> {
        if Self::interrupted() {
            return Ok(None);
        }
        match String::from_utf8(line) {
            Ok(text) => Ok(Some(text)),
            Err(_) => Err(CliError::general(
                "reading input failed: stream did not contain valid UTF-8",
            )),
        }
    }
}

#[cfg(unix)]
impl Drop for OwnerPromptSigintGuard {
    fn drop(&mut self) {
        if self.installed {
            unsafe {
                libc::sigaction(libc::SIGINT, &self.previous, std::ptr::null_mut());
            }
        }
        OWNER_PROMPT_WAKE_WRITE.store(-1, std::sync::atomic::Ordering::SeqCst);
        // Wait until no handler holds the wake descriptor: a
        // handler preempted between loading it and writing must
        // finish its write into the still-open pipe before the
        // descriptor can be closed and its number reused.
        while OWNER_PROMPT_HANDLER_IN_FLIGHT.load(std::sync::atomic::Ordering::SeqCst) != 0 {
            std::hint::spin_loop();
        }
        if self.wake_read >= 0 {
            unsafe {
                libc::close(self.wake_read);
            }
        }
        if self.wake_write >= 0 {
            unsafe {
                libc::close(self.wake_write);
            }
        }
    }
}

/// Change a session's trusted owner straight against the local
/// store, without starting a daemon. Starting a daemon to change
/// one session's owner backfilled owners for every stored session
/// and started every autostart actor first, so a valid-target owner
/// change permanently bound other sessions' owners as a side
/// effect. The offline change takes the daemon lock for the whole
/// change, so a running daemon refuses it with the same outcome
/// the daemon start refusal produced; a store or audit key failure
/// is reported the same way. The target session is confirmed
/// under the lock before the writable store opens or the audit
/// key is created, so a missing session writes nothing and keeps
/// the old `changing the trusted owner failed` wording, as does a
/// failure in the change itself (a bad number, a refused
/// confirmation).
fn set_owner_without_daemon(dir: &Path, sid: &SessionId, new_owner: &Jid) -> CliResult<()> {
    let change = OfflineOwnerChange::begin(dir, sid).map_err(|e| match e {
        SessionError::NotFound => {
            CliError::general(format!("changing the trusted owner failed: {e}"))
        }
        e => CliError::rejected(format!(
            "could not start an in-process daemon ({e}). If the main daemon is \
             already running it holds the session lock; stop it first, then \
             run this command again."
        )),
    })?;
    change
        .set_owner(new_owner, &Confirmation::InteractiveLocal)
        .map_err(|e| CliError::general(format!("changing the trusted owner failed: {e}")))
}

/// The typed confirmation step of `session owner-set`, split out
/// of the command so tests can drive it without a terminal. The
/// typed line must match the new owner number exactly; anything
/// else cancels the change before the store is touched. A cancelled
/// attempt is an owner change refusal, so it is audited before
/// the cancellation error returns, like the daemon's own
/// `owner_change` denials.
fn confirm_owner_set(
    dir: &Path,
    sid: &SessionId,
    new_owner: &Jid,
    digits: &str,
    typed: &str,
) -> CliResult<()> {
    if wizard::confirm_type_name(typed, digits) {
        return Ok(());
    }
    audit_owner_set_cancelled(dir, sid, new_owner);
    Err(mismatch_rejection())
}

/// The rejection for a typed mismatch: bounded when a SIGINT
/// was recorded while the denial audit ran, so a stalled
/// stderr cannot block the exit after the audit finished;
/// synchronous otherwise, so the mismatch still explains
/// itself before exiting. The audit already wrote the denial
/// row, so no second denial is appended.
fn mismatch_rejection() -> CliError {
    #[cfg(unix)]
    {
        if OwnerPromptSigintGuard::interrupted() {
            return CliError::rejected_bounded(
                "owner change cancelled: the typed number did not match",
            );
        }
    }
    CliError::rejected("owner change cancelled: the typed number did not match")
}

/// Write a warning to stderr without blocking the command's
/// exit: when stderr is a stalled pipe, the write is skipped
/// instead of waiting for it to drain. The warning is best
/// effort; losing it never changes the cancellation outcome.
/// A Ctrl-C recorded while the prompt handler is installed must
/// not leave the command stuck behind a warning it cannot
/// deliver.
/// Write a message to stderr without blocking the command's
/// exit: stderr can be a pipe a launcher stopped draining,
/// and a synchronous write would wait indefinitely even after
/// the work (and the audit) returned. Write on a helper thread
/// and wait only briefly; the message is lost if stderr is
/// stalled, but the exit code still reaches the launcher.
#[cfg(unix)]
fn write_stderr_bounded(text: &str) {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(b'\n');
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .spawn(move || {
            let _ = unsafe { libc::write(libc::STDERR_FILENO, bytes.as_ptr().cast(), bytes.len()) };
            let _ = tx.send(());
        })
        .is_ok();
    if spawned {
        let _ = rx.recv_timeout(std::time::Duration::from_millis(100));
    }
}

#[cfg(unix)]
fn warn_best_effort(message: &str) {
    let mut pfd = libc::pollfd {
        fd: libc::STDERR_FILENO,
        events: libc::POLLOUT,
        revents: 0,
    };
    let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
    if ready <= 0 || pfd.revents & libc::POLLOUT == 0 {
        return;
    }
    // Write on a helper thread and wait only briefly: stderr
    // can be a pipe a reader left nearly full, and another
    // writer can consume the space the readiness check just
    // saw, so a direct blocking write would wait under the
    // recording handler (a second Ctrl-C is recorded, not
    // terminating) even after the store returned. The warning
    // is best effort, so a stalled write is abandoned and the
    // command exits instead of waiting on it.
    write_stderr_bounded(message);
}

#[cfg(not(unix))]
fn warn_best_effort(message: &str) {
    eprintln!("{message}");
}

/// Write the denial audit row for a cancelled `session owner-set`
/// attempt. The cancellation happens before the owner change
/// touches the store, so the row is written through the local store
/// directly, in the exact shape of the daemon's `audit_deny` rows
/// for `owner_change`: caller `local`, the session id as the row's
/// session key (so the per-session audit listing, the only audit
/// surface the CLI and REST expose, can reach it), the bound owner
/// and the attempted owner masked as the target in the same
/// old -> new form the daemon's success row uses (just the new
/// owner masked when there was no previous owner, or it did not
/// change), an empty content hash (denials carry no content), and
/// the confirmation required code as the result, matching the
/// daemon's audited L4 confirmation refusal. The bound owner is
/// read inside the append's store transaction, so the row cannot
/// name a stale owner, and if that read fails the row is still
/// written with just the new owner masked, the pre-existing
/// fallback form, with the failure reported on stderr. Best
/// effort, like `audit_deny`: a failed write (for example a store
/// held by a running daemon) is only reported and never changes
/// the cancellation outcome.
fn audit_owner_set_cancelled(dir: &Path, sid: &SessionId, new_owner: &Jid) {
    let ts_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let written = Store::open(&dir.join("whandlr.db")).and_then(|store| {
        let entry = AuditEntry {
            id: 0,
            ts_unix,
            caller: Caller::Local.label(),
            session: sid.as_str().to_owned(),
            action: "owner_change".to_owned(),
            // The store computes the target from the bound owner
            // inside the append transaction; this field is ignored
            // there and only names the fallback form.
            target: new_owner.masked(),
            content_hash: String::new(),
            decision: "deny".to_owned(),
            result: "CONFIRMATION_REQUIRED".to_owned(),
            operation_id: None,
        };
        match store.append_audit_with_previous_owner(&entry, sid, new_owner) {
            Ok(PreviousOwnerRead::Failed) => {
                // Reported on stderr directly, not through tracing:
                // this command path never initializes a tracing
                // subscriber (only daemon serve does), so a tracing
                // warning here would never reach the operator.
                // Best effort: a stalled stderr must not block
                // the command's exit behind this warning.
                warn_best_effort(
                    "warning: reading the bound owner for the cancelled owner change \
                     audit entry failed; the entry records the proposed owner alone",
                );
                Ok(())
            }
            Ok(PreviousOwnerRead::Read) => Ok(()),
            Err(err) => Err(err),
        }
    });
    if let Err(err) = written {
        warn_best_effort(&format!(
            "warning: writing the cancelled owner change audit entry failed: {err}"
        ));
    }
}

/// Check that the `session owner-set` target session exists,
/// before the owner change touches the store. The change takes
/// the daemon lock and confirms the target under it before the
/// writable store opens or the audit key is created, but a
/// mistyped session id still fails here first, before even the
/// lock file is touched. The failure is worded exactly like
/// the one the daemon path produced for a missing session, so the
/// command's outcome for a bad id does not change.
///
/// The check may only produce that early failure when it can
/// cleanly decide the session is missing: the daemon lock is
/// free, the store opens, and the session read succeeds and
/// finds nothing. In every other uncertain case it defers by
/// returning `Ok`, so the offline change reproduces the outcome the
/// command had before this check existed. The lock state is
/// judged first, before the store is opened, because opening
/// the store is itself write capable (it can create the
/// database, set WAL mode, apply schema initialization, and
/// update file permissions), and on nightly a held lock stopped
/// the command before any of that happened. A held lock defers,
/// because the offline change fails on the lock first, so the lock
/// outcome wins over session not found. An indeterminate lock
/// (the lock file exists but is a link, has more than one hard
/// link, is not a regular file, or cannot be opened for a reason
/// other than absence) defers
/// too, because the guarded daemon open produces the same lock
/// refusal for those shapes (a multiply hard linked lock
/// file included). Only with a free lock does the
/// check open the store; a store that fails to open (corrupt,
/// symlinked, or otherwise refused) or a session read that
/// fails defers there as well, because the offline change reaches
/// the same store open before any owner write and confirms the
/// target there before creating the audit key, so deferral adds
/// no side effect beyond the open that decides.
fn ensure_owner_set_session_exists(dir: &Path, sid: &SessionId) -> CliResult<()> {
    match daemon_lock_state(dir) {
        DaemonLockState::Held | DaemonLockState::Indeterminate => return Ok(()),
        DaemonLockState::Free => {}
    }
    // A missing store holds no session: refuse without opening
    // it, or the check itself would create the database it is
    // refusing to use. An unjudgeable store defers, so the daemon
    // start reports the path error instead.
    match Store::session_exists_read_only(&dir.join("whandlr.db"), sid) {
        Some(false) => Err(CliError::general(
            "changing the trusted owner failed: session not found",
        )),
        _ => Ok(()),
    }
}

/// Outcome of a daemon reachability probe: the daemon answered,
/// nothing is listening (so the daemon is down), or the daemon
/// state is unknown (the REST client could not be built, the
/// request failed another way, or the daemon answered with a
/// non-success status) with the reason why.
enum RestHealth {
    Up,
    Down,
    Unknown(String),
}

/// True when a request failed because nothing is listening on the
/// other end: the daemon is down, not merely unreachable. Any
/// other failure (a TLS handshake against a running daemon, a
/// timeout) leaves the daemon state unknown.
fn connection_refused(err: &reqwest::Error) -> bool {
    use std::error::Error as _;
    let mut source = err.source();
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if io.kind() == std::io::ErrorKind::ConnectionRefused {
                return true;
            }
        }
        source = cause.source();
    }
    false
}

/// Warn when a session command falls back to the local registry
/// because the daemon state could not be established: no health
/// answer was received, so the daemon may still be running and
/// the local answer is a fallback, not the daemon's. The caller
/// passes the outcome of the probe that selected the fallback; the
/// build is not retried here.
fn warn_local_fallback(health: &RestHealth) {
    if let RestHealth::Unknown(message) = health {
        eprintln!(
            "warning: the daemon could not be checked over REST ({message}); showing the local registry instead"
        );
    }
}

/// The owner number shown by the `session owner` local fallback:
/// the full number only when the daemon is known to be stopped;
/// masked when the daemon state is unknown (the REST client could
/// not be built), so a live daemon's owner is never disclosed
/// through the fallback.
fn fallback_owner_display(owner: &Jid, daemon_known_stopped: bool) -> String {
    if daemon_known_stopped {
        owner.as_str().to_owned()
    } else {
        owner.masked()
    }
}

async fn cmd_session(cli: &Cli, rest: &Rest, action: &SessionCommand) -> CliResult<()> {
    match action {
        SessionCommand::Add { id, autostart } => {
            cmd_pairing_wizard(cli, id, *autostart, true).await
        }
        SessionCommand::Connect { id } => cmd_session_connect(cli, rest, id).await,
        SessionCommand::Pair { id } => cmd_pairing_wizard(cli, id, false, false).await,
        SessionCommand::List { limit, cursor } => {
            let health = rest.health().await;
            if matches!(&health, RestHealth::Up) {
                let mut path = format!("/v1/sessions?limit={limit}");
                if let Some(cursor) = cursor {
                    path.push_str(&format!("&cursor={}", url_encode(cursor)));
                }
                let value = rest.get(&path).await?;
                print_value(cli, &value, render_sessions);
                Ok(())
            } else {
                warn_local_fallback(&health);
                let store = open_store(cli)?;
                let records = store
                    .list_sessions()
                    .map_err(|e| CliError::general(format!("listing sessions failed: {e}")))?;
                let items: Vec<Value> = records.iter().map(session_record_json).collect();
                let page = whandlr_core::paginate_by_key(
                    items,
                    whandlr_core::clamp_page_limit(*limit, whandlr_core::PAGE_DEFAULT_SESSIONS),
                    cursor.as_deref(),
                    |item| {
                        item.get("id")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned()
                    },
                );
                let value = json!({
                    "ok": true,
                    "source": "local",
                    "data": { "items": page.items, "next_cursor": page.next_cursor },
                });
                print_value(cli, &value, render_sessions);
                Ok(())
            }
        }
        SessionCommand::Status { id } => {
            let sid = parse_session(id)?;
            let health = rest.health().await;
            if matches!(&health, RestHealth::Up) {
                let value = rest.get(&format!("/v1/sessions/{}", sid.as_str())).await?;
                print_value(cli, &value, render_sessions);
                Ok(())
            } else {
                warn_local_fallback(&health);
                let store = open_store(cli)?;
                let record = store
                    .session(&sid)
                    .map_err(|e| CliError::general(format!("reading session failed: {e}")))?;
                match record {
                    Some(record) => {
                        let value = json!({
                            "ok": true,
                            "source": "local",
                            "data": session_record_json(&record)
                        });
                        print_value(cli, &value, render_sessions);
                        Ok(())
                    }
                    None => {
                        // With no local record and an unverified
                        // daemon, the lookup cannot say "not found":
                        // the daemon may hold the session. Report
                        // the error that left the daemon unverified
                        // instead.
                        if let RestHealth::Unknown(message) = &health {
                            return Err(CliError::general(message.clone()));
                        }
                        Err(CliError::general(format!("session {sid} not found")))
                    }
                }
            }
        }
        SessionCommand::Identity { id } => {
            let sid = parse_session(id)?;
            rest.require_daemon().await?;
            let value = rest
                .get(&format!("/v1/sessions/{}/identity", sid.as_str()))
                .await?;
            print_value(cli, &value, render_generic);
            Ok(())
        }
        SessionCommand::Owner { id } => {
            let sid = parse_session(id)?;
            let health = rest.health().await;
            if matches!(&health, RestHealth::Up) {
                let value = rest.get(&format!("/v1/sessions/{}", sid.as_str())).await?;
                let data = data_of(&value);
                let owner = field_str(&data, &["owner_jid"]);
                if cli.json {
                    let value = json!({
                        "ok": true,
                        "data": { "session": sid.as_str(), "owner_jid": owner },
                    });
                    print_value(cli, &value, render_generic);
                } else {
                    match owner {
                        Some(owner) => println!("trusted owner for {sid}: {owner}"),
                        None => println!(
                            "trusted owner for {sid}: not bound yet (it is bound when pairing completes)"
                        ),
                    }
                }
                Ok(())
            } else {
                warn_local_fallback(&health);
                // The full owner number is shown only when the
                // daemon is known to be stopped; when the client
                // could not be built, the daemon state is unknown
                // and the owner stays masked.
                let daemon_known_stopped = matches!(&health, RestHealth::Down);
                let store = open_store(cli)?;
                // The owner is read before the daemon lock is
                // taken: the lock is held only for the final
                // stopped check, never across the database reads.
                // A daemon starting in that window retries the
                // lock for only about a hundred milliseconds, so a
                // slow read under the lock could exhaust its
                // retries and fail a start that should succeed.
                // The full owner stays masked until that final
                // check, under the guard, confirms the daemon for
                // this data directory is stopped: a held lock, or
                // a live pid, means it may be running. The lock is
                // released before printing, so a slow stdout can
                // never delay a concurrent start.
                // A missing local session means different things
                // depending on the daemon state: when the client
                // could not be built (Unknown), report the probe
                // error instead of a "not bound yet" answer, the
                // way `session status` does for a local miss,
                // because the daemon may hold the session and its
                // owner; when the daemon is known stopped (Down),
                // the id is simply not a registered session, so
                // error not-found, the same as offline
                // `session status` and the online path. A bound
                // owner counts as registered too: the owner lives
                // in session metadata, not the session row, so a
                // session with an owner bound but no row yet still
                // shows its owner instead of erroring. An
                // existing session without an owner keeps the
                // unbound result below.
                let record = store
                    .session(&sid)
                    .map_err(|e| CliError::general(format!("reading session failed: {e}")))?;
                let owner_bound = store
                    .owner_jid(&sid)
                    .map_err(|e| CliError::general(format!("reading the owner failed: {e}")))?
                    .is_some();
                if record.is_none() && !owner_bound {
                    if let RestHealth::Unknown(message) = &health {
                        return Err(CliError::general(message.clone()));
                    }
                    return Err(CliError::general(format!("session {sid} not found")));
                }
                let owner = store
                    .owner_jid(&sid)
                    .map_err(|e| CliError::general(format!("reading the owner failed: {e}")))?;
                let lid = store
                    .owner_lid(&sid)
                    .map_err(|e| CliError::general(format!("reading the owner lid failed: {e}")))?;
                let dir = data_dir(cli);
                let lock_guard = hold_daemon_lock(&dir);
                let may_be_running = lock_guard.is_none() || daemon_pid_alive(&dir);
                drop(lock_guard);
                let owner = owner.as_ref().map(|j| {
                    // The full number shows only when both
                    // checks agree the daemon is stopped: the
                    // lock and pid probe above, and the REST
                    // probe that selected this fallback. Either
                    // check alone can be fooled by a daemon on
                    // a custom port that the REST probe never
                    // reaches.
                    fallback_owner_display(j, daemon_known_stopped && !may_be_running)
                });
                if cli.json {
                    // This branch reads the store directly with the
                    // daemon unreachable. The LID is masked even
                    // here, the same way audit targets are, because
                    // the local owner view has no use for it in
                    // full. When the daemon is running, the branch
                    // above goes through REST and the owner arrives
                    // already masked. The JSON carries the source so
                    // automation can tell the local answer apart
                    // from the daemon's.
                    let value = json!({
                        "ok": true,
                        "source": "local",
                        "data": {
                            "session": sid.as_str(),
                            "owner_jid": owner,
                            "owner_lid": lid.as_ref().map(|j| j.masked()),
                        },
                    });
                    print_value(cli, &value, render_generic);
                } else {
                    match owner {
                        Some(owner) => println!("trusted owner for {sid}: {owner}"),
                        None => println!(
                            "trusted owner for {sid}: not bound yet (it is bound when pairing completes)"
                        ),
                    }
                }
                Ok(())
            }
        }
        SessionCommand::OwnerSet { id, phone } => cmd_session_owner_set(cli, id, phone).await,
        SessionCommand::Start { id } => {
            let sid = parse_session(id)?;
            rest.require_daemon().await?;
            let value = rest
                .post_with_confirm_value(
                    &format!("/v1/sessions/{}/start", sid.as_str()),
                    None,
                    "true",
                )
                .await?;
            print_value(cli, &value, render_sessions);
            Ok(())
        }
        SessionCommand::Stop { id } => {
            let sid = parse_session(id)?;
            rest.require_daemon().await?;
            let value = rest
                .post(&format!("/v1/sessions/{}/stop", sid.as_str()), None, false)
                .await?;
            print_value(cli, &value, render_sessions);
            Ok(())
        }
        SessionCommand::Logout { id, yes } => {
            let sid = parse_session(id)?;
            require_type_name_confirmation(*yes, sid.as_str(), "session logout")?;
            rest.require_daemon().await?;
            let value = rest
                .post_with_confirm_value(
                    &format!("/v1/sessions/{}/logout", sid.as_str()),
                    None,
                    sid.as_str(),
                )
                .await?;
            print_value(cli, &value, render_sessions);
            Ok(())
        }
        SessionCommand::Remove {
            id,
            yes,
            retained_dir,
        } => {
            let sid = parse_session(id)?;
            require_type_name_confirmation(*yes, sid.as_str(), "session remove")?;
            // Surface a client build failure (for example a missing
            // daemon certificate) unchanged: the rewrite below must
            // only cover a daemon that is actually down.
            rest.client()?;
            rest.require_daemon().await.map_err(|_| {
                CliError::no_daemon(
                    "session remove requires the running daemon; the in-process fallback \
                     refuses to delete a session registry behind the daemon's back",
                )
            })?;
            // A daemon older than the retained-dir route rejects
            // the request outright, which is safe but opaque.
            // Check the advertised capability first so the
            // operator gets the upgrade path instead.
            if *retained_dir && !rest.daemon_supports_retained_dir_delete().await {
                return Err(CliError::validation(format!(
                    "refusing to delete the retained directory of session {}: the daemon at {} predates retained-dir deletion; upgrade the daemon, or follow the README manual cleanup: stop all whandlr processes, keep them stopped until the registry-row check and deletion are complete, and delete <data-dir>/sessions/{} by hand only when no registry row exists for the id",
                    sid.as_str(),
                    rest.base,
                    sid.as_str()
                )));
            }
            let path = if *retained_dir {
                format!("/v1/sessions/{}/retained-dir", sid.as_str())
            } else {
                format!("/v1/sessions/{}", sid.as_str())
            };
            let value = rest.delete_with_confirm_value(&path, sid.as_str()).await?;
            print_value(cli, &value, render_generic);
            Ok(())
        }
    }
}

/// Build the audit row for a token minted by `whandlr token create`.
/// The mint runs through the local store directly (see cmd_token),
/// so the row is built here in the exact shape of the daemon's
/// `create_token` success row: caller `local`, the scope as the
/// target, decision `allow`, result `done`, the session id as the
/// row's session key for a session mint and empty for an admin mint,
/// and the same keyed content hash the daemon computes. The row is
/// written in the same transaction as the token (see cmd_token),
/// like the daemon mint since B55: a failed audit write rolls the
/// mint back instead of leaving a usable credential with no row.
fn token_created_entry(dir: &Path, sid: Option<&SessionId>, scope: &str) -> AuditEntry {
    let ts_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let hash = match audit_content_hash(dir, "token_create") {
        Ok(hash) => hash,
        Err(err) => {
            eprintln!("warning: computing the token mint audit hash failed: {err}");
            String::new()
        }
    };
    AuditEntry {
        id: 0,
        ts_unix,
        caller: Caller::Local.label(),
        session: sid.map(|s| s.as_str().to_owned()).unwrap_or_default(),
        action: "token_create".to_owned(),
        target: scope.to_owned(),
        content_hash: hash,
        decision: "allow".to_owned(),
        result: "done".to_owned(),
        operation_id: None,
    }
}

fn cmd_token(cli: &Cli, action: &TokenCommand) -> CliResult<()> {
    match action {
        TokenCommand::Create {
            scope,
            session,
            save_cli,
        } => {
            // Stored caller strings must match Daemon::authenticate, which
            // maps "admin" to Caller::Admin and "session" (with a session
            // id) to Caller::Session.
            let (caller, sid) = match scope {
                TokenScope::Admin => ("admin".to_owned(), None),
                TokenScope::Session => {
                    let raw = session.as_deref().ok_or_else(|| {
                        CliError::validation("--session is required for --scope session")
                    })?;
                    let sid = parse_session(raw)?;
                    ("session".to_owned(), Some(sid))
                }
            };
            // Token creation writes only a hash to the registry database,
            // which is safe to do in-process over SQLite WAL; it never
            // touches a live WhatsApp session database or the daemon lock.
            let store = open_store(cli)?;
            let raw = format!(
                "wh_{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            );
            // A successful mint is a credential event: write the
            // token and its audit row, in the same shape as the
            // daemon's create_token row, in one transaction, so a
            // failed audit write rolls the mint back and the raw
            // token below is printed only when both committed.
            let entry = token_created_entry(&data_dir(cli), sid.as_ref(), &caller);
            store
                .save_token_audited(&hash_token(&raw), &caller, sid.as_ref(), &entry)
                .map_err(|e| CliError::general(format!("saving the token failed: {e}")))?;
            let saved_to = if *save_cli {
                Some(write_cli_token_file(&data_dir(cli), &raw)?)
            } else {
                None
            };
            if cli.json {
                let value = json!({
                    "ok": true,
                    "data": {
                        "token": raw,
                        "scope": caller,
                        "session": sid.as_ref().map(|s| s.as_str()),
                        "cli_token_saved": saved_to.is_some(),
                    },
                });
                print_value(cli, &value, render_generic);
            } else {
                println!("{raw}");
                match &saved_to {
                    Some(path) => eprintln!(
                        "saved as the local CLI token in {} (mode 0600); it is shown above only once",
                        path.display()
                    ),
                    None => eprintln!("store this token now; it is shown only once"),
                }
            }
            Ok(())
        }
        TokenCommand::Revoke { raw_token } => {
            let store = open_store(cli)?;
            let deleted = store
                .delete_token(&hash_token(raw_token))
                .map_err(|e| CliError::general(format!("revoking the token failed: {e}")))?;
            if !deleted {
                return Err(CliError::general("token not found: nothing was revoked"));
            }
            if cli.json {
                println!("{}", json!({ "ok": true, "data": { "revoked": true } }));
            } else {
                println!("token revoked");
            }
            Ok(())
        }
    }
}

async fn cmd_chats(cli: &Cli, rest: &Rest, action: &ChatsCommand) -> CliResult<()> {
    match action {
        ChatsCommand::List {
            session,
            only_unread,
            query,
            limit,
            cursor,
        } => {
            let sid = parse_session(session)?;
            let mut path = format!(
                "/v1/sessions/{}/chats?limit={limit}&only_unread={only_unread}",
                sid.as_str()
            );
            if let Some(query) = query {
                path.push_str(&format!("&query={}", url_encode(query)));
            }
            if let Some(cursor) = cursor {
                path.push_str(&format!("&cursor={}", url_encode(cursor)));
            }
            let value = rest.get(&path).await?;
            print_value(cli, &value, render_chats);
            Ok(())
        }
    }
}

async fn cmd_groups(cli: &Cli, rest: &Rest, action: &GroupsCommand) -> CliResult<()> {
    match action {
        GroupsCommand::List {
            session,
            limit,
            cursor,
        } => {
            let sid = parse_session(session)?;
            let mut path = format!("/v1/sessions/{}/groups?limit={limit}", sid.as_str());
            if let Some(cursor) = cursor {
                path.push_str(&format!("&cursor={}", url_encode(cursor)));
            }
            let value = rest.get(&path).await?;
            print_value(cli, &value, render_chats);
            Ok(())
        }
        GroupsCommand::Participants {
            session,
            group,
            admins_only,
        } => {
            let sid = parse_session(session)?;
            let jid = parse_jid(group)?;
            let mut path = format!(
                "/v1/sessions/{}/groups/{}/participants",
                sid.as_str(),
                url_encode(jid.as_str())
            );
            if *admins_only {
                path.push_str("?admins_only=true");
            }
            let value = rest.get(&path).await?;
            print_value(cli, &value, render_generic);
            Ok(())
        }
    }
}

async fn cmd_contacts(cli: &Cli, rest: &Rest, action: &ContactsCommand) -> CliResult<()> {
    match action {
        ContactsCommand::List {
            session,
            query,
            limit,
            cursor,
        } => {
            let sid = parse_session(session)?;
            let mut path = format!("/v1/sessions/{}/contacts?limit={limit}", sid.as_str());
            if let Some(query) = query {
                path.push_str(&format!("&query={}", url_encode(query)));
            }
            if let Some(cursor) = cursor {
                path.push_str(&format!("&cursor={}", url_encode(cursor)));
            }
            let value = rest.get(&path).await?;
            print_value(cli, &value, render_contacts);
            Ok(())
        }
    }
}

async fn cmd_messages(cli: &Cli, rest: &Rest, action: &MessagesCommand) -> CliResult<()> {
    match action {
        MessagesCommand::List {
            session,
            chat,
            limit,
            cursor,
        } => {
            let sid = parse_session(session)?;
            let jid = parse_jid(chat)?;
            let mut path = format!(
                "/v1/sessions/{}/messages?chat={}&limit={limit}",
                sid.as_str(),
                url_encode(jid.as_str())
            );
            if let Some(cursor) = cursor {
                path.push_str(&format!("&cursor={}", url_encode(cursor)));
            }
            let value = rest.get(&path).await?;
            print_value(cli, &value, render_messages);
            Ok(())
        }
        MessagesCommand::Unread { session, limit } => {
            let sid = parse_session(session)?;
            let path = format!(
                "/v1/sessions/{}/messages/unread?limit={limit}",
                sid.as_str()
            );
            let value = rest.get(&path).await?;
            print_value(cli, &value, render_unread);
            Ok(())
        }
        MessagesCommand::Search {
            session,
            query,
            limit,
            cursor,
        } => {
            let sid = parse_session(session)?;
            let mut path = format!(
                "/v1/sessions/{}/messages/search?q={}&limit={limit}",
                sid.as_str(),
                url_encode(query)
            );
            if let Some(cursor) = cursor {
                path.push_str(&format!("&cursor={}", url_encode(cursor)));
            }
            let value = rest.get(&path).await?;
            print_value(cli, &value, render_messages);
            Ok(())
        }
        MessagesCommand::WaitNew {
            session,
            chat,
            timeout_secs,
        } => {
            let sid = parse_session(session)?;
            rest.require_daemon().await?;
            let mut path = format!(
                "/v1/sessions/{}/messages/wait-new?timeout_secs={timeout_secs}",
                sid.as_str()
            );
            if let Some(chat) = chat {
                let jid = parse_jid(chat)?;
                path.push_str(&format!("&chat={}", url_encode(jid.as_str())));
            }
            let value = rest.get(&path).await?;
            print_value(cli, &value, render_messages);
            Ok(())
        }
        MessagesCommand::MarkRead { session, chat } => {
            let sid = parse_session(session)?;
            let jid = parse_jid(chat)?;
            let value = rest
                .post(
                    &format!("/v1/sessions/{}/mark-read", sid.as_str()),
                    Some(json!({ "chat_jid": jid.as_str() })),
                    false,
                )
                .await?;
            print_value(cli, &value, render_generic);
            Ok(())
        }
    }
}

async fn cmd_send(cli: &Cli, rest: &Rest, action: &SendCommand) -> CliResult<()> {
    match action {
        SendCommand::Text {
            session,
            to,
            text,
            yes,
        } => {
            let sid = parse_session(session)?;
            let jid = parse_jid(to)?;
            let prompt = format!("Send to {}? [y/N] ", jid.masked());
            require_confirmation(*yes, &prompt)?;
            let value = rest
                .post(
                    &format!("/v1/sessions/{}/send", sid.as_str()),
                    Some(json!({
                        "kind": "text",
                        "chat_jid": jid.as_str(),
                        "text": text,
                        "operation_id": OperationId::new_random().0,
                    })),
                    true,
                )
                .await?;
            print_value(cli, &value, render_generic);
            Ok(())
        }
        SendCommand::Media {
            session,
            to,
            file,
            caption,
            yes,
        } => {
            let sid = parse_session(session)?;
            let jid = parse_jid(to)?;
            let media_root = data_dir(cli).join("media");
            let candidate = media_root.join(file);
            if !candidate.is_file() {
                return Err(CliError::validation(format!(
                    "media file not found under {}: {file}",
                    media_root.display()
                )));
            }
            let prompt = format!("Send media to {}? [y/N] ", jid.masked());
            require_confirmation(*yes, &prompt)?;
            let value = rest
                .post(
                    &format!("/v1/sessions/{}/send", sid.as_str()),
                    Some(json!({
                        "kind": "media",
                        "chat_jid": jid.as_str(),
                        "media_path": file,
                        "caption": caption,
                        "operation_id": OperationId::new_random().0,
                    })),
                    true,
                )
                .await?;
            print_value(cli, &value, render_generic);
            Ok(())
        }
        SendCommand::React {
            session,
            to,
            message,
            emoji,
        } => {
            let sid = parse_session(session)?;
            let jid = parse_jid(to)?;
            let value = rest
                .post(
                    &format!("/v1/sessions/{}/send", sid.as_str()),
                    Some(json!({
                        "kind": "reaction",
                        "chat_jid": jid.as_str(),
                        "message_id": message,
                        "emoji": emoji,
                        "operation_id": OperationId::new_random().0,
                    })),
                    false,
                )
                .await?;
            print_value(cli, &value, render_generic);
            Ok(())
        }
    }
}

async fn cmd_events(cli: &Cli, session: &str) -> CliResult<()> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let sid = parse_session(session)?;
    let ws_base = configured_api_url(cli)
        .trim_end_matches('/')
        .replacen("https://", "wss://", 1)
        .replacen("http://", "ws://", 1);
    let url = format!("{ws_base}/v1/ws");
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|e| CliError::general(format!("building the WebSocket request failed: {e}")))?;
    if let Some(token) = cli_token(cli) {
        let header = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| CliError::validation(format!("invalid token header: {e}")))?;
        request.headers_mut().insert("authorization", header);
    }
    if url.starts_with("wss://") {
        let stream = connect_events_tls(cli, &url).await?;
        let (socket, _response) = tokio_tungstenite::client_async(request, stream)
            .await
            .map_err(|e| CliError::no_daemon(format!("cannot connect to {url}: {e}")))?;
        return stream_events(socket, &sid).await;
    }
    let (socket, _response) = tokio_tungstenite::connect_async(request)
        .await
        .map_err(|e| CliError::no_daemon(format!("cannot connect to {url}: {e}")))?;
    stream_events(socket, &sid).await
}

/// Open a TLS connection to the daemon for a `wss://` events URL,
/// trusting only the daemon self-signed certificate from the data dir.
async fn connect_events_tls(
    cli: &Cli,
    url: &str,
) -> CliResult<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let dir = data_dir(cli);
    let pem = tls::load_cert_pem(&dir).ok_or_else(|| {
        CliError::general(format!(
            "the API URL uses HTTPS but no daemon certificate was found at {}; \
             start the daemon in LAN mode first so it creates one, or check --data-dir",
            tls::cert_path(&dir).display()
        ))
    })?;
    let config = tls::client_config(&pem).map_err(CliError::general)?;
    let authority = url
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .unwrap_or_default();
    let (host, port) = tls::host_port(authority, 9741);
    let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| CliError::no_daemon(format!("cannot connect to {url}: {e}")))?;
    let name = tls::server_name(&host).map_err(CliError::general)?;
    tokio_rustls::TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .map_err(|e| CliError::general(format!("the TLS handshake with {url} failed: {e}")))
}

async fn stream_events<S>(
    mut socket: tokio_tungstenite::WebSocketStream<S>,
    sid: &SessionId,
) -> CliResult<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let subscribe = json!({ "type": "subscribe", "session": sid.as_str(), "since_seq": 0 });
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text(
            subscribe.to_string(),
        ))
        .await
        .map_err(|e| CliError::general(format!("sending the subscribe message failed: {e}")))?;
    eprintln!("streaming events for session {sid} (Ctrl-C to stop)");
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            next = socket.next() => {
                match next {
                    Some(Ok(tokio_tungstenite::tungstenite::Message::Text(text))) => {
                        println!("{text}");
                    }
                    Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        return Err(CliError::general(format!("WebSocket error: {e}")));
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_file_mode(lines: &mut Vec<(String, String)>, label: &str, path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => {
            let mode = meta.permissions().mode() & 0o777;
            if mode == 0o600 {
                lines.push(("ok".to_owned(), format!("{label} permissions are 0600")));
            } else {
                lines.push((
                    "warn".to_owned(),
                    format!("{label} permissions are {mode:04o}, expected 0600"),
                ));
            }
        }
        Err(_) => {
            lines.push(("warn".to_owned(), format!("{label} does not exist yet")));
        }
    }
}

/// True when a unix file mode grants any group or other access.
#[cfg(unix)]
fn mode_grants_group_or_other(mode: u32) -> bool {
    mode & 0o077 != 0
}

#[cfg(unix)]
fn check_cli_token_mode(lines: &mut Vec<(String, String)>, path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode_grants_group_or_other(mode) {
            lines.push((
                "warn".to_owned(),
                format!(
                    "cli.token permissions are {mode:04o}, group and other access should be removed (expected 0600)"
                ),
            ));
        }
    }
}

async fn cmd_doctor(cli: &Cli, rest: &Rest) -> CliResult<()> {
    let mut lines: Vec<(String, String)> = Vec::new();
    let dir = data_dir(cli);
    if dir.is_dir() {
        lines.push((
            "ok".to_owned(),
            format!("data dir exists: {}", dir.display()),
        ));
    } else {
        lines.push((
            "warn".to_owned(),
            format!("data dir does not exist yet: {}", dir.display()),
        ));
    }
    match std::env::current_exe() {
        Ok(exe) => {
            lines.push((
                "ok".to_owned(),
                format!(
                    "installed binary: {} (whandlr {})",
                    exe.display(),
                    env!("CARGO_PKG_VERSION")
                ),
            ));
            let exe_dir = exe.parent().map(|p| p.to_path_buf());
            let path_var = std::env::var_os("PATH").unwrap_or_default();
            let on_path = exe_dir
                .as_ref()
                .is_some_and(|dir| std::env::split_paths(&path_var).any(|entry| entry == *dir));
            if on_path {
                lines.push(("ok".to_owned(), "install dir is on PATH".to_owned()));
            } else {
                lines.push((
                    "warn".to_owned(),
                    "install dir is not on PATH; add it in your shell profile".to_owned(),
                ));
            }
        }
        Err(e) => {
            lines.push((
                "warn".to_owned(),
                format!("could not locate the binary: {e}"),
            ));
        }
    }
    #[cfg(unix)]
    {
        check_file_mode(&mut lines, "whandlr.db", &dir.join("whandlr.db"));
        check_cli_token_mode(&mut lines, &dir.join("cli.token"));
        let sessions_dir = dir.join("sessions");
        if let Ok(entries) = std::fs::read_dir(&sessions_dir) {
            for entry in entries.flatten() {
                let candidate = entry.path().join("session.db");
                if candidate.exists() {
                    let label = format!("session.db ({})", entry.file_name().to_string_lossy());
                    check_file_mode(&mut lines, &label, &candidate);
                }
            }
        }
    }
    let pid_path = dir.join("daemon.pid");
    match read_file_guarded(&pid_path) {
        Ok(raw) => {
            let alive = match raw.trim().parse::<i32>() {
                Ok(pid) => std::process::Command::new("kill")
                    .args(["-0", &pid.to_string()])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false),
                Err(_) => false,
            };
            if alive {
                lines.push((
                    "ok".to_owned(),
                    format!("daemon lock is held (pid {})", raw.trim()),
                ));
            } else {
                lines.push((
                    "warn".to_owned(),
                    "daemon pid file exists but the process is gone (stale lock)".to_owned(),
                ));
            }
        }
        Err(_) => {
            lines.push(("ok".to_owned(), "daemon lock is not held".to_owned()));
        }
    }
    // A failed client build (for example a missing daemon
    // certificate) means no health request was sent at all, so it
    // must not be reported as a down daemon: the daemon may be
    // serving with TLS material this invocation cannot read.
    match rest.client() {
        Ok(_) => {
            if rest.health_ok().await {
                lines.push((
                    "ok".to_owned(),
                    format!(
                        "daemon answers health checks at {}",
                        configured_api_url(cli)
                    ),
                ));
            } else {
                lines.push((
                    "warn".to_owned(),
                    format!(
                        "daemon is not running (no answer at {})",
                        configured_api_url(cli)
                    ),
                ));
            }
        }
        Err(err) => {
            lines.push((
                "warn".to_owned(),
                format!("daemon REST status unverified: {err}"),
            ));
        }
    }
    let db_path = dir.join("whandlr.db");
    // symlink_metadata, not exists(): a dangling symlink at the db
    // path is present, and Store::open must get to refuse it the
    // same way daemon serve does instead of doctor reporting a
    // fresh install.
    if std::fs::symlink_metadata(&db_path).is_ok() {
        match Store::open(&db_path) {
            Ok(store) => match store.list_sessions() {
                Ok(records) => {
                    if records.is_empty() {
                        lines.push(("ok".to_owned(), "no sessions registered".to_owned()));
                    }
                    for record in &records {
                        lines.push((
                            "ok".to_owned(),
                            format!("session {}: state {}", record.id, record.state),
                        ));
                    }
                }
                Err(e) => {
                    lines.push(("fail".to_owned(), format!("listing sessions failed: {e}")));
                }
            },
            Err(e) => {
                lines.push(("fail".to_owned(), format!("opening the store failed: {e}")));
            }
        }
    }
    let failed = lines.iter().any(|(level, _)| level == "fail");
    if cli.json {
        // In json mode stdout must carry exactly one document: on the
        // failing path main prints the error envelope, so the success
        // envelope is only printed when no check failed.
        if !failed {
            let items: Vec<Value> = lines
                .iter()
                .map(|(level, message)| json!({ "level": level, "message": message }))
                .collect();
            println!("{}", json!({ "ok": true, "data": { "checks": items } }));
        }
    } else {
        for (level, message) in &lines {
            println!("[{level}] {message}");
        }
    }
    if failed {
        Err(CliError::general("doctor found failing checks"))
    } else {
        Ok(())
    }
}

async fn cmd_allowlist(cli: &Cli, rest: &Rest, action: &AllowlistCommand) -> CliResult<()> {
    match action {
        AllowlistCommand::List { session } => {
            let sid = parse_session(session)?;
            let value = rest
                .get(&format!("/v1/sessions/{}/allowlist", sid.as_str()))
                .await?;
            print_value(cli, &value, render_allowlist);
            Ok(())
        }
        AllowlistCommand::Set { session, entries } => {
            let sid = parse_session(session)?;
            let validated = whandlr_policy::validate_allowlist(entries)
                .map_err(|e| CliError::validation(e.to_string()))?;
            let value = rest
                .put(
                    &format!("/v1/sessions/{}/allowlist", sid.as_str()),
                    json!({ "allowlist": validated }),
                )
                .await?;
            print_value(cli, &value, render_allowlist);
            Ok(())
        }
    }
}

async fn cmd_audit(cli: &Cli, rest: &Rest, action: &AuditCommand) -> CliResult<()> {
    match action {
        AuditCommand::List { session, limit } => {
            let sid = parse_session(session)?;
            let value = rest
                .get(&format!(
                    "/v1/sessions/{}/audit?limit={limit}",
                    sid.as_str()
                ))
                .await?;
            print_value(cli, &value, render_audit);
            Ok(())
        }
    }
}

async fn cmd_util(cli: &Cli, rest: &Rest, action: &UtilCommand) -> CliResult<()> {
    match action {
        UtilCommand::Weather { location, lat, lon } => {
            rest.require_daemon().await?;
            let mut path = "/v1/util/weather".to_owned();
            let mut params: Vec<String> = Vec::new();
            if let Some(location) = location {
                params.push(format!("location={}", url_encode(location)));
            }
            if let Some(lat) = lat {
                params.push(format!("latitude={lat}"));
            }
            if let Some(lon) = lon {
                params.push(format!("longitude={lon}"));
            }
            if !params.is_empty() {
                path.push('?');
                path.push_str(&params.join("&"));
            }
            let value = rest.get(&path).await?;
            print_value(cli, &value, render_generic);
            Ok(())
        }
        UtilCommand::Datetime { tz } => {
            rest.require_daemon().await?;
            let mut path = "/v1/util/datetime".to_owned();
            if let Some(tz) = tz {
                path.push_str(&format!("?timezone={}", url_encode(tz)));
            }
            let value = rest.get(&path).await?;
            print_value(cli, &value, render_generic);
            Ok(())
        }
        UtilCommand::Calc { expression } => {
            rest.require_daemon().await?;
            let value = rest
                .post(
                    "/v1/util/calculate",
                    Some(json!({ "expression": expression })),
                    false,
                )
                .await?;
            print_value(cli, &value, render_generic);
            Ok(())
        }
    }
}

async fn run(cli: &Cli) -> CliResult<()> {
    match &cli.command {
        None => cmd_menu(cli).await,
        Some(command) => {
            let rest = Rest::new(cli)?;
            run_command(cli, &rest, command).await
        }
    }
}

/// A `Rest` client for `cli` with the API URL replaced, used by the
/// menu when LAN mode upgrades the URL scheme to HTTPS.
fn rest_with_url(cli: &Cli, api_url: &str) -> CliResult<Rest> {
    let owned = Cli {
        json: false,
        data_dir: cli.data_dir.clone(),
        api_url: Some(api_url.to_owned()),
        token: cli.token.clone(),
        command: None,
    };
    Rest::new(&owned)
}

async fn run_command(cli: &Cli, rest: &Rest, command: &Command) -> CliResult<()> {
    match command {
        Command::Daemon { action } => match action {
            DaemonCommand::Serve {
                bind,
                adapter,
                mcp_enabled,
            } => {
                let bind = serve_bind(bind.as_deref(), settings_port(&data_dir(cli)));
                cmd_daemon_serve(cli, &bind, *adapter, *mcp_enabled).await
            }
            DaemonCommand::Stop => cmd_daemon_stop(cli),
            DaemonCommand::Status => cmd_daemon_status(cli, rest).await,
        },
        Command::Pair { session, adapter } => cmd_pair(cli, session, *adapter).await,
        Command::Session { action } => cmd_session(cli, rest, action).await,
        Command::Token { action } => cmd_token(cli, action),
        Command::Chats { action } => cmd_chats(cli, rest, action).await,
        Command::Messages { action } => cmd_messages(cli, rest, action).await,
        Command::Groups { action } => cmd_groups(cli, rest, action).await,
        Command::Contacts { action } => cmd_contacts(cli, rest, action).await,
        Command::Send { action } => cmd_send(cli, rest, action).await,
        Command::Events { session } => cmd_events(cli, session).await,
        Command::Doctor => cmd_doctor(cli, rest).await,
        Command::Update => update::cmd_update(cli).await,
        Command::Allowlist { action } => cmd_allowlist(cli, rest, action).await,
        Command::Audit { action } => cmd_audit(cli, rest, action).await,
        Command::Util { action } => cmd_util(cli, rest, action).await,
    }
}

struct CliMenuActions {
    data_dir: PathBuf,
    api_url: String,
    token: Option<String>,
}

enum MenuJob {
    Add(String),
    Connect(String),
    Delete(String),
}

async fn run_menu_job(cli: &Cli, rest: &Rest, job: MenuJob) -> CliResult<()> {
    match job {
        MenuJob::Add(name) => cmd_pairing_wizard(cli, &name, false, true).await,
        MenuJob::Connect(name) => cmd_session_connect(cli, rest, &name).await,
        MenuJob::Delete(name) => {
            rest.request_with_confirm_value(
                reqwest::Method::DELETE,
                &format!("/v1/sessions/{name}"),
                None,
                Some(&name),
            )
            .await?;
            Ok(())
        }
    }
}

impl CliMenuActions {
    fn cli_like(&self) -> Cli {
        Cli {
            json: false,
            data_dir: Some(self.data_dir.clone()),
            api_url: Some(self.api_url.clone()),
            token: self.token.clone(),
            command: None,
        }
    }

    fn run_blocking(&self, job: MenuJob) -> i32 {
        let cli = self.cli_like();
        let handle = std::thread::spawn(move || {
            let runtime = match tokio::runtime::Runtime::new() {
                Ok(runtime) => runtime,
                Err(e) => {
                    return Err(CliError::general(format!("starting a runtime failed: {e}")));
                }
            };
            let rest = Rest::new(&cli)?;
            runtime.block_on(run_menu_job(&cli, &rest, job))
        });
        match handle.join() {
            Ok(Ok(())) => 0,
            Ok(Err(err)) => {
                eprintln!("error: {}", err.message);
                err.code
            }
            Err(_) => EXIT_GENERAL,
        }
    }
}

impl menu::MenuActions for CliMenuActions {
    fn add_session(&self) -> i32 {
        use std::io::BufRead;
        print!("Session name: ");
        let _ = std::io::stdout().flush();
        let stdin = std::io::stdin();
        let mut line = String::new();
        if stdin.lock().read_line(&mut line).is_err() {
            return EXIT_GENERAL;
        }
        let name = line.trim().to_owned();
        if name.is_empty() {
            eprintln!("error: a session name is required");
            return EXIT_VALIDATION;
        }
        self.run_blocking(MenuJob::Add(name))
    }

    fn connect_session(&self, name: &str) {
        let code = self.run_blocking(MenuJob::Connect(name.to_owned()));
        if code != 0 {
            eprintln!("connect finished with exit code {code}");
        }
    }

    fn delete_session(&self, name: &str) {
        let code = self.run_blocking(MenuJob::Delete(name.to_owned()));
        if code != 0 {
            eprintln!("delete finished with exit code {code}");
        }
    }

    fn open_docs(&self) {
        if let Err(e) = menu::open_browser(&menu::docs_url(&self.api_url)) {
            eprintln!("could not open a browser: {e}");
            println!("docs: {}", menu::docs_url(&self.api_url));
        }
    }

    fn tail_logs(&self) -> Vec<String> {
        let path = self.data_dir.join("daemon.log");
        match read_file_guarded(&path) {
            Ok(text) => {
                let lines: Vec<String> = text.lines().map(ToOwned::to_owned).collect();
                lines
                    .get(lines.len().saturating_sub(20)..)
                    .unwrap_or(&[])
                    .to_vec()
            }
            Err(_) => vec![
                "(no daemon log file; daemon logs go to the terminal that runs daemon serve)"
                    .to_owned(),
            ],
        }
    }

    fn stop_daemon(&self) -> i32 {
        let cli = self.cli_like();
        match cmd_daemon_stop(&cli) {
            Ok(()) => 0,
            // No daemon is running, so the operator's ask is met
            // even though the stop itself reports nothing to stop.
            Err(e) if e.code == EXIT_NO_DAEMON => 0,
            Err(e) => {
                eprintln!("error: {}", e.message);
                e.code
            }
        }
    }
}

/// The port saved in `<data-dir>/settings.json`, if the file exists
/// and carries a valid one.
fn settings_port(dir: &Path) -> Option<u16> {
    let raw = read_file_guarded(&dir.join("settings.json")).ok()?;
    let value = serde_json::from_str::<Value>(&raw).ok()?;
    let port = value.get("port").and_then(Value::as_u64)?;
    u16::try_from(port).ok().filter(|port| *port > 0)
}

/// The API URL the user configured, or the built-in default when
/// `--api-url` was not passed. The flag is an `Option` so callers
/// that let a saved setting replace the default can tell an absent
/// flag from an explicit value, even one equal to the default.
fn configured_api_url(cli: &Cli) -> &str {
    cli.api_url.as_deref().unwrap_or(DEFAULT_API_URL)
}

/// The base URL for menu-driven daemon work: a port saved in
/// settings replaces the port of the built-in default `--api-url`,
/// because that setting is how a menu user expects the daemon to
/// come back ("applies on next daemon start"). An explicit
/// `--api-url` always wins, even one equal to the default.
fn menu_base_url(api_url: Option<&str>, saved_port: Option<u16>) -> String {
    match api_url {
        Some(url) => url.to_owned(),
        None => match saved_port {
            Some(port) => format!("http://127.0.0.1:{port}"),
            None => DEFAULT_API_URL.to_owned(),
        },
    }
}

/// The bind address for `daemon serve`: a port saved in settings
/// replaces the port of the default `--bind`, mirroring the menu
/// rule, so the setting takes effect on every start path. An
/// explicit `--bind` always wins, even one equal to the default.
fn serve_bind(bind: Option<&str>, saved_port: Option<u16>) -> String {
    match bind {
        Some(bind) => bind.to_owned(),
        None => match saved_port {
            Some(port) => format!("127.0.0.1:{port}"),
            None => DEFAULT_BIND.to_owned(),
        },
    }
}

/// Arguments for the daemon the menu autostarts. The MCP setting from
/// `settings.json` must reach the spawned `daemon serve`: without the
/// explicit flag the serve default (MCP on) would silently override a
/// menu choice of off.
fn daemon_serve_args(bind: &str, mcp_enabled: bool) -> Vec<String> {
    let mut args = vec![
        "daemon".to_owned(),
        "serve".to_owned(),
        "--bind".to_owned(),
        bind.to_owned(),
    ];
    if !mcp_enabled {
        args.push("--mcp-enabled=false".to_owned());
    }
    args
}

/// Line-buffered stdin reader for the interactive menu.
///
/// The menu must never hold the stdin lock between lines: flows the
/// menu launches (the add-session name prompt, the pairing wizard)
/// read the same terminal through `std::io::stdin()`, whose reads
/// take the lock per call, and they deadlock behind a `StdinLock`
/// kept alive for the menu's whole lifetime. This reader pulls one
/// line at a time through a short-lived lock and buffers only that
/// line, so interleaved readers always make progress and no input
/// is swallowed ahead of time.
/// One line of terminal input per call, returning its byte count
/// (zero at end of input).
type LineSource = Box<dyn FnMut(&mut String) -> std::io::Result<usize> + Send>;

struct StdinLineReader {
    source: LineSource,
    buf: Vec<u8>,
    pos: usize,
}

impl StdinLineReader {
    fn stdin() -> Self {
        Self {
            source: Box::new(|line| std::io::stdin().read_line(line)),
            buf: Vec::new(),
            pos: 0,
        }
    }
}

impl std::io::Read for StdinLineReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let mut avail = std::io::BufRead::fill_buf(self)?;
        let n = avail.read(out)?;
        std::io::BufRead::consume(self, n);
        Ok(n)
    }
}

impl std::io::BufRead for StdinLineReader {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        if self.pos == self.buf.len() {
            let mut line = String::new();
            if (self.source)(&mut line)? == 0 {
                return Ok(&[]);
            }
            self.buf = line.into_bytes();
            self.pos = 0;
        }
        Ok(self.buf.get(self.pos..).unwrap_or(&[]))
    }

    fn consume(&mut self, amt: usize) {
        self.pos = (self.pos + amt).min(self.buf.len());
    }
}

async fn cmd_menu(cli: &Cli) -> CliResult<()> {
    if cli.json {
        return Err(CliError::rejected(
            "the interactive menu does not support --json; run a subcommand instead",
        ));
    }
    if !std::io::stdin().is_terminal() {
        return Err(CliError::rejected(
            "the interactive menu needs a terminal; use subcommands instead (see whandlr --help)",
        ));
    }
    // The menu renders to stdout, so stdout's terminal-ness (not
    // stdin's, which was only the interactivity gate above) decides
    // whether the style may emit escape codes.
    let style = style::Style::new(style::menu_detect_from_env(
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
        false,
        false,
    ));
    let dir = data_dir(cli);
    std::fs::create_dir_all(&dir)
        .map_err(|e| CliError::general(format!("creating the data dir failed: {e}")))?;
    let settings_path = dir.join("settings.json");
    let settings_exist = settings_path.exists();
    let mut lan = false;
    let mut mcp_enabled = true;
    if let Ok(raw) = read_file_guarded(&settings_path) {
        if let Ok(value) = serde_json::from_str::<Value>(&raw) {
            lan = value.get("lan").and_then(Value::as_bool).unwrap_or(false);
            mcp_enabled = value
                .get("mcp_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
        }
    }
    // The saved port drives where the menu expects the daemon, on
    // this and every later start, unless --api-url was explicit.
    let base_url = menu_base_url(cli.api_url.as_deref(), settings_port(&dir));
    // In LAN mode the daemon serves HTTPS, so every client built from
    // here on must use the upgraded URL (and the daemon certificate).
    // The client is built lazily: before the daemon first starts, its
    // certificate does not exist yet, so an HTTPS client cannot be
    // built (and a running LAN daemon always has one, so a build
    // failure here means the daemon is down).
    let mut effective_url = tls::url_with_exposure(&base_url, lan);
    let mut rest: Option<Rest> = rest_with_url(cli, &effective_url).ok();
    let daemon_up = match &rest {
        Some(rest) => rest.health_ok().await,
        None => false,
    };
    if !daemon_up {
        if !settings_exist {
            let mut input = StdinLineReader::stdin();
            let mut out = std::io::stdout();
            lan = menu::choose_expose_prompt(&mut input, &mut out, &style);
            let port = base_url
                .rsplit(':')
                .next()
                .and_then(|p| p.trim_end_matches('/').parse::<u16>().ok())
                .unwrap_or(9741);
            let settings = json!({ "lan": lan, "port": port });
            let _ = write_file_guarded(&settings_path, settings.to_string().as_bytes(), 0o600);
            effective_url = tls::url_with_exposure(&base_url, lan);
            rest = None;
        }
        let host = if lan { "0.0.0.0" } else { "127.0.0.1" };
        let port = base_url
            .rsplit(':')
            .next()
            .and_then(|p| p.trim_end_matches('/').parse::<u16>().ok())
            .unwrap_or(9741);
        let exe = std::env::current_exe()
            .map_err(|e| CliError::general(format!("locating the whandlr binary failed: {e}")))?;
        let spinner = spinner::Spinner::start(style, "starting daemon".to_owned());
        let bind = format!("{host}:{port}");
        let spawned = std::process::Command::new(exe)
            .arg("--data-dir")
            .arg(dir.as_os_str())
            .arg("--api-url")
            .arg(&effective_url)
            .args(daemon_serve_args(&bind, mcp_enabled))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        if let Err(e) = spawned {
            spinner.stop("daemon failed to start".to_owned()).await;
            return Err(CliError::general(format!(
                "starting the daemon failed: {e}"
            )));
        }
        let mut up = false;
        for _ in 0..50 {
            if rest.is_none() {
                // The starting daemon creates its certificate early in
                // startup; retry the client build until it appears.
                rest = rest_with_url(cli, &effective_url).ok();
            }
            if let Some(rest) = &rest {
                if rest.health_ok().await {
                    up = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        spinner
            .stop(if up {
                "daemon running".to_owned()
            } else {
                "daemon did not answer in time".to_owned()
            })
            .await;
        if !up {
            return Err(CliError::no_daemon(format!(
                "the daemon did not come up at {}; check the data dir logs",
                effective_url
            )));
        }
    }
    let rest = match rest {
        Some(rest) => rest,
        None => rest_with_url(cli, &effective_url)?,
    };
    let data = menu::RestMenuData::new(
        effective_url.clone(),
        rest.token.clone(),
        dir.join("settings.json"),
    );
    let actions = CliMenuActions {
        data_dir: dir,
        api_url: effective_url,
        token: rest.token.clone(),
    };
    let input = StdinLineReader::stdin();
    // Pass the stdout handle itself, not a lock on it: menu jobs run
    // on a worker thread and print through println!, which takes the
    // stdout lock per call. Holding the lock for the whole menu
    // session would deadlock the first job that prints.
    let stdout = std::io::stdout();
    let code = menu::run_menu(&data, input, stdout, style, &actions).await;
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::mode_grants_group_or_other;
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Serializes the tests that install a process-wide SIGINT
    /// handler: one test restoring the default handler while
    /// another is blocked in the guarded read would let a SIGINT
    /// kill the test process.
    #[cfg(unix)]
    static SIGNAL_GUARD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn bx<E: std::fmt::Display>(e: E) -> Box<dyn std::error::Error> {
        e.to_string().into()
    }

    /// Wait up to `secs` seconds for `pid` to stop with signal
    /// `sig`. Called from the execed job-control helper
    /// process, never from a forked child of the test process.
    /// A wait that is
    /// interrupted by a signal (for example SIGCHLD when the
    /// child stops) is retried, not treated as a failure.
    #[cfg(unix)]
    /// Whether the reader stopped with the expected signal,
    /// exited before it could stop, or was still running when
    /// the wait timed out. An exited reader is already reaped
    /// by the wait, so its PID must never be signalled (the OS
    /// may have reused it); only a still-running reader gets
    /// SIGKILL.
    enum StopOutcome {
        Stopped,
        Reaped,
        Timeout,
    }

    fn wait_for_stop(pid: libc::pid_t, sig: libc::c_int, secs: u64) -> StopOutcome {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        loop {
            let mut status = 0;
            let waited =
                unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG | libc::WUNTRACED) };
            if waited == pid {
                if libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == sig {
                    return StopOutcome::Stopped;
                }
                if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    return StopOutcome::Reaped;
                }
                // Stopped by a different signal: the child is
                // still owned, so the caller may kill it.
                return StopOutcome::Timeout;
            }
            if waited < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if err.raw_os_error() == Some(libc::ECHILD) {
                    return StopOutcome::Reaped;
                }
                return StopOutcome::Timeout;
            }
            if std::time::Instant::now() >= deadline {
                return StopOutcome::Timeout;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[test]
    fn local_owner_phone_refuses_a_lid_identity_without_a_phone() -> TestResult {
        // An adapter reporting a LID kind JID and no phone number
        // must not have its LID digits presented as the trusted
        // owner number.
        let lid_info = OwnInfo {
            jid: Jid::parse("27170734866654@lid").map_err(bx)?,
            lid: None,
            name: None,
            phone: None,
        };
        assert!(
            local_owner_phone(&lid_info).is_err(),
            "a LID identity with no phone must be refused"
        );
        // A phone number JID with no separate phone still yields its
        // own number, and an explicit phone always wins.
        let user_info = OwnInfo {
            jid: Jid::parse("6281234567890@s.whatsapp.net").map_err(bx)?,
            lid: None,
            name: None,
            phone: None,
        };
        assert_eq!(local_owner_phone(&user_info).map_err(bx)?, "6281234567890");
        let with_phone = OwnInfo {
            phone: Some("6281234567890".to_owned()),
            ..lid_info
        };
        assert_eq!(local_owner_phone(&with_phone).map_err(bx)?, "6281234567890");
        Ok(())
    }

    #[test]
    fn local_owner_phone_strips_the_device_suffix_from_a_phone_number_jid() -> TestResult {
        // A paired account whose JID carries a device suffix must
        // still be presented by its bare number: the suffix names
        // one linked device, not part of the trusted owner number.
        let device_info = OwnInfo {
            jid: Jid::parse("6281234567890:5@s.whatsapp.net").map_err(bx)?,
            lid: None,
            name: None,
            phone: None,
        };
        assert_eq!(
            local_owner_phone(&device_info).map_err(bx)?,
            "6281234567890"
        );
        // An explicit phone still wins over a device suffixed JID.
        let with_phone = OwnInfo {
            phone: Some("6285550001111".to_owned()),
            ..device_info
        };
        assert_eq!(local_owner_phone(&with_phone).map_err(bx)?, "6285550001111");
        // A group identity with no phone is refused by the same
        // function, like the LID identity in the test above.
        let group_info = OwnInfo {
            jid: Jid::parse("120207012345678901@g.us").map_err(bx)?,
            lid: None,
            name: None,
            phone: None,
        };
        assert!(
            local_owner_phone(&group_info).is_err(),
            "a group identity with no phone must be refused"
        );
        Ok(())
    }

    #[test]
    fn phone_from_jid_str_only_presents_a_phone_number_jid() {
        // The wizard and identity fallbacks present only a phone
        // number (user) JID's digits as the trusted owner number.
        assert_eq!(
            phone_from_jid_str("6281234567890@s.whatsapp.net"),
            Some("6281234567890".to_owned())
        );
        assert_eq!(
            phone_from_jid_str("6281234567890:5@s.whatsapp.net"),
            Some("6281234567890".to_owned())
        );
        assert_eq!(phone_from_jid_str("27170734866654@lid"), None);
        assert_eq!(phone_from_jid_str("120207012345678901@g.us"), None);
        assert_eq!(phone_from_jid_str("not a jid"), None);
    }

    #[test]
    fn connect_number_only_presents_a_phone_number_jid() {
        // Only a phone number (user) JID may stand in as the
        // connected session's number; every other JID kind yields
        // no presentable number, so the caller shows (unknown).
        assert_eq!(
            connect_number(None, Some("27170734866654@lid".to_owned())),
            ""
        );
        assert_eq!(
            connect_number(None, Some("120207012345678901@g.us".to_owned())),
            ""
        );
        assert_eq!(
            connect_number(None, Some("6281234567890@newsletter".to_owned())),
            ""
        );
        assert_eq!(
            connect_number(None, Some("6281234567890@broadcast".to_owned())),
            ""
        );
        assert_eq!(
            connect_number(None, Some("6281234567890:5@s.whatsapp.net".to_owned())),
            "6281234567890"
        );
        assert_eq!(
            connect_number(None, Some("6281234567890@s.whatsapp.net".to_owned())),
            "6281234567890"
        );
        // An explicit phone field wins over any JID, even a
        // non phone number one.
        assert_eq!(
            connect_number(
                Some("6285550001111".to_owned()),
                Some("27170734866654@lid".to_owned())
            ),
            "6285550001111"
        );
        assert_eq!(connect_number(None, None), "");
    }

    #[test]
    fn chmod_session_db_private_tightens_a_regular_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("whandlr-chmod-reg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let db = dir.join("session.db");
        assert!(std::fs::write(&db, b"db").is_ok());
        assert!(std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).is_ok());
        assert!(chmod_session_db_private(&db));
        let mode = std::fs::metadata(&db)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chmod_session_db_private_refuses_a_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("whandlr-chmod-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let victim = dir.join("victim");
        assert!(std::fs::write(&victim, b"victim").is_ok());
        assert!(std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).is_ok());
        let db = dir.join("session.db");
        assert!(std::os::unix::fs::symlink(&victim, &db).is_ok());
        assert!(!chmod_session_db_private(&db));
        let mode = std::fs::metadata(&victim)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o644, "chmod must not follow the symlink");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A healthy fake REST backend for the wizard tests. It records every
    /// session creation and pair call so a test can prove the wizard
    /// created and paired nothing.
    struct FakeRest {
        creates: AtomicUsize,
        pair_calls: AtomicUsize,
        delete_calls: AtomicUsize,
        last_delete_uri: Mutex<Option<String>>,
        health_features: Mutex<Option<Vec<String>>>,
        session_gets: AtomicUsize,
        strict_seen: AtomicBool,
        existing_id: Option<String>,
        session_state: Mutex<String>,
        state_script: Mutex<std::collections::VecDeque<String>>,
        last_create_body: Mutex<Option<Value>>,
        last_pair_body: Mutex<Option<Value>>,
        identity_phone: Mutex<Option<String>>,
        bound_owner: Mutex<Option<String>>,
        owner_omit_gets: Mutex<usize>,
    }

    impl FakeRest {
        fn new(existing_id: Option<&str>, session_state: &str) -> Self {
            Self {
                creates: AtomicUsize::new(0),
                pair_calls: AtomicUsize::new(0),
                delete_calls: AtomicUsize::new(0),
                last_delete_uri: Mutex::new(None),
                health_features: Mutex::new(None),
                session_gets: AtomicUsize::new(0),
                strict_seen: AtomicBool::new(false),
                existing_id: existing_id.map(ToOwned::to_owned),
                session_state: Mutex::new(session_state.to_owned()),
                state_script: Mutex::new(std::collections::VecDeque::new()),
                last_create_body: Mutex::new(None),
                last_pair_body: Mutex::new(None),
                identity_phone: Mutex::new(None),
                bound_owner: Mutex::new(None),
                owner_omit_gets: Mutex::new(0),
            }
        }

        /// Omit `owner_jid` from the first `count` session GET
        /// responses, as a session whose owner bind has not landed
        /// yet in the first status response after linking.
        fn omit_owner_for_first_gets(&self, count: usize) {
            if let Ok(mut slot) = self.owner_omit_gets.lock() {
                *slot = count;
            }
        }

        /// Serve this phone number from the identity endpoint, as
        /// the account the pairing just linked.
        fn serve_identity_phone(&self, phone: &str) {
            if let Ok(mut slot) = self.identity_phone.lock() {
                *slot = Some(phone.to_owned());
            }
        }

        /// Advertise these feature flags from the health endpoint,
        /// as a daemon new enough to support them. With none set
        /// the fake models a merge-base daemon, which advertises
        /// no features.
        fn serve_health_features(&self, features: &[&str]) {
            if let Ok(mut slot) = self.health_features.lock() {
                *slot = Some(features.iter().map(|f| (*f).to_owned()).collect());
            }
        }

        /// Report this `owner_jid` value in session GET responses,
        /// as a session whose trusted owner is already bound. The
        /// real daemon reports the bound owner masked, so tests pass
        /// the masked form.
        fn serve_bound_owner(&self, owner_jid: &str) {
            if let Ok(mut slot) = self.bound_owner.lock() {
                *slot = Some(owner_jid.to_owned());
            }
        }

        /// Queue the states the next session GETs report, in order.
        /// Once the script runs out, GETs fall back to `session_state`.
        fn script_states(&self, states: &[&str]) {
            if let Ok(mut script) = self.state_script.lock() {
                script.extend(states.iter().map(|state| (*state).to_owned()));
            }
        }
    }

    async fn fake_health(
        axum::extract::State(fake): axum::extract::State<Arc<FakeRest>>,
    ) -> axum::Json<Value> {
        let mut data = json!({ "status": "ok" });
        if let Ok(features) = fake.health_features.lock() {
            if let Some(features) = features.as_ref() {
                if let Some(map) = data.as_object_mut() {
                    map.insert("features".to_owned(), json!(features));
                }
            }
        }
        axum::Json(json!({ "ok": true, "data": data }))
    }

    async fn fake_delete_session(
        axum::extract::State(fake): axum::extract::State<Arc<FakeRest>>,
        uri: axum::http::Uri,
    ) -> axum::Json<Value> {
        fake.delete_calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut last) = fake.last_delete_uri.lock() {
            *last = Some(uri.to_string());
        }
        axum::Json(json!({ "ok": true, "data": { "removed": "main" } }))
    }

    async fn fake_create_session(
        axum::extract::State(fake): axum::extract::State<Arc<FakeRest>>,
        axum::Json(body): axum::Json<Value>,
    ) -> (axum::http::StatusCode, axum::Json<Value>) {
        fake.creates.fetch_add(1, Ordering::SeqCst);
        if body.get("strict").and_then(Value::as_bool) == Some(true) {
            fake.strict_seen.store(true, Ordering::SeqCst);
        }
        if let Ok(mut last) = fake.last_create_body.lock() {
            *last = Some(body.clone());
        }
        let id = body.get("id").and_then(Value::as_str).unwrap_or_default();
        if body.get("strict").and_then(Value::as_bool) == Some(true)
            && fake.existing_id.as_deref() == Some(id)
        {
            return (
                axum::http::StatusCode::CONFLICT,
                axum::Json(json!({
                    "ok": false,
                    "error": { "code": "SESSION_EXISTS", "message": "session already exists" },
                })),
            );
        }
        (
            axum::http::StatusCode::CREATED,
            axum::Json(json!({ "ok": true, "data": { "id": id, "state": "created" } })),
        )
    }

    async fn fake_get_session(
        axum::extract::State(fake): axum::extract::State<Arc<FakeRest>>,
        axum::extract::Path(id): axum::extract::Path<String>,
    ) -> axum::Json<Value> {
        fake.session_gets.fetch_add(1, Ordering::SeqCst);
        let scripted = match fake.state_script.lock() {
            Ok(mut script) => script.pop_front(),
            Err(_) => None,
        };
        let state = match scripted {
            Some(state) => state,
            None => match fake.session_state.lock() {
                Ok(state) => state.clone(),
                Err(_) => "pairing".to_owned(),
            },
        };
        let mut data = json!({ "id": id, "state": state });
        let omit_owner = match fake.owner_omit_gets.lock() {
            Ok(mut slot) => {
                if *slot > 0 {
                    *slot -= 1;
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        };
        if !omit_owner {
            if let Ok(owner) = fake.bound_owner.lock() {
                if let Some(owner) = owner.as_ref() {
                    if let Some(map) = data.as_object_mut() {
                        map.insert("owner_jid".to_owned(), json!(owner));
                    }
                }
            }
        }
        axum::Json(json!({ "ok": true, "data": data }))
    }

    async fn fake_identity(
        axum::extract::State(fake): axum::extract::State<Arc<FakeRest>>,
    ) -> (axum::http::StatusCode, axum::Json<Value>) {
        let phone = match fake.identity_phone.lock() {
            Ok(slot) => slot.clone(),
            Err(_) => None,
        };
        match phone {
            Some(phone) => (
                axum::http::StatusCode::OK,
                axum::Json(json!({
                    "ok": true,
                    "data": { "phone": phone, "name": "Fake Owner" },
                })),
            ),
            None => (
                axum::http::StatusCode::NOT_FOUND,
                axum::Json(json!({
                    "ok": false,
                    "error": { "code": "NOT_FOUND", "message": "no identity scripted" },
                })),
            ),
        }
    }

    async fn fake_pair_session(
        axum::extract::State(fake): axum::extract::State<Arc<FakeRest>>,
        axum::Json(body): axum::Json<Value>,
    ) -> axum::Json<Value> {
        fake.pair_calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut last) = fake.last_pair_body.lock() {
            *last = Some(body.clone());
        }
        let (qr, code) = if body.get("method").and_then(Value::as_str) == Some("code") {
            (Value::Null, json!("FAKE1234"))
        } else {
            (json!("FAKE-QR-PAYLOAD"), Value::Null)
        };
        axum::Json(json!({
            "ok": true,
            "data": {
                "session": "main", "method": body.get("method").cloned().unwrap_or(Value::Null),
                "status": "pending", "code": code, "qr": qr,
                "started_unix": 1, "expires_unix": 121,
            },
        }))
    }

    async fn spawn_fake_rest(fake: &Arc<FakeRest>) -> Result<String, Box<dyn std::error::Error>> {
        let app = axum::Router::new()
            .route("/v1/health", axum::routing::get(fake_health))
            .route("/v1/sessions", axum::routing::post(fake_create_session))
            .route("/v1/sessions/{id}", axum::routing::get(fake_get_session))
            .route(
                "/v1/sessions/{id}",
                axum::routing::delete(fake_delete_session),
            )
            .route(
                "/v1/sessions/{id}/retained-dir",
                axum::routing::delete(fake_delete_session),
            )
            .route(
                "/v1/sessions/{id}/identity",
                axum::routing::get(fake_identity),
            )
            .route(
                "/v1/sessions/{id}/pair",
                axum::routing::post(fake_pair_session),
            )
            .with_state(Arc::clone(fake));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(format!("http://{addr}"))
    }

    fn rest_at(base: String) -> Rest {
        Rest {
            http: std::sync::Arc::new(std::sync::OnceLock::from(reqwest::Client::new())),
            base: base.clone(),
            token: None,
            api_url: base,
            data_dir: PathBuf::new(),
        }
    }

    #[test]
    fn stdin_line_reader_never_reads_ahead() {
        use std::io::BufRead;
        let pulls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&pulls);
        let mut queue: std::collections::VecDeque<String> =
            ["2\n", "acct1\n"].into_iter().map(str::to_owned).collect();
        let mut reader = StdinLineReader {
            source: Box::new(move |line| {
                counted.fetch_add(1, Ordering::SeqCst);
                match queue.pop_front() {
                    Some(next) => {
                        let n = next.len();
                        line.push_str(&next);
                        Ok(n)
                    }
                    None => Ok(0),
                }
            }),
            buf: Vec::new(),
            pos: 0,
        };
        let mut first = String::new();
        assert!(reader.read_line(&mut first).is_ok());
        assert_eq!(first, "2\n");
        // Exactly one line was pulled for the first read: a second
        // reader of the same terminal would still see the next line.
        assert_eq!(pulls.load(Ordering::SeqCst), 1);
        let mut second = String::new();
        assert!(reader.read_line(&mut second).is_ok());
        assert_eq!(second, "acct1\n");
        assert_eq!(pulls.load(Ordering::SeqCst), 2);
        // End of input reads as zero bytes, not an error.
        let mut third = String::new();
        assert_eq!(reader.read_line(&mut third).unwrap_or(1), 0);
    }

    #[test]
    fn saved_port_wins_over_the_default_url_and_bind() {
        // The settings port replaces the default port on both the
        // menu path and the plain serve path when the flag is absent.
        assert_eq!(menu_base_url(None, Some(19873)), "http://127.0.0.1:19873");
        assert_eq!(serve_bind(None, Some(19873)), "127.0.0.1:19873");
        // No saved port: the built-in defaults apply.
        assert_eq!(menu_base_url(None, None), DEFAULT_API_URL);
        assert_eq!(serve_bind(None, None), "127.0.0.1:9741");
        // An explicit --api-url or --bind always wins over settings,
        // even when the explicit value equals the built-in default.
        assert_eq!(
            menu_base_url(Some("http://127.0.0.1:5555"), Some(19873)),
            "http://127.0.0.1:5555"
        );
        assert_eq!(
            menu_base_url(Some(DEFAULT_API_URL), Some(19873)),
            DEFAULT_API_URL
        );
        assert_eq!(
            serve_bind(Some("0.0.0.0:9741"), Some(19873)),
            "0.0.0.0:9741"
        );
        assert_eq!(
            serve_bind(Some("127.0.0.1:9741"), Some(19873)),
            "127.0.0.1:9741"
        );
    }

    #[test]
    fn menu_daemon_spawn_args_carry_the_mcp_setting() {
        let on = daemon_serve_args("127.0.0.1:9741", true);
        assert_eq!(on, ["daemon", "serve", "--bind", "127.0.0.1:9741"]);
        let off = daemon_serve_args("0.0.0.0:9741", false);
        assert_eq!(
            off,
            [
                "daemon",
                "serve",
                "--bind",
                "0.0.0.0:9741",
                "--mcp-enabled=false"
            ]
        );
        // The flag form must parse back to mcp_enabled = false.
        let cli = Cli::try_parse_from([
            "whandlr",
            "daemon",
            "serve",
            "--bind",
            "0.0.0.0:9741",
            "--mcp-enabled=false",
        ]);
        assert!(cli.is_ok());
        if let Ok(cli) = cli {
            assert!(matches!(
                cli.command,
                Some(Command::Daemon {
                    action: DaemonCommand::Serve {
                        mcp_enabled: false,
                        ..
                    },
                })
            ));
        }
        // The bare flag and the omitted flag both keep MCP on.
        for argv in [
            vec!["whandlr", "daemon", "serve", "--mcp-enabled"],
            vec!["whandlr", "daemon", "serve"],
            vec!["whandlr", "daemon", "serve", "--mcp-enabled=true"],
        ] {
            let parsed = Cli::try_parse_from(argv);
            assert!(parsed.is_ok());
            if let Ok(parsed) = parsed {
                assert!(matches!(
                    parsed.command,
                    Some(Command::Daemon {
                        action: DaemonCommand::Serve {
                            mcp_enabled: true,
                            ..
                        },
                    })
                ));
            }
        }
    }

    #[test]
    fn cli_token_file_is_written_tight_and_read_back() {
        let dir = guard_temp_dir("cli-token");
        let written = write_cli_token_file(&dir, "wh_testtoken");
        assert!(written.is_ok());
        if let Ok(path) = written {
            assert_eq!(path, dir.join("cli.token"));
            let raw = std::fs::read_to_string(&path);
            assert!(raw.is_ok());
            if let Ok(raw) = raw {
                assert_eq!(raw.trim(), "wh_testtoken");
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).map(|meta| meta.permissions().mode() & 0o777);
                assert_eq!(mode.ok(), Some(0o600));
            }
            // A pre-existing loose file is tightened on rewrite.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let loose = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
                assert!(loose.is_ok());
                assert!(write_cli_token_file(&dir, "wh_testtoken2").is_ok());
                let mode = std::fs::metadata(&path).map(|meta| meta.permissions().mode() & 0o777);
                assert_eq!(mode.ok(), Some(0o600));
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn cli_token_file_refuses_a_planted_symlink() {
        let dir = guard_temp_dir("cli-token-link");
        let victim = dir.join("victim.txt");
        let written = std::fs::write(&victim, "IMPORTANT-ORIGINAL-CONTENT\n");
        assert!(written.is_ok());
        let linked = std::os::unix::fs::symlink(&victim, dir.join("cli.token"));
        assert!(linked.is_ok());
        let result = write_cli_token_file(&dir, "wh_testtoken");
        assert!(result.is_err(), "a symlinked cli.token must be refused");
        let content = std::fs::read_to_string(&victim);
        assert!(content.is_ok());
        if let Ok(content) = content {
            assert_eq!(content, "IMPORTANT-ORIGINAL-CONTENT\n");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn cli_token_file_refuses_a_planted_fifo() {
        let dir = guard_temp_dir("fifo");
        let fifo = dir.join("cli.token");
        let c_path = std::ffi::CString::new(fifo.display().to_string());
        assert!(c_path.is_ok());
        let Ok(c_path) = c_path else {
            return;
        };
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");
        // A FIFO at the token path must be refused outright; opening
        // it for writing would block forever.
        let result = write_cli_token_file(&dir, "tok-fifo-secret");
        assert!(result.is_err(), "a FIFO at the token path must be refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn cli_token_file_refuses_a_planted_hardlink() {
        let dir = guard_temp_dir("cli-token-hardlink");
        let victim = dir.join("victim.txt");
        let written = std::fs::write(&victim, "IMPORTANT-ORIGINAL-CONTENT\n");
        assert!(written.is_ok());
        let linked = std::fs::hard_link(&victim, dir.join("cli.token"));
        assert!(linked.is_ok());
        let result = write_cli_token_file(&dir, "wh_testtoken");
        assert!(result.is_err(), "a hardlinked cli.token must be refused");
        let content = std::fs::read_to_string(&victim);
        assert!(content.is_ok());
        if let Ok(content) = content {
            assert_eq!(content, "IMPORTANT-ORIGINAL-CONTENT\n");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn cli_token_file_rewrite_replaces_the_inode_instead_of_truncating() {
        use std::os::unix::fs::MetadataExt;
        let dir = guard_temp_dir("cli-token-inode");
        assert!(write_cli_token_file(&dir, "wh_first").is_ok());
        let path = dir.join("cli.token");
        let before = std::fs::metadata(&path).map(|meta| meta.ino());
        assert!(write_cli_token_file(&dir, "wh_second").is_ok());
        let after = std::fs::metadata(&path).map(|meta| meta.ino());
        // The guarded writer must never open the existing file with
        // O_TRUNC: it writes a temp file and renames it over the
        // path, so the rewritten file is a different inode.
        assert_ne!(before.ok(), after.ok(), "a rewrite must replace the inode");
        let raw = std::fs::read_to_string(&path);
        assert_eq!(raw.ok().as_deref(), Some("wh_second\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn token_create_audits_the_admin_mint() -> TestResult {
        // `whandlr token create` mints through the local store, so
        // the mint must still land a token_create audit row, in the
        // same shape as the daemon's create_token success row.
        let dir = guard_temp_dir("token-create-audit-admin");
        let cli = Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: None,
            token: None,
            command: None,
        };
        cmd_token(
            &cli,
            &TokenCommand::Create {
                scope: TokenScope::Admin,
                session: None,
                save_cli: false,
            },
        )
        .map_err(bx)?;
        let store = Store::open(&dir.join("whandlr.db")).map_err(bx)?;
        let row = store
            .list_audit(None, 100)
            .map_err(bx)?
            .into_iter()
            .find(|row| row.action == "token_create")
            .ok_or("a CLI token mint must write a token_create audit row")?;
        assert_eq!(row.caller, "local");
        assert_eq!(row.session, "");
        assert_eq!(row.target, "admin");
        assert_eq!(row.decision, "allow");
        assert_eq!(row.result, "done");
        assert!(
            !row.content_hash.is_empty(),
            "the mint row must carry the keyed content hash, like the daemon's row"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn token_create_audits_the_session_mint() -> TestResult {
        let dir = guard_temp_dir("token-create-audit-session");
        let sid = SessionId::new("token-audit").map_err(bx)?;
        {
            let store = Store::open(&dir.join("whandlr.db")).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
        }
        let cli = Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: None,
            token: None,
            command: None,
        };
        cmd_token(
            &cli,
            &TokenCommand::Create {
                scope: TokenScope::Session,
                session: Some(sid.as_str().to_owned()),
                save_cli: false,
            },
        )
        .map_err(bx)?;
        let store = Store::open(&dir.join("whandlr.db")).map_err(bx)?;
        let row = store
            .list_audit(Some(&sid), 100)
            .map_err(bx)?
            .into_iter()
            .find(|row| row.action == "token_create")
            .ok_or("a CLI session token mint must write a token_create audit row")?;
        assert_eq!(row.caller, "local");
        assert_eq!(row.session, sid.as_str());
        assert_eq!(row.target, "session");
        assert_eq!(row.decision, "allow");
        assert_eq!(row.result, "done");
        assert!(
            !row.content_hash.is_empty(),
            "the mint row must carry the keyed content hash, like the daemon's row"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn token_create_rolls_back_when_the_audit_insert_fails() -> TestResult {
        // The CLI mint and its token_create audit row must commit
        // together, like the daemon mint: when the audit insert
        // fails, no token row may persist and the mint must error
        // instead of printing a usable credential with no row.
        let dir = guard_temp_dir("token-create-audit-failure");
        let sid = SessionId::new("token-audit-fail").map_err(bx)?;
        let db_path = dir.join("whandlr.db");
        {
            let store = Store::open(&db_path).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
        }
        let conn = rusqlite::Connection::open(&db_path).map_err(bx)?;
        conn.execute_batch(
            "CREATE TRIGGER fail_audit_insert \
             BEFORE INSERT ON audit \
             BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END",
        )
        .map_err(bx)?;
        let cli = Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: None,
            token: None,
            command: None,
        };
        for action in [
            TokenCommand::Create {
                scope: TokenScope::Admin,
                session: None,
                save_cli: false,
            },
            TokenCommand::Create {
                scope: TokenScope::Session,
                session: Some(sid.as_str().to_owned()),
                save_cli: false,
            },
        ] {
            let result = cmd_token(&cli, &action);
            assert!(
                result.is_err(),
                "a failed audit write must fail the CLI mint: {result:?}"
            );
        }
        let token_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM tokens", [], |row| row.get(0))
            .map_err(bx)?;
        assert_eq!(
            token_rows, 0,
            "a failed audit write must leave no token row"
        );
        conn.execute_batch("DROP TRIGGER fail_audit_insert")
            .map_err(bx)?;
        drop(conn);
        // Once the audit table accepts rows again, both scopes mint
        // and each writes exactly one token_create row.
        for action in [
            TokenCommand::Create {
                scope: TokenScope::Admin,
                session: None,
                save_cli: false,
            },
            TokenCommand::Create {
                scope: TokenScope::Session,
                session: Some(sid.as_str().to_owned()),
                save_cli: false,
            },
        ] {
            cmd_token(&cli, &action).map_err(bx)?;
        }
        let store = Store::open(&db_path).map_err(bx)?;
        let rows: Vec<_> = store
            .list_audit(None, 100)
            .map_err(bx)?
            .into_iter()
            .filter(|row| row.action == "token_create")
            .collect();
        assert_eq!(rows.len(), 2, "each retried mint writes one audit row");
        assert!(rows.iter().all(|row| row.caller == "local"
            && row.decision == "allow"
            && row.result == "done"
            && !row.content_hash.is_empty()));
        assert!(rows
            .iter()
            .any(|row| row.target == "admin" && row.session.is_empty()));
        assert!(rows
            .iter()
            .any(|row| row.target == "session" && row.session == sid.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cli_token_file_write_race_with_a_hardlink_swapper_never_touches_the_victim() {
        let dir = guard_temp_dir("cli-token-race");
        let victim = dir.join("victim.txt");
        assert!(std::fs::write(&victim, "VICTIM-ORIGINAL-CONTENT-0123456789").is_ok());
        let target = dir.join("cli.token");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let swapper = {
            let stop = std::sync::Arc::clone(&stop);
            let victim = victim.clone();
            let target = target.clone();
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = std::fs::remove_file(&target);
                    let _ = std::fs::hard_link(&victim, &target);
                }
            })
        };
        for _ in 0..150 {
            let _ = write_cli_token_file(&dir, "wh_racetoken");
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = swapper.join();
        let content = std::fs::read_to_string(&victim);
        assert_eq!(
            content.ok().as_deref(),
            Some("VICTIM-ORIGINAL-CONTENT-0123456789"),
            "a raced hardlink must never truncate or overwrite the victim"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn guarded_reads_refuse_symlinked_data_dir_files() {
        let dir = guard_temp_dir("read-symlink");
        let victim = dir.join("victim.json");
        assert!(std::fs::write(&victim, "{\"port\": 19873}").is_ok());
        assert!(std::os::unix::fs::symlink(&victim, dir.join("settings.json")).is_ok());
        assert_eq!(
            settings_port(&dir),
            None,
            "a symlinked settings.json must not be read through"
        );
        let token_victim = dir.join("victim.token");
        assert!(std::fs::write(&token_victim, "wh_victimtoken\n").is_ok());
        assert!(std::os::unix::fs::symlink(&token_victim, dir.join("cli.token")).is_ok());
        let cli = Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: None,
            token: None,
            command: None,
        };
        assert_eq!(
            cli_token(&cli),
            None,
            "a symlinked cli.token must not be read through"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn guarded_reads_do_not_block_on_planted_fifos() {
        let dir = guard_temp_dir("read-fifo");
        for name in ["settings.json", "daemon.pid", "cli.token"] {
            let fifo = dir.join(name);
            let c_path = std::ffi::CString::new(fifo.display().to_string());
            assert!(c_path.is_ok());
            if let Ok(c_path) = c_path {
                let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
                assert_eq!(rc, 0, "mkfifo failed");
            }
        }
        // Each of these reads a planted FIFO on the old code and
        // blocks forever; the guarded read must refuse promptly.
        assert_eq!(settings_port(&dir), None);
        assert!(!daemon_pid_alive(&dir));
        let cli = Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: None,
            token: None,
            command: None,
        };
        assert_eq!(cli_token(&cli), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guarded_read_round_trips_a_regular_file_and_errors_on_a_missing_one() {
        let dir = guard_temp_dir("read-round-trip");
        let path = dir.join("settings.json");
        assert!(std::fs::write(&path, "{\"port\": 9741}").is_ok());
        assert_eq!(
            read_file_guarded(&path).ok().as_deref(),
            Some("{\"port\": 9741}")
        );
        assert!(
            read_file_guarded(&dir.join("absent.json")).is_err(),
            "a missing file stays an ordinary error, not a panic or a hang"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_token_mode_warns_only_on_group_or_other_access() {
        assert!(!mode_grants_group_or_other(0o600));
        assert!(!mode_grants_group_or_other(0o400));
        assert!(mode_grants_group_or_other(0o640));
        assert!(mode_grants_group_or_other(0o604));
        assert!(mode_grants_group_or_other(0o644));
        assert!(mode_grants_group_or_other(0o777));
    }

    #[test]
    fn owner_set_cancellation_is_audited_and_changes_nothing() -> TestResult {
        // The operator typed a number that does not match the new
        // owner: the change is cancelled before any daemon starts,
        // and the cancelled attempt must still land in the audit
        // log as a denial, the way the daemon audits its own
        // owner_change refusals.
        let dir = guard_temp_dir("owner-set-cancel");
        let db = dir.join("whandlr.db");
        let sid = SessionId::new("owner-set-cancel").map_err(bx)?;
        let old = Jid::parse("15550100001@s.whatsapp.net").map_err(bx)?;
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
            store.set_owner(&sid, &old, None).map_err(bx)?;
        }
        let cancelled = confirm_owner_set(&dir, &sid, &new_owner, "15550100009", "15550100008");
        let err = match cancelled {
            Ok(()) => return Err("a mismatched typed number must cancel the change".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_REJECTED);
        assert_eq!(
            err.message,
            "owner change cancelled: the typed number did not match"
        );
        let store = Store::open(&db).map_err(bx)?;
        assert_eq!(
            store.owner_jid(&sid).map_err(bx)?,
            Some(old.clone()),
            "a cancelled owner change must not move the owner"
        );
        let rows = store.list_audit(Some(&sid), 100).map_err(bx)?;
        let row = rows
            .iter()
            .find(|row| row.action == "owner_change" && row.decision == "deny")
            .ok_or("the cancelled owner change must write a deny audit row")?;
        assert_eq!(row.caller, "local");
        assert_eq!(row.session, sid.as_str());
        assert_eq!(
            row.target,
            format!("{} -> {}", old.masked(), new_owner.masked())
        );
        assert!(
            !row.target.contains("15550100009"),
            "the audit target must mask the attempted owner number: {}",
            row.target
        );
        assert_eq!(row.result, "CONFIRMATION_REQUIRED");
        assert!(row.content_hash.is_empty());
        assert!(row.operation_id.is_none());
        // A matching typed line confirms and writes no denial row.
        confirm_owner_set(&dir, &sid, &new_owner, "15550100009", "15550100009")?;
        let rows = store.list_audit(Some(&sid), 100).map_err(bx)?;
        assert_eq!(
            rows.iter()
                .filter(|row| row.action == "owner_change" && row.decision == "deny")
                .count(),
            1,
            "a confirmed owner change must not add a denial row"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Reserve an ephemeral loopback port without listening on
    /// it. Connections are refused, so no daemon answers and the
    /// session commands take their offline store path, while the
    /// held socket keeps a parallel test from binding the same
    /// port and answering. A hard-coded port could have a real
    /// service behind it on some hosts. The caller keeps the
    /// returned guard alive for the whole command.
    #[cfg(unix)]
    fn reserve_closed_port() -> Result<(u16, std::os::fd::OwnedFd), Box<dyn std::error::Error>> {
        use std::os::fd::FromRawFd;
        // SAFETY: plain libc socket calls on a fresh descriptor;
        // the descriptor is owned by the returned OwnedFd on
        // success and closed on every failure path.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            if fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let mut addr: libc::sockaddr_in = std::mem::zeroed();
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
            addr.sin_port = 0;
            if libc::bind(
                fd,
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ) != 0
            {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(err.into());
            }
            let mut bound: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            if libc::getsockname(fd, (&raw mut bound).cast::<libc::sockaddr>(), &raw mut len) != 0 {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(err.into());
            }
            Ok((
                u16::from_be(bound.sin_port),
                std::os::fd::OwnedFd::from_raw_fd(fd),
            ))
        }
    }

    #[cfg(not(unix))]
    fn reserve_closed_port() -> Result<(u16, ()), Box<dyn std::error::Error>> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        drop(listener);
        Ok((port, ()))
    }

    #[cfg(unix)]
    type ClosedPortGuard = std::os::fd::OwnedFd;
    #[cfg(not(unix))]
    type ClosedPortGuard = ();

    fn offline_cli(dir: &Path) -> Result<(Cli, ClosedPortGuard), Box<dyn std::error::Error>> {
        let (port, guard) = reserve_closed_port()?;
        Ok((
            Cli {
                json: false,
                data_dir: Some(dir.to_path_buf()),
                api_url: Some(format!("http://127.0.0.1:{port}")),
                token: None,
                command: None,
            },
            guard,
        ))
    }

    #[tokio::test]
    async fn session_owner_offline_errors_for_unregistered_session() -> TestResult {
        // An id with no session row is not a session waiting to be
        // bound: offline `session owner` must error not-found, the
        // same as offline `session status` and the online path,
        // instead of reporting "not bound yet" with exit 0.
        let dir = guard_temp_dir("owner-unregistered");
        let (cli, _reserved) = offline_cli(&dir)?;
        let rest = Rest::new(&cli).map_err(bx)?;
        assert!(
            !rest.health_ok().await,
            "the test port must stay unreachable so the offline path runs"
        );
        let err = match cmd_session(
            &cli,
            &rest,
            &SessionCommand::Owner {
                id: "ghost".to_owned(),
            },
        )
        .await
        {
            Ok(()) => return Err("an unregistered session must not report an owner".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_GENERAL);
        assert!(
            err.message.contains("ghost"),
            "the error must name the session: {}",
            err.message
        );
        assert!(
            err.message.contains("not found"),
            "the error must say the session was not found: {}",
            err.message
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_owner_offline_reports_unbound_registered_session() -> TestResult {
        // Control: a registered session with no owner bound yet
        // still reports "not bound yet" with exit 0.
        let dir = guard_temp_dir("owner-unbound");
        let db = dir.join("whandlr.db");
        let sid = SessionId::new("owner-unbound").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
        }
        let (cli, _reserved) = offline_cli(&dir)?;
        let rest = Rest::new(&cli).map_err(bx)?;
        cmd_session(
            &cli,
            &rest,
            &SessionCommand::Owner {
                id: "owner-unbound".to_owned(),
            },
        )
        .await
        .map_err(bx)?;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_phone_digits_rejects_a_lid_instead_of_binding_its_digits() -> TestResult {
        // Board defect B37: the digit filter used to turn
        // `27170734866654@lid` into the digits `27170734866654` and
        // bind them as a phone number principal. A JID in any form
        // is not a phone number and must be refused before the
        // confirmation prompt, as must anything else that is not a
        // written phone number.
        for rejected in [
            "27170734866654@lid",
            "27170734866654@s.whatsapp.net",
            "120207012345678901@g.us",
            "6281234567890:5",
            "15550100009x",
            "call me",
        ] {
            let err = match owner_set_phone_digits(rejected) {
                Ok(digits) => {
                    return Err(
                        format!("{rejected} must be refused, not bound as +{digits}").into(),
                    );
                }
                Err(err) => err,
            };
            assert_eq!(
                err.code, EXIT_VALIDATION,
                "{rejected} must fail as a validation error"
            );
        }
        // Controls: the written phone number forms the command
        // accepted before still pass, with the same digits.
        assert_eq!(
            owner_set_phone_digits("15550100009").map_err(bx)?,
            "15550100009"
        );
        assert_eq!(
            owner_set_phone_digits("+1 555-010-0009").map_err(bx)?,
            "15550100009"
        );
        assert_eq!(
            owner_set_phone_digits("+62 812 3456 7890").map_err(bx)?,
            "6281234567890"
        );
        assert_eq!(
            owner_set_phone_digits("(555) 010-0009").map_err(bx)?,
            "5550100009"
        );
        Ok(())
    }

    #[test]
    fn owner_set_rejected_lid_input_is_audited_as_a_denial() -> TestResult {
        // A rejected owner-set attempt is still a refused owner
        // change, so it is audited in the same shape as a cancelled
        // attempt (B15/B17) when the input names a number: the
        // digits of a LID name the number the input would have
        // bound. An input that names no number has nothing to
        // record, so it writes no row, the same as the existing
        // too-short rejection.
        let dir = guard_temp_dir("owner-set-reject-lid");
        let db = dir.join("whandlr.db");
        let sid = SessionId::new("owner-set-reject-lid").map_err(bx)?;
        let old = Jid::parse("15550100001@s.whatsapp.net").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
            store.set_owner(&sid, &old, None).map_err(bx)?;
        }
        audit_rejected_owner_set_input(&dir, &sid, "27170734866654@lid");
        let store = Store::open(&db).map_err(bx)?;
        let rows = store.list_audit(Some(&sid), 100).map_err(bx)?;
        let row = rows
            .iter()
            .find(|row| row.action == "owner_change" && row.decision == "deny")
            .ok_or("a rejected LID owner-set attempt must write a deny audit row")?;
        let attempted = Jid::parse("27170734866654@s.whatsapp.net").map_err(bx)?;
        assert_eq!(row.caller, "local");
        assert_eq!(row.session, sid.as_str());
        assert_eq!(
            row.target,
            format!("{} -> {}", old.masked(), attempted.masked())
        );
        assert!(
            !row.target.contains("27170734866654"),
            "the audit target must mask the attempted owner number: {}",
            row.target
        );
        assert_eq!(row.result, "CONFIRMATION_REQUIRED");
        assert!(row.content_hash.is_empty());
        audit_rejected_owner_set_input(&dir, &sid, "not a number");
        let rows = store.list_audit(Some(&sid), 100).map_err(bx)?;
        assert_eq!(
            rows.iter()
                .filter(|row| row.action == "owner_change" && row.decision == "deny")
                .count(),
            1,
            "a rejected input with no number must not add a denial row"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_missing_session_fails_before_daemon_start_side_effects() -> TestResult {
        // Board defect B13: `session owner-set` used to start the
        // daemon before discovering the target session was missing.
        // Daemon start backfills owners for every stored session, so
        // a mistyped session id permanently bound owners for other
        // sessions (and started their autostart actors) as a side
        // effect of a command that then failed. The existence
        // pre-check must fail with the exact outcome the old path
        // produced, before any daemon starts, so the other session
        // keeps its unbound owner.
        let dir = guard_temp_dir("owner-set-missing");
        let db = dir.join("whandlr.db");
        let other = SessionId::new("owner-set-missing-other").map_err(bx)?;
        let own_pn = Jid::parse("15550100007@s.whatsapp.net").map_err(bx)?;
        let own_lid = Jid::parse("27170734866655@lid").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&other, false).map_err(bx)?;
            store
                .set_session_state(&other, "created", Some(&own_pn))
                .map_err(bx)?;
            store
                .record_lid_pn_pair(&other, &own_lid, &own_pn)
                .map_err(bx)?;
            assert_eq!(
                store.owner_jid(&other).map_err(bx)?,
                None,
                "the other session must start with no owner bound"
            );
        }
        let missing = SessionId::new("owner-set-missing-typo").map_err(bx)?;
        let checked = ensure_owner_set_session_exists(&dir, &missing);
        let err = match checked {
            Ok(()) => return Err("a missing target session must fail the pre-check".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_GENERAL);
        assert_eq!(
            err.message,
            "changing the trusted owner failed: session not found"
        );
        let store = Store::open(&db).map_err(bx)?;
        assert_eq!(
            store.owner_jid(&other).map_err(bx)?,
            None,
            "the failed owner-set must not bind the other session's owner"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_existing_session_passes_the_existence_pre_check() -> TestResult {
        // The pre-check only refuses a missing target: a registered
        // session passes whether or not an owner is already bound,
        // so the valid-target flow is unchanged.
        let dir = guard_temp_dir("owner-set-exists");
        let db = dir.join("whandlr.db");
        let sid = SessionId::new("owner-set-exists").map_err(bx)?;
        let owner = Jid::parse("15550100001@s.whatsapp.net").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
        }
        ensure_owner_set_session_exists(&dir, &sid)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.set_owner(&sid, &owner, None).map_err(bx)?;
        }
        ensure_owner_set_session_exists(&dir, &sid)?;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_without_daemon_changes_only_the_target_session() -> TestResult {
        // B35: the command used to start a daemon to change one
        // session's owner, and daemon start backfilled every stored
        // session's owner and started every autostart actor first.
        // The offline change must leave the other session alone.
        let dir = guard_temp_dir("owner-set-offline-only-target");
        let db = dir.join("whandlr.db");
        let alpha = SessionId::new("owner-set-offline-alpha").map_err(bx)?;
        let other = SessionId::new("owner-set-offline-other").map_err(bx)?;
        let own_pn = Jid::parse("15550100007@s.whatsapp.net").map_err(bx)?;
        let own_lid = Jid::parse("27170734866655@lid").map_err(bx)?;
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&alpha, false).map_err(bx)?;
            store.register_session(&other, true).map_err(bx)?;
            store
                .set_session_state(&other, "created", Some(&own_pn))
                .map_err(bx)?;
            store
                .record_lid_pn_pair(&other, &own_lid, &own_pn)
                .map_err(bx)?;
        }
        set_owner_without_daemon(&dir, &alpha, &new_owner)?;
        let store = Store::open(&db).map_err(bx)?;
        assert_eq!(
            store.owner_jid(&alpha).map_err(bx)?,
            Some(new_owner),
            "the target session's owner must move"
        );
        assert_eq!(
            store.owner_jid(&other).map_err(bx)?,
            None,
            "the other session must keep its unbound owner"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_without_daemon_keeps_the_old_errors() -> TestResult {
        // A missing target keeps the exact not found failure the
        // daemon path produced, and a held daemon lock keeps the
        // exit 4 start refusal, so the operator's remedy is
        // unchanged. Neither refusal writes anything.
        let dir = guard_temp_dir("owner-set-offline-errors");
        let db = dir.join("whandlr.db");
        let alpha = SessionId::new("owner-set-offline-errors").map_err(bx)?;
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&alpha, false).map_err(bx)?;
        }
        let missing = SessionId::new("owner-set-offline-ghost").map_err(bx)?;
        let err = match set_owner_without_daemon(&dir, &missing, &new_owner) {
            Ok(()) => return Err("a missing target session must fail".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_GENERAL);
        assert_eq!(
            err.message,
            "changing the trusted owner failed: session not found"
        );
        {
            use fs2::FileExt;
            let lock_file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(dir.join("daemon.lock"))?;
            lock_file.try_lock_exclusive()?;
            let err = match set_owner_without_daemon(&dir, &alpha, &new_owner) {
                Ok(()) => return Err("a held daemon lock must refuse the change".into()),
                Err(err) => err,
            };
            assert_eq!(err.code, EXIT_REJECTED);
            assert!(
                err.message
                    .starts_with("could not start an in-process daemon (locked: daemon)"),
                "a held lock must keep the start refusal wording: {}",
                err.message
            );
            lock_file.unlock()?;
            drop(lock_file);
        }
        let store = Store::open(&db).map_err(bx)?;
        assert_eq!(
            store.owner_jid(&alpha).map_err(bx)?,
            None,
            "the refused change must not move the owner"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_without_daemon_missing_target_writes_nothing() -> TestResult {
        // The offline change used to open the writable store and
        // create audit.key before the target session was confirmed
        // under the daemon lock, so a mistyped id that reached the
        // change (the existence pre-check deferred, or the session
        // went away after it) still left filesystem side effects
        // behind a command that failed. A missing target must now
        // fail with the exact old error and write nothing: no
        // audit.key, no new directory entries, and the store file
        // byte for byte unchanged. The daemon lock file is created
        // up front, as a data directory that has run a daemon
        // already has one, so the entry list can be compared
        // exactly. A valid target afterwards still changes the
        // owner and creates the audit key.
        let dir = guard_temp_dir("owner-set-offline-missing-writes");
        let db = dir.join("whandlr.db");
        let alpha = SessionId::new("owner-set-offline-missing-alpha").map_err(bx)?;
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&alpha, false).map_err(bx)?;
        }
        std::fs::write(dir.join("daemon.lock"), b"")?;
        let entries_before = {
            let mut names: Vec<String> = std::fs::read_dir(&dir)?
                .map(|entry| entry.map(|e| e.file_name().to_string_lossy().into_owned()))
                .collect::<Result<_, _>>()?;
            names.sort();
            names
        };
        let db_before = std::fs::read(&db)?;
        assert!(
            !dir.join("audit.key").exists(),
            "the fixture must start without an audit key"
        );
        let missing = SessionId::new("owner-set-offline-missing-ghost").map_err(bx)?;
        let err = match set_owner_without_daemon(&dir, &missing, &new_owner) {
            Ok(()) => return Err("a missing target session must fail".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_GENERAL);
        assert_eq!(
            err.message,
            "changing the trusted owner failed: session not found"
        );
        assert!(
            !dir.join("audit.key").exists(),
            "a missing target must not create the audit key"
        );
        let entries_after = {
            let mut names: Vec<String> = std::fs::read_dir(&dir)?
                .map(|entry| entry.map(|e| e.file_name().to_string_lossy().into_owned()))
                .collect::<Result<_, _>>()?;
            names.sort();
            names
        };
        assert_eq!(
            entries_after, entries_before,
            "a missing target must leave no new files behind"
        );
        assert_eq!(
            std::fs::read(&db)?,
            db_before,
            "a missing target must not rewrite the store file"
        );
        set_owner_without_daemon(&dir, &alpha, &new_owner)?;
        assert!(
            dir.join("audit.key").exists(),
            "a valid target still creates the audit key"
        );
        let store = Store::open(&db).map_err(bx)?;
        assert_eq!(
            store.owner_jid(&alpha).map_err(bx)?,
            Some(new_owner),
            "a valid target still moves the owner"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_without_daemon_unjudgeable_store_missing_target_creates_no_audit_key() -> TestResult
    {
        // When the read-only existence check cannot judge the
        // store (WAL content with no shared memory index), the
        // offline change has to open the store to decide, but the
        // audit key must still wait until the target is confirmed
        // in that opened store. The fixture copies the database
        // and its WAL while the writer is still open, so the copy
        // keeps un-checkpointed content without an index, the same
        // shape the store probe tests use.
        let src = guard_temp_dir("owner-set-offline-wal-src");
        let dir = guard_temp_dir("owner-set-offline-wal-copy");
        let alpha = SessionId::new("owner-set-offline-wal-alpha").map_err(bx)?;
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").map_err(bx)?;
        {
            let store = Store::open(&src.join("whandlr.db")).map_err(bx)?;
            store.register_session(&alpha, false).map_err(bx)?;
            std::fs::copy(src.join("whandlr.db"), dir.join("whandlr.db"))?;
            std::fs::copy(src.join("whandlr.db-wal"), dir.join("whandlr.db-wal"))?;
        }
        assert!(
            dir.join("whandlr.db-wal").metadata()?.len() > 0,
            "the fixture must leave WAL content behind"
        );
        assert!(
            !dir.join("whandlr.db-shm").exists(),
            "the fixture must leave no index behind"
        );
        assert_eq!(
            Store::session_exists_read_only(
                &dir.join("whandlr.db"),
                &SessionId::new("owner-set-offline-wal-ghost").map_err(bx)?
            ),
            None,
            "the fixture store must be unjudgeable read-only"
        );
        let missing = SessionId::new("owner-set-offline-wal-ghost").map_err(bx)?;
        let err = match set_owner_without_daemon(&dir, &missing, &new_owner) {
            Ok(()) => return Err("a missing target session must fail".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_GENERAL);
        assert_eq!(
            err.message,
            "changing the trusted owner failed: session not found"
        );
        assert!(
            !dir.join("audit.key").exists(),
            "a missing target must not create the audit key even when \
             the store had to be opened to decide"
        );
        set_owner_without_daemon(&dir, &alpha, &new_owner)?;
        let store = Store::open(&dir.join("whandlr.db")).map_err(bx)?;
        assert_eq!(
            store.owner_jid(&alpha).map_err(bx)?,
            Some(new_owner),
            "a valid target in the recovered store still moves the owner"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_pre_check_defers_on_a_corrupt_store() -> TestResult {
        // A corrupt store is not the missing session case: on
        // nightly the typed confirmation never touched the store,
        // so this failure surfaced inside Daemon::start and the
        // command mapped it to the exit 4 daemon start refusal. The
        // pre-check must defer (Ok) so that path reproduces
        // nightly's outcome instead of inventing an exit 1 here.
        let dir = guard_temp_dir("owner-set-corrupt");
        std::fs::write(
            dir.join("whandlr.db"),
            b"this is not a sqlite database at all",
        )?;
        let sid = SessionId::new("owner-set-corrupt").map_err(bx)?;
        let checked = ensure_owner_set_session_exists(&dir, &sid);
        assert!(
            checked.is_ok(),
            "a corrupt store must defer to the daemon start failure, got: {checked:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owner_set_pre_check_defers_on_a_symlinked_store() -> TestResult {
        // A symlinked store is refused by Store::open, but that is
        // still not the missing session case: nightly surfaced the
        // refusal inside Daemon::start as the exit 4 daemon start
        // failure, so the pre-check must defer.
        let dir = guard_temp_dir("owner-set-symlink");
        let outside = guard_temp_dir("owner-set-symlink-outside");
        let victim = outside.join("victim.db");
        std::fs::write(&victim, b"victim bytes")?;
        std::os::unix::fs::symlink(&victim, dir.join("whandlr.db"))?;
        let sid = SessionId::new("owner-set-symlink").map_err(bx)?;
        let checked = ensure_owner_set_session_exists(&dir, &sid);
        assert!(
            checked.is_ok(),
            "a symlinked store must defer to the daemon start failure, got: {checked:?}"
        );
        assert_eq!(std::fs::read(&victim)?, b"victim bytes");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
        Ok(())
    }

    #[test]
    fn owner_set_pre_check_defers_on_a_session_read_error() -> TestResult {
        // A store that opens but whose session read fails is not
        // the missing session case either: nightly surfaced the
        // failure inside Daemon::start, so the pre-check must
        // defer. The fixture breaks the probe's id query as well
        // as the full session read, so the deferral really comes
        // from the probe's None path, not from a healthy probe
        // that happens to find the session.
        let dir = guard_temp_dir("owner-set-read-error");
        let db = dir.join("whandlr.db");
        let sid = SessionId::new("owner-set-read-error").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
        }
        // Rename the own_jid column in the schema text stored in
        // the database file. The replacement has the same length,
        // so the file stays a valid database whose sessions table
        // simply lacks the column the session read selects.
        let mut bytes = std::fs::read(&db)?;
        let needle = b"own_jid";
        let positions: Vec<usize> = bytes
            .windows(needle.len())
            .enumerate()
            .filter(|(_, window)| *window == needle)
            .map(|(at, _)| at)
            .collect();
        assert!(!positions.is_empty(), "the schema text must name own_jid");
        for at in positions {
            if let Some(slot) = bytes.get_mut(at..at + needle.len()) {
                slot.copy_from_slice(b"own_jix");
            }
        }
        // Rename the sessions id column too, so the probe's id
        // query fails as well: the probe must reach its None path.
        // The schema text appears twice in the file, the live row
        // and a stale copy on a freelist page, so every occurrence
        // is renamed, the way the own_jid rename above does it.
        let id_needle = b"sessions (\n    id TEXT PRIMARY KEY";
        let id_positions: Vec<usize> = bytes
            .windows(id_needle.len())
            .enumerate()
            .filter(|(_, window)| *window == id_needle)
            .map(|(at, _)| at)
            .collect();
        assert!(
            !id_positions.is_empty(),
            "the schema text must name the sessions id column"
        );
        for at in id_positions {
            let col = at + id_needle.len() - "id TEXT PRIMARY KEY".len();
            if let Some(slot) = bytes.get_mut(col..col + 2) {
                slot.copy_from_slice(b"ix");
            }
        }
        std::fs::write(&db, &bytes)?;
        let _ = std::fs::remove_file(dir.join("whandlr.db-wal"));
        let _ = std::fs::remove_file(dir.join("whandlr.db-shm"));
        // The store opens and the read really is broken, so the
        // deferral below is caused by the read error, not by a
        // healthy read that happens to find the session.
        let store = Store::open(&db).map_err(bx)?;
        assert!(
            store.session(&sid).is_err(),
            "the patched schema must make the session read fail"
        );
        drop(store);
        assert_eq!(
            Store::session_exists_read_only(&db, &sid),
            None,
            "the probe must not decide when its id query fails"
        );
        let checked = ensure_owner_set_session_exists(&dir, &sid);
        assert!(
            checked.is_ok(),
            "a session read error must defer to the daemon start failure, got: {checked:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_pre_check_defers_while_the_daemon_lock_is_held() -> TestResult {
        use fs2::FileExt;
        // A running daemon holds daemon.lock, and on nightly
        // Daemon::start failed on that lock (exit 4) before any
        // session lookup, so a mistyped id under a running daemon
        // produced the lock outcome, not session not found. The
        // pre-check must defer while the lock is held, and must
        // produce the not found failure again once it is free.
        let dir = guard_temp_dir("owner-set-lock-held");
        let db = dir.join("whandlr.db");
        {
            let store = Store::open(&db).map_err(bx)?;
            let other = SessionId::new("owner-set-lock-other").map_err(bx)?;
            store.register_session(&other, false).map_err(bx)?;
        }
        let missing = SessionId::new("owner-set-lock-typo").map_err(bx)?;
        // Hold daemon.lock exactly the way Daemon::start does.
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("daemon.lock"))?;
        lock_file.try_lock_exclusive()?;
        let checked = ensure_owner_set_session_exists(&dir, &missing);
        assert!(
            checked.is_ok(),
            "a held daemon lock must defer to the daemon start lock failure, got: {checked:?}"
        );
        lock_file.unlock()?;
        drop(lock_file);
        let err = match ensure_owner_set_session_exists(&dir, &missing) {
            Ok(()) => return Err("a missing session must fail once the lock is free".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_GENERAL);
        assert_eq!(
            err.message,
            "changing the trusted owner failed: session not found"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_pre_check_held_lock_leaves_the_store_untouched() -> TestResult {
        use fs2::FileExt;
        // Under a held daemon lock the pre-check must defer
        // without opening the store at all: nightly stopped at
        // the lock inside Daemon::start before any store
        // initialization, so a data dir with no database yet
        // must still have no database after the pre-check.
        let dir = guard_temp_dir("owner-set-held-no-store");
        let db = dir.join("whandlr.db");
        assert!(!db.exists());
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("daemon.lock"))?;
        lock_file.try_lock_exclusive()?;
        let missing = SessionId::new("owner-set-held-no-store-typo").map_err(bx)?;
        let checked = ensure_owner_set_session_exists(&dir, &missing);
        assert!(
            checked.is_ok(),
            "a held daemon lock must defer, got: {checked:?}"
        );
        assert!(
            !db.exists(),
            "the pre-check must not open the store while the daemon lock is held"
        );
        assert!(!dir.join("whandlr.db-wal").exists());
        assert!(!dir.join("whandlr.db-shm").exists());
        lock_file.unlock()?;
        drop(lock_file);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owner_set_pre_check_defers_on_an_indeterminate_daemon_lock_file() -> TestResult {
        // A daemon.lock that exists but is not a plain regular
        // file (a symlink, or a directory) cannot be judged free:
        // the guarded daemon open refuses such a path with the
        // exit 4 daemon start failure, so the pre-check must
        // defer instead of reporting session not found.
        let dir = guard_temp_dir("owner-set-lock-symlink");
        let outside = guard_temp_dir("owner-set-lock-symlink-outside");
        let victim = outside.join("victim.lock");
        std::fs::write(&victim, b"")?;
        std::os::unix::fs::symlink(&victim, dir.join("daemon.lock"))?;
        let missing = SessionId::new("owner-set-lock-symlink-typo").map_err(bx)?;
        let checked = ensure_owner_set_session_exists(&dir, &missing);
        assert!(
            checked.is_ok(),
            "a symlinked daemon.lock must defer to the daemon start failure, got: {checked:?}"
        );
        assert!(
            !dir.join("whandlr.db").exists(),
            "an indeterminate lock must defer before the store is opened"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
        let dir = guard_temp_dir("owner-set-lock-dir");
        std::fs::create_dir(dir.join("daemon.lock"))?;
        let missing = SessionId::new("owner-set-lock-dir-typo").map_err(bx)?;
        let checked = ensure_owner_set_session_exists(&dir, &missing);
        assert!(
            checked.is_ok(),
            "a directory at daemon.lock must defer to the daemon start failure, got: {checked:?}"
        );
        assert!(
            !dir.join("whandlr.db").exists(),
            "an indeterminate lock must defer before the store is opened"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owner_set_pre_check_defers_on_a_multiply_linked_daemon_lock_file() -> TestResult {
        use std::os::unix::fs::MetadataExt;
        // A daemon.lock that is a plain regular file with more
        // than one hard link is refused by the guarded daemon
        // open (the exit 4 daemon start failure), even though a
        // try-lock probe on it succeeds. The pre-check must
        // classify it indeterminate and defer, before opening
        // the store, instead of reporting session not found for
        // a mistyped id.
        let dir = guard_temp_dir("owner-set-lock-hardlink");
        let lock_path = dir.join("daemon.lock");
        std::fs::write(&lock_path, b"")?;
        std::fs::hard_link(&lock_path, dir.join("daemon.lock.second"))?;
        assert_eq!(
            std::fs::metadata(&lock_path)?.nlink(),
            2,
            "the lock file must really carry a second hard link"
        );
        let missing = SessionId::new("owner-set-lock-hardlink-typo").map_err(bx)?;
        let checked = ensure_owner_set_session_exists(&dir, &missing);
        assert!(
            checked.is_ok(),
            "a multiply linked daemon.lock must defer to the daemon start failure, got: {checked:?}"
        );
        assert!(
            !dir.join("whandlr.db").exists(),
            "an indeterminate lock must defer before the store is opened"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_missing_session_check_creates_no_daemon_lock_file() -> TestResult {
        // Probing the daemon lock must be non destructive: a
        // missing lock file means the lock is free, and the check
        // must not create daemon.lock as a side effect.
        let dir = guard_temp_dir("owner-set-no-lock-file");
        let db = dir.join("whandlr.db");
        {
            let store = Store::open(&db).map_err(bx)?;
            let other = SessionId::new("owner-set-no-lock-other").map_err(bx)?;
            store.register_session(&other, false).map_err(bx)?;
        }
        assert!(!dir.join("daemon.lock").exists());
        let missing = SessionId::new("owner-set-no-lock-typo").map_err(bx)?;
        let err = match ensure_owner_set_session_exists(&dir, &missing) {
            Ok(()) => return Err("a missing target session must fail the pre-check".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_GENERAL);
        assert_eq!(
            err.message,
            "changing the trusted owner failed: session not found"
        );
        assert!(
            !dir.join("daemon.lock").exists(),
            "the pre-check must not create daemon.lock"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_cancellation_audit_records_the_bound_owner_before_the_proposed_one() -> TestResult
    {
        // A cancelled owner change leaves the bound owner in place,
        // so the denial row must name that owner too, in the same
        // masked old -> new form the daemon writes for a successful
        // owner change. Otherwise the row cannot say who stayed
        // bound after the cancelled change.
        let dir = guard_temp_dir("owner-set-cancel-prev");
        let db = dir.join("whandlr.db");
        let sid = SessionId::new("owner-set-cancel-prev").map_err(bx)?;
        let old = Jid::parse("15550100001@s.whatsapp.net").map_err(bx)?;
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
            store.set_owner(&sid, &old, None).map_err(bx)?;
        }
        let cancelled = confirm_owner_set(&dir, &sid, &new_owner, "15550100009", "15550100008");
        assert!(cancelled.is_err(), "a mismatched typed number must cancel");
        // A second cancellation writes a second denial row.
        let cancelled = confirm_owner_set(&dir, &sid, &new_owner, "15550100009", "15550100007");
        assert!(cancelled.is_err(), "a mismatched typed number must cancel");
        let store = Store::open(&db).map_err(bx)?;
        assert_eq!(store.owner_jid(&sid).map_err(bx)?, Some(old.clone()));
        let rows = store.list_audit(Some(&sid), 100).map_err(bx)?;
        let deny: Vec<_> = rows
            .iter()
            .filter(|row| row.action == "owner_change" && row.decision == "deny")
            .collect();
        assert_eq!(deny.len(), 2, "each cancellation writes exactly one row");
        let expected = format!("{} -> {}", old.masked(), new_owner.masked());
        for row in &deny {
            assert_eq!(row.target, expected);
            assert_eq!(row.caller, "local");
            assert_eq!(row.result, "CONFIRMATION_REQUIRED");
            assert!(row.content_hash.is_empty());
        }
        // No full owner number appears in any audit row field.
        for row in &rows {
            for full in ["15550100001", "15550100009"] {
                assert!(
                    !row.target.contains(full)
                        && !row.caller.contains(full)
                        && !row.content_hash.contains(full),
                    "the full number {full} must not appear in an audit row"
                );
            }
        }
        drop(store);
        // The proposed owner is never stored anywhere (the bound
        // owner legitimately is, as session metadata), so its full
        // number must not appear in the raw database bytes (db,
        // wal, or shm) either.
        for suffix in ["", "-wal", "-shm"] {
            let path = dir.join(format!("whandlr.db{suffix}"));
            if let Ok(bytes) = std::fs::read(&path) {
                let full = "15550100009";
                assert!(
                    !bytes.windows(full.len()).any(|w| w == full.as_bytes()),
                    "the full proposed number must not appear in {}",
                    path.display()
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_cancellation_audit_without_a_bound_owner_records_only_the_proposed_one(
    ) -> TestResult {
        // With no owner bound yet, the daemon's success row falls
        // back to just the new owner masked; a cancelled first
        // owner change follows the same convention.
        let dir = guard_temp_dir("owner-set-cancel-no-prev");
        let db = dir.join("whandlr.db");
        let sid = SessionId::new("owner-set-cancel-no-prev").map_err(bx)?;
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
        }
        let cancelled = confirm_owner_set(&dir, &sid, &new_owner, "15550100009", "15550100008");
        assert!(cancelled.is_err(), "a mismatched typed number must cancel");
        let store = Store::open(&db).map_err(bx)?;
        assert_eq!(store.owner_jid(&sid).map_err(bx)?, None);
        let rows = store.list_audit(Some(&sid), 100).map_err(bx)?;
        let row = rows
            .iter()
            .find(|row| row.action == "owner_change" && row.decision == "deny")
            .ok_or("the cancelled owner change must write a deny audit row")?;
        assert_eq!(row.target, new_owner.masked());
        assert!(
            !row.target.contains("->"),
            "with no previous owner the target is the proposed owner alone: {}",
            row.target
        );
        drop(store);
        // An unwritable store (here the db path is a directory)
        // never changes the cancellation outcome: the same
        // rejection error returns and no row can be written.
        let blocked = guard_temp_dir("owner-set-cancel-blocked");
        std::fs::create_dir_all(blocked.join("whandlr.db"))?;
        let cancelled = confirm_owner_set(&blocked, &sid, &new_owner, "15550100009", "15550100008");
        let err = match cancelled {
            Ok(()) => return Err("a mismatched typed number must cancel the change".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_REJECTED);
        assert_eq!(
            err.message,
            "owner change cancelled: the typed number did not match"
        );
        let _ = std::fs::remove_dir_all(&blocked);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_cancellation_audit_survives_a_failed_owner_read() -> TestResult {
        // B17: the denial row for a cancelled owner change must not
        // be lost when reading the currently bound owner fails. The
        // store below has a schema-broken session_meta table (its
        // value column is renamed in the stored schema text), so the
        // owner lookup fails, while the audit table stays intact and
        // an append would succeed. The row must still be written, in
        // the pre-B15 fallback form: just the proposed owner masked.
        let dir = guard_temp_dir("owner-set-cancel-read-fails");
        let db = dir.join("whandlr.db");
        let sid = SessionId::new("owner-set-cancel-read-fails").map_err(bx)?;
        let old = Jid::parse("15550100001@s.whatsapp.net").map_err(bx)?;
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
            store.set_owner(&sid, &old, None).map_err(bx)?;
        }
        // Rename the value column in the session_meta schema text
        // stored in the database file. The replacement has the same
        // length, so the file stays a valid database whose
        // session_meta table lacks the column the owner read selects.
        let _ = std::fs::remove_file(dir.join("whandlr.db-wal"));
        let _ = std::fs::remove_file(dir.join("whandlr.db-shm"));
        let mut bytes = std::fs::read(&db)?;
        // Patch every copy of the session_meta schema segment in
        // the file (stale page copies included), the same way the
        // session read error test patches every own_jid copy.
        let needle =
            b"key TEXT NOT NULL,\n    value TEXT NOT NULL,\n    PRIMARY KEY (session, key)";
        let positions: Vec<usize> = bytes
            .windows(needle.len())
            .enumerate()
            .filter(|(_, window)| *window == needle)
            .map(|(at, _)| at)
            .collect();
        assert!(
            !positions.is_empty(),
            "the schema text must name the session_meta value column"
        );
        for at in positions {
            let value_at = at + "key TEXT NOT NULL,\n    ".len();
            if let Some(slot) = bytes.get_mut(value_at..value_at + 5) {
                slot.copy_from_slice(b"valux");
            }
        }
        std::fs::write(&db, &bytes)?;
        let _ = std::fs::remove_file(dir.join("whandlr.db-wal"));
        let _ = std::fs::remove_file(dir.join("whandlr.db-shm"));
        // The owner read really is broken, and the audit append path
        // really is intact, so a missing row below is caused by the
        // failed read aborting the audit write, not by a dead store.
        let store = Store::open(&db).map_err(bx)?;
        assert!(
            store.owner_jid(&sid).is_err(),
            "the patched schema must make the owner read fail"
        );
        assert!(
            store.list_audit(Some(&sid), 100).map_err(bx)?.is_empty(),
            "no audit row exists before the cancellation"
        );
        drop(store);
        let cancelled = confirm_owner_set(&dir, &sid, &new_owner, "15550100009", "15550100008");
        let err = match cancelled {
            Ok(()) => return Err("a mismatched typed number must cancel the change".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_REJECTED);
        assert_eq!(
            err.message,
            "owner change cancelled: the typed number did not match"
        );
        let store = Store::open(&db).map_err(bx)?;
        let rows = store.list_audit(Some(&sid), 100).map_err(bx)?;
        let row = rows
            .iter()
            .find(|row| row.action == "owner_change" && row.decision == "deny")
            .ok_or("the cancelled owner change must write a deny audit row even when the owner read fails")?;
        assert_eq!(row.caller, "local");
        assert_eq!(row.session, sid.as_str());
        assert_eq!(
            row.target,
            new_owner.masked(),
            "a failed owner read falls back to the proposed owner masked alone"
        );
        assert_eq!(row.result, "CONFIRMATION_REQUIRED");
        assert!(row.content_hash.is_empty());
        assert!(row.operation_id.is_none());
        drop(store);
        for suffix in ["", "-wal", "-shm"] {
            let path = dir.join(format!("whandlr.db{suffix}"));
            if let Ok(bytes) = std::fs::read(&path) {
                let full = "15550100009";
                assert!(
                    !bytes.windows(full.len()).any(|w| w == full.as_bytes()),
                    "the full proposed number must not appear in {}",
                    path.display()
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn only_the_owner_set_cancellation_uses_a_bounded_stderr_write() -> TestResult {
        // The bounded top-level stderr write exists only so a
        // stalled stderr cannot block the owner-set cancellation
        // exit after the denial audit. Every other error keeps
        // the synchronous write, so a validation failure still
        // explains itself before exiting even if the worker
        // thread is slow to run.
        let cancelled = CliError::rejected_bounded("owner change cancelled: interrupted");
        assert_eq!(cancelled.code, EXIT_REJECTED);
        assert!(cancelled.bounded);
        let rejected = CliError::rejected("owner change cancelled: the typed number did not match");
        assert_eq!(rejected.code, EXIT_REJECTED);
        assert!(!rejected.bounded);
        let validation = CliError::validation("bad number");
        assert_eq!(validation.code, EXIT_VALIDATION);
        assert!(!validation.bounded);
        let general = CliError::general("something failed");
        assert_eq!(general.code, EXIT_GENERAL);
        assert!(!general.bounded);
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn mismatch_rejection_is_bounded_when_sigint_arrives_during_the_audit() -> TestResult {
        // A mistyped number whose denial audit is interrupted
        // by Ctrl-C must still report through a bounded write:
        // the audit already wrote the denial row, and a stalled
        // stderr must not block the exit after it finished.
        // Without the signal, the same mismatch keeps the
        // synchronous write, so it still explains itself.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_sigint_to_default();
        let dir = guard_temp_dir("owner-set-mismatch-sigint");
        let db = dir.join("whandlr.db");
        let sid = SessionId::new("owner-set-mismatch-sigint").map_err(bx)?;
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
        }
        // Without a signal, the mismatch rejection is
        // synchronous. The guard is installed before the
        // first mismatch so its install clears any
        // interruption recorded by an earlier test; the
        // same guard stays installed for the second
        // mismatch, so both outcomes are independent of
        // test order.
        let guard = OwnerPromptSigintGuard::install();
        let plain = confirm_owner_set(&dir, &sid, &new_owner, "15550100009", "15550100008");
        let err = match plain {
            Ok(()) => return Err("a mismatched typed number must cancel the change".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_REJECTED);
        assert_eq!(
            err.message,
            "owner change cancelled: the typed number did not match"
        );
        assert!(
            !err.bounded,
            "a mismatch without SIGINT keeps the synchronous write"
        );
        // With Ctrl-C recorded during the audit, the same
        // mismatch rejection is bounded, and no second denial
        // row is written.
        assert_eq!(
            unsafe { libc::raise(libc::SIGINT) },
            0,
            "raising SIGINT for the test failed"
        );
        let interrupted = confirm_owner_set(&dir, &sid, &new_owner, "15550100009", "15550100008");
        let err = match interrupted {
            Ok(()) => return Err("a mismatched typed number must cancel the change".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_REJECTED);
        assert_eq!(
            err.message,
            "owner change cancelled: the typed number did not match"
        );
        assert!(
            err.bounded,
            "a mismatch interrupted during the audit must use a bounded write"
        );
        drop(guard);
        let store = Store::open(&db).map_err(bx)?;
        let rows = store.list_audit(Some(&sid), 100).map_err(bx)?;
        let denies = rows
            .iter()
            .filter(|row| row.action == "owner_change" && row.decision == "deny")
            .count();
        assert_eq!(
            denies, 2,
            "the two mismatches write one denial row each, and no second row for the signal"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_interruption_is_audited_and_changes_nothing() -> TestResult {
        // The Ctrl-C path of the confirmation prompt must cancel
        // exactly like a typed mismatch: the change does not happen,
        // and the cancelled attempt still lands in the audit log as
        // a denial.
        let dir = guard_temp_dir("owner-set-interrupt");
        let db = dir.join("whandlr.db");
        let sid = SessionId::new("owner-set-interrupt").map_err(bx)?;
        let old = Jid::parse("15550100001@s.whatsapp.net").map_err(bx)?;
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").map_err(bx)?;
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
            store.set_owner(&sid, &old, None).map_err(bx)?;
        }
        let interrupted = owner_set_interrupted(&dir, &sid, &new_owner);
        let err = match interrupted {
            Ok(()) => return Err("an interrupted owner change must cancel the change".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_REJECTED);
        assert_eq!(err.message, "owner change cancelled: interrupted");
        let store = Store::open(&db).map_err(bx)?;
        assert_eq!(
            store.owner_jid(&sid).map_err(bx)?,
            Some(old.clone()),
            "an interrupted owner change must not move the owner"
        );
        let rows = store.list_audit(Some(&sid), 100).map_err(bx)?;
        let row = rows
            .iter()
            .find(|row| row.action == "owner_change" && row.decision == "deny")
            .ok_or("the interrupted owner change must write a deny audit row")?;
        assert_eq!(row.caller, "local");
        assert_eq!(row.session, sid.as_str());
        assert_eq!(
            row.target,
            format!("{} -> {}", old.masked(), new_owner.masked()),
            "the denial row must name the bound owner and the proposed owner, each masked"
        );
        assert_eq!(row.result, "CONFIRMATION_REQUIRED");
        assert!(row.content_hash.is_empty());
        assert!(row.operation_id.is_none());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owner_set_prompt_dispatch_distinguishes_interruption_from_a_mismatch() -> TestResult {
        // The prompt-result dispatch must send an interrupted
        // prompt to the interruption rejection and an empty
        // answer to the mismatch rejection: both exit 4, leave
        // the owner unchanged, and write one denial, so the
        // end-to-end assertions alone cannot tell them apart.
        // This checks the dispatch itself, deterministically,
        // on the returned rejection, not on best-effort stderr.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_sigint_to_default();
        let dir = guard_temp_dir("owner-set-dispatch");
        let db = dir.join("whandlr.db");
        let sid = SessionId::new("owner-set-dispatch").map_err(bx)?;
        let old = Jid::parse("15550100001@s.whatsapp.net").map_err(bx)?;
        let new_owner = Jid::parse("15550100009@s.whatsapp.net").map_err(bx)?;
        let digits = "15550100009";
        {
            let store = Store::open(&db).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
            store.set_owner(&sid, &old, None).map_err(bx)?;
        }
        let deny_count = |db: &std::path::Path| -> Result<usize, Box<dyn std::error::Error>> {
            let store = Store::open(db).map_err(bx)?;
            let rows = store.list_audit(Some(&sid), 100).map_err(bx)?;
            Ok(rows
                .iter()
                .filter(|row| row.action == "owner_change" && row.decision == "deny")
                .count())
        };
        // An interrupted prompt cancels with the interruption
        // rejection, not the mismatch message.
        let guard = OwnerPromptSigintGuard::install();
        let err = match dispatch_owner_set_prompt(&dir, &sid, &new_owner, digits, Ok(None), guard) {
            Ok(()) => return Err("an interrupted prompt must cancel the change".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_REJECTED);
        assert_eq!(err.message, "owner change cancelled: interrupted");
        assert_eq!(
            deny_count(&db)?,
            1,
            "an interrupted prompt must write one denial"
        );
        // An empty answer is a typed mismatch, not an
        // interruption: same exit and denial count, but the
        // mismatch message.
        let guard = OwnerPromptSigintGuard::install();
        let err = match dispatch_owner_set_prompt(
            &dir,
            &sid,
            &new_owner,
            digits,
            Ok(Some(String::new())),
            guard,
        ) {
            Ok(()) => return Err("an empty answer must be a mismatch".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_REJECTED);
        assert_eq!(
            err.message,
            "owner change cancelled: the typed number did not match"
        );
        assert_eq!(
            deny_count(&db)?,
            2,
            "an empty answer must write a second denial"
        );
        // A matching answer confirms and writes no denial.
        let guard = OwnerPromptSigintGuard::install();
        dispatch_owner_set_prompt(
            &dir,
            &sid,
            &new_owner,
            digits,
            Ok(Some(digits.to_string())),
            guard,
        )
        .map_err(bx)?;
        assert_eq!(
            deny_count(&db)?,
            2,
            "a matching answer must write no denial"
        );
        let store = Store::open(&db).map_err(bx)?;
        assert_eq!(
            store.owner_jid(&sid).map_err(bx)?,
            Some(old),
            "neither a cancellation nor a mismatch must move the owner"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
    /// Install the default SIGINT disposition for a handler test:
    /// the test binary may be launched with SIGINT ignored (a
    /// backgrounded shell ignores it), and the guard only installs
    /// its handler when SIGINT is not ignored, so a test that
    /// delivers SIGINT must establish the default first.
    #[cfg(unix)]
    fn reset_sigint_to_default() {
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = libc::SIG_DFL;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        }
    }

    /// Reset the job-control signals to their default
    /// dispositions and unblock them: the test harness may
    /// leave them ignored or blocked, which would keep the
    /// execed helper process from stopping on SIGTSTP or
    /// SIGTTIN.
    #[cfg(unix)]
    fn reset_job_control_signals() {
        for sig in [libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU, libc::SIGCONT] {
            unsafe {
                libc::signal(sig, libc::SIG_DFL);
            }
        }
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut set);
            for sig in [libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU, libc::SIGCONT] {
                libc::sigaddset(&mut set, sig);
            }
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        }
    }

    #[cfg(unix)]
    #[test]
    fn owner_prompt_sigint_guard_records_the_signal_and_restores_the_handler() {
        // The guard only records the interruption: the handler does
        // no I/O, and dropping the guard puts the previous handler
        // back, so SIGINT outside the prompt window is untouched.
        // The prior action is a distinct handler with a non-empty
        // mask and a non-default flag, so a teardown that always
        // restored the default disposition would fail this test.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Restore the test process's original action on exit,
        // even on failure, so no later test inherits the distinct
        // prior action.
        let mut original: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigaction(libc::SIGINT, std::ptr::null(), &mut original);
        }
        struct RestoreOriginalSigint(libc::sigaction);
        impl Drop for RestoreOriginalSigint {
            fn drop(&mut self) {
                unsafe {
                    libc::sigaction(libc::SIGINT, &self.0, std::ptr::null_mut());
                }
            }
        }
        let _restore = RestoreOriginalSigint(original);
        extern "C" fn prior_sigint_handler(_signal: libc::c_int) {}
        let mut prior: libc::sigaction = unsafe { std::mem::zeroed() };
        prior.sa_sigaction = prior_sigint_handler as *const () as libc::sighandler_t;
        prior.sa_flags = libc::SA_RESTART;
        unsafe {
            libc::sigemptyset(&mut prior.sa_mask);
            assert_eq!(
                libc::sigaddset(&mut prior.sa_mask, libc::SIGUSR1),
                0,
                "adding SIGUSR1 to the prior mask failed"
            );
            assert_eq!(
                libc::sigaction(libc::SIGINT, &prior, std::ptr::null_mut()),
                0,
                "installing the prior handler failed"
            );
        }
        {
            let guard = OwnerPromptSigintGuard::install();
            assert!(
                !OwnerPromptSigintGuard::interrupted(),
                "installing the guard must clear a stale interruption"
            );
            unsafe {
                libc::raise(libc::SIGINT);
            }
            assert!(
                OwnerPromptSigintGuard::interrupted(),
                "a SIGINT during the prompt window must be recorded"
            );
            drop(guard);
        }
        let mut after: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigaction(libc::SIGINT, std::ptr::null(), &mut after);
        }
        assert_eq!(
            prior.sa_sigaction, after.sa_sigaction,
            "dropping the guard must restore the previous SIGINT handler"
        );
        assert_eq!(
            unsafe { libc::sigismember(&after.sa_mask, libc::SIGUSR1) },
            1,
            "dropping the guard must restore the previous SIGINT mask"
        );
        assert_eq!(
            unsafe { libc::sigismember(&after.sa_mask, libc::SIGUSR2) },
            0,
            "dropping the guard must not restore a different SIGINT mask"
        );
        // glibc adds the kernel-supplied SA_RESTORER bit when a
        // handler is installed, so the flags word can differ even
        // when the restore is correct; compare with that bit
        // masked out. The libc crate does not expose it on Linux,
        // so it is named here (0x04000000, asm-generic signal.h,
        // the same value on every Linux architecture).
        const SA_RESTORER_BIT: libc::c_int = 0x04000000;
        assert_eq!(
            prior.sa_flags & !SA_RESTORER_BIT,
            after.sa_flags & !SA_RESTORER_BIT,
            "dropping the guard must restore the previous SIGINT flags"
        );
    }

    #[cfg(unix)]
    #[test]
    fn owner_prompt_sigint_guard_keeps_an_ignored_sigint_ignored() {
        // A launcher that deliberately ignores SIGINT keeps that
        // policy during the prompt: installing a handler would
        // turn an ignored signal into a cancellation the
        // launcher never requested.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Restore the default disposition when the test ends,
        // even on failure, so no later test inherits SIG_IGN.
        struct RestoreSigint;
        impl Drop for RestoreSigint {
            fn drop(&mut self) {
                let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
                action.sa_sigaction = libc::SIG_DFL;
                unsafe {
                    libc::sigemptyset(&mut action.sa_mask);
                    libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
                }
            }
        }
        let _restore = RestoreSigint;
        let mut ignore: libc::sigaction = unsafe { std::mem::zeroed() };
        ignore.sa_sigaction = libc::SIG_IGN;
        unsafe {
            libc::sigemptyset(&mut ignore.sa_mask);
            assert_eq!(
                libc::sigaction(libc::SIGINT, &ignore, std::ptr::null_mut()),
                0,
                "ignoring SIGINT for the test failed"
            );
        }
        {
            let guard = OwnerPromptSigintGuard::install();
            let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
            unsafe {
                libc::sigaction(libc::SIGINT, std::ptr::null(), &mut current);
            }
            assert_eq!(
                current.sa_sigaction,
                libc::SIG_IGN,
                "installing the guard must not replace an ignored SIGINT"
            );
            drop(guard);
        }
        let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigaction(libc::SIGINT, std::ptr::null(), &mut current);
        }
        assert_eq!(
            current.sa_sigaction,
            libc::SIG_IGN,
            "dropping the guard must leave an ignored SIGINT ignored"
        );
    }

    /// A spawned prompt reader and the pty pair feeding it,
    /// cleaned up on drop: closing the master unblocks a reader
    /// still waiting for input (its read fails), and the reader
    /// is joined, so a test that returns early (a timeout, or
    /// an assertion before the join) cannot leave a reader
    /// owning the process-wide SIGINT guard after the test
    /// mutex unlocks. A later test would then install its guard
    /// and have the first reader restore a different
    /// disposition during that test.
    struct ReaderFixture {
        reader: Option<std::thread::JoinHandle<()>>,
        master: libc::c_int,
        slave: libc::c_int,
    }

    impl ReaderFixture {
        fn new(
            reader: std::thread::JoinHandle<()>,
            master: libc::c_int,
            slave: libc::c_int,
        ) -> Self {
            Self {
                reader: Some(reader),
                master,
                slave,
            }
        }

        fn master(&self) -> libc::c_int {
            self.master
        }

        fn slave(&self) -> libc::c_int {
            self.slave
        }

        fn join(&mut self) {
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
        }
    }

    impl Drop for ReaderFixture {
        fn drop(&mut self) {
            if self.master >= 0 {
                unsafe {
                    libc::close(self.master);
                }
                self.master = -1;
            }
            self.join();
            if self.slave >= 0 {
                unsafe {
                    libc::close(self.slave);
                }
                self.slave = -1;
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn owner_prompt_blocking_read_returns_none_on_sigint() -> TestResult {
        // A terminal that cannot be reopened is read blocking,
        // with no flags changed: the read runs in a helper thread
        // and the waiter watches the wake pipe, so a SIGINT
        // recorded while the read waits still cancels the prompt
        // instead of leaving it blocked until the next keypress.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_sigint_to_default();
        use std::sync::mpsc::channel;
        let mut fds = [0; 2];
        assert_eq!(
            unsafe { libc::pipe(fds.as_mut_ptr()) },
            0,
            "creating the test pipe failed"
        );
        let (read_fd, write_fd) = (fds[0], fds[1]);
        let (ready_tx, ready_rx) = channel::<()>();
        let (outcome_tx, outcome_rx) = channel();
        let reader = std::thread::spawn(move || {
            let guard = OwnerPromptSigintGuard::install();
            let outcome = if ready_tx.send(()).is_err() {
                Err(CliError::general("sending the reader ready signal failed"))
            } else {
                guard.read_line_blocking(read_fd, Vec::new())
            };
            let _ = outcome_tx.send(outcome);
        });
        ready_rx.recv().map_err(bx)?;
        std::thread::sleep(std::time::Duration::from_millis(100));
        unsafe {
            libc::raise(libc::SIGINT);
        }
        let outcome = match outcome_rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(outcome) => outcome,
            Err(_) => {
                // Release the reader before reporting: closing
                // the writer lets its read reach EOF and exit,
                // and the lock must stay held until the reader
                // has dropped the handler it owns. The read end
                // stays open, as on the success path: the
                // detached helper may still hold it, and closing
                // it could hand its number to another test's
                // descriptor while the helper still reads.
                unsafe {
                    libc::close(write_fd);
                }
                let _ = reader.join();
                return Err(
                    "the blocking prompt reader did not return within 5 seconds of SIGINT".into(),
                );
            }
        };
        let _ = reader.join();
        let line = outcome.map_err(bx)?;
        assert!(
            line.is_none(),
            "a SIGINT during a blocking prompt read must still cancel the prompt, got {line:?}"
        );
        // Closing the write end lets the abandoned helper
        // thread's read reach EOF and exit. The read end is
        // left open on purpose: the helper may still hold it,
        // and closing it could hand its number to another
        // test's descriptor while the helper still reads.
        unsafe {
            libc::close(write_fd);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owner_prompt_blocking_read_returns_a_timed_eof() -> TestResult {
        // A noncanonical terminal with a timed read (VMIN=0,
        // VTIME=20) returns an empty line after two seconds of
        // silence, and the prompt must preserve that timed EOF:
        // a nonblocking read on it returns EAGAIN on Linux, so
        // the EOF would never arrive, and zero on Darwin, so it
        // would arrive after only 100 ms. The prompt input must
        // therefore fall back to the inherited descriptor, read
        // blocking in the cancellable worker, instead of opening
        // a nonblocking handle for it.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_sigint_to_default();
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0,
            "creating the test pty failed"
        );
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(slave, &mut termios) },
            0,
            "reading the pty termios failed"
        );
        termios.c_lflag &= !libc::ICANON;
        termios.c_cc[libc::VMIN] = 0;
        termios.c_cc[libc::VTIME] = 20;
        assert_eq!(
            unsafe { libc::tcsetattr(slave, libc::TCSANOW, &termios) },
            0,
            "setting the pty termios failed"
        );
        // The blocking worker on such a terminal returns the
        // timed EOF: an empty line after the VTIME elapses with
        // no input, with no extra input sent and the master
        // kept open, so the EOF comes from the timer, not from
        // a closed writer.
        use std::sync::mpsc::channel;
        let (outcome_tx, outcome_rx) = channel();
        let started = std::time::Instant::now();
        let reader = std::thread::spawn(move || {
            let guard = OwnerPromptSigintGuard::install();
            let outcome = guard.read_line_blocking(slave, Vec::new());
            let _ = outcome_tx.send(outcome);
        });
        let mut fixture = ReaderFixture::new(reader, master, slave);
        let outcome = outcome_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| "the blocking read did not return a timed EOF within 5 seconds")?;
        fixture.join();
        let line = outcome.map_err(bx)?;
        assert_eq!(
            line.as_deref(),
            Some(""),
            "a silent timed terminal must return an empty line after its VTIME elapses"
        );
        // The EOF must come from the VTIME timer (2 s), not
        // from a premature read: a regression returning EOF
        // after 100 ms would pass the value check alone. The
        // 1 s lower bound leaves generous scheduling tolerance.
        assert!(
            started.elapsed() >= std::time::Duration::from_secs(1),
            "the timed EOF arrived after {:?}, before the VTIME could elapse",
            started.elapsed()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owner_prompt_blocking_read_returns_an_immediate_eof_on_a_vmin_zero_terminal() -> TestResult {
        // A noncanonical terminal with VMIN=0 and VTIME=0
        // returns an empty line immediately when its queue is
        // empty, and the prompt must preserve that immediate
        // EOF: an idle nonblocking read returns EAGAIN, so the
        // poll path would wait forever instead of denying.
        // Like a timed terminal, it must fall back to the
        // inherited descriptor, read blocking.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_sigint_to_default();
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0,
            "creating the test pty failed"
        );
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(slave, &mut termios) },
            0,
            "reading the pty termios failed"
        );
        termios.c_lflag &= !libc::ICANON;
        termios.c_cc[libc::VMIN] = 0;
        termios.c_cc[libc::VTIME] = 0;
        assert_eq!(
            unsafe { libc::tcsetattr(slave, libc::TCSANOW, &termios) },
            0,
            "setting the pty termios failed"
        );
        // The blocking worker returns the immediate EOF at
        // once, with no input sent and the master kept open,
        // so the EOF comes from the empty queue, not from a
        // closed writer.
        use std::sync::mpsc::channel;
        let (outcome_tx, outcome_rx) = channel();
        let started = std::time::Instant::now();
        let reader = std::thread::spawn(move || {
            let guard = OwnerPromptSigintGuard::install();
            let outcome = guard.read_line_blocking(slave, Vec::new());
            let _ = outcome_tx.send(outcome);
        });
        let mut fixture = ReaderFixture::new(reader, master, slave);
        let outcome = outcome_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| "the blocking read did not return an immediate EOF within 5 seconds")?;
        fixture.join();
        let line = outcome.map_err(bx)?;
        assert_eq!(
            line.as_deref(),
            Some(""),
            "an empty VMIN=0 terminal must return an empty line at once"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "the immediate EOF took {:?}, longer than an empty-queue read",
            started.elapsed()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owner_prompt_blocking_read_stops_consuming_input_after_cancellation() -> TestResult {
        // After Ctrl-C cancels a blocking prompt read, the
        // helper must stop consuming input: a line typed while
        // the command writes the denial audit must still be
        // there for the shell, not swallowed by a reader the
        // waiter already abandoned.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_sigint_to_default();
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0,
            "creating the test pty failed"
        );
        use std::sync::mpsc::channel;
        use std::sync::Arc;
        // The guard is installed here, in the test thread, and
        // shared with the reader, so SIGINT is already handled
        // when the test raises it: raising it before the reader
        // installs the guard would run it with SIG_DFL and
        // terminate the test binary. The reader reports when
        // its helper is blocked in the read, and the test waits
        // for that before raising, so the cancellation is of a
        // blocked read, not of a reader that never started.
        let guard = Arc::new(OwnerPromptSigintGuard::install());
        let guard_in = Arc::clone(&guard);
        let (outcome_tx, outcome_rx) = channel();
        let reader = std::thread::spawn(move || {
            let outcome = guard_in.read_line_blocking(slave, Vec::new());
            let _ = outcome_tx.send(outcome);
        });
        let mut fixture = ReaderFixture::new(reader, master, slave);
        let blocked_since = std::time::Instant::now();
        while !guard.reader_is_blocked() {
            assert!(
                blocked_since.elapsed() <= std::time::Duration::from_secs(5),
                "the blocking reader did not block in its read within 5 seconds"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(
            unsafe { libc::raise(libc::SIGINT) },
            0,
            "raising SIGINT failed"
        );
        let outcome = outcome_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| "the prompt read did not return after SIGINT within 5 seconds")?;
        fixture.join();
        let line = outcome.map_err(bx)?;
        assert_eq!(line, None, "SIGINT must cancel the blocking read");
        // A line typed after the cancellation must still be
        // queued: the helper must have stopped, not consumed it
        // while the command writes its denial audit. The pause
        // gives a still-running helper time to consume it, so
        // the check is not a race with the test's own read.
        let typed = "12345\n";
        assert_eq!(
            unsafe { libc::write(fixture.master(), typed.as_ptr().cast(), typed.len()) },
            typed.len() as isize,
            "writing the typed line to the pty failed"
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut pfd = libc::pollfd {
            fd: fixture.slave(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, 500) };
        assert!(
            ready > 0 && pfd.revents & libc::POLLIN != 0,
            "a line typed after cancellation must still be queued for the shell"
        );
        let mut buf = [0u8; 16];
        let read = unsafe { libc::read(fixture.slave(), buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(
            read as usize,
            typed.len(),
            "the queued line must be complete"
        );
        assert_eq!(buf.get(..typed.len()), Some(typed.as_bytes()));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owner_prompt_blocking_read_keeps_a_vmin_positive_terminal_on_the_blocking_read() -> TestResult
    {
        // A noncanonical terminal with VMIN>0 and no timer
        // also preserves its read threshold: a blocking read
        // waits for a full threshold, while the reopened
        // nonblocking path can accept a line early. After the
        // first read returns a full threshold of digits, the
        // timeout read would return a lone newline below the
        // threshold and complete the line, although the
        // inherited read would keep waiting for more bytes. It
        // must fall back to the inherited descriptor, read
        // blocking in the cancellable worker.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_sigint_to_default();
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0,
            "creating the test pty failed"
        );
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(slave, &mut termios) },
            0,
            "reading the pty termios failed"
        );
        termios.c_lflag &= !libc::ICANON;
        termios.c_cc[libc::VMIN] = 7;
        termios.c_cc[libc::VTIME] = 0;
        assert_eq!(
            unsafe { libc::tcsetattr(slave, libc::TCSANOW, &termios) },
            0,
            "setting the pty termios failed"
        );
        unsafe {
            libc::close(master);
            libc::close(slave);
        }
        Ok(())
    }

    /// Fixed descriptor numbers the execed job-control session
    /// leader receives its pty pair, readiness pipe, and go
    /// pipe on. The reader helper reuses slot 3 for the
    /// readiness pipe write end and slot 4 for the go pipe
    /// read end, with the terminal on stdin.
    #[cfg(unix)]
    const JOB_CONTROL_SLAVE_FD: libc::c_int = 3;
    #[cfg(unix)]
    const JOB_CONTROL_MASTER_FD: libc::c_int = 4;
    #[cfg(unix)]
    const JOB_CONTROL_READY_READ_FD: libc::c_int = 5;
    #[cfg(unix)]
    const JOB_CONTROL_READY_WRITE_FD: libc::c_int = 6;
    #[cfg(unix)]
    #[cfg(unix)]
    const JOB_CONTROL_GO_READ_FD: libc::c_int = 7;
    #[cfg(unix)]
    const JOB_CONTROL_GO_WRITE_FD: libc::c_int = 8;
    #[cfg(unix)]
    const JOB_CONTROL_READER_READY_FD: libc::c_int = 3;
    #[cfg(unix)]
    const JOB_CONTROL_READER_GO_FD: libc::c_int = 4;
    #[cfg(unix)]
    const JOB_CONTROL_HELPER_ENV: &str = "WHANDLR_JOB_CONTROL_HELPER";
    /// Success code for the helper processes, distinct from the
    /// test harness exit code 0, so a helper that never ran
    /// (for example the environment variable was lost) cannot
    /// be mistaken for a passing check.
    #[cfg(unix)]
    const JOB_CONTROL_OK: libc::c_int = 42;

    /// The argument and environment strings for execing this
    /// test binary as a job-control helper, built before the
    /// fork so the child only calls async-signal-safe
    /// functions between fork and exec.
    #[cfg(unix)]
    struct JobControlExec {
        args: Vec<std::ffi::CString>,
        env: Vec<std::ffi::CString>,
    }

    #[cfg(unix)]
    impl JobControlExec {
        fn build(mode: &str) -> Option<Self> {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let exe = std::env::current_exe().ok()?;
            let mut args = vec![CString::new(exe.as_os_str().as_bytes()).ok()?];
            for arg in [
                "--ignored",
                "--exact",
                "tests::job_control_helper_process",
                "--test-threads=1",
                "--nocapture",
            ] {
                args.push(CString::new(arg).ok()?);
            }
            let mut env = Vec::new();
            for (key, value) in std::env::vars_os() {
                if key.as_os_str().as_bytes() == JOB_CONTROL_HELPER_ENV.as_bytes() {
                    continue;
                }
                let mut entry = key.as_os_str().as_bytes().to_vec();
                entry.push(b'=');
                entry.extend_from_slice(value.as_os_str().as_bytes());
                env.push(CString::new(entry).ok()?);
            }
            env.push(CString::new(format!("{JOB_CONTROL_HELPER_ENV}={mode}")).ok()?);
            Some(Self { args, env })
        }

        fn argv_ptrs(&self) -> Vec<*const libc::c_char> {
            let mut ptrs: Vec<*const libc::c_char> =
                self.args.iter().map(|arg| arg.as_ptr()).collect();
            ptrs.push(std::ptr::null());
            ptrs
        }

        fn env_ptrs(&self) -> Vec<*const libc::c_char> {
            let mut ptrs: Vec<*const libc::c_char> =
                self.env.iter().map(|entry| entry.as_ptr()).collect();
            ptrs.push(std::ptr::null());
            ptrs
        }
    }

    /// The signal set the forked child unblocks before exec.
    /// Built before the fork; the child only passes it to
    /// sigprocmask.
    #[cfg(unix)]
    fn job_control_unblock_set() -> libc::sigset_t {
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut set);
            for sig in [
                libc::SIGINT,
                libc::SIGTSTP,
                libc::SIGTTIN,
                libc::SIGTTOU,
                libc::SIGCONT,
            ] {
                libc::sigaddset(&mut set, sig);
            }
        }
        set
    }

    /// Reset the signals the helper depends on to their
    /// default dispositions and unblock them, in the forked
    /// child between fork and exec: an ignored disposition
    /// survives exec, so it must be cleared here, and only
    /// async-signal-safe calls may run in that window.
    #[cfg(unix)]
    fn reset_signals_before_exec(unblock: &libc::sigset_t) {
        unsafe {
            for sig in [
                libc::SIGINT,
                libc::SIGTSTP,
                libc::SIGTTIN,
                libc::SIGTTOU,
                libc::SIGCONT,
            ] {
                libc::signal(sig, libc::SIG_DFL);
            }
            libc::sigprocmask(libc::SIG_UNBLOCK, unblock, std::ptr::null_mut());
        }
    }

    /// Set close-on-exec on `fd`, so a subprocess spawned by a
    /// parallel test cannot inherit a fixture descriptor and
    /// keep it alive past the fixture dropping its own copy.
    /// The forked helper child dup2s the descriptors it needs
    /// onto fixed slots, and dup2 clears the flag on the
    /// target, so the helpers still keep theirs across execve.
    #[cfg(unix)]
    fn set_close_on_exec(fd: &std::os::fd::OwnedFd) -> bool {
        use std::os::fd::AsRawFd;
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) == 0 }
    }

    /// Move `fd` to a number at or above `min`, so the forked
    /// child can dup it onto its fixed helper slot without
    /// clobbering another descriptor it still needs. The moved
    /// descriptor is close-on-exec (see set_close_on_exec).
    #[cfg(unix)]
    fn move_fd_above(
        fd: std::os::fd::OwnedFd,
        min: libc::c_int,
    ) -> Result<std::os::fd::OwnedFd, Box<dyn std::error::Error>> {
        use std::os::fd::{AsRawFd, FromRawFd};
        let raw = fd.as_raw_fd();
        #[cfg(not(target_vendor = "apple"))]
        let moved = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, min) };
        #[cfg(target_vendor = "apple")]
        let moved = unsafe { libc::fcntl(raw, libc::F_DUPFD, min) };
        if moved < 0 {
            return Err(format!("moving descriptor {raw} above {min} failed").into());
        }
        // The original descriptor closes when `fd` drops at
        // the end of this function.
        let moved = unsafe { std::os::fd::OwnedFd::from_raw_fd(moved) };
        if !set_close_on_exec(&moved) {
            return Err(format!("moving descriptor {raw} above {min} failed").into());
        }
        Ok(moved)
    }

    /// Run one job-control scenario in a fresh helper process.
    /// The test process only forks and immediately execs this
    /// test binary as the session leader helper: running the
    /// Rust prompt reader, or the leader logic, in a child
    /// forked from the multithreaded test process without exec
    /// is unsound, because locks and allocator state held by
    /// other test threads would be inherited half-held.
    #[cfg(unix)]
    fn run_job_control_scenario(mode: &str, failure: &str) -> TestResult {
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Wrap each descriptor in OwnedFd as soon as it is
        // acquired, before acquiring the next one, so every
        // early return and panic after the first acquisition
        // (a pipe assertion, a relocation failure, the helper
        // status assertion) closes everything acquired so far
        // instead of leaking it into later tests.
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0,
            "creating the test pty failed"
        );
        let master = unsafe { OwnedFd::from_raw_fd(master) };
        let slave = unsafe { OwnedFd::from_raw_fd(slave) };
        assert!(
            set_close_on_exec(&master) && set_close_on_exec(&slave),
            "setting close-on-exec on the test pty failed"
        );
        let mut ready = [0 as libc::c_int; 2];
        #[cfg(not(target_vendor = "apple"))]
        let ready_created = unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) };
        #[cfg(target_vendor = "apple")]
        let ready_created = unsafe { libc::pipe(ready.as_mut_ptr()) };
        assert_eq!(ready_created, 0, "creating the readiness pipe failed");
        let ready_read = unsafe { OwnedFd::from_raw_fd(ready[0]) };
        let ready_write = unsafe { OwnedFd::from_raw_fd(ready[1]) };
        assert!(
            set_close_on_exec(&ready_read) && set_close_on_exec(&ready_write),
            "setting close-on-exec on the readiness pipe failed"
        );
        let mut go = [0 as libc::c_int; 2];
        #[cfg(not(target_vendor = "apple"))]
        let go_created = unsafe { libc::pipe2(go.as_mut_ptr(), libc::O_CLOEXEC) };
        #[cfg(target_vendor = "apple")]
        let go_created = unsafe { libc::pipe(go.as_mut_ptr()) };
        assert_eq!(go_created, 0, "creating the go pipe failed");
        let go_read = unsafe { OwnedFd::from_raw_fd(go[0]) };
        let go_write = unsafe { OwnedFd::from_raw_fd(go[1]) };
        assert!(
            set_close_on_exec(&go_read) && set_close_on_exec(&go_write),
            "setting close-on-exec on the go pipe failed"
        );
        let master = move_fd_above(master, 10)?;
        let slave = move_fd_above(slave, 10)?;
        let ready_read = move_fd_above(ready_read, 10)?;
        let ready_write = move_fd_above(ready_write, 10)?;
        let go_read = move_fd_above(go_read, 10)?;
        let go_write = move_fd_above(go_write, 10)?;
        let (master_fd, slave_fd) = (master.as_raw_fd(), slave.as_raw_fd());
        let (ready_read_fd, ready_write_fd) = (ready_read.as_raw_fd(), ready_write.as_raw_fd());
        let (go_read_fd, go_write_fd) = (go_read.as_raw_fd(), go_write.as_raw_fd());
        let exec =
            JobControlExec::build(mode).ok_or("building the job-control helper exec failed")?;
        let argv = exec.argv_ptrs();
        let envp = exec.env_ptrs();
        let unblock = job_control_unblock_set();
        let first = unsafe { libc::fork() };
        assert!(first >= 0, "forking the session leader failed");
        if first == 0 {
            // Only async-signal-safe calls between fork and
            // exec, and never return into test code. Helper
            // stdout goes to stderr so the libtest startup
            // banner cannot pollute the outer harness stdout
            // (for example a JSON format stream); the exit
            // status stays the success check.
            unsafe {
                if libc::dup2(libc::STDERR_FILENO, libc::STDOUT_FILENO) < 0
                    || libc::dup2(slave_fd, JOB_CONTROL_SLAVE_FD) < 0
                    || libc::dup2(master_fd, JOB_CONTROL_MASTER_FD) < 0
                    || libc::dup2(ready_read_fd, JOB_CONTROL_READY_READ_FD) < 0
                    || libc::dup2(ready_write_fd, JOB_CONTROL_READY_WRITE_FD) < 0
                    || libc::dup2(go_read_fd, JOB_CONTROL_GO_READ_FD) < 0
                    || libc::dup2(go_write_fd, JOB_CONTROL_GO_WRITE_FD) < 0
                {
                    libc::_exit(126);
                }
                libc::close(slave_fd);
                libc::close(master_fd);
                libc::close(ready_read_fd);
                libc::close(ready_write_fd);
                libc::close(go_read_fd);
                libc::close(go_write_fd);
            }
            reset_signals_before_exec(&unblock);
            unsafe {
                if let Some(&prog) = argv.first() {
                    libc::execve(prog, argv.as_ptr(), envp.as_ptr());
                }
                libc::_exit(127);
            }
        }
        // The test process does not use the pipes.
        drop(ready_read);
        drop(ready_write);
        drop(go_read);
        drop(go_write);
        // Bound the wait: a helper that never returns must fail
        // the test instead of hanging the suite. The bound
        // covers the leader phase budgets (two 5 second stop
        // waits, the 200 ms cancel settle, the 5 second reader
        // exit wait) with headroom, so a slow but successful
        // scenario on a loaded runner is not killed early.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let status = loop {
            let mut status = 0;
            let waited = unsafe { libc::waitpid(first, &mut status, libc::WNOHANG) };
            if waited == first {
                break status;
            }
            if waited < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                // ECHILD (for example an inherited SIGCHLD
                // SIG_IGN auto-reaped the helper) or any other
                // wait failure: the pid is no longer owned, so
                // never signal it; it may have been reused.
                return Err(format!(
                    "the {mode} job-control helper exit status is unavailable: {err}"
                )
                .into());
            }
            if std::time::Instant::now() >= deadline {
                unsafe {
                    libc::kill(first, libc::SIGKILL);
                    libc::waitpid(first, std::ptr::null_mut(), 0);
                }
                return Err(format!(
                    "the {mode} job-control check did not return within 20 seconds"
                )
                .into());
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == JOB_CONTROL_OK,
            "{failure} (helper exit status {})",
            if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else if libc::WIFSIGNALED(status) {
                -libc::WTERMSIG(status)
            } else {
                -99
            }
        );
        drop(master);
        drop(slave);
        Ok(())
    }

    /// Entry point for the execed job-control helper process.
    /// Ignored in the ordinary run; the job-control tests exec
    /// this test binary with --ignored --exact and the mode in
    /// the environment, so the session leader and the prompt
    /// reader each run in a fresh process instead of in a
    /// child forked from the multithreaded test process.
    #[cfg(unix)]
    #[test]
    #[ignore = "job-control helper process entry point, execed by the job-control tests"]
    fn job_control_helper_process() {
        let mode = std::env::var(JOB_CONTROL_HELPER_ENV).unwrap_or_default();
        match mode.as_str() {
            "reader" => job_control_reader_helper(),
            "leader-cancel" => job_control_leader_helper(true),
            "leader-resume" => job_control_leader_helper(false),
            "fd-leak-probe" => job_control_fd_leak_probe(),
            // A plain --ignored run selects this entry point
            // with no mode: return normally. The scenario
            // checks the helper exit status against
            // JOB_CONTROL_OK, so this cannot pass a scenario.
            "" => {}
            _ => assert!(
                matches!(
                    mode.as_str(),
                    "reader" | "leader-cancel" | "leader-resume" | "fd-leak-probe"
                ),
                "job_control_helper_process only runs as an execed helper with {JOB_CONTROL_HELPER_ENV} set, got {mode:?}"
            ),
        }
    }

    /// Count the open descriptors below `scan_max` without
    /// opening anything, so the count itself cannot skew the
    /// leak probe.
    #[cfg(unix)]
    fn count_open_descriptors(scan_max: libc::c_int) -> libc::c_int {
        let mut count = 0;
        for fd in 0..scan_max {
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0 {
                count += 1;
            }
        }
        count
    }

    /// The descriptor-leak probe helper, execed by
    /// job_control_scenario_closes_descriptors_when_relocation_fails.
    /// It runs in its own process because lowering
    /// RLIMIT_NOFILE is process-wide: in the shared test
    /// process it would race tests running in parallel. It
    /// first closes every inherited descriptor above stdio,
    /// so the open count is at most 3 no matter what the
    /// parent test process had open; the soft limit then
    /// leaves room for exactly the six descriptors the
    /// scenario acquires (pty pair, ready pipe, go pipe)
    /// while staying below the relocation floor of 10, so
    /// the first relocation must fail. Every acquired
    /// descriptor has to be closed on that error path.
    /// Exits JOB_CONTROL_OK when the scenario failed with
    /// the relocation error and the open count is unchanged,
    /// 3 otherwise.
    #[cfg(unix)]
    fn job_control_fd_leak_probe() -> ! {
        let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0,
            "reading RLIMIT_NOFILE failed"
        );
        let scan_max = limit.rlim_cur.min(65536) as libc::c_int;
        for fd in 3..scan_max {
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0 {
                unsafe {
                    libc::close(fd);
                }
            }
        }
        let before = count_open_descriptors(scan_max);
        limit.rlim_cur = (before + 6) as libc::rlim_t;
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) },
            0,
            "lowering RLIMIT_NOFILE failed"
        );
        let result = run_job_control_scenario("leader-resume", "fd leak probe");
        let after = count_open_descriptors(scan_max);
        let relocation_failed = match &result {
            Err(error) => error.to_string().contains("moving descriptor"),
            Ok(()) => false,
        };
        eprintln!(
            "fd leak probe: before={before} after={after} relocation_failed={relocation_failed}"
        );
        let ok = relocation_failed && after == before;
        unsafe {
            libc::_exit(if ok { JOB_CONTROL_OK } else { 3 });
        }
    }

    /// A relocation failure partway through scenario setup
    /// must close every descriptor acquired so far, not leak
    /// the ones not yet relocated into later tests. The probe
    /// runs in an execed helper (see job_control_fd_leak_probe)
    /// so its RLIMIT_NOFILE change cannot race parallel tests.
    #[cfg(unix)]
    #[test]
    fn job_control_scenario_closes_descriptors_when_relocation_fails() -> TestResult {
        let exe = std::env::current_exe()?;
        let output = std::process::Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "tests::job_control_helper_process",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(JOB_CONTROL_HELPER_ENV, "fd-leak-probe")
            .output()?;
        assert_eq!(
            output.status.code(),
            Some(JOB_CONTROL_OK),
            "descriptor leak probe failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    /// The reader helper: the shipped prompt path, the
    /// cancellable blocking reader on inherited stdin, so a
    /// regression in its job-control stop or cancellation
    /// fails the job-control tests, not just the poll-path
    /// fixtures. Exits JOB_CONTROL_OK for the typed line, 5
    /// for a SIGINT cancellation, 3 for a wrong line, 4 for a
    /// read error.
    #[cfg(unix)]
    fn job_control_reader_helper() -> ! {
        reset_job_control_signals();
        reset_sigint_to_default();
        let guard = OwnerPromptSigintGuard::install();
        // Signal readiness only once the guard is installed,
        // then wait for the leader's go byte before reading
        // the terminal: the leader sends it only after
        // foregrounding this process group, so the first
        // terminal read cannot stop with SIGTTIN before the
        // foreground handoff and pass the background stop
        // assertion for the wrong reason.
        unsafe {
            let byte = [1u8];
            libc::write(JOB_CONTROL_READER_READY_FD, byte.as_ptr().cast(), 1);
            libc::close(JOB_CONTROL_READER_READY_FD);
            let mut go = [0u8; 1];
            if libc::read(JOB_CONTROL_READER_GO_FD, go.as_mut_ptr().cast(), 1) != 1 {
                libc::_exit(1);
            }
            libc::close(JOB_CONTROL_READER_GO_FD);
        }
        let outcome = guard.read_line_blocking(libc::STDIN_FILENO, Vec::new());
        let code = match outcome {
            Ok(Some(line)) => {
                if line == "15550100009\n" {
                    JOB_CONTROL_OK
                } else {
                    3
                }
            }
            Ok(None) => 5,
            Err(_) => 4,
        };
        unsafe {
            libc::_exit(code);
        }
    }

    /// Wait up to five seconds for the reader to exit with
    /// `expected`, killing it only if it is still running at
    /// the deadline: a reader that already exited is reaped
    /// by the wait, and its PID must never be signalled.
    #[cfg(unix)]
    fn wait_for_reader_exit(pid: libc::pid_t, expected: libc::c_int) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut status = 0;
        let mut reaped = false;
        let ok = loop {
            let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if waited == pid {
                reaped = true;
                break libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == expected;
            }
            if waited < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                // ECHILD or any other wait failure: the pid is
                // no longer owned, so do not signal it below.
                reaped = true;
                break false;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        if !reaped {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                libc::waitpid(pid, std::ptr::null_mut(), 0);
            }
        }
        ok
    }

    /// The session leader helper: takes the pty as its
    /// controlling terminal, execs the reader helper in its
    /// own process group so the group is not orphaned (an
    /// orphaned background group gets EIO on a terminal read
    /// instead of the SIGTTIN stop), foregrounds it, stops it
    /// with SIGTSTP at a known point (the Ctrl-Z half of the
    /// sequence), moves it to the background, resumes it, and
    /// requires the SIGTTIN stop. Then, for the cancel
    /// scenario, it
    /// foregrounds the reader again and cancels it with
    /// SIGINT; for the resume scenario it foregrounds the
    /// reader and types the line, which must still reach
    /// confirmation.
    #[cfg(unix)]
    fn job_control_leader_helper(cancel: bool) -> ! {
        reset_job_control_signals();
        reset_sigint_to_default();
        let slave = JOB_CONTROL_SLAVE_FD;
        let master = JOB_CONTROL_MASTER_FD;
        let ready_read = JOB_CONTROL_READY_READ_FD;
        let ready_write = JOB_CONTROL_READY_WRITE_FD;
        let go_read = JOB_CONTROL_GO_READ_FD;
        let go_write = JOB_CONTROL_GO_WRITE_FD;
        unsafe {
            if libc::setsid() < 0 || libc::ioctl(slave, libc::TIOCSCTTY, 0) != 0 {
                libc::_exit(1);
            }
            // Ignore SIGTTOU so restoring the foreground group
            // later, while this group is in the background,
            // does not stop this process. The reader resets it
            // to the default before exec.
            libc::signal(libc::SIGTTOU, libc::SIG_IGN);
        }
        let Some(exec) = JobControlExec::build("reader") else {
            unsafe {
                libc::_exit(1);
            }
        };
        let argv = exec.argv_ptrs();
        let envp = exec.env_ptrs();
        let unblock = job_control_unblock_set();
        let second = unsafe { libc::fork() };
        if second < 0 {
            unsafe {
                libc::_exit(1);
            }
        }
        if second == 0 {
            // Only async-signal-safe calls between fork and
            // exec, and never return into test code.
            unsafe {
                libc::setpgid(0, 0);
                if libc::dup2(slave, libc::STDIN_FILENO) < 0
                    || libc::dup2(ready_write, JOB_CONTROL_READER_READY_FD) < 0
                    || libc::dup2(go_read, JOB_CONTROL_READER_GO_FD) < 0
                {
                    libc::_exit(126);
                }
                // Slots 3 and 4 now hold the readiness and go
                // pipe ends, so only the original descriptors
                // above them close here.
                libc::close(ready_read);
                libc::close(ready_write);
                libc::close(go_read);
                libc::close(go_write);
            }
            reset_signals_before_exec(&unblock);
            unsafe {
                if let Some(&prog) = argv.first() {
                    libc::execve(prog, argv.as_ptr(), envp.as_ptr());
                }
                libc::_exit(127);
            }
        }
        unsafe {
            libc::setpgid(second, second);
            libc::tcsetpgrp(slave, second);
            libc::close(ready_write);
            libc::close(go_read);
        }
        let mut byte = [0u8; 1];
        let read = unsafe { libc::read(ready_read, byte.as_mut_ptr().cast(), 1) };
        unsafe {
            libc::close(ready_read);
        }
        if read != 1 {
            unsafe {
                libc::kill(second, libc::SIGKILL);
                libc::waitpid(second, std::ptr::null_mut(), 0);
                libc::_exit(1);
            }
        }
        // Release the reader to read the terminal, now that
        // its group is in the foreground, then stop it with
        // SIGTSTP at a known point: without the stop, a read
        // that blocked while still in the foreground might
        // never take the SIGTTIN stop once backgrounded, and
        // the scenario would flake on scheduling instead of
        // testing the backgrounded read.
        unsafe {
            let byte = [1u8];
            libc::write(go_write, byte.as_ptr().cast(), 1);
            libc::close(go_write);
            libc::kill(second, libc::SIGTSTP);
        }
        match wait_for_stop(second, libc::SIGTSTP, 5) {
            StopOutcome::Stopped => {}
            StopOutcome::Reaped => unsafe {
                libc::_exit(1);
            },
            StopOutcome::Timeout => unsafe {
                libc::kill(second, libc::SIGKILL);
                libc::waitpid(second, std::ptr::null_mut(), 0);
                libc::_exit(1);
            },
        }
        // Move the terminal foreground group back to this
        // group and resume the reader in the background (the
        // `bg` half of the sequence). Its read must stop with
        // SIGTTIN instead of polling until input arrives.
        unsafe {
            libc::tcsetpgrp(slave, libc::getpgrp());
            libc::kill(second, libc::SIGCONT);
        }
        match wait_for_stop(second, libc::SIGTTIN, 5) {
            StopOutcome::Stopped => {}
            StopOutcome::Reaped => {
                // The reader exited before the stop: it is
                // already reaped, so its PID must not be
                // signalled. Report the unexpected exit.
                unsafe {
                    libc::_exit(1);
                }
            }
            StopOutcome::Timeout => unsafe {
                // The reader kept polling instead of stopping:
                // the foreground recheck is missing.
                libc::kill(second, libc::SIGKILL);
                libc::waitpid(second, std::ptr::null_mut(), 0);
                libc::_exit(1);
            },
        }
        let expected = if cancel {
            // Foreground the reader again and resume it, then
            // cancel it: the blocked read must notice the
            // recorded SIGINT and return None without input.
            unsafe {
                libc::tcsetpgrp(slave, second);
                libc::kill(second, libc::SIGCONT);
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
            unsafe {
                libc::kill(second, libc::SIGINT);
            }
            5
        } else {
            // Foreground the reader again and resume it: the
            // blocked read restarts, and the typed line must
            // still reach confirmation.
            let typed = "15550100009\n";
            unsafe {
                libc::tcsetpgrp(slave, second);
                libc::kill(second, libc::SIGCONT);
                libc::write(master, typed.as_ptr().cast(), typed.len());
            }
            JOB_CONTROL_OK
        };
        let ok = wait_for_reader_exit(second, expected);
        unsafe {
            libc::_exit(if ok { JOB_CONTROL_OK } else { 2 });
        }
    }

    #[cfg(unix)]
    #[test]
    fn owner_prompt_read_cancels_after_foregrounding_a_backgrounded_job() -> TestResult {
        // The background branch must stay cancellable: once
        // the job is foregrounded again, its blocking read
        // waits for input, and a Ctrl-C recorded then must
        // cancel the prompt without waiting for a typed line.
        // A direct blocking read on the waiting thread would
        // not notice the wake pipe, so the denial audit would
        // wait for another input event. The scenario runs in
        // execed helper processes (see
        // run_job_control_scenario): the session leader moves
        // the reader to the background while it runs, requires
        // the SIGTTIN stop, foregrounds it again, and cancels
        // it with SIGINT.
        run_job_control_scenario(
            "leader-cancel",
            "a foregrounded backgrounded prompt must cancel on SIGINT without input",
        )
    }

    #[cfg(unix)]
    #[test]
    fn owner_prompt_blocking_read_waits_for_a_full_threshold_after_a_partial_line() -> TestResult {
        // A noncanonical terminal with VMIN=7 keeps its read
        // threshold across reads: after the first read returns
        // the seven digits, a newline typed later is one byte,
        // below the threshold, so the blocking read keeps
        // waiting for more bytes instead of completing the
        // line. Send the digits and the newline in separate
        // batches, with a pause between them so the first read
        // has already returned the digits; then assert the
        // newline alone does not complete the read within a
        // bounded wait, and cancel it with SIGINT.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_sigint_to_default();
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0,
            "creating the test pty failed"
        );
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(slave, &mut termios) },
            0,
            "reading the pty termios failed"
        );
        termios.c_lflag &= !libc::ICANON;
        termios.c_cc[libc::VMIN] = 7;
        termios.c_cc[libc::VTIME] = 0;
        assert_eq!(
            unsafe { libc::tcsetattr(slave, libc::TCSANOW, &termios) },
            0,
            "setting the pty termios failed"
        );
        use std::sync::mpsc::channel;
        use std::sync::Arc;
        let guard = Arc::new(OwnerPromptSigintGuard::install());
        let guard_in = Arc::clone(&guard);
        let (outcome_tx, outcome_rx) = channel();
        let reader = std::thread::spawn(move || {
            let outcome = guard_in.read_line_blocking(slave, Vec::new());
            let _ = outcome_tx.send(outcome);
        });
        let mut fixture = ReaderFixture::new(reader, master, slave);
        let blocked_since = std::time::Instant::now();
        while !guard.reader_is_blocked() {
            assert!(
                blocked_since.elapsed() <= std::time::Duration::from_secs(5),
                "the blocking reader did not block in its read within 5 seconds"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let digits = "1555010";
        assert_eq!(
            unsafe { libc::write(fixture.master(), digits.as_ptr().cast(), digits.len()) },
            digits.len() as isize,
            "writing the digits to the pty failed"
        );
        // Wait until the helper's first read has consumed the
        // digits, so the newline arrives while the helper is
        // already in its second read, not queued behind the
        // digits: a sleep alone cannot prove that, and a loaded
        // runner could let both writes reach the pty before
        // the first read, which would correctly return all
        // eight bytes and fail the test.
        let read_since = std::time::Instant::now();
        while !guard.reader_read_once() {
            assert!(
                read_since.elapsed() <= std::time::Duration::from_secs(5),
                "the blocking reader did not consume the digits within 5 seconds"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let newline = "\n";
        assert_eq!(
            unsafe { libc::write(fixture.master(), newline.as_ptr().cast(), newline.len()) },
            newline.len() as isize,
            "writing the newline to the pty failed"
        );
        // The newline alone is below the threshold, so the
        // read must not complete: a bounded wait that returns
        // an outcome means the line was accepted early.
        assert!(
            matches!(
                outcome_rx.recv_timeout(std::time::Duration::from_millis(500)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ),
            "a lone newline below the threshold must not complete the read"
        );
        assert_eq!(
            unsafe { libc::raise(libc::SIGINT) },
            0,
            "raising SIGINT failed"
        );
        let outcome = outcome_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| "the prompt read did not return after SIGINT within 5 seconds")?;
        fixture.join();
        let line = outcome.map_err(bx)?;
        assert_eq!(line, None, "SIGINT must cancel the blocking read");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owner_prompt_blocking_read_keeps_an_interbyte_timer_terminal() -> TestResult {
        // A noncanonical terminal with both VMIN and VTIME
        // nonzero waits for a full threshold or for the
        // inter-byte timer to expire, and the prompt must
        // preserve that: reopening it nonblocking would report
        // readiness after one byte and accept a line before the
        // timer expires. It must fall back to the inherited
        // descriptor, read blocking in the cancellable worker.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_sigint_to_default();
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0,
            "creating the test pty failed"
        );
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(slave, &mut termios) },
            0,
            "reading the pty termios failed"
        );
        termios.c_lflag &= !libc::ICANON;
        termios.c_cc[libc::VMIN] = 70;
        termios.c_cc[libc::VTIME] = 20;
        assert_eq!(
            unsafe { libc::tcsetattr(slave, libc::TCSANOW, &termios) },
            0,
            "setting the pty termios failed"
        );
        // The blocking worker returns the typed line after the
        // inter-byte timer expires, not at once: the line is
        // complete, but the terminal has not delivered a full
        // threshold.
        let typed = "15550100009\n";
        assert_eq!(
            unsafe { libc::write(master, typed.as_ptr().cast(), typed.len()) },
            typed.len() as isize,
            "writing the typed line to the pty failed"
        );
        use std::sync::mpsc::channel;
        let (outcome_tx, outcome_rx) = channel();
        let started = std::time::Instant::now();
        let reader = std::thread::spawn(move || {
            let guard = OwnerPromptSigintGuard::install();
            let outcome = guard.read_line_blocking(slave, Vec::new());
            let _ = outcome_tx.send(outcome);
        });
        let mut fixture = ReaderFixture::new(reader, master, slave);
        let outcome = outcome_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| "the blocking read did not return the line within 5 seconds")?;
        fixture.join();
        let line = outcome.map_err(bx)?;
        assert_eq!(
            line.as_deref(),
            Some(typed),
            "the blocking worker must return the line after the inter-byte timer"
        );
        // The line must come from the inter-byte timer (2 s),
        // not from an early nonblocking read: a return after
        // 100 ms would pass the value check alone. The 1 s
        // lower bound leaves generous scheduling tolerance.
        assert!(
            started.elapsed() >= std::time::Duration::from_secs(1),
            "the line arrived after {:?}, before the inter-byte timer could elapse",
            started.elapsed()
        );
        Ok(())
    }

    // Linux and Android only: the selector checks EXTPROC
    // only there, and on macOS tcsetattr preserves the
    // existing EXTPROC bit, so the fixture would not enable
    // it and the test would not exercise EXTPROC.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn owner_prompt_blocking_read_keeps_an_extproc_terminal() -> TestResult {
        // A canonical terminal with EXTPROC set is processed
        // externally: the line discipline does not buffer
        // lines, so VMIN applies and a blocking read returns
        // data as it arrives, while the reopened nonblocking
        // path would apply the VMIN threshold and strand a
        // short line. It must fall back to the inherited
        // descriptor, read blocking in the cancellable worker,
        // like a noncanonical terminal.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_sigint_to_default();
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0,
            "creating the test pty failed"
        );
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(slave, &mut termios) },
            0,
            "reading the pty termios failed"
        );
        termios.c_lflag |= libc::ICANON | libc::EXTPROC;
        termios.c_cc[libc::VMIN] = 70;
        termios.c_cc[libc::VTIME] = 0;
        assert_eq!(
            unsafe { libc::tcsetattr(slave, libc::TCSANOW, &termios) },
            0,
            "setting the pty termios failed"
        );
        unsafe {
            libc::close(master);
            libc::close(slave);
        }
        Ok(())
    }

    // Linux and Android only, as the selector test above.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn owner_prompt_blocking_read_returns_a_line_on_an_extproc_terminal() -> TestResult {
        // With EXTPROC set, a blocking read returns a short
        // line as it arrives, without waiting for the VMIN
        // threshold: the typed answer must reach confirmation,
        // not strand below the threshold.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_sigint_to_default();
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0,
            "creating the test pty failed"
        );
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(slave, &mut termios) },
            0,
            "reading the pty termios failed"
        );
        termios.c_lflag |= libc::ICANON | libc::EXTPROC;
        termios.c_cc[libc::VMIN] = 70;
        termios.c_cc[libc::VTIME] = 0;
        assert_eq!(
            unsafe { libc::tcsetattr(slave, libc::TCSANOW, &termios) },
            0,
            "setting the pty termios failed"
        );
        let typed = "15550100009\n";
        assert_eq!(
            unsafe { libc::write(master, typed.as_ptr().cast(), typed.len()) },
            typed.len() as isize,
            "writing the typed line to the pty failed"
        );
        use std::sync::mpsc::channel;
        let (outcome_tx, outcome_rx) = channel();
        let reader = std::thread::spawn(move || {
            let guard = OwnerPromptSigintGuard::install();
            let outcome = guard.read_line_blocking(slave, Vec::new());
            let _ = outcome_tx.send(outcome);
        });
        let mut fixture = ReaderFixture::new(reader, master, slave);
        let outcome = outcome_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| "the blocking read did not return the line within 5 seconds")?;
        fixture.join();
        let line = outcome.map_err(bx)?;
        assert_eq!(
            line.as_deref(),
            Some(typed),
            "the blocking worker must return a short line on an EXTPROC terminal"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owner_prompt_read_stops_the_job_when_it_moves_to_the_background() -> TestResult {
        // A job that starts in the foreground, then moves to
        // the background (Ctrl-Z, then `bg`), must still stop
        // on the terminal: the shipped prompt reader does a
        // blocking read on inherited stdin, so the read
        // triggers the normal terminal-input stop; when the
        // job is foregrounded again the read restarts and
        // the typed line still reaches confirmation. The
        // scenario runs in execed helper processes (see
        // run_job_control_scenario): the session leader moves
        // the reader to the background while it runs, which is
        // the `bg` half of the sequence, requires the SIGTTIN
        // stop, then foregrounds it and types the line.
        run_job_control_scenario(
            "leader-resume",
            "a prompt resumed in the background must stop with SIGTTIN and still read the line once foregrounded",
        )
    }

    #[cfg(unix)]
    #[test]
    fn owner_prompt_blocking_read_keeps_a_nonblocking_stdin() -> TestResult {
        // A stdin the launcher already opened with O_NONBLOCK
        // must stay on the inherited-descriptor path: reopening
        // it would turn the merge-base immediate read error into
        // a wait for input. The blocking worker returns the
        // WouldBlock as a read error, as the merge base did, and
        // a complete line already queued still reaches
        // confirmation through the same read.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_sigint_to_default();
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0,
            "creating the test pty failed"
        );
        let flags = unsafe { libc::fcntl(slave, libc::F_GETFL) };
        assert!(flags >= 0, "reading the pty flags failed");
        assert_eq!(
            unsafe { libc::fcntl(slave, libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0,
            "setting O_NONBLOCK on the pty failed"
        );
        // The worker returns the idle read as an error, not a
        // wait and not a line.
        let guard = OwnerPromptSigintGuard::install();
        let outcome = guard.read_line_blocking(slave, Vec::new());
        assert!(
            outcome.is_err(),
            "an idle nonblocking stdin must fail the prompt read"
        );
        drop(guard);
        unsafe {
            libc::close(master);
            libc::close(slave);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn owner_prompt_read_treats_an_unreadable_stdin_as_eof() -> TestResult {
        // A write-only terminal stdin cannot be read: the raw
        // read fails with EBADF. Rust's stdin reader treats
        // EBADF as EOF, so the prompt must return the empty line
        // and let the mismatch path audit the denial, instead
        // of failing the command with no audit row.
        let _signal_lock = SIGNAL_GUARD_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_sigint_to_default();
        let mut master = 0;
        let mut slave = 0;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            0,
            "creating the test pty failed"
        );
        let mut name = [0 as libc::c_char; 1024];
        assert_eq!(
            unsafe { libc::ttyname_r(slave, name.as_mut_ptr(), name.len()) },
            0,
            "reading the pty slave name failed"
        );
        let write_only = unsafe { libc::open(name.as_ptr(), libc::O_WRONLY) };
        assert!(write_only >= 0, "opening the pty slave write-only failed");
        let guard = OwnerPromptSigintGuard::install();
        let line = guard
            .read_line_blocking(write_only, Vec::new())
            .map_err(bx)?;
        assert_eq!(
            line,
            Some(String::new()),
            "an unreadable stdin must read as an empty line, got {line:?}"
        );
        drop(guard);
        unsafe {
            libc::close(master);
            libc::close(slave);
            libc::close(write_only);
        }
        Ok(())
    }

    fn guard_temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("whandlr-cli-guard-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    #[cfg(unix)]
    #[test]
    fn ensure_media_root_refuses_a_symlinked_media_dir() -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        let dir = guard_temp_dir("media-symlink");
        let outside = guard_temp_dir("media-symlink-outside");
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755))?;
        std::os::unix::fs::symlink(&outside, dir.join("media"))?;
        let result = ensure_media_root(&dir);
        assert!(result.is_err(), "a symlinked media root must be refused");
        let mode = std::fs::metadata(&outside)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "the symlink target must not be chmodded");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn ensure_media_root_creates_a_private_regular_dir() -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        let dir = guard_temp_dir("media-regular");
        let media = ensure_media_root(&dir).map_err(bx)?;
        assert_eq!(media, dir.join("media"));
        let meta = std::fs::symlink_metadata(&media)?;
        assert!(meta.is_dir() && !meta.file_type().is_symlink());
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wizard_backend_choice_detects_a_held_local_daemon_lock() -> TestResult {
        use fs2::FileExt;
        let dir = guard_temp_dir("lock-held");
        // Hold daemon.lock exactly the way Daemon::start does.
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("daemon.lock"))?;
        lock_file.try_lock_exclusive()?;
        assert!(local_daemon_running(&dir));
        let _ = lock_file.unlock();
        // Once the lock is released the daemon no longer reads as running.
        assert!(!local_daemon_running(&dir));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wizard_backend_choice_uses_local_state_not_the_api_url() -> TestResult {
        // No lock file and no pid file: no local daemon. The check
        // takes no URL at all, so a healthy unrelated service on the
        // configured API URL cannot switch the wizard to REST.
        let dir = guard_temp_dir("no-daemon");
        assert!(!local_daemon_running(&dir));
        // An unlocked lock file is not a running daemon either.
        std::fs::write(dir.join("daemon.lock"), "")?;
        assert!(!local_daemon_running(&dir));
        // A stale pid file naming a dead process is not a daemon.
        std::fs::write(dir.join("daemon.pid"), "999999")?;
        assert!(!local_daemon_running(&dir));
        // A pid file naming a live process is a running daemon.
        std::fs::write(dir.join("daemon.pid"), std::process::id().to_string())?;
        assert!(local_daemon_running(&dir));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn daemon_stop_decision_signals_only_when_the_lock_is_held() {
        assert_eq!(
            daemon_stop_decision(Some("4242"), true),
            DaemonStopDecision::Signal(4242)
        );
        assert_eq!(
            daemon_stop_decision(Some("4242"), false),
            DaemonStopDecision::StalePidFile,
            "a recycled pid must never be signalled on the pid file alone"
        );
        assert_eq!(
            daemon_stop_decision(None, false),
            DaemonStopDecision::NotRunning
        );
        assert_eq!(
            daemon_stop_decision(None, true),
            DaemonStopDecision::LockHeldWithoutUsablePid
        );
        assert_eq!(
            daemon_stop_decision(Some("not-a-pid"), true),
            DaemonStopDecision::LockHeldWithoutUsablePid
        );
        assert_eq!(
            daemon_stop_decision(Some("not-a-pid"), false),
            DaemonStopDecision::StalePidFile
        );
    }

    #[test]
    fn daemon_stop_decision_refuses_non_positive_pids() {
        for raw in ["0", "-1", "-2147483648"] {
            for lock_held in [true, false] {
                assert_eq!(
                    daemon_stop_decision(Some(raw), lock_held),
                    DaemonStopDecision::CorruptPidFile,
                    "pid {raw} (lock held: {lock_held}) must be refused, never signalled"
                );
            }
        }
    }

    #[test]
    fn daemon_stop_plan_removes_a_stale_pid_file_and_signals_nothing() -> TestResult {
        // No lock file in this dir, so the lock is free and the pid
        // file is stale by definition, whatever pid it names.
        let dir = guard_temp_dir("stop-stale");
        std::fs::write(dir.join("daemon.pid"), "999999")?;
        let decision = daemon_stop_plan(&dir);
        assert_eq!(decision, DaemonStopDecision::StalePidFile);
        assert!(
            !dir.join("daemon.pid").exists(),
            "the stale pid file must be removed"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn daemon_stop_plan_keeps_a_pid_file_replaced_while_the_plan_ran() -> TestResult {
        // The plan reads pid 4242, then a new daemon publishes its
        // own pid before the plan unlinks the path: the unlink must
        // not orphan the new daemon's record. The lock observation
        // runs after the plan's read and before its removal, so the
        // scripted closure stands in for the new daemon publishing.
        let dir = guard_temp_dir("stop-replaced-pid");
        std::fs::write(dir.join("daemon.pid"), "4242")?;
        let decision = daemon_stop_plan_with(
            &dir,
            |d| {
                let _ = std::fs::write(d.join("daemon.pid"), "9999");
                DaemonLockState::Free
            },
            |_| DaemonIdentity::NotDaemon,
        );
        assert_eq!(
            decision,
            DaemonStopDecision::PidFileReplaced,
            "a pid file replaced while the plan ran must not be reported as not running"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("daemon.pid"))?,
            "9999",
            "a pid file replaced while the plan ran must be kept"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn owner_set_precheck_refuses_a_missing_session_without_opening_the_store() -> TestResult {
        // A mistyped session on a fresh data directory must fail
        // before the store opens: the pre-check refusing the target
        // must not leave a new database with schema behind.
        let dir = guard_temp_dir("owner-set-precheck-missing");
        let sid = SessionId::new("no-such-session")?;
        let err = match ensure_owner_set_session_exists(&dir, &sid) {
            Ok(()) => return Err("the pre-check must refuse a missing session".into()),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("session not found"),
            "the failure must say the session was not found: {err}"
        );
        assert!(
            !dir.join("whandlr.db").exists(),
            "refusing a missing session must not create the store"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn daemon_stop_absent_error_refuses_a_replaced_record() {
        let replaced = daemon_stop_absent_error(4242, PidFileRemoval::Replaced);
        assert_eq!(
            replaced.code, EXIT_GENERAL,
            "a replaced record must not report that no daemon is running"
        );
        let removed = daemon_stop_absent_error(4242, PidFileRemoval::Removed);
        assert_eq!(
            removed.code, EXIT_NO_DAEMON,
            "a removed stale record is a confirmed absence"
        );
        let missing = daemon_stop_absent_error(4242, PidFileRemoval::Missing);
        assert_eq!(
            missing.code, EXIT_NO_DAEMON,
            "an already missing record is a confirmed absence"
        );
    }

    #[cfg(unix)]
    #[test]
    fn remove_pid_file_if_unchanged_keeps_the_record_when_the_lock_is_a_link() -> TestResult {
        // A daemon.lock replaced by a symlink must not lend its
        // target's lock as authority to retire the pid record:
        // the lock the cleanup holds must be the daemon's own.
        let dir = guard_temp_dir("remove-pid-lock-link");
        std::fs::write(dir.join("daemon.pid"), "4242")?;
        let target = dir.join("target.lock");
        std::fs::write(&target, "")?;
        std::os::unix::fs::symlink(&target, dir.join("daemon.lock"))?;
        assert_eq!(
            remove_pid_file_if_unchanged(&dir, "4242"),
            PidFileRemoval::Replaced
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("daemon.pid"))?,
            "4242",
            "a linked lock path must keep the pid file"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn remove_pid_file_if_unchanged_keeps_the_record_when_the_lock_is_held() -> TestResult {
        use fs2::FileExt;
        // A live daemon holds daemon.lock: the reread and the
        // unlink must not run against a record a daemon may be
        // publishing, so a held lock keeps the file.
        let dir = guard_temp_dir("remove-pid-lock-held");
        std::fs::write(dir.join("daemon.pid"), "4242")?;
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("daemon.lock"))?;
        lock_file.try_lock_exclusive()?;
        assert_eq!(
            remove_pid_file_if_unchanged(&dir, "4242"),
            PidFileRemoval::Replaced
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("daemon.pid"))?,
            "4242",
            "a held lock must keep the pid file"
        );
        let _ = lock_file.unlock();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn remove_pid_file_if_unchanged_only_removes_a_matching_record() -> TestResult {
        let dir = guard_temp_dir("remove-pid-unchanged");
        std::fs::write(dir.join("daemon.pid"), "4242")?;
        assert_eq!(
            remove_pid_file_if_unchanged(&dir, "4242"),
            PidFileRemoval::Removed
        );
        assert!(
            !dir.join("daemon.pid").exists(),
            "a matching pid file must be removed"
        );
        std::fs::write(dir.join("daemon.pid"), "4242")?;
        assert_eq!(
            remove_pid_file_if_unchanged(&dir, "9999"),
            PidFileRemoval::Replaced
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("daemon.pid"))?,
            "4242",
            "a pid file naming another pid must be kept"
        );
        let _ = std::fs::remove_file(dir.join("daemon.pid"));
        std::fs::create_dir(dir.join("daemon.pid"))?;
        assert_eq!(
            remove_pid_file_if_unchanged(&dir, "4242"),
            PidFileRemoval::Replaced,
            "a pid path replaced by a directory is not a missing record"
        );
        assert!(
            dir.join("daemon.pid").is_dir(),
            "an unreadable pid record must be kept"
        );
        let _ = std::fs::remove_dir(dir.join("daemon.pid"));
        assert_eq!(
            remove_pid_file_if_unchanged(&dir, "4242"),
            PidFileRemoval::Missing
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn signal_failure_for_errno_names_absence_and_denial() {
        assert_eq!(
            signal_failure_for_errno(libc::ESRCH),
            SignalFailure::Absent,
            "ESRCH is the only errno that proves the process is gone"
        );
        assert_eq!(
            signal_failure_for_errno(libc::EPERM),
            SignalFailure::Denied,
            "EPERM is a live process the caller may not signal"
        );
        assert_eq!(
            signal_failure_for_errno(libc::EINVAL),
            SignalFailure::Other(libc::EINVAL),
            "other errnos keep the pid file without claiming absence"
        );
    }

    #[cfg(unix)]
    #[test]
    fn daemon_send_sigterm_delivers_and_reports_a_gone_pid() -> TestResult {
        use std::os::unix::process::ExitStatusExt;
        let mut child = std::process::Command::new("sleep").arg("30").spawn()?;
        let pid = i32::try_from(child.id())?;
        assert!(
            daemon_send_sigterm(pid).is_ok(),
            "the signal must reach the live sleep child"
        );
        // A bounded wait, so a regression that merely checks
        // liveness cannot pass by the child exiting on its own
        // after 30 seconds: the exit status must report SIGTERM,
        // and a child that never exits is killed and reaped.
        let mut status = None;
        for _ in 0..50 {
            if let Some(exited) = child.try_wait()? {
                status = Some(exited);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let status = match status {
            Some(status) => status,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("the child did not exit after SIGTERM".into());
            }
        };
        assert_eq!(
            status.signal(),
            Some(libc::SIGTERM),
            "the child must die by SIGTERM, not exit on its own"
        );
        assert_eq!(
            daemon_send_sigterm(pid),
            Err(SignalFailure::Absent),
            "a dead pid must report absence, not a general failure"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn daemon_stop_plan_refuses_when_the_lock_probe_fails() -> TestResult {
        // A lock path the probe cannot open for writing, here a
        // directory, does not prove the lock is free: a daemon
        // whose lock file turned read-only, or whose lock path is
        // no longer a file at all, still holds its lock while a
        // stop process fails to open it. The plan must refuse and
        // keep the pid file, not retire it as stale. A directory
        // is used instead of a read-only file so the outcome does
        // not depend on the test user's privileges: root can open
        // a 0444 file for writing, but no user can open a
        // directory for writing.
        let dir = guard_temp_dir("stop-lock-unreadable");
        std::fs::create_dir(dir.join("daemon.lock"))?;
        std::fs::write(dir.join("daemon.pid"), "4242")?;
        let decision = daemon_stop_plan(&dir);
        assert_eq!(
            decision,
            DaemonStopDecision::CannotVerify,
            "a failed lock probe must not retire the pid file"
        );
        assert!(
            dir.join("daemon.pid").exists(),
            "the pid file must be kept when the lock cannot be probed"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn daemon_stop_plan_refuses_a_non_positive_pid_without_cleaning_up() -> TestResult {
        let dir = guard_temp_dir("stop-corrupt");
        std::fs::write(dir.join("daemon.pid"), "-3")?;
        let decision = daemon_stop_plan(&dir);
        assert_eq!(decision, DaemonStopDecision::CorruptPidFile);
        assert!(
            dir.join("daemon.pid").exists(),
            "a corrupt pid file is reported, not silently removed"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn daemon_stop_plan_ignores_a_lock_held_only_briefly() -> TestResult {
        let dir = guard_temp_dir("stop-brief-lock");
        std::fs::write(dir.join("daemon.pid"), std::process::id().to_string())?;
        // The lock reads as held once, then free: a display probe
        // holding it for a moment, not a daemon. The observations
        // are scripted, so no thread timing is involved. The probe
        // closure is passed inline so its signature stays generic
        // over the path lifetime.
        let decision = daemon_stop_plan_with(
            &dir,
            {
                let first = AtomicBool::new(true);
                move |_| {
                    if first.swap(false, Ordering::SeqCst) {
                        DaemonLockState::Held
                    } else {
                        DaemonLockState::Free
                    }
                }
            },
            |_| DaemonIdentity::IsDaemon,
        );
        assert_eq!(
            decision,
            DaemonStopDecision::StalePidFile,
            "a lock held only briefly must not authorize a signal"
        );
        assert!(
            !dir.join("daemon.pid").exists(),
            "the stale pid file must be removed"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn pid_holds_daemon_lock_strict_matches_only_the_lock_holder() -> TestResult {
        // This process holds the lock, so its own pid matches; an
        // unrelated live process never does, even while the lock is
        // held.
        use fs2::FileExt;
        let dir = guard_temp_dir("stop-lock-holder");
        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("daemon.lock"))?;
        lock_file.try_lock_exclusive()?;
        assert_eq!(
            pid_holds_daemon_lock_strict(&dir, std::process::id() as i32),
            Some(true),
            "the process holding the lock must be recognised as its holder"
        );
        let mut other = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .map_err(bx)?;
        let other_pid = other.id() as i32;
        assert_eq!(
            pid_holds_daemon_lock_strict(&dir, other_pid),
            Some(false),
            "an unrelated live process must not count as the lock holder"
        );
        let _ = other.kill();
        let _ = other.wait();
        drop(lock_file);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn menu_stop_daemon_reports_a_refused_stop() -> TestResult {
        // The B41 stop refusal through the menu's own stop action: a
        // replacement daemon holds the lock but has not published
        // its pid yet, so the recorded pid does not hold the lock
        // and nothing is signalled. The menu action must report the
        // refusal (exit code 1) instead of discarding it.
        use fs2::FileExt;
        use menu::MenuActions;
        let dir = guard_temp_dir("menu-stop-refused");
        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("daemon.lock"))?;
        lock_file.try_lock_exclusive()?;
        let mut other = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .map_err(bx)?;
        std::fs::write(dir.join("daemon.pid"), other.id().to_string())?;
        let actions = CliMenuActions {
            data_dir: dir.clone(),
            api_url: DEFAULT_API_URL.to_owned(),
            token: None,
        };
        assert_eq!(actions.stop_daemon(), EXIT_GENERAL);
        let _ = other.kill();
        let _ = other.wait();
        drop(lock_file);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn daemon_stop_plan_refuses_a_recorded_pid_that_does_not_hold_the_lock() -> TestResult {
        // A replacement daemon holds the lock but has not published
        // its pid yet, while the pid file still names the previous
        // daemon's pid, now recycled to an unrelated process: stop
        // must signal nothing and must not remove the pid file.
        use fs2::FileExt;
        let dir = guard_temp_dir("stop-not-holder");
        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("daemon.lock"))?;
        lock_file.try_lock_exclusive()?;
        let mut other = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .map_err(bx)?;
        let other_pid = other.id() as i32;
        std::fs::write(dir.join("daemon.pid"), other_pid.to_string())?;
        let decision = daemon_stop_plan(&dir);
        assert_eq!(decision, DaemonStopDecision::PidNotLockHolder);
        assert!(
            dir.join("daemon.pid").exists(),
            "the pid file must stay while a daemon is running"
        );
        // The same plan signals the pid that does hold the lock.
        std::fs::write(
            dir.join("daemon.pid"),
            (std::process::id() as i32).to_string(),
        )?;
        assert_eq!(
            daemon_stop_plan(&dir),
            DaemonStopDecision::Signal(std::process::id() as i32)
        );
        let _ = other.kill();
        let _ = other.wait();
        drop(lock_file);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn daemon_stop_plan_removes_a_stale_pid_file_with_an_unlocked_lock() -> TestResult {
        let dir = guard_temp_dir("stop-stale-unlocked");
        std::fs::write(dir.join("daemon.lock"), b"")?;
        std::fs::write(dir.join("daemon.pid"), "999999")?;
        let decision = daemon_stop_plan(&dir);
        assert_eq!(decision, DaemonStopDecision::StalePidFile);
        assert!(
            !dir.join("daemon.pid").exists(),
            "the stale pid file must be removed"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn daemon_stop_plan_still_signals_a_persistently_held_lock() -> TestResult {
        let dir = guard_temp_dir("stop-held-lock");
        std::fs::write(dir.join("daemon.pid"), std::process::id().to_string())?;
        let decision = daemon_stop_plan_with(
            &dir,
            |_| DaemonLockState::Held,
            |_| DaemonIdentity::IsDaemon,
        );
        assert!(
            matches!(decision, DaemonStopDecision::Signal(_)),
            "a lock held for the whole check still authorizes the signal, got {decision:?}"
        );
        assert!(
            dir.join("daemon.pid").exists(),
            "a signalled pid file is kept"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn daemon_stop_plan_creates_the_lock_file_with_private_permissions() -> TestResult {
        // The stale cleanup may create a missing daemon.lock; it must
        // arrive with mode 0600, so another local account cannot open
        // it in a traversable data directory and hold the daemon's
        // lock before startup hardens it.
        use std::os::unix::fs::PermissionsExt;
        let dir = guard_temp_dir("stop-lock-perms");
        std::fs::write(dir.join("daemon.pid"), "999999")?;
        let decision = daemon_stop_plan(&dir);
        assert_eq!(decision, DaemonStopDecision::StalePidFile);
        let meta = std::fs::metadata(dir.join("daemon.lock"))?;
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "a lock file created by stop must be private"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn daemon_stop_plan_keeps_the_pid_file_when_the_lock_file_is_a_link() -> TestResult {
        // A linked lock file is refused by the guarded daemon open,
        // so stop cannot judge the lock or serialize its cleanup
        // against startup through it: the plan refuses as
        // CannotVerify instead of reporting the daemon as not
        // running, because the link's target was never the daemon's
        // lock file and its unlocked state proves nothing about a
        // daemon that may have started through the target. The pid
        // file stays either way.
        let dir = guard_temp_dir("stop-lock-link");
        let target = dir.join("daemon.lock.target");
        std::fs::write(&target, b"")?;
        std::os::unix::fs::symlink(&target, dir.join("daemon.lock"))?;
        std::fs::write(dir.join("daemon.pid"), "999999")?;
        let decision = daemon_stop_plan(&dir);
        assert_eq!(decision, DaemonStopDecision::CannotVerify);
        assert!(
            dir.join("daemon.pid").exists(),
            "without a hold on the lock, the pid file must stay"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn daemon_identity_for_unmatched_args_keeps_a_lossy_parse_unknown() {
        assert_eq!(
            daemon_identity_for_unmatched_args(false),
            DaemonIdentity::NotDaemon,
            "exact boundaries make a non-match a refusal"
        );
        assert_eq!(
            daemon_identity_for_unmatched_args(true),
            DaemonIdentity::Unknown,
            "a lossy rendering may hide a daemon behind a split option value"
        );
    }

    #[cfg(unix)]
    #[test]
    fn daemon_pid_identity_refuses_a_non_daemon_process() {
        let dir = guard_temp_dir("is-daemon-refuse");
        // On the lossy `ps` fallback a non-matching command line
        // is unknown, not a refusal, so the expectation follows
        // the platform: Linux and macOS keep exact boundaries.
        let expected = if cfg!(all(
            unix,
            not(any(target_os = "linux", target_os = "macos"))
        )) {
            DaemonIdentity::Unknown
        } else {
            DaemonIdentity::NotDaemon
        };
        assert_eq!(
            daemon_pid_identity(&dir, std::process::id() as i32),
            expected,
            "the test process must not read as the daemon"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_stop_plan_keeps_the_pid_file_when_the_pid_cannot_be_verified() -> TestResult {
        // The lock is held for the whole check but the pid cannot
        // be read: that is not proof the daemon is gone, so the
        // plan refuses to signal and keeps the pid file for a
        // later stop to retry.
        let dir = guard_temp_dir("stop-cannot-verify");
        std::fs::write(dir.join("daemon.pid"), std::process::id().to_string())?;
        let decision =
            daemon_stop_plan_with(&dir, |_| DaemonLockState::Held, |_| DaemonIdentity::Unknown);
        assert_eq!(
            decision,
            DaemonStopDecision::CannotVerify,
            "an unverified pid must not retire the pid file"
        );
        assert!(
            dir.join("daemon.pid").exists(),
            "the pid file must be kept when the pid cannot be verified"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn daemon_args_are_daemon_serve_accepts_the_forms_a_daemon_runs_with() {
        let plain = ["whandlr", "daemon", "serve"];
        assert!(daemon_args_are_daemon_serve(&plain.map(str::to_owned)));
        let alias = ["whandlr", "daemon", "start"];
        assert!(daemon_args_are_daemon_serve(&alias.map(str::to_owned)));
        // The menu starts the daemon with global options first.
        let menu = [
            "whandlr",
            "--data-dir",
            "/tmp/whandlr",
            "--api-url",
            "http://127.0.0.1:19876",
            "daemon",
            "serve",
            "--bind",
            "127.0.0.1:19876",
        ];
        assert!(daemon_args_are_daemon_serve(&menu.map(str::to_owned)));
        let equals = ["whandlr", "--data-dir=/tmp/whandlr", "daemon", "serve"];
        assert!(daemon_args_are_daemon_serve(&equals.map(str::to_owned)));
        let json = ["whandlr", "--json", "daemon", "serve"];
        assert!(daemon_args_are_daemon_serve(&json.map(str::to_owned)));
        // An explicit empty option value keeps its position, so
        // the daemon after it is still recognised.
        let empty_value = ["whandlr", "--token", "", "daemon", "serve"];
        assert!(daemon_args_are_daemon_serve(
            &empty_value.map(str::to_owned)
        ));
        // Global options are also accepted between daemon and serve.
        let mid = ["whandlr", "daemon", "--data-dir", "/tmp/whandlr", "serve"];
        assert!(daemon_args_are_daemon_serve(&mid.map(str::to_owned)));
        let mid_alias = [
            "whandlr",
            "--json",
            "daemon",
            "--api-url",
            "http://127.0.0.1:19876",
            "start",
        ];
        assert!(daemon_args_are_daemon_serve(&mid_alias.map(str::to_owned)));
    }

    #[test]
    fn daemon_args_are_daemon_serve_rejects_other_invocations() {
        let other = ["whandlr", "session", "owner", "main"];
        assert!(!daemon_args_are_daemon_serve(&other.map(str::to_owned)));
        let stop = ["whandlr", "daemon", "stop"];
        assert!(!daemon_args_are_daemon_serve(&stop.map(str::to_owned)));
        let bare = ["whandlr", "daemon"];
        assert!(!daemon_args_are_daemon_serve(&bare.map(str::to_owned)));
        let none: [&str; 0] = [];
        assert!(!daemon_args_are_daemon_serve(&none.map(str::to_owned)));
        let only_binary = ["whandlr"];
        assert!(!daemon_args_are_daemon_serve(
            &only_binary.map(str::to_owned)
        ));
        // A serve-only option between daemon and serve is not a
        // global option, so it does not count as a daemon serve.
        let serve_opt = ["whandlr", "daemon", "--bind", "127.0.0.1:19876", "serve"];
        assert!(!daemon_args_are_daemon_serve(&serve_opt.map(str::to_owned)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn daemon_pid_has_fd_for_names_an_open_lock_file() -> TestResult {
        use fs2::FileExt;
        let dir = guard_temp_dir("fd-for-lock");
        let lock_path = dir.join("daemon.lock");
        let other_path = dir.join("other.lock");
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)?;
        lock_file.try_lock_exclusive()?;
        let pid = std::process::id();
        assert_eq!(
            daemon_pid_has_fd_for(i32::try_from(pid)?, &lock_path),
            Some(true),
            "the test process holds the lock file open"
        );
        // The other file must exist for the descriptor check to
        // answer at all: a missing target has no canonical path.
        std::fs::write(&other_path, "")?;
        assert_eq!(
            daemon_pid_has_fd_for(i32::try_from(pid)?, &other_path),
            Some(false),
            "the test process has no descriptor for the other file"
        );
        assert_eq!(
            daemon_pid_has_fd_for(999_999, &lock_path),
            None,
            "a missing process has no readable descriptor list"
        );
        let _ = lock_file.unlock();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn hold_daemon_lock_blocks_a_second_holder_until_released() -> TestResult {
        use fs2::FileExt;
        let dir = guard_temp_dir("hold-daemon-lock");
        let guard = hold_daemon_lock(&dir);
        assert!(guard.is_some(), "the lock must be held on a free dir");
        let probe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("daemon.lock"))?;
        assert!(
            probe.try_lock_exclusive().is_err(),
            "a second holder must not take the lock while it is held"
        );
        // A child forked while the guard is held inherits a
        // duplicate of the guard descriptor, and flock rides the
        // open file description, so a release that only closes
        // the guard leaves the lock held until that child execs
        // or exits. Parallel tests fork and spawn children all
        // the time, which is how this test used to flake. Hold
        // such a child open across the release: the lock must
        // still free at once.
        #[cfg(unix)]
        let (inherited_child, release_write) = {
            let mut pipe = [0 as libc::c_int; 2];
            #[cfg(not(target_vendor = "apple"))]
            let created = unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) };
            #[cfg(target_vendor = "apple")]
            let created = unsafe { libc::pipe(pipe.as_mut_ptr()) };
            assert_eq!(created, 0, "creating the release pipe failed");
            let child = unsafe { libc::fork() };
            assert!(child >= 0, "forking the inheriting child failed");
            if child == 0 {
                // Only async-signal-safe calls, and never return
                // into test code: block until the parent closes
                // the write end, holding the inherited guard
                // descriptor the whole time.
                unsafe {
                    libc::close(pipe[1]);
                    let mut byte = [0u8; 1];
                    libc::read(pipe[0], byte.as_mut_ptr().cast(), 1);
                    libc::_exit(0);
                }
            }
            unsafe {
                libc::close(pipe[0]);
            }
            (child, pipe[1])
        };
        drop(guard);
        let freed = probe.try_lock_exclusive().is_ok();
        #[cfg(unix)]
        unsafe {
            libc::close(release_write);
            let mut status = 0;
            libc::waitpid(inherited_child, &mut status, 0);
        }
        assert!(
            freed,
            "releasing the guard must free the lock even while a forked child still holds an inherited duplicate of its descriptor"
        );
        let _ = probe.unlock();
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn daemon_pid_lock_identity_tracks_the_holder() -> TestResult {
        use fs2::FileExt;
        let dir = guard_temp_dir("lock-identity");
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("daemon.lock"))?;
        lock_file.try_lock_exclusive()?;
        assert_eq!(
            daemon_pid_lock_identity(&dir, std::process::id() as i32),
            DaemonIdentity::IsDaemon,
            "the lock holder must read as the daemon"
        );
        let _ = lock_file.unlock();
        // The lock file handle is dropped here: the test process
        // must not keep the target file open, or the descriptor
        // check below would read its own stale handle as the
        // holder. A live process that holds no flock at all is not
        // the daemon: a sleep child holds nothing, so locks held
        // by other tests in this process cannot skew it.
        drop(lock_file);
        let mut sleeper = std::process::Command::new("sleep").arg("30").spawn()?;
        let sleeper_pid = sleeper.id() as i32;
        assert_eq!(
            daemon_pid_lock_identity(&dir, sleeper_pid),
            DaemonIdentity::NotDaemon,
            "once released, no process holds the lock"
        );
        assert_eq!(
            daemon_pid_lock_identity(&dir, 999999),
            DaemonIdentity::NotDaemon,
            "a pid that never held the lock must not read as holding it"
        );
        let _ = sleeper.kill();
        let _ = sleeper.wait();
        // A pid that holds a flock write on another file is not
        // the daemon: the daemon holds its flock through a
        // descriptor for the lock file, and this pid has none.
        // The descriptor check is what tells the two apart, so a
        // flock elsewhere is a refusal, not an unknown.
        let other = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("other.lock"))?;
        other.try_lock_exclusive()?;
        assert_eq!(
            daemon_pid_lock_identity(&dir, std::process::id() as i32),
            DaemonIdentity::NotDaemon,
            "a pid holding a flock elsewhere must not read as the daemon"
        );
        // A flock elsewhere plus an unlocked descriptor for the
        // target file proves neither: the descriptor may belong to
        // another daemon for a different directory, while a third
        // process holds the target flock. Only a flock entry naming
        // this file's inode, on that descriptor, identifies the
        // daemon, so this stays unknown.
        let unlocked = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("daemon.lock"))?;
        assert_eq!(
            daemon_pid_lock_identity(&dir, std::process::id() as i32),
            DaemonIdentity::Unknown,
            "an unlocked descriptor plus a flock elsewhere must not read as the daemon"
        );
        drop(unlocked);
        let _ = other.unlock();
        let missing = guard_temp_dir("lock-identity-missing");
        assert_eq!(
            daemon_pid_lock_identity(&missing, std::process::id() as i32),
            DaemonIdentity::Unknown,
            "an unreadable lock file must not read as a mismatch"
        );
        let _ = std::fs::remove_dir_all(&missing);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn daemon_locks_pid_flock_ino_matches_the_inode_not_the_device() {
        let locks = "1: POSIX ADVISORY READ 111 00:01:2 0 EOF\n\
                     38: FLOCK ADVISORY WRITE 4242 103:01:224166356 0 EOF\n\
                     39: FLOCK ADVISORY WRITE 4242 99:99:777 0 EOF\n";
        assert!(daemon_locks_pid_flock_ino(locks, 4242, 224166356));
        assert!(daemon_locks_pid_flock_ino(locks, 4242, 777));
        assert!(!daemon_locks_pid_flock_ino(locks, 4242, 123));
        assert!(!daemon_locks_pid_flock_ino(locks, 111, 224166356));
        // A shared flock for the requested pid and inode must not
        // count either: the negative must come from a FLOCK READ
        // entry, not only from a POSIX entry for another pid.
        let read_only = "1: FLOCK ADVISORY READ 4242 103:01:224166356 0 EOF\n";
        assert!(
            !daemon_locks_pid_flock_ino(read_only, 4242, 224166356),
            "a shared flock is not an exclusive holder"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn daemon_locks_pid_holds_flock_matches_any_write_entry() {
        let locks = "1: POSIX ADVISORY READ 111 00:01:2 0 EOF\n\
                     38: FLOCK ADVISORY WRITE 4242 103:01:224166356 0 EOF\n\
                     39: FLOCK ADVISORY READ 4242 103:01:224166356 0 EOF\n";
        assert!(daemon_locks_pid_holds_flock(locks, 4242));
        assert!(
            !daemon_locks_pid_holds_flock(locks, 4243),
            "another pid holding a flock is not this pid"
        );
        assert!(
            !daemon_locks_pid_holds_flock(locks, 111),
            "a read lock is not a write lock"
        );
        // A shared flock for the requested pid must not count
        // either: the negative must come from a FLOCK READ entry,
        // not only from a POSIX entry for another pid.
        let read_only = "1: FLOCK ADVISORY READ 4242 103:01:224166356 0 EOF\n";
        assert!(
            !daemon_locks_pid_holds_flock(read_only, 4242),
            "a shared flock is not an exclusive holder"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn daemon_locks_hold_pid_matches_only_a_flock_write_entry() {
        let locks = "1: POSIX ADVISORY READ 111 00:01:2 0 EOF\n\
                     38: FLOCK ADVISORY WRITE 4242 103:01:224166356 0 EOF\n\
                     39: FLOCK ADVISORY READ 4242 103:01:224166356 0 EOF\n";
        assert!(daemon_locks_hold_pid(locks, 4242, 0x103, 0x01, 224166356));
        assert!(
            !daemon_locks_hold_pid(locks, 4243, 0x103, 0x01, 224166356),
            "another pid holding the same file is not this pid"
        );
        assert!(
            !daemon_locks_hold_pid(locks, 4242, 0x103, 0x01, 999),
            "the same pid on another file is not this lock"
        );
        assert!(
            !daemon_locks_hold_pid(locks, 111, 0x103, 0x01, 224166356),
            "a POSIX lock is not a flock holder"
        );
        // A shared flock for the requested pid and file must not
        // count either: the negative must come from a FLOCK READ
        // entry, not only from a POSIX entry for another pid.
        let read_only = "1: FLOCK ADVISORY READ 4242 103:01:224166356 0 EOF\n";
        assert!(
            !daemon_locks_hold_pid(read_only, 4242, 0x103, 0x01, 224166356),
            "a shared flock is not an exclusive holder"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn daemon_cmdline_args_keeps_interior_empty_arguments() -> TestResult {
        // /proc/<pid>/cmdline NUL-terminates every argument, so an
        // explicit empty value is a real argument: dropping it
        // shifts the list and the daemon after it is not
        // recognised. Spawn a shell that sleeps with an empty
        // argument among its ignored operands, and read its command
        // line back through the production path. A plain `sleep`
        // with an empty operand exits at once, which would race
        // the read against a zombie's empty command line, and a
        // shell whose only command is the sleep may replace itself
        // with it, losing its own arguments: `; wait` keeps the
        // shell itself alive while its arguments are inspected.
        let mut child = std::process::Command::new("sh")
            .args(["-c", "sleep 5; wait", "sh", "", "extra"])
            .spawn()?;
        // Spawn returns before the child has exec'd, and its
        // command line reads empty until it has, so poll briefly
        // for the command line to appear before asserting on it.
        let mut args = Vec::new();
        for _ in 0..50 {
            args = daemon_cmdline_args(child.id() as i32).unwrap_or_default();
            if !args.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(
            args,
            ["sh", "-c", "sleep 5; wait", "sh", "", "extra"]
                .map(str::to_owned)
                .to_vec(),
            "an interior empty argument must keep its position"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn daemon_parse_cmdline_drops_only_the_trailing_terminator() {
        assert_eq!(
            daemon_parse_cmdline(b"whandlr\0--token\0\0daemon\0serve\0"),
            ["whandlr", "--token", "", "daemon", "serve"]
                .map(str::to_owned)
                .to_vec()
        );
        assert_eq!(
            daemon_parse_cmdline(b"whandlr\0"),
            ["whandlr"].map(str::to_owned).to_vec()
        );
        assert!(daemon_parse_cmdline(b"").is_empty());
        assert!(daemon_parse_cmdline(b"\0").is_empty());
    }

    #[test]
    fn daemon_parse_procargs2_keeps_spaced_arguments_whole() {
        let args = [
            "whandlr",
            "--data-dir",
            "/tmp/owner data",
            "daemon",
            "serve",
        ];
        let mut buffer = (args.len() as i32).to_ne_bytes().to_vec();
        // The native layout has the saved executable path and NUL
        // padding before argv, as Apple's ps skips them.
        buffer.extend_from_slice(b"/usr/local/bin/whandlr\0");
        buffer.extend_from_slice(b"\0\0\0");
        for arg in args {
            buffer.extend_from_slice(arg.as_bytes());
            buffer.push(0);
        }
        buffer.extend_from_slice(b"HOME=/tmp\0");
        assert_eq!(
            daemon_parse_procargs2(&buffer),
            Some(args.map(str::to_owned).to_vec())
        );
        // The parsed form is recognised as a daemon serve, with
        // the spaced path kept as one option value.
        assert!(
            daemon_parse_procargs2(&buffer)
                .is_some_and(|parsed| daemon_args_are_daemon_serve(&parsed)),
            "a daemon started in a spaced data dir must still be recognised"
        );
    }

    #[test]
    fn daemon_parse_procargs2_rejects_a_truncated_buffer() {
        let mut buffer = 3i32.to_ne_bytes().to_vec();
        buffer.extend_from_slice(b"whandlr\0--data-dir\0");
        assert!(daemon_parse_procargs2(&buffer).is_none());
        assert!(daemon_parse_procargs2(&[]).is_none());
        assert!(daemon_parse_procargs2(&0i32.to_ne_bytes()).is_none());
        // An unterminated executable path is not a buffer.
        let mut no_path_end = 1i32.to_ne_bytes().to_vec();
        no_path_end.extend_from_slice(b"/usr/local/bin/whandlr");
        assert!(daemon_parse_procargs2(&no_path_end).is_none());
    }

    #[test]
    fn daemon_stop_plan_refuses_a_pid_that_is_not_the_daemon() -> TestResult {
        // The pid file names a live process that is not a daemon:
        // a held lock alone must never authorize a signal to it.
        // The lock state is scripted held, so the plan reaches the
        // identity check, and the identity is scripted too: on the
        // lossy `ps` fallback it cannot tell, so the plan refuses
        // with CannotVerify and keeps the pid file instead of
        // retiring it as stale. The pid file removal runs under
        // the real daemon lock, which nothing holds here, so a
        // stale record is retired as before.
        let dir = guard_temp_dir("stop-not-daemon");
        std::fs::write(dir.join("daemon.pid"), std::process::id().to_string())?;
        let identity = if cfg!(all(
            unix,
            not(any(target_os = "linux", target_os = "macos"))
        )) {
            DaemonIdentity::Unknown
        } else {
            DaemonIdentity::NotDaemon
        };
        let decision = daemon_stop_plan_with(&dir, |_| DaemonLockState::Held, |_| identity);
        if cfg!(all(
            unix,
            not(any(target_os = "linux", target_os = "macos"))
        )) {
            assert_eq!(
                decision,
                DaemonStopDecision::CannotVerify,
                "a pid that cannot be verified must not be signalled"
            );
            assert!(
                dir.join("daemon.pid").exists(),
                "the pid file must be kept when the pid cannot be verified"
            );
        } else {
            assert_eq!(
                decision,
                DaemonStopDecision::StalePidFile,
                "a pid that is not the daemon must never be signalled"
            );
            assert!(
                !dir.join("daemon.pid").exists(),
                "the stale pid file must be removed"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn rest_pair_backend_drives_the_daemon_pairing_endpoints() -> TestResult {
        let fake = Arc::new(FakeRest::new(None, "pairing"));
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(bx)?;
        let (qr, code) = backend
            .pair(&sid, false, Some("15550100001"))
            .await
            .map_err(bx)?;
        assert_eq!(code.as_deref(), Some("FAKE1234"));
        assert!(qr.is_none());
        let (qr, code) = backend.pair(&sid, true, None).await.map_err(bx)?;
        assert_eq!(qr.as_deref(), Some("FAKE-QR-PAYLOAD"));
        assert!(code.is_none());
        assert_eq!(fake.pair_calls.load(Ordering::SeqCst), 2);
        let last = match fake.last_pair_body.lock() {
            Ok(last) => last.clone(),
            Err(_) => None,
        };
        assert_eq!(
            last.as_ref().and_then(|body| body.get("method")),
            Some(&json!("qr"))
        );
        Ok(())
    }

    /// A daemon whose health response advertises no keep-dir
    /// capability is a merge-base daemon: it ignores the
    /// parameter and deletes the whole directory, so the CLI
    /// must send no deletion at all instead of a request the
    /// daemon would carry out as a full deletion.
    #[tokio::test]
    async fn rest_remove_keep_dir_refuses_a_daemon_without_the_capability() -> TestResult {
        let fake = Arc::new(FakeRest::new(None, "online"));
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(bx)?;
        backend.remove(&sid, true).await;
        assert_eq!(
            fake.delete_calls.load(Ordering::SeqCst),
            0,
            "no deletion may be sent to a daemon that cannot preserve the directory"
        );
        Ok(())
    }

    /// A daemon advertising the keep-dir capability gets the
    /// preservation request, with the parameter on the query.
    #[tokio::test]
    async fn rest_remove_keep_dir_uses_keep_dir_on_a_capable_daemon() -> TestResult {
        let fake = Arc::new(FakeRest::new(None, "online"));
        fake.serve_health_features(&["session_remove_keep_dir"]);
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(bx)?;
        backend.remove(&sid, true).await;
        assert_eq!(
            fake.delete_calls.load(Ordering::SeqCst),
            1,
            "a capable daemon must receive the preservation deletion"
        );
        let last = match fake.last_delete_uri.lock() {
            Ok(last) => last.clone(),
            Err(_) => None,
        };
        assert!(
            last.as_deref()
                .map(|uri| uri.contains("keep_dir=true"))
                .unwrap_or(false),
            "the deletion must carry keep_dir=true, got {last:?}"
        );
        Ok(())
    }

    /// A plain removal needs no capability: it goes out as a
    /// bare delete even to a daemon that advertises nothing.
    #[tokio::test]
    async fn rest_remove_without_keep_dir_issues_a_plain_delete() -> TestResult {
        let fake = Arc::new(FakeRest::new(None, "online"));
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(bx)?;
        backend.remove(&sid, false).await;
        assert_eq!(
            fake.delete_calls.load(Ordering::SeqCst),
            1,
            "a plain removal must still be sent"
        );
        let last = match fake.last_delete_uri.lock() {
            Ok(last) => last.clone(),
            Err(_) => None,
        };
        assert!(
            last.as_deref()
                .map(|uri| !uri.contains("keep_dir"))
                .unwrap_or(false),
            "a plain removal must not carry keep_dir, got {last:?}"
        );
        Ok(())
    }

    fn retained_remove_cli(base: String, dir: PathBuf) -> Cli {
        Cli {
            json: true,
            data_dir: Some(dir),
            api_url: Some(base),
            token: None,
            command: Some(Command::Session {
                action: SessionCommand::Remove {
                    id: "main".to_owned(),
                    yes: true,
                    retained_dir: true,
                },
            }),
        }
    }

    /// A daemon that does not advertise retained-dir deletion
    /// gets no DELETE at all: the CLI refuses with the upgrade
    /// path instead of sending a request an older daemon would
    /// reject as an unknown route.
    #[tokio::test]
    async fn session_remove_retained_dir_refuses_a_daemon_without_the_capability() -> TestResult {
        let fake = Arc::new(FakeRest::new(None, "online"));
        let base = spawn_fake_rest(&fake).await?;
        let dir = guard_temp_dir("b61-retained-no-capability");
        let cli = retained_remove_cli(base, dir.clone());
        let result = run(&cli).await;
        assert!(
            result.is_err(),
            "retained-dir removal must refuse an incapable daemon"
        );
        assert_eq!(
            fake.delete_calls.load(Ordering::SeqCst),
            0,
            "no deletion may be sent to a daemon without the capability"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// A capable daemon gets the retained-dir route, never a
    /// plain session removal.
    #[tokio::test]
    async fn session_remove_retained_dir_uses_the_retained_dir_route() -> TestResult {
        let fake = Arc::new(FakeRest::new(None, "online"));
        fake.serve_health_features(&["session_remove_retained_dir"]);
        let base = spawn_fake_rest(&fake).await?;
        let dir = guard_temp_dir("b61-retained-route");
        let cli = retained_remove_cli(base, dir.clone());
        run(&cli).await.map_err(bx)?;
        assert_eq!(
            fake.delete_calls.load(Ordering::SeqCst),
            1,
            "a capable daemon must receive the retained-dir deletion"
        );
        let last = match fake.last_delete_uri.lock() {
            Ok(last) => last.clone(),
            Err(_) => None,
        };
        assert_eq!(
            last.as_deref(),
            Some("/v1/sessions/main/retained-dir"),
            "the deletion must use the retained-dir route"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn rest_create_strict_sends_strict_and_maps_session_exists() -> TestResult {
        let fake = Arc::new(FakeRest::new(Some("dup-one"), "pairing"));
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("dup-one").map_err(bx)?;
        let err = match backend.create_strict(&sid, false).await {
            Ok(()) => return Err("strict create accepted an existing session id".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_VALIDATION);
        assert_eq!(err.message, "session dup-one already exists");
        // Exactly one request, the create itself: no exists pre-check GET,
        // and the body carried strict mode.
        assert_eq!(fake.creates.load(Ordering::SeqCst), 1);
        assert_eq!(fake.session_gets.load(Ordering::SeqCst), 0);
        assert!(fake.strict_seen.load(Ordering::SeqCst));
        let last = match fake.last_create_body.lock() {
            Ok(last) => last.clone(),
            Err(_) => None,
        };
        assert_eq!(
            last.as_ref().and_then(|body| body.get("strict")),
            Some(&json!(true))
        );
        Ok(())
    }

    #[tokio::test]
    async fn wait_online_reports_online_and_timeout_without_a_ctrl_c_listener() -> TestResult {
        let sid = SessionId::new("main").map_err(bx)?;

        let online_fake = Arc::new(FakeRest::new(None, "online"));
        online_fake.serve_bound_owner("+62 *** *** 2222");
        let base = spawn_fake_rest(&online_fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let (outcome, last_state, status_owner) = wait_online(
            &backend,
            &sid,
            Duration::from_millis(5),
            Duration::from_secs(5),
        )
        .await;
        assert!(matches!(outcome, WaitOutcome::Online));
        assert_eq!(last_state.as_deref(), Some("online"));
        // The owner the online status response carried is threaded
        // out, so the wizard statement needs no second session read.
        assert_eq!(status_owner.as_deref(), Some("+62 *** *** 2222"));

        let pairing_fake = Arc::new(FakeRest::new(None, "pairing"));
        let base = spawn_fake_rest(&pairing_fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let (outcome, last_state, status_owner) = wait_online(
            &backend,
            &sid,
            Duration::from_millis(5),
            Duration::from_millis(40),
        )
        .await;
        assert!(matches!(outcome, WaitOutcome::TimedOut));
        assert_eq!(last_state.as_deref(), Some("pairing"));
        assert_eq!(status_owner, None);
        assert!(pairing_fake.session_gets.load(Ordering::SeqCst) > 1);
        Ok(())
    }

    #[tokio::test]
    async fn wizard_save_reports_the_last_state_when_the_session_stays_offline() -> TestResult {
        // The yes landed, but the session never polls back to online
        // inside the verify window. The error must name the last
        // state seen, not claim the user failed to confirm.
        let fake = Arc::new(FakeRest::new(None, "connecting"));
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(bx)?;
        let mut input = std::io::Cursor::new(b"yes\n".to_vec());
        let err = match confirm_session_save(
            &backend,
            &sid,
            true,
            &mut input,
            Duration::from_millis(5),
            Duration::from_millis(60),
        )
        .await
        {
            Ok(()) => return Err("an offline session passed the save gate".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_REJECTED);
        assert!(
            err.message.contains("last seen state: 'connecting'"),
            "the error must name the last state seen: {}",
            err.message
        );
        assert!(
            err.message.contains("nothing was saved"),
            "the error must keep the not saved consequence: {}",
            err.message
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_save_eof_after_a_wrong_answer_still_names_the_input_end() -> TestResult {
        // One wrong answer earns a reprompt; the input ending at the
        // reprompt is reported as the end of input, not as another
        // wrong answer.
        let fake = Arc::new(FakeRest::new(None, "online"));
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(bx)?;
        let mut input = std::io::Cursor::new(b"no\n".to_vec());
        let err = match confirm_session_save(
            &backend,
            &sid,
            true,
            &mut input,
            Duration::from_millis(5),
            Duration::from_secs(5),
        )
        .await
        {
            Ok(()) => return Err("an unanswered confirmation saved the session".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_REJECTED);
        assert!(
            err.message.contains("input ended"),
            "the error must name the end of input: {}",
            err.message
        );
        Ok(())
    }

    /// Drive `complete_pairing` against the fake REST backend with
    /// scripted terminal input and return its result untouched. The
    /// fake reports the session online, so every run reaches the
    /// step 3 save confirmation with the link already complete,
    /// exactly like a real pairing whose phone side linked fine.
    async fn complete_pairing_result(
        fake: &Arc<FakeRest>,
        tag: &str,
        input: &[u8],
    ) -> Result<(), CliError> {
        let base = spawn_fake_rest(fake)
            .await
            .map_err(|e| CliError::general(e.to_string()))?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(|e| CliError::general(e.to_string()))?;
        let cli = Cli {
            json: false,
            data_dir: Some(guard_temp_dir(tag)),
            api_url: None,
            token: None,
            command: None,
        };
        let mut input = std::io::Cursor::new(input.to_vec());
        complete_pairing(
            &cli,
            &backend,
            &sid,
            true,
            false,
            (None, Some("FAKE1234".to_owned())),
            &mut input,
        )
        .await
    }

    #[tokio::test]
    async fn wizard_save_accepts_a_plain_yes() -> TestResult {
        let fake = Arc::new(FakeRest::new(None, "online"));
        complete_pairing_result(&fake, "wizard-save-plain", b"yes\n")
            .await
            .map_err(bx)?;
        Ok(())
    }

    #[tokio::test]
    async fn wizard_pairing_reads_the_owner_only_after_linking() -> TestResult {
        // No pre-pairing owner read and no separate owner read
        // back: complete_pairing must show the pairing payload
        // without a session GET for the owner first, and the
        // status response that reports the session online already
        // carries the masked bound owner, so the wizard statement
        // classifies from that response instead of spending a
        // second session GET on the read back. The fake counts
        // every session GET, and with the identity scripted the
        // flow needs exactly two: the online wait and the save
        // recheck after the typed yes (the identity read is a
        // separate endpoint and is not counted here).
        let fake = Arc::new(FakeRest::new(None, "online"));
        fake.serve_identity_phone("6285553332222");
        fake.serve_bound_owner("+62 *** *** 2222");
        complete_pairing_result(&fake, "wizard-no-prior-read", b"yes\n")
            .await
            .map_err(bx)?;
        assert_eq!(
            fake.session_gets.load(Ordering::SeqCst),
            2,
            "complete_pairing must classify the owner from the online status response, \
             with no separate owner read back and no owner read before the payload"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_pairing_without_an_owner_in_the_online_status_saves_with_the_unknown_statement(
    ) -> TestResult {
        // The first status response after linking carries no
        // owner_jid (the bind has not landed in that response
        // yet). The wizard must not spend an extra session read
        // on an owner read back: the save is mandatory and the
        // statement is informational, so the statement degrades
        // to the unknown form for this run and the session GET
        // count is exactly two (online wait, save recheck). The
        // pairing still saves.
        let fake = Arc::new(FakeRest::new(None, "online"));
        fake.serve_identity_phone("6285553332222");
        fake.serve_bound_owner("+62 *** *** 2222");
        fake.omit_owner_for_first_gets(1);
        complete_pairing_result(&fake, "wizard-owner-no-read-back", b"yes\n")
            .await
            .map_err(bx)?;
        assert_eq!(
            fake.session_gets.load(Ordering::SeqCst),
            2,
            "a status response without owner_jid must not trigger an owner read back GET"
        );
        // The exact statement the run above printed: with no
        // owner threaded from the status response, the REST
        // statement is the unknown form and performs no GET.
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(bx)?;
        let statement = wizard_owner_statement(&backend, &sid, "6285553332222", None).await;
        assert_eq!(
            statement,
            wizard::trusted_owner_statement_decided("6285553332222", &wizard::BoundOwner::Unknown,)
        );
        assert_eq!(
            statement, "Trusted owner: could not be read back for this session",
            "the statement must degrade to the unknown form: {statement}"
        );
        assert_eq!(
            fake.session_gets.load(Ordering::SeqCst),
            2,
            "the unknown statement must perform no session GET"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_pairing_saves_with_a_two_session_get_budget_when_the_online_status_has_no_owner(
    ) -> TestResult {
        // Regression test for the saturation band: the per
        // session read window has room for exactly the two
        // session GETs this flow needs (the online wait and the
        // mandatory post-yes save recheck). The fake counts GETs
        // rather than denying reads past a budget, so the budget
        // is modelled by the exact count: with the online status
        // carrying no owner, any extra owner read back GET would
        // push the count to three and, in the real daemon, take
        // the slot the save recheck needs. The pairing must save
        // on exactly two GETs.
        let fake = Arc::new(FakeRest::new(None, "online"));
        fake.serve_identity_phone("6285553332222");
        fake.serve_bound_owner("+62 *** *** 2222");
        fake.omit_owner_for_first_gets(1);
        complete_pairing_result(&fake, "wizard-owner-two-get-budget", b"yes\n")
            .await
            .map_err(bx)?;
        assert_eq!(
            fake.session_gets.load(Ordering::SeqCst),
            2,
            "the pairing must save within a budget of exactly two session GETs"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_statement_from_the_status_owner_classifies_without_a_get_and_none_is_unknown(
    ) -> TestResult {
        // Fresh pairing: the status response that reported the
        // session online already carried the masked bound owner.
        // Classifying from that threaded value must perform no
        // session GET at all and must produce exactly the decided
        // statement for that owner. With no owner threaded, the
        // REST statement performs no GET either and degrades to
        // the unknown form.
        let fake = Arc::new(FakeRest::new(None, "online"));
        fake.serve_bound_owner("+62 *** *** 2222");
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(bx)?;
        let from_status = wizard_owner_statement(
            &backend,
            &sid,
            "6285553332222",
            Some("+62 *** *** 2222".to_owned()),
        )
        .await;
        assert_eq!(
            fake.session_gets.load(Ordering::SeqCst),
            0,
            "a status owner must classify without any owner read back GET"
        );
        assert_eq!(
            from_status,
            wizard::trusted_owner_statement_decided(
                "6285553332222",
                &wizard::BoundOwner::Known("+62 *** *** 2222".to_owned()),
            )
        );
        let from_none = wizard_owner_statement(&backend, &sid, "6285553332222", None).await;
        assert_eq!(
            fake.session_gets.load(Ordering::SeqCst),
            0,
            "a missing status owner must classify without any session GET"
        );
        assert_eq!(
            from_none,
            wizard::trusted_owner_statement_decided("6285553332222", &wizard::BoundOwner::Unknown,)
        );
        assert_eq!(
            from_none, "Trusted owner: could not be read back for this session",
            "the statement must degrade to the unknown form: {from_none}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_statement_from_the_status_owner_names_the_earlier_bound_owner_on_repair(
    ) -> TestResult {
        // Re-pair: the online status response names the owner
        // bound by the earlier pairing (first bind wins), not the
        // account that just paired. The statement threaded from
        // that value names the earlier owner and performs no
        // session GET.
        let fake = Arc::new(FakeRest::new(None, "online"));
        fake.serve_bound_owner("+62 *** *** 1111");
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(bx)?;
        let statement = wizard_owner_statement(
            &backend,
            &sid,
            "6285553332222",
            Some("+62 *** *** 1111".to_owned()),
        )
        .await;
        assert_eq!(fake.session_gets.load(Ordering::SeqCst), 0);
        // The exact Earlier statement: a different masked owner
        // classifies as Earlier, never as Known, so the statement
        // must match the decided Earlier form byte for byte.
        assert_eq!(
            statement,
            wizard::trusted_owner_statement_decided(
                "6285553332222",
                &wizard::BoundOwner::Earlier("+62 *** *** 1111".to_owned()),
            )
        );
        assert!(
            statement.contains("already bound to this session"),
            "the statement must state the earlier binding: {statement}"
        );
        assert!(
            statement.contains("+62 *** *** 1111"),
            "the statement must name the bound owner: {statement}"
        );
        assert!(
            !statement.contains("6285553332222"),
            "the statement must not name the just paired account as the trusted owner: {statement}"
        );
        assert!(
            !statement.contains("paired account itself"),
            "the statement must not claim the paired account is the owner: {statement}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_statement_names_the_earlier_bound_owner_on_repair() -> TestResult {
        // A session whose trusted owner is already bound to account
        // A (6281112221111, reported masked by the daemon) is
        // re-paired with a different account B (6285553332222). The
        // bind is first bind wins, so A stays the trusted owner;
        // the statement the wizard prints at its save step must
        // name A, never present B as the trusted owner.
        let fake = Arc::new(FakeRest::new(None, "online"));
        fake.serve_identity_phone("6285553332222");
        fake.serve_bound_owner("+62 *** *** 1111");
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(bx)?;
        let (number, _) = backend.own_identity(&sid).await.map_err(bx)?;
        assert_eq!(number, "6285553332222");
        let statement =
            wizard_owner_statement(&backend, &sid, &number, Some("+62 *** *** 1111".to_owned()))
                .await;
        // The exact Earlier statement: a different masked owner
        // classifies as Earlier, never as Known, so the statement
        // must match the decided Earlier form byte for byte.
        assert_eq!(
            statement,
            wizard::trusted_owner_statement_decided(
                &number,
                &wizard::BoundOwner::Earlier("+62 *** *** 1111".to_owned()),
            )
        );
        assert!(
            statement.contains("already bound to this session"),
            "the statement must state the earlier binding: {statement}"
        );
        assert!(
            statement.contains("+62 *** *** 1111"),
            "the statement must name the bound owner: {statement}"
        );
        assert!(
            !statement.contains("6285553332222"),
            "the statement must not name the just paired account as the trusted owner: {statement}"
        );
        assert!(
            !statement.contains("paired account itself"),
            "the statement must not claim the paired account is the owner: {statement}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_statement_rest_fresh_pairing_names_the_masked_owner_without_a_sameness_claim(
    ) -> TestResult {
        // A fresh pairing through the REST backend: no owner was
        // bound before, and the bound owner reported in the
        // online status response matches the
        // paired account's masked form. The REST surface reports
        // the owner masked only, and a mask match is not proof of
        // the same account, so the statement names the
        // bound owner exactly as read back, masked, with no claim
        // that it is the paired account (the read back and the
        // bind are not serialized, so a different account sharing
        // the mask can be bound in between). The paired account
        // statement is reserved for the local backend's exact
        // full number comparison.
        let fake = Arc::new(FakeRest::new(None, "online"));
        fake.serve_identity_phone("6285553332222");
        fake.serve_bound_owner("+62 *** *** 2222");
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(bx)?;
        let statement = wizard_owner_statement(
            &backend,
            &sid,
            "6285553332222",
            Some("+62 *** *** 2222".to_owned()),
        )
        .await;
        assert_eq!(
            statement,
            wizard::trusted_owner_statement_decided(
                "6285553332222",
                &wizard::BoundOwner::Known("+62 *** *** 2222".to_owned()),
            )
        );
        assert!(
            statement.contains("+62 *** *** 2222"),
            "the statement must name the bound owner as read back: {statement}"
        );
        assert!(
            !statement.contains("6285553332222"),
            "the statement must not name the paired account in full: {statement}"
        );
        assert!(
            !statement.contains("paired account itself"),
            "the statement must not claim the paired account is the owner: {statement}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_statement_rest_concurrent_bind_with_the_same_mask_names_no_paired_account(
    ) -> TestResult {
        // The masked owner race: inside the interval before this
        // wizard's own bind lands, another pairing on the same
        // session binds account A (62877772222). This wizard then
        // pairs account B (6285553332222). A and B are different
        // numbers with the same masked form (+62 *** *** 2222),
        // and the bind is first bind wins, so A stays the trusted
        // owner. The statement must name the bound owner as read
        // back (masked), with no claim that it is the paired
        // account; it must never present B as the trusted owner.
        let fake = Arc::new(FakeRest::new(None, "online"));
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(bx)?;
        // A concurrent pairing binds account A, whose masked form
        // the session now reports.
        fake.serve_bound_owner("+62 *** *** 2222");
        // This wizard pairs account B, a different number that
        // shares A's masked form.
        fake.serve_identity_phone("6285553332222");
        let (number, _) = backend.own_identity(&sid).await.map_err(bx)?;
        assert_eq!(number, "6285553332222");
        let statement =
            wizard_owner_statement(&backend, &sid, &number, Some("+62 *** *** 2222".to_owned()))
                .await;
        // The exact Known statement: a matching mask classifies
        // as Known, never as Earlier, so the statement must match
        // the decided Known form byte for byte.
        assert_eq!(
            statement,
            wizard::trusted_owner_statement_decided(
                &number,
                &wizard::BoundOwner::Known("+62 *** *** 2222".to_owned()),
            )
        );
        assert!(
            !statement.contains("already bound to this session"),
            "the statement must not classify the bound owner as an earlier, \
             different account: {statement}"
        );
        assert!(
            statement.contains("+62 *** *** 2222"),
            "the statement must name the bound owner as read back: {statement}"
        );
        assert!(
            !statement.contains("6285553332222"),
            "the statement must not name the just paired account as the trusted owner: {statement}"
        );
        assert!(
            !statement.contains("paired account itself"),
            "the statement must not claim the paired account is the owner: {statement}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_statement_local_repair_names_the_bound_owner() -> TestResult {
        // The same re-pair through the in-process backend: owner A
        // is bound in the store, account B just paired, and the
        // statement must name A in full (a local read may show the
        // full number), never B.
        let cli = Cli {
            json: false,
            data_dir: Some(guard_temp_dir("wizard-owner-local-repair")),
            api_url: None,
            token: None,
            command: None,
        };
        let daemon = Daemon::start(daemon_config(&cli, Adapter::Fake))
            .await
            .map_err(bx)?;
        let sid = SessionId::new("main").map_err(bx)?;
        daemon
            .create_session(&Caller::Local, sid.clone(), false)
            .map_err(bx)?;
        let owner_a = Jid::parse("6281112221111@s.whatsapp.net").map_err(bx)?;
        daemon
            .store()
            .bind_owner(&sid, &owner_a, None)
            .map_err(bx)?;
        let backend = PairBackend::Local(daemon.clone());
        let statement = wizard_owner_statement(&backend, &sid, "6285553332222", None).await;
        daemon.shutdown().await;
        // The exact Earlier statement: a different bound owner
        // classifies as Earlier, never as Known, so the statement
        // must match the decided Earlier form byte for byte.
        assert_eq!(
            statement,
            wizard::trusted_owner_statement_decided(
                "6285553332222",
                &wizard::BoundOwner::Earlier("+6281112221111".to_owned()),
            )
        );
        assert!(
            statement.contains("already bound to this session"),
            "the statement must state the earlier binding: {statement}"
        );
        assert!(
            statement.contains("+6281112221111"),
            "the statement must name the bound owner: {statement}"
        );
        assert!(
            !statement.contains("6285553332222"),
            "the statement must not name the just paired account as the trusted owner: {statement}"
        );
        assert!(
            !statement.contains("paired account itself"),
            "the statement must not claim the paired account is the owner: {statement}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_statement_local_owner_change_names_the_bound_owner_without_a_pairing_claim(
    ) -> TestResult {
        // Regression test: the bound owner was set by a confirmed
        // local owner change (`session owner-set`), not by any
        // pairing. Owner A is bound at pairing, a local user then
        // changes the owner to account C, and a later pairing of
        // account B reads C back. The read back is identical to
        // first bind retention, so the statement must name C
        // without claiming C was bound by an earlier pairing.
        let cli = Cli {
            json: false,
            data_dir: Some(guard_temp_dir("wizard-owner-local-change")),
            api_url: None,
            token: None,
            command: None,
        };
        let daemon = Daemon::start(daemon_config(&cli, Adapter::Fake))
            .await
            .map_err(bx)?;
        let sid = SessionId::new("main").map_err(bx)?;
        daemon
            .create_session(&Caller::Local, sid.clone(), false)
            .map_err(bx)?;
        let owner_a = Jid::parse("6281112221111@s.whatsapp.net").map_err(bx)?;
        daemon
            .store()
            .bind_owner(&sid, &owner_a, None)
            .map_err(bx)?;
        let owner_c = Jid::parse("6283334445555@s.whatsapp.net").map_err(bx)?;
        daemon
            .set_owner(
                &Caller::Local,
                &sid,
                &owner_c,
                &Confirmation::InteractiveLocal,
            )
            .map_err(bx)?;
        let backend = PairBackend::Local(daemon.clone());
        let statement = wizard_owner_statement(&backend, &sid, "6285553332222", None).await;
        daemon.shutdown().await;
        assert!(
            statement.contains("+6283334445555"),
            "the statement must name the bound owner: {statement}"
        );
        assert!(
            statement.contains("already bound to this session"),
            "the statement must state the binding without a history claim: {statement}"
        );
        assert!(
            !statement.contains("earlier pairing"),
            "the statement must not claim the owner was bound by a pairing: {statement}"
        );
        assert!(
            !statement.contains("6285553332222"),
            "the statement must not name the just paired account as the trusted owner: {statement}"
        );
        assert!(
            !statement.contains("paired account itself"),
            "the statement must not claim the paired account is the owner: {statement}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_statement_local_fresh_pairing_is_the_paired_account() -> TestResult {
        // The store bind at link time bound the account that just
        // paired, so the local statement is the long standing one,
        // byte for byte.
        let cli = Cli {
            json: false,
            data_dir: Some(guard_temp_dir("wizard-owner-local-fresh")),
            api_url: None,
            token: None,
            command: None,
        };
        let daemon = Daemon::start(daemon_config(&cli, Adapter::Fake))
            .await
            .map_err(bx)?;
        let sid = SessionId::new("main").map_err(bx)?;
        daemon
            .create_session(&Caller::Local, sid.clone(), false)
            .map_err(bx)?;
        let paired = Jid::parse("6285553332222@s.whatsapp.net").map_err(bx)?;
        daemon.store().bind_owner(&sid, &paired, None).map_err(bx)?;
        let backend = PairBackend::Local(daemon.clone());
        let statement = wizard_owner_statement(&backend, &sid, "6285553332222", None).await;
        daemon.shutdown().await;
        assert_eq!(statement, wizard::trusted_owner_statement("6285553332222"));
        Ok(())
    }

    #[tokio::test]
    async fn wizard_statement_local_device_suffixed_paired_number_is_the_paired_account(
    ) -> TestResult {
        // The adapter reports the paired account from a device
        // JID, so the number that reaches the wizard still carries
        // the device suffix (6285553332222:5). The suffix is not
        // part of the account number: the statement must classify
        // the fresh pairing as the paired account and name the
        // bare number, exactly as for a number without a suffix.
        let cli = Cli {
            json: false,
            data_dir: Some(guard_temp_dir("wizard-owner-local-device-suffix")),
            api_url: None,
            token: None,
            command: None,
        };
        let daemon = Daemon::start(daemon_config(&cli, Adapter::Fake))
            .await
            .map_err(bx)?;
        let sid = SessionId::new("main").map_err(bx)?;
        daemon
            .create_session(&Caller::Local, sid.clone(), false)
            .map_err(bx)?;
        let paired = Jid::parse("6285553332222@s.whatsapp.net").map_err(bx)?;
        daemon.store().bind_owner(&sid, &paired, None).map_err(bx)?;
        let backend = PairBackend::Local(daemon.clone());
        let statement = wizard_owner_statement(&backend, &sid, "6285553332222:5", None).await;
        daemon.shutdown().await;
        assert_eq!(statement, wizard::trusted_owner_statement("6285553332222"));
        assert!(statement.contains("+6285553332222"), "{statement}");
        assert!(!statement.contains("62855533322225"), "{statement}");
        Ok(())
    }

    #[tokio::test]
    async fn wizard_statement_rest_device_suffixed_paired_number_matches_the_bound_owner_mask(
    ) -> TestResult {
        // The same device suffixed number through the REST
        // backend: the identity endpoint reports the phone with
        // its device suffix, and the bound owner reported in the
        // online status response matches
        // the bare number's masked form. The suffix must not
        // corrupt the mask built from the paired number, so the
        // statement is the masked known owner statement, not an
        // earlier different owner.
        let fake = Arc::new(FakeRest::new(None, "online"));
        fake.serve_identity_phone("6285553332222:5");
        fake.serve_bound_owner("+62 *** *** 2222");
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("main").map_err(bx)?;
        let (number, _) = backend.own_identity(&sid).await.map_err(bx)?;
        assert_eq!(number, "6285553332222");
        let statement =
            wizard_owner_statement(&backend, &sid, &number, Some("+62 *** *** 2222".to_owned()))
                .await;
        assert_eq!(
            statement,
            wizard::trusted_owner_statement_decided(
                "6285553332222",
                &wizard::BoundOwner::Known("+62 *** *** 2222".to_owned()),
            )
        );
        assert!(!statement.contains("already bound"), "{statement}");
        Ok(())
    }

    #[test]
    fn local_owner_phone_strips_a_device_suffix_from_the_explicit_phone() -> TestResult {
        // UpstreamAdapter::own_info supplies jid.user_part() as
        // the phone, which keeps the device suffix of a device
        // JID. The wizard presentation must be the bare account
        // number, as the JID fallback path already produces.
        let info = OwnInfo {
            jid: Jid::parse("6285553332222:5@s.whatsapp.net").map_err(bx)?,
            lid: None,
            name: None,
            phone: Some("6285553332222:5".to_owned()),
        };
        assert_eq!(local_owner_phone(&info).map_err(bx)?, "6285553332222");
        let plain = OwnInfo {
            jid: Jid::parse("6285553332222@s.whatsapp.net").map_err(bx)?,
            lid: None,
            name: None,
            phone: Some("6285553332222".to_owned()),
        };
        assert_eq!(local_owner_phone(&plain).map_err(bx)?, "6285553332222");
        Ok(())
    }

    #[tokio::test]
    async fn wizard_statement_local_unknown_number_names_only_the_bound_owner() -> TestResult {
        // The paired account number could not be read (empty), so
        // the statement must not classify the bound owner as an
        // earlier, different account: it names the bound owner
        // with no sameness claim either way.
        let cli = Cli {
            json: false,
            data_dir: Some(guard_temp_dir("wizard-owner-local-unknown")),
            api_url: None,
            token: None,
            command: None,
        };
        let daemon = Daemon::start(daemon_config(&cli, Adapter::Fake))
            .await
            .map_err(bx)?;
        let sid = SessionId::new("main").map_err(bx)?;
        daemon
            .create_session(&Caller::Local, sid.clone(), false)
            .map_err(bx)?;
        let owner_a = Jid::parse("6281112221111@s.whatsapp.net").map_err(bx)?;
        daemon
            .store()
            .bind_owner(&sid, &owner_a, None)
            .map_err(bx)?;
        let backend = PairBackend::Local(daemon.clone());
        let statement = wizard_owner_statement(&backend, &sid, "", None).await;
        daemon.shutdown().await;
        // The exact Known statement for the bound owner: an empty
        // paired number classifies as Known, never as Earlier, so
        // the statement must match the decided Known form byte for
        // byte and must not carry the Earlier marker.
        assert_eq!(
            statement,
            wizard::trusted_owner_statement_decided(
                "",
                &wizard::BoundOwner::Known("+6281112221111".to_owned()),
            )
        );
        assert_eq!(
            statement,
            "Trusted owner: +6281112221111 (only a local user can change this later)"
        );
        assert!(
            statement.contains("+6281112221111"),
            "the statement must name the bound owner: {statement}"
        );
        assert!(
            !statement.contains("already bound to this session"),
            "the statement must not classify the bound owner as an earlier, \
             different account: {statement}"
        );
        assert!(
            !statement.contains("earlier pairing"),
            "the statement must not claim a different account paired: {statement}"
        );
        assert!(
            !statement.contains("paired account itself"),
            "the statement must not claim the paired account is the owner: {statement}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_save_reprompts_after_a_stray_empty_line() -> TestResult {
        // Regression test for the owner report of 5 Dec 2026: the
        // wizard reached step 3 with the account linked, the typed
        // confirmation did not land as the first line the wizard read
        // (a stray empty line ahead of it), and the one-shot read
        // aborted with "session not confirmed", discarding a session
        // whose device had linked successfully.
        let fake = Arc::new(FakeRest::new(None, "online"));
        complete_pairing_result(&fake, "wizard-save-stray", b"\nyes\n")
            .await
            .map_err(bx)?;
        Ok(())
    }

    #[tokio::test]
    async fn wizard_save_eof_error_names_what_happened() -> TestResult {
        // The driving harness closed the input before any answer
        // arrived. The error must say the input ended, not the bare
        // "session not confirmed" that left the user with no idea
        // what the wizard actually read.
        let fake = Arc::new(FakeRest::new(None, "online"));
        let err = match complete_pairing_result(&fake, "wizard-save-eof", b"").await {
            Ok(()) => return Err("end of input saved the session".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_REJECTED);
        assert!(
            err.message.contains("input ended"),
            "the error must name the end of input: {}",
            err.message
        );
        assert!(
            err.message.contains("nothing was saved"),
            "the error must keep the not saved consequence: {}",
            err.message
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_save_attempts_error_shows_the_last_answer() -> TestResult {
        // Bounded attempts, then an error that shows what was read
        // last, so a mistyped answer is debuggable from the message
        // alone.
        let fake = Arc::new(FakeRest::new(None, "online"));
        let err = match complete_pairing_result(&fake, "wizard-save-attempts", b"no\nnope\nnah\n")
            .await
        {
            Ok(()) => return Err("three wrong answers saved the session".into()),
            Err(err) => err,
        };
        assert_eq!(err.code, EXIT_REJECTED);
        assert!(
            err.message.contains("after 3 attempts"),
            "the error must name the bounded attempts: {}",
            err.message
        );
        assert!(
            err.message.contains("\"nah\""),
            "the error must show the last answer read: {}",
            err.message
        );
        Ok(())
    }

    #[tokio::test]
    async fn wizard_save_rechecks_the_state_after_the_yes() -> TestResult {
        // The session state flaps right after the confirmation (a
        // reconnect reads "connecting" for a moment). The save must
        // poll the state again after the yes instead of trusting the
        // one read from before the prompt: the scripted GETs are the
        // online wait, the identity fallback read, then two
        // "connecting" reads and back to "online" for the recheck.
        let fake = Arc::new(FakeRest::new(None, "online"));
        fake.script_states(&["online", "online", "connecting", "connecting", "online"]);
        complete_pairing_result(&fake, "wizard-save-recheck", b"yes\n")
            .await
            .map_err(bx)?;
        assert!(
            fake.session_gets.load(Ordering::SeqCst) >= 5,
            "the save must poll the state again after the yes, saw {} session GETs",
            fake.session_gets.load(Ordering::SeqCst)
        );
        Ok(())
    }

    #[tokio::test]
    async fn rest_client_refuses_https_without_a_daemon_certificate() -> TestResult {
        let dir = guard_temp_dir("https-cert");
        let cli_for = |api_url: &str| Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: Some(api_url.to_owned()),
            token: None,
            command: None,
        };
        // Construction is lazy now: building the Rest value must not
        // refuse, so a local-only command can dispatch first. The
        // refusal moves to the first REST use, with the same error.
        let rest = Rest::new(&cli_for("https://127.0.0.1:9741")).map_err(bx)?;
        let err = match rest.client() {
            Ok(_) => {
                return Err("an HTTPS client was built without a daemon certificate".into());
            }
            Err(err) => err,
        };
        assert!(
            err.message.contains("no daemon certificate was found"),
            "the refusal must name the missing certificate: {}",
            err.message
        );
        // Plain HTTP loopback never needs a certificate: the first
        // REST use reaches a test-owned fake daemon and answers.
        let fake = Arc::new(FakeRest::new(None, "online"));
        let base = spawn_fake_rest(&fake).await?;
        let http = Rest::new(&cli_for(&base)).map_err(bx)?;
        http.require_daemon().await.map_err(bx)?;
        // Once the daemon certificate exists, the HTTPS client builds
        // and pins it as its trust root.
        let _ = tls::ensure_tls_material(&dir, "127.0.0.1:9741").map_err(bx)?;
        let rest = Rest::new(&cli_for("https://127.0.0.1:9741")).map_err(bx)?;
        let _ = rest.client().map_err(bx)?;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn rest_client_retries_a_failed_build_after_the_certificate_appears() -> TestResult {
        // A failed client build must not stick to the handle: the
        // menu autostart waits for a daemon that creates its
        // certificate after the first probe, so the next use has to
        // see the fresh outcome.
        let dir = guard_temp_dir("b41-retry-cert");
        let cli = Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: Some("https://127.0.0.1:9741".to_owned()),
            token: None,
            command: None,
        };
        let rest = Rest::new(&cli).map_err(bx)?;
        assert!(
            rest.client().is_err(),
            "no certificate exists yet, so the first build must refuse"
        );
        let _ = tls::ensure_tls_material(&dir, "127.0.0.1:9741").map_err(bx)?;
        let _ = rest.client().map_err(bx)?;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_remove_keeps_the_certificate_error() -> TestResult {
        // `session remove` rewrites a down daemon into its own
        // message, but a client build failure (a missing daemon
        // certificate) must reach the operator unchanged, with the
        // general exit code rather than the no-daemon one.
        let dir = guard_temp_dir("b41-remove-cert");
        let cli = Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: Some("https://127.0.0.1:9741".to_owned()),
            token: None,
            command: Some(Command::Session {
                action: SessionCommand::Remove {
                    id: "main".to_owned(),
                    yes: true,
                    retained_dir: false,
                },
            }),
        };
        let result = run(&cli).await;
        let err = match result {
            Ok(()) => {
                return Err("session remove must fail without a daemon certificate".into());
            }
            Err(err) => err,
        };
        assert!(
            err.message.contains("no daemon certificate was found"),
            "session remove must keep the certificate refusal: {}",
            err.message
        );
        assert_eq!(
            err.code, EXIT_GENERAL,
            "the certificate refusal keeps the general exit code: {}",
            err.message
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn rest_health_reports_a_failed_build_distinctly_from_a_down_daemon() -> TestResult {
        // The probe behind the local fallback must tell a client
        // build failure apart from a down daemon: only the first
        // leaves the daemon state unknown.
        let dir = guard_temp_dir("b41-health");
        let cli_for = |api_url: &str| Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: Some(api_url.to_owned()),
            token: None,
            command: None,
        };
        let rest = Rest::new(&cli_for("https://127.0.0.1:9741")).map_err(bx)?;
        assert!(
            matches!(rest.health().await, RestHealth::Unknown(_)),
            "an HTTPS client without a certificate must report an unknown daemon, not a down one"
        );
        let fake = Arc::new(FakeRest::new(None, "online"));
        let base = spawn_fake_rest(&fake).await?;
        let http = Rest::new(&cli_for(&base)).map_err(bx)?;
        assert!(
            matches!(http.health().await, RestHealth::Up),
            "a fake daemon answering health must report up"
        );
        // Only a refused connection means down: a port nothing
        // listens on reports Down.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        drop(listener);
        let closed = Rest::new(&cli_for(&format!("http://127.0.0.1:{port}"))).map_err(bx)?;
        assert!(
            matches!(closed.health().await, RestHealth::Down),
            "a refused connection must report a down daemon"
        );
        // A TLS handshake that fails against a running plain-HTTP
        // server leaves the daemon state unknown, not down.
        let _ = tls::ensure_tls_material(&dir, "127.0.0.1:9741").map_err(bx)?;
        let https_base = base.replacen("http://", "https://", 1);
        let tls = Rest::new(&cli_for(&https_base)).map_err(bx)?;
        assert!(
            matches!(tls.health().await, RestHealth::Unknown(_)),
            "a failed TLS handshake against a running server must report an unknown daemon, not a down one"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn fallback_owner_display_masks_only_when_the_daemon_state_is_unknown() -> TestResult {
        let owner = Jid::parse("15550100009@s.whatsapp.net").map_err(bx)?;
        assert_eq!(
            fallback_owner_display(&owner, true),
            "15550100009@s.whatsapp.net",
            "a daemon known to be stopped keeps the full local owner view"
        );
        let masked = fallback_owner_display(&owner, false);
        assert_eq!(masked, owner.masked());
        assert!(
            !masked.contains("15550100009"),
            "an unknown daemon state must mask the owner number: {masked}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn session_status_reports_the_build_error_when_the_local_registry_misses() -> TestResult {
        // With an HTTPS API URL and no daemon certificate, a status
        // lookup for a session the local registry does not hold must
        // report the client build error, not a "not found": the
        // daemon may hold the session.
        let dir = guard_temp_dir("b41-status-miss");
        let cli = Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: Some("https://127.0.0.1:9741".to_owned()),
            token: None,
            command: Some(Command::Session {
                action: SessionCommand::Status {
                    id: "main".to_owned(),
                },
            }),
        };
        let result = run(&cli).await;
        let err = match result {
            Ok(()) => {
                return Err("session status must fail without a daemon certificate".into());
            }
            Err(err) => err,
        };
        assert!(
            err.message.contains("no daemon certificate was found"),
            "session status must keep the certificate refusal instead of a local not-found: {}",
            err.message
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_owner_absent_session_reports_the_probe_error() -> TestResult {
        // With an HTTPS API URL and no daemon certificate, an owner
        // lookup for a session the local registry does not hold must
        // report the client build error, not a "not bound yet": the
        // daemon may hold the session and its owner.
        let dir = guard_temp_dir("b41-owner-miss");
        let cli = Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: Some("https://127.0.0.1:9741".to_owned()),
            token: None,
            command: Some(Command::Session {
                action: SessionCommand::Owner {
                    id: "main".to_owned(),
                },
            }),
        };
        let result = run(&cli).await;
        let err = match result {
            Ok(()) => {
                return Err("session owner must fail without a daemon certificate".into());
            }
            Err(err) => err,
        };
        assert!(
            err.message.contains("no daemon certificate was found"),
            "session owner must keep the certificate refusal instead of a local not-bound answer: {}",
            err.message
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn session_owner_existing_unbound_session_keeps_its_result() -> TestResult {
        // The probe error is only for a missing local session: a
        // session the registry holds, without an owner, keeps the
        // unbound result even when the daemon state is unverified.
        let dir = guard_temp_dir("b41-owner-unbound");
        let sid = SessionId::new("main").map_err(bx)?;
        {
            let store = Store::open(&dir.join("whandlr.db")).map_err(bx)?;
            store.register_session(&sid, false).map_err(bx)?;
        }
        let cli = Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: Some("https://127.0.0.1:9741".to_owned()),
            token: None,
            command: Some(Command::Session {
                action: SessionCommand::Owner {
                    id: "main".to_owned(),
                },
            }),
        };
        run(&cli).await.map_err(bx)?;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn local_only_token_create_skips_the_rest_client_build() -> TestResult {
        // B41: with an HTTPS API URL and no daemon certificate in the
        // data dir, building the REST client refuses. A local-only
        // command must never build it, so token creation completes.
        let dir = guard_temp_dir("b41-token-create");
        let cli = Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: Some("https://127.0.0.1:9741".to_owned()),
            token: None,
            command: Some(Command::Token {
                action: TokenCommand::Create {
                    scope: TokenScope::Admin,
                    session: None,
                    save_cli: false,
                },
            }),
        };
        run(&cli).await.map_err(bx)?;
        assert!(
            dir.join("whandlr.db").exists(),
            "token creation must reach the local store"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn owner_set_reaches_its_own_gates_without_a_daemon_certificate() -> TestResult {
        // B41, the reported shape: `session owner-set` is local-only,
        // so with an HTTPS API URL and no daemon certificate it must
        // reach its own gates instead of failing while building the
        // REST client before dispatch. The JSON gate is the first of
        // its own gates, so the test uses it: it runs before the
        // interactive-terminal check, which keeps the test
        // independent of the test process stdin (a terminal run would
        // otherwise reach the confirmation prompt and hang).
        let dir = guard_temp_dir("b41-owner-set");
        let cli = Cli {
            json: true,
            data_dir: Some(dir.clone()),
            api_url: Some("https://127.0.0.1:9741".to_owned()),
            token: None,
            command: Some(Command::Session {
                action: SessionCommand::OwnerSet {
                    id: "main".to_owned(),
                    phone: "15550100009".to_owned(),
                },
            }),
        };
        let err = match run(&cli).await {
            Ok(()) => {
                return Err("owner-set must fail in JSON mode".into());
            }
            Err(err) => err,
        };
        assert!(
            !err.message.contains("no daemon certificate was found"),
            "owner-set must not fail building the REST client: {}",
            err.message
        );
        assert!(
            err.message.contains("does not support --json"),
            "owner-set must reach its JSON gate: {}",
            err.message
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn rest_commands_still_refuse_https_without_a_daemon_certificate() -> TestResult {
        // Control for B41: a command that needs the daemon must keep
        // the exact certificate refusal, at its first REST use.
        let dir = guard_temp_dir("b41-rest-control");
        let cli_for = |command: Command| Cli {
            json: false,
            data_dir: Some(dir.clone()),
            api_url: Some("https://127.0.0.1:9741".to_owned()),
            token: None,
            command: Some(command),
        };
        let result = run(&cli_for(Command::Session {
            action: SessionCommand::Start {
                id: "main".to_owned(),
            },
        }))
        .await;
        let err = match result {
            Ok(()) => {
                return Err("session start must fail without a daemon certificate".into());
            }
            Err(err) => err,
        };
        assert!(
            err.message.contains("no daemon certificate was found"),
            "session start must keep the certificate refusal: {}",
            err.message
        );
        let result = run(&cli_for(Command::Chats {
            action: ChatsCommand::List {
                session: "main".to_owned(),
                only_unread: false,
                query: None,
                limit: 100,
                cursor: None,
            },
        }))
        .await;
        let err = match result {
            Ok(()) => {
                return Err("chats list must fail without a daemon certificate".into());
            }
            Err(err) => err,
        };
        assert!(
            err.message.contains("no daemon certificate was found"),
            "chats list must keep the certificate refusal: {}",
            err.message
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn rest_create_strict_accepts_a_new_session_id() -> TestResult {
        let fake = Arc::new(FakeRest::new(Some("dup-one"), "pairing"));
        let base = spawn_fake_rest(&fake).await?;
        let backend = PairBackend::Rest(rest_at(base));
        let sid = SessionId::new("fresh-one").map_err(bx)?;
        backend.create_strict(&sid, true).await.map_err(bx)?;
        assert_eq!(fake.creates.load(Ordering::SeqCst), 1);
        assert!(fake.strict_seen.load(Ordering::SeqCst));
        Ok(())
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match run(&cli).await {
        Ok(()) => Ok(()),
        Err(err) => {
            if cli.json {
                println!(
                    "{}",
                    json!({
                        "ok": false,
                        "error": { "code": err.code, "message": err.message },
                    })
                );
            } else {
                // A bounded write, only for the owner-set
                // cancellation rejection: stderr can be a pipe a
                // launcher stopped draining, and a synchronous
                // write would wait indefinitely even after the
                // work (and the audit) returned. The message is
                // lost if stderr is stalled, but the exit code
                // still reaches the launcher. Other errors keep
                // the synchronous write, so they still explain
                // themselves before exiting.
                #[cfg(unix)]
                {
                    if err.bounded {
                        write_stderr_bounded(&format!("error: {}", err.message));
                    } else {
                        eprintln!("error: {}", err.message);
                    }
                }
                #[cfg(not(unix))]
                eprintln!("error: {}", err.message);
            }
            std::process::exit(err.code);
        }
    }
}
