//! Regression tests for `whandlr session owner` offline display.
//!
//! The offline branch reads the bound owner straight from the local
//! store. It must only show the full number when no local daemon is
//! running: a daemon on a custom port reads as unreachable over REST
//! (a wrong `--api-url` fails the health check) while its lock is
//! still held, so an unreachable daemon must never be treated as a
//! stopped one. With the lock held the owner must come back masked,
//! the way the online path already shows it; with no lock and no
//! live pid the full number is still shown, as before.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use fs2::FileExt;
use whandlr_core::{Jid, SessionId};
use whandlr_store::Store;

const SESSION: &str = "owner-leak";
const OWNER_JID: &str = "15550100009@s.whatsapp.net";
const OWNER_MASKED: &str = "+15 *** *** 0009";

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "whandlr-cli-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn bind_owner(dir: &Path) {
    let store = Store::open(&dir.join("whandlr.db")).expect("open store");
    let sid = SessionId::new(SESSION).expect("session id");
    let owner = Jid::parse(OWNER_JID).expect("owner jid");
    store.set_owner(&sid, &owner, None).expect("bind owner");
}

/// Reserve an ephemeral loopback port without listening on it.
/// Connections are refused, so the health check fails and the
/// command takes its offline branch, while the held socket keeps
/// a parallel test from binding the same port and answering.
/// A hard-coded port could have a real service behind it on
/// some hosts.
#[cfg(unix)]
fn reserve_closed_port() -> (u16, std::os::fd::OwnedFd) {
    use std::os::fd::FromRawFd;
    // SAFETY: plain libc socket calls on a fresh descriptor; the
    // descriptor is owned by the returned OwnedFd on success and
    // closed on every failure path.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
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
            panic!("bind ephemeral port: {err}");
        }
        let mut bound: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if libc::getsockname(fd, (&raw mut bound).cast::<libc::sockaddr>(), &raw mut len) != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            panic!("getsockname: {err}");
        }
        (
            u16::from_be(bound.sin_port),
            std::os::fd::OwnedFd::from_raw_fd(fd),
        )
    }
}

#[cfg(not(unix))]
fn reserve_closed_port() -> (u16, ()) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("listener addr").port();
    drop(listener);
    (port, ())
}

fn run(dir: &Path, json: bool, args: &[&str]) -> Output {
    let (port, _reserved) = reserve_closed_port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_whandlr"));
    command.arg("--data-dir").arg(dir);
    command
        .arg("--api-url")
        .arg(format!("http://127.0.0.1:{port}"));
    if json {
        command.arg("--json");
    }
    command.args(args);
    command.output().expect("run whandlr")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn offline_owner_is_masked_while_the_daemon_lock_is_held() {
    let dir = temp_dir("owner-lock-held");
    bind_owner(&dir);
    {
        // Hold daemon.lock exactly the way Daemon::start does. The
        // child process opens the same file separately, so the held
        // lock reads as a running daemon from its side too.
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("daemon.lock"))
            .expect("open daemon.lock");
        lock_file.try_lock_exclusive().expect("hold the lock");

        let text = run(&dir, false, &["session", "owner", SESSION]);
        assert!(
            text.status.success(),
            "text run failed: {}",
            stdout_text(&text)
        );
        let text_out = stdout_text(&text);
        assert!(
            !text_out.contains("15550100009"),
            "full owner must not leak with the daemon lock held: {text_out}"
        );
        assert!(
            text_out.contains(OWNER_MASKED),
            "masked owner must still be shown: {text_out}"
        );

        let json = run(&dir, true, &["session", "owner", SESSION]);
        assert!(
            json.status.success(),
            "json run failed: {}",
            stdout_text(&json)
        );
        let json_out = stdout_text(&json);
        assert!(
            !json_out.contains("15550100009"),
            "full owner must not leak in json with the daemon lock held: {json_out}"
        );
        let value: serde_json::Value =
            serde_json::from_str(json_out.trim()).expect("parse json output");
        assert_eq!(value["data"]["owner_jid"].as_str(), Some(OWNER_MASKED));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn offline_owner_is_full_when_no_daemon_is_running() {
    let dir = temp_dir("owner-no-daemon");
    bind_owner(&dir);

    let text = run(&dir, false, &["session", "owner", SESSION]);
    assert!(
        text.status.success(),
        "text run failed: {}",
        stdout_text(&text)
    );
    assert!(
        stdout_text(&text).contains(OWNER_JID),
        "full owner is still shown with the daemon stopped: {}",
        stdout_text(&text)
    );

    let json = run(&dir, true, &["session", "owner", SESSION]);
    assert!(
        json.status.success(),
        "json run failed: {}",
        stdout_text(&json)
    );
    let value: serde_json::Value =
        serde_json::from_str(stdout_text(&json).trim()).expect("parse json output");
    assert_eq!(value["data"]["owner_jid"].as_str(), Some(OWNER_JID));
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn offline_owner_is_masked_when_the_lock_cannot_be_judged() {
    // A lock file that exists yet cannot be judged, here a symlink
    // the guarded open refuses, does not prove the daemon is
    // stopped: the owner must stay masked exactly as when the lock
    // is held. No pid file is present, so the pid side reads as
    // not running and the lock state alone decides this.
    let dir = temp_dir("owner-lock-indeterminate");
    bind_owner(&dir);
    // A self-referential symlink inside the test directory: opening
    // it fails with too many levels of symbolic links regardless of
    // the test user's privileges, and it creates no file outside the
    // temporary directory. An absolute target would let a privileged
    // test user create the target and acquire the lock there.
    std::os::unix::fs::symlink("daemon.lock", dir.join("daemon.lock")).expect("link daemon.lock");

    let text = run(&dir, false, &["session", "owner", SESSION]);
    assert!(
        text.status.success(),
        "text run failed: {}",
        stdout_text(&text)
    );
    let text_out = stdout_text(&text);
    assert!(
        !text_out.contains("15550100009"),
        "full owner must not leak when the lock cannot be judged: {text_out}"
    );
    assert!(
        text_out.contains(OWNER_MASKED),
        "masked owner must still be shown: {text_out}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
