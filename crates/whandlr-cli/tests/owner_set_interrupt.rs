//! End to end test for the `session owner-set` interruption audit:
//! Ctrl-C at the confirmation prompt must exit rejected, leave the
//! owner unchanged, and write exactly one denial audit row. This
//! lives in tests/ (not a unit test) so the built CLI binary is
//! available through `CARGO_BIN_EXE_whandlr`: the unit-test
//! harness does not build it, so deriving its path from the test
//! executable fails in CI.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use whandlr_core::{Jid, SessionId};
use whandlr_store::Store;

/// A test temporary directory, removed on drop, so an
/// assertion failure mid-test cannot leave the seeded
/// database behind. Created exclusively: the directory must
/// not exist yet, so a stale fixture from an earlier run is
/// never reused.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn path(&self) -> &PathBuf {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn temp_dir(label: &str) -> TempDir {
    // A unique suffix per attempt: the process id plus the
    // clock, retried a few times on collision.
    let base = std::env::temp_dir();
    for attempt in 0..10 {
        let dir = base.join(format!(
            "whandlr-cli-{label}-{}-{}-{attempt}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ));
        match std::fs::create_dir(&dir) {
            Ok(()) => return TempDir { path: dir },
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("create temp dir {dir:?} failed: {e}"),
        }
    }
    panic!("could not create a unique temp dir for {label}");
}

/// A forked test child and its PTY master, cleaned up on drop:
/// the child is killed and reaped if it has not been already,
/// so a failing assertion cannot leave a child or a master
/// behind. A successful waitpid is recorded so cleanup cannot
/// signal a reused PID.
struct PtyChild {
    pid: libc::pid_t,
    master: libc::c_int,
    reaped: bool,
}

impl PtyChild {
    fn new(pid: libc::pid_t, master: libc::c_int) -> Self {
        Self {
            pid,
            master,
            reaped: false,
        }
    }

    fn mark_reaped(&mut self) {
        self.reaped = true;
    }
}

impl Drop for PtyChild {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.master);
            if !self.reaped {
                libc::kill(self.pid, libc::SIGKILL);
                libc::waitpid(self.pid, std::ptr::null_mut(), 0);
            }
        }
    }
}

#[test]
fn owner_set_interrupt_audits_through_the_cli() {
    let dir = temp_dir("owner-set-pty-interrupt");
    let db = dir.path().join("whandlr.db");
    let sid = SessionId::new("owner-set-pty-interrupt").expect("session id");
    let old = Jid::parse("15550100001@s.whatsapp.net").expect("old owner");
    {
        let store = Store::open(&db).expect("open store");
        store
            .register_session(&sid, false)
            .expect("register session");
        store.set_owner(&sid, &old, None).expect("set owner");
    }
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
    // Everything the child touches is built before the fork:
    // only async-signal-safe calls may run between fork and
    // exec, and the child must never return into test code.
    let args: Vec<std::ffi::CString> = [
        env!("CARGO_BIN_EXE_whandlr").to_string(),
        "--data-dir".to_string(),
        dir.path().to_string_lossy().into_owned(),
        "session".to_string(),
        "owner-set".to_string(),
        sid.as_str().to_string(),
        "15550100009".to_string(),
    ]
    .into_iter()
    .map(|arg| std::ffi::CString::new(arg).expect("arg without a nul byte"))
    .collect();
    let mut argv: Vec<*const libc::c_char> = args.iter().map(|arg| arg.as_ptr()).collect();
    argv.push(std::ptr::null_mut());
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "forking the test child failed");
    if pid == 0 {
        unsafe {
            libc::setsid();
            libc::dup2(slave, libc::STDIN_FILENO);
            libc::dup2(slave, libc::STDOUT_FILENO);
            libc::dup2(slave, libc::STDERR_FILENO);
            libc::ioctl(slave, libc::TIOCSCTTY, 0);
            // Put the child in the foreground of its terminal:
            // the interrupt character written to the master only
            // reaches a process group in the foreground.
            if libc::tcsetpgrp(slave, libc::getpid()) != 0 {
                libc::_exit(126);
            }
            libc::close(master);
            libc::close(slave);
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = libc::SIG_DFL;
            libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
            let Some(&prog) = argv.first() else {
                libc::_exit(127);
            };
            libc::execv(prog, argv.as_ptr());
            libc::_exit(127);
        }
    }
    unsafe {
        libc::close(slave);
    }
    let mut child = PtyChild::new(pid, master);
    let mut output: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 256];
    let prompt = b"Type the new owner number to confirm:";
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !output.windows(prompt.len()).any(|w| w == prompt.as_slice()) {
        assert!(
            std::time::Instant::now() <= deadline,
            "the prompt did not appear within 10 seconds"
        );
        let mut pfd = libc::pollfd {
            fd: child.master,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, 100) };
        if ready > 0 && pfd.revents & libc::POLLIN != 0 {
            let read = unsafe { libc::read(child.master, chunk.as_mut_ptr().cast(), chunk.len()) };
            if read > 0 {
                if let Some(bytes) = chunk.get(..read as usize) {
                    output.extend_from_slice(bytes);
                }
            }
        }
    }
    // Send Ctrl-C through the pty, not a process-directed
    // signal: the interrupt character only reaches the child
    // through its controlling terminal and foreground group,
    // so this proves the terminal delivery path, not just
    // the signal handler.
    assert_eq!(
        unsafe { libc::write(child.master, [0x03u8].as_ptr().cast(), 1) },
        1,
        "writing the interrupt character to the pty failed"
    );
    // A fresh deadline for the exit: the startup deadline may
    // be nearly spent by the time the prompt appears.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut status = 0;
    let waited = loop {
        let done = unsafe { libc::waitpid(child.pid, &mut status, libc::WNOHANG) };
        if done == child.pid {
            break true;
        }
        if std::time::Instant::now() > deadline {
            break false;
        }
        // Drain the master while waiting: the child writes its
        // rejection before exiting, and unread output can block
        // its exit (and be lost when the slave closes) on some
        // platforms. Keep the post-exit drain for trailing bytes.
        let mut pfd = libc::pollfd {
            fd: child.master,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut pfd, 1, 0) } > 0 && pfd.revents & libc::POLLIN != 0 {
            let read = unsafe { libc::read(child.master, chunk.as_mut_ptr().cast(), chunk.len()) };
            if read > 0 {
                if let Some(bytes) = chunk.get(..read as usize) {
                    output.extend_from_slice(bytes);
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    if !waited {
        // The child guard kills and reaps the child on drop.
        panic!("the CLI did not exit within 10 seconds of SIGINT");
    }
    child.mark_reaped();
    // Drain what the child printed after the prompt: the
    // rejection message proves the interruption path ran, not
    // the typed-mismatch path, which prints a different
    // cancellation message.
    let drain_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() <= drain_deadline {
        let mut pfd = libc::pollfd {
            fd: child.master,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, 100) };
        if ready <= 0 || pfd.revents & libc::POLLIN == 0 {
            break;
        }
        let read = unsafe { libc::read(child.master, chunk.as_mut_ptr().cast(), chunk.len()) };
        if read <= 0 {
            break;
        }
        if let Some(bytes) = chunk.get(..read as usize) {
            output.extend_from_slice(bytes);
        }
    }
    let printed = String::from_utf8_lossy(&output);
    // The interruption diagnostic is best-effort: the CLI
    // waits at most 100 ms for the stderr worker, so a loaded
    // runner may not schedule it in time, and the command can
    // correctly exit 4 with one denial and no message. Do not
    // require it. The cancellation is proved deterministically
    // instead: only Ctrl-C was sent through the pty, no typed
    // line, so a typed mismatch is impossible, and exit 4 with
    // exactly one denial row below confirms the interruption
    // path. If a diagnostic was captured, it must still not be
    // the mismatch message.
    assert!(
        !printed.contains("owner change cancelled: the typed number did not match"),
        "the child must not report a typed mismatch, got: {printed}"
    );
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 4,
        "Ctrl-C at the prompt must exit rejected (4), got status {status}"
    );
    let store = Store::open(&db).expect("reopen store");
    assert_eq!(
        store.owner_jid(&sid).expect("read owner"),
        Some(old),
        "a cancelled owner change must not move the owner"
    );
    let rows = store.list_audit(Some(&sid), 100).expect("list audit");
    let denials: Vec<_> = rows
        .iter()
        .filter(|row| row.action == "owner_change" && row.decision == "deny")
        .collect();
    assert_eq!(
        denials.len(),
        1,
        "Ctrl-C at the prompt must write exactly one denial row, wrote {}",
        denials.len()
    );
    assert_eq!(
        denials[0].session,
        sid.as_str(),
        "the denial must name the seeded session"
    );
    drop(store);
}

/// A forked test child plus the parent ends of its terminal and
/// stdout pipe, cleaned up on drop like `PtyChild`.
struct BlockedStdoutChild {
    pid: libc::pid_t,
    master: libc::c_int,
    stdout_read: libc::c_int,
    reaped: bool,
}

impl Drop for BlockedStdoutChild {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.master);
            libc::close(self.stdout_read);
            if !self.reaped {
                libc::kill(self.pid, libc::SIGKILL);
                libc::waitpid(self.pid, std::ptr::null_mut(), 0);
            }
        }
    }
}

/// Whether some thread of the child is blocked in `write(1, ..)`:
/// the header write to the full stdout pipe. Linux exposes the
/// in-flight syscall per thread under /proc; elsewhere there is
/// no such probe and the caller falls back to a settle wait.
#[cfg(target_os = "linux")]
fn child_blocked_writing_stdout(pid: libc::pid_t) -> bool {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return false;
    };
    for task in tasks.flatten() {
        let Ok(syscall) = std::fs::read_to_string(task.path().join("syscall")) else {
            continue;
        };
        let mut fields = syscall.split_whitespace();
        // write is syscall 1 on both x86_64 and aarch64; the
        // first argument is the descriptor, printed in hex.
        if fields.next() == Some("1") && fields.next() == Some("0x1") {
            return true;
        }
    }
    false
}

#[cfg(not(target_os = "linux"))]
fn child_blocked_writing_stdout(_pid: libc::pid_t) -> bool {
    false
}

#[test]
fn owner_set_interrupt_during_blocked_header_write_audits_through_the_cli() {
    // The prompt header prints before the confirmation line is
    // read. With stdout a full pipe the header write blocks; a
    // Ctrl-C there must still cancel with a denial audit row
    // instead of killing the process unaudited, so the SIGINT
    // guard has to cover the header write itself.
    let dir = temp_dir("owner-set-blocked-header");
    let db = dir.path().join("whandlr.db");
    let sid = SessionId::new("owner-set-blocked-header").expect("session id");
    let old = Jid::parse("15550100001@s.whatsapp.net").expect("old owner");
    {
        let store = Store::open(&db).expect("open store");
        store
            .register_session(&sid, false)
            .expect("register session");
        store.set_owner(&sid, &old, None).expect("set owner");
    }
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
    let mut pipe_fds = [0; 2];
    assert_eq!(
        unsafe { libc::pipe(pipe_fds.as_mut_ptr()) },
        0,
        "creating the stdout pipe failed"
    );
    let [stdout_read, stdout_write] = pipe_fds;
    // Fill the pipe completely so the child's first stdout
    // write blocks: shrink it to one page where the platform
    // allows, then write nonblocking until it refuses more.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::fcntl(stdout_write, libc::F_SETPIPE_SZ, 4096);
    }
    let flags = unsafe { libc::fcntl(stdout_write, libc::F_GETFL) };
    assert!(flags >= 0, "reading the pipe flags failed");
    assert_eq!(
        unsafe { libc::fcntl(stdout_write, libc::F_SETFL, flags | libc::O_NONBLOCK) },
        0,
        "setting the pipe nonblocking failed"
    );
    let filler = [b'x'; 4096];
    loop {
        let written =
            unsafe { libc::write(stdout_write, filler.as_ptr().cast(), filler.len()) };
        if written < 0 {
            assert_eq!(
                std::io::Error::last_os_error().kind(),
                std::io::ErrorKind::WouldBlock,
                "filling the stdout pipe failed"
            );
            break;
        }
    }
    // The child inherits the file status flags, so the write
    // end goes back to blocking before the fork: its header
    // write must stall in the kernel, not fail with EAGAIN.
    assert_eq!(
        unsafe { libc::fcntl(stdout_write, libc::F_SETFL, flags) },
        0,
        "restoring the pipe flags failed"
    );
    let args: Vec<std::ffi::CString> = [
        env!("CARGO_BIN_EXE_whandlr").to_string(),
        "--data-dir".to_string(),
        dir.path().to_string_lossy().into_owned(),
        "session".to_string(),
        "owner-set".to_string(),
        sid.as_str().to_string(),
        "15550100009".to_string(),
    ]
    .into_iter()
    .map(|arg| std::ffi::CString::new(arg).expect("arg without a nul byte"))
    .collect();
    let mut argv: Vec<*const libc::c_char> = args.iter().map(|arg| arg.as_ptr()).collect();
    argv.push(std::ptr::null_mut());
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "forking the test child failed");
    if pid == 0 {
        unsafe {
            libc::setsid();
            libc::dup2(slave, libc::STDIN_FILENO);
            libc::dup2(stdout_write, libc::STDOUT_FILENO);
            libc::dup2(slave, libc::STDERR_FILENO);
            libc::close(master);
            libc::close(slave);
            libc::close(stdout_read);
            libc::close(stdout_write);
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = libc::SIG_DFL;
            libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
            let Some(&prog) = argv.first() else {
                libc::_exit(127);
            };
            libc::execv(prog, argv.as_ptr());
            libc::_exit(127);
        }
    }
    unsafe {
        libc::close(slave);
        libc::close(stdout_write);
    }
    let mut child = BlockedStdoutChild {
        pid,
        master,
        stdout_read,
        reaped: false,
    };
    // Wait until the header write is actually blocked, so the
    // signal lands inside it and not during startup: on Linux
    // the in-flight write syscall is the proof; elsewhere a
    // settle wait plus a still-running child is the closest
    // probe. The stdout pipe is never drained.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut blocked = false;
    while std::time::Instant::now() <= deadline {
        if child_blocked_writing_stdout(child.pid) {
            blocked = true;
            break;
        }
        let mut status = 0;
        let done = unsafe { libc::waitpid(child.pid, &mut status, libc::WNOHANG) };
        assert_ne!(
            done, child.pid,
            "the CLI exited before its header write blocked, status {status}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    #[cfg(not(target_os = "linux"))]
    if !blocked {
        std::thread::sleep(std::time::Duration::from_secs(2));
        blocked = true;
    }
    assert!(blocked, "the header write did not block within 10 seconds");
    assert_eq!(
        unsafe { libc::kill(child.pid, libc::SIGINT) },
        0,
        "sending SIGINT to the child failed"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut status = 0;
    let waited = loop {
        let done = unsafe { libc::waitpid(child.pid, &mut status, libc::WNOHANG) };
        if done == child.pid {
            break true;
        }
        if std::time::Instant::now() > deadline {
            break false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    if !waited {
        panic!("the CLI did not exit within 10 seconds of SIGINT during the header write");
    }
    child.reaped = true;
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 4,
        "SIGINT during the blocked header write must exit rejected (4), got status {status}"
    );
    let store = Store::open(&db).expect("reopen store");
    assert_eq!(
        store.owner_jid(&sid).expect("read owner"),
        Some(old),
        "a cancelled owner change must not move the owner"
    );
    let rows = store.list_audit(Some(&sid), 100).expect("list audit");
    let denials: Vec<_> = rows
        .iter()
        .filter(|row| row.action == "owner_change" && row.decision == "deny")
        .collect();
    assert_eq!(
        denials.len(),
        1,
        "SIGINT during the blocked header write must write exactly one denial row, wrote {}",
        denials.len()
    );
    drop(store);
}
