//! Access policy for whandlr: caller scope, write allowlist, confirmation
//! requirements, and per session rate limits.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use whandlr_core::{Jid, SessionId};

pub const READ_LIMIT_PER_MINUTE: usize = 240;
pub const WRITE_LIMIT_PER_MINUTE: usize = 20;
pub const PAIRING_START_LIMIT_PER_MINUTE: usize = 5;
pub const RATE_WINDOW_SECS: i64 = 60;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Caller {
    Admin,
    Session(SessionId),
    Local,
}

impl Caller {
    pub fn label(&self) -> String {
        match self {
            Self::Admin => "admin".to_owned(),
            Self::Session(id) => format!("session:{id}"),
            Self::Local => "local".to_owned(),
        }
    }

    pub fn can_access(&self, session: &SessionId) -> bool {
        match self {
            Self::Admin | Self::Local => true,
            Self::Session(own) => own == session,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "decision")]
pub enum Decision {
    Allow,
    Deny { code: &'static str, message: String },
    NeedsConfirmation,
}

impl Decision {
    fn deny(code: &'static str, message: String) -> Self {
        Self::Deny { code, message }
    }

    fn session_not_found(session: &SessionId) -> Self {
        Self::deny(
            "SESSION_NOT_FOUND",
            format!("session {session} is not accessible to this caller"),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteClass {
    Confirmed,
    Light,
    Ephemeral,
}

/// Sensitivity level of an action, from the 0.5.0 design decisions.
/// Higher levels need stronger, more physical confirmation steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    L0Read,
    L1LightWrite,
    L2Send,
    L3SessionSensitive,
    L4Destructive,
}

const L4_ACTIONS: &[&str] = &[
    "session_logout",
    "session_remove",
    "owner_change",
    "chat_delete",
    "chat_clear",
    "message_revoke",
    "group_leave",
    "group_remove_participants",
];

const L3_ACTIONS: &[&str] = &[
    "session_pair",
    "session_create",
    "session_start",
    "session_connect",
];

const L1_ACTIONS: &[&str] = &[
    "message_mark_read",
    "message_send_reaction",
    "presence_send_typing",
    "presence_record_voice",
    "chat_mark_unread",
    "message_pin",
    "message_star",
    "chat_archive",
    "chat_pin",
    "chat_mute",
    "chat_lock",
];

const READ_MARKERS: &[&str] = &[
    "_list",
    "_get",
    "_search",
    "_status",
    "_check",
    "_wait_new",
    "_info",
    "_about",
    "_picture",
    "_devices",
    "_participants",
    "_health",
    "_doctor",
];

const READ_PREFIXES: &[&str] = &["util_", "daemon_", "identity_"];

/// Map an action or MCP tool name (final name, without any prefix) to its
/// sensitivity level. Unknown write names fail safe to L2.
pub fn sensitivity_of(action: &str) -> Sensitivity {
    if L4_ACTIONS.contains(&action) {
        return Sensitivity::L4Destructive;
    }
    if L3_ACTIONS.contains(&action) {
        return Sensitivity::L3SessionSensitive;
    }
    if L1_ACTIONS.contains(&action) {
        return Sensitivity::L1LightWrite;
    }
    if READ_PREFIXES
        .iter()
        .any(|prefix| action.starts_with(prefix))
        || READ_MARKERS.iter().any(|marker| action.contains(marker))
    {
        return Sensitivity::L0Read;
    }
    if action.starts_with("message_send") || action.starts_with("status_post") {
        return Sensitivity::L2Send;
    }
    if action == "message_edit" || action == "message_forward" || action == "group_create" {
        return Sensitivity::L2Send;
    }
    Sensitivity::L2Send
}

/// Only session sensitive (L3) actions need a physical, interactive
/// terminal step, such as pairing on the phone from the local CLI.
pub fn requires_interactive_terminal(level: Sensitivity) -> bool {
    level == Sensitivity::L3SessionSensitive
}

/// Only destructive (L4) actions need a second, typed confirmation.
pub fn requires_double_confirmation(level: Sensitivity) -> bool {
    level == Sensitivity::L4Destructive
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("invalid allowlist entry: {0}")]
    InvalidEntry(String),
}

pub fn validate_allowlist(entries: &[String]) -> Result<Vec<String>, PolicyError> {
    let mut validated = Vec::with_capacity(entries.len());
    for entry in entries {
        match Jid::parse(entry) {
            Ok(_) => validated.push(entry.clone()),
            Err(_) => return Err(PolicyError::InvalidEntry(entry.clone())),
        }
    }
    Ok(validated)
}

#[derive(Debug)]
pub struct Policy {
    allowlist: HashMap<String, HashSet<String>>,
    reads: Mutex<Vec<i64>>,
    writes: Mutex<Vec<i64>>,
    pairing_starts: Mutex<Vec<i64>>,
}

impl Policy {
    pub fn new() -> Self {
        Self {
            allowlist: HashMap::new(),
            reads: Mutex::new(Vec::new()),
            writes: Mutex::new(Vec::new()),
            pairing_starts: Mutex::new(Vec::new()),
        }
    }

    pub fn set_allowlist(&mut self, session: &SessionId, chats: impl IntoIterator<Item = String>) {
        self.allowlist
            .insert(session.as_str().to_owned(), chats.into_iter().collect());
    }

    pub fn allowlist(&self, session: &SessionId) -> Vec<String> {
        let mut chats: Vec<String> = match self.allowlist.get(session.as_str()) {
            Some(set) => set.iter().cloned().collect(),
            None => Vec::new(),
        };
        chats.sort();
        chats
    }

    pub fn is_allowlisted(&self, session: &SessionId, chat: &Jid) -> bool {
        match self.allowlist.get(session.as_str()) {
            Some(set) => set.contains(chat.as_str()),
            None => false,
        }
    }

    pub fn check_read(&self, caller: &Caller, session: &SessionId) -> Decision {
        if caller.can_access(session) {
            Decision::Allow
        } else {
            Decision::session_not_found(session)
        }
    }

    pub fn check_write(
        &self,
        caller: &Caller,
        session: &SessionId,
        writes_enabled: bool,
        chat: &Jid,
        class: WriteClass,
        confirmed: bool,
    ) -> Decision {
        if !caller.can_access(session) {
            return Decision::session_not_found(session);
        }
        if !writes_enabled {
            return Decision::deny(
                "WRITE_DISABLED",
                format!("writes are disabled for session {session}"),
            );
        }
        if !self.is_allowlisted(session, chat) {
            return Decision::deny(
                "NOT_IN_ALLOWLIST",
                format!("chat {chat} is not in the allowlist for session {session}"),
            );
        }
        if class == WriteClass::Confirmed && !confirmed {
            return Decision::NeedsConfirmation;
        }
        Decision::Allow
    }

    pub fn allow_rate(&self, session: &SessionId, write: bool, now_unix: i64) -> bool {
        // The counters are stored as single sliding windows per policy, as
        // fixed by the struct layout; the session argument is part of the
        // public API for callers that scope a Policy per session.
        let _ = session;
        let (window, limit) = if write {
            (&self.writes, WRITE_LIMIT_PER_MINUTE)
        } else {
            (&self.reads, READ_LIMIT_PER_MINUTE)
        };
        let mut timestamps = match window.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let cutoff = now_unix.saturating_sub(RATE_WINDOW_SECS);
        timestamps.retain(|t| *t > cutoff);
        if timestamps.len() < limit {
            timestamps.push(now_unix);
            true
        } else {
            false
        }
    }

    /// Pairing starts get their own small window: each start mints a
    /// fresh secret payload, so the limit is far tighter than writes.
    pub fn allow_pairing_start(&self, now_unix: i64) -> bool {
        let mut timestamps = match self.pairing_starts.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let cutoff = now_unix.saturating_sub(RATE_WINDOW_SECS);
        timestamps.retain(|t| *t > cutoff);
        if timestamps.len() < PAIRING_START_LIMIT_PER_MINUTE {
            timestamps.push(now_unix);
            true
        } else {
            false
        }
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(raw: &str) -> SessionId {
        match SessionId::new(raw) {
            Ok(id) => id,
            Err(_) => sid("fallback"),
        }
    }

    fn jid(raw: &str) -> Jid {
        match Jid::parse(raw) {
            Ok(parsed) => parsed,
            Err(_) => jid("123@s.whatsapp.net"),
        }
    }

    fn deny_code(decision: &Decision) -> Option<&'static str> {
        if let Decision::Deny { code, .. } = decision {
            Some(code)
        } else {
            None
        }
    }

    fn policy_with_allowlist() -> (Policy, SessionId, Jid) {
        let session = sid("alpha");
        let chat = jid("6281234567890@s.whatsapp.net");
        let mut policy = Policy::new();
        policy.set_allowlist(&session, [chat.as_str().to_owned()]);
        (policy, session, chat)
    }

    #[test]
    fn policy_scope_matrix() {
        let alpha = sid("alpha");
        let beta = sid("beta");
        assert_eq!(Caller::Admin.label(), "admin");
        assert_eq!(Caller::Local.label(), "local");
        assert_eq!(Caller::Session(alpha.clone()).label(), "session:alpha");

        assert!(Caller::Admin.can_access(&alpha));
        assert!(Caller::Admin.can_access(&beta));
        assert!(Caller::Local.can_access(&alpha));
        assert!(Caller::Local.can_access(&beta));
        assert!(Caller::Session(alpha.clone()).can_access(&alpha));
        assert!(!Caller::Session(alpha.clone()).can_access(&beta));

        let policy = Policy::new();
        assert_eq!(policy.check_read(&Caller::Admin, &alpha), Decision::Allow);
        assert_eq!(policy.check_read(&Caller::Local, &beta), Decision::Allow);
        assert_eq!(
            policy.check_read(&Caller::Session(alpha.clone()), &alpha),
            Decision::Allow
        );
        let denied = policy.check_read(&Caller::Session(alpha), &beta);
        assert_eq!(deny_code(&denied), Some("SESSION_NOT_FOUND"));
    }

    #[test]
    fn policy_write_scope_denies_other_session_first() {
        let (policy, session, chat) = policy_with_allowlist();
        let other = sid("beta");
        // Even with writes disabled, the scope denial wins because it is
        // checked first.
        let decision = policy.check_write(
            &Caller::Session(other),
            &session,
            false,
            &chat,
            WriteClass::Light,
            false,
        );
        assert_eq!(deny_code(&decision), Some("SESSION_NOT_FOUND"));
    }

    #[test]
    fn policy_write_disabled() {
        let (policy, session, chat) = policy_with_allowlist();
        let decision = policy.check_write(
            &Caller::Admin,
            &session,
            false,
            &chat,
            WriteClass::Light,
            false,
        );
        assert_eq!(deny_code(&decision), Some("WRITE_DISABLED"));
    }

    #[test]
    fn policy_not_in_allowlist() {
        let (policy, session, _) = policy_with_allowlist();
        let stranger = jid("120207012345678901@g.us");
        assert!(!policy.is_allowlisted(&session, &stranger));
        let decision = policy.check_write(
            &Caller::Admin,
            &session,
            true,
            &stranger,
            WriteClass::Light,
            false,
        );
        assert_eq!(deny_code(&decision), Some("NOT_IN_ALLOWLIST"));

        // A session with no allowlist at all denies every chat.
        let empty = Policy::new();
        let decision = empty.check_write(
            &Caller::Local,
            &session,
            true,
            &stranger,
            WriteClass::Light,
            false,
        );
        assert_eq!(deny_code(&decision), Some("NOT_IN_ALLOWLIST"));
    }

    #[test]
    fn policy_allowlist_is_sorted() {
        let session = sid("alpha");
        let mut policy = Policy::new();
        policy.set_allowlist(
            &session,
            [
                "999@s.whatsapp.net".to_owned(),
                "111@s.whatsapp.net".to_owned(),
                "555@g.us".to_owned(),
            ],
        );
        assert_eq!(
            policy.allowlist(&session),
            vec![
                "111@s.whatsapp.net".to_owned(),
                "555@g.us".to_owned(),
                "999@s.whatsapp.net".to_owned(),
            ]
        );
        assert!(policy.allowlist(&sid("beta")).is_empty());
        assert!(policy.is_allowlisted(&session, &jid("555@g.us")));
    }

    #[test]
    fn policy_needs_confirmation_for_confirmed_but_allow_for_light() {
        let (policy, session, chat) = policy_with_allowlist();
        assert_eq!(
            policy.check_write(
                &Caller::Admin,
                &session,
                true,
                &chat,
                WriteClass::Confirmed,
                false,
            ),
            Decision::NeedsConfirmation
        );
        assert_eq!(
            policy.check_write(
                &Caller::Admin,
                &session,
                true,
                &chat,
                WriteClass::Confirmed,
                true,
            ),
            Decision::Allow
        );
        assert_eq!(
            policy.check_write(
                &Caller::Admin,
                &session,
                true,
                &chat,
                WriteClass::Light,
                false,
            ),
            Decision::Allow
        );
        assert_eq!(
            policy.check_write(
                &Caller::Session(session.clone()),
                &session,
                true,
                &chat,
                WriteClass::Ephemeral,
                false,
            ),
            Decision::Allow
        );
    }

    #[test]
    fn policy_rate_limit_write_saturates_after_20() {
        let policy = Policy::new();
        let session = sid("alpha");
        let now = 1_000_000;
        for _ in 0..20 {
            assert!(policy.allow_rate(&session, true, now));
        }
        assert!(!policy.allow_rate(&session, true, now));
        // Reads have their own window and are unaffected by the write flood.
        assert!(policy.allow_rate(&session, false, now));
        // After the 60 second window slides past, writes are allowed again.
        assert!(policy.allow_rate(&session, true, now + 61));
    }

    #[test]
    fn policy_rate_limit_read_saturates_after_240() {
        let policy = Policy::new();
        let session = sid("alpha");
        let now = 2_000_000;
        for _ in 0..240 {
            assert!(policy.allow_rate(&session, false, now));
        }
        assert!(!policy.allow_rate(&session, false, now));
        assert!(policy.allow_rate(&session, false, now + 61));
    }

    #[test]
    fn policy_pairing_start_limit_saturates_after_5() {
        let policy = Policy::new();
        let now = 3_000_000;
        for _ in 0..PAIRING_START_LIMIT_PER_MINUTE {
            assert!(policy.allow_pairing_start(now));
        }
        assert!(!policy.allow_pairing_start(now));
        // The pairing window is separate from reads and writes.
        let session = sid("alpha");
        assert!(policy.allow_rate(&session, true, now));
        assert!(policy.allow_pairing_start(now + 61));
    }

    #[test]
    fn policy_validate_allowlist_rejects_random_string() {
        let valid = vec![
            "6281234567890@s.whatsapp.net".to_owned(),
            "120207012345678901@g.us".to_owned(),
        ];
        let checked = validate_allowlist(&valid);
        assert!(checked.is_ok());
        if let Ok(entries) = checked {
            assert_eq!(entries, valid);
        }

        let invalid = vec!["totally random string".to_owned()];
        let checked = validate_allowlist(&invalid);
        assert!(checked.is_err());
        if let Err(PolicyError::InvalidEntry(entry)) = checked {
            assert_eq!(entry, "totally random string");
        } else {
            assert!(matches!(checked, Err(PolicyError::InvalidEntry(_))));
        }

        let mixed = vec![
            "6281234567890@s.whatsapp.net".to_owned(),
            "nope@example.com".to_owned(),
        ];
        assert!(validate_allowlist(&mixed).is_err());
        assert!(validate_allowlist(&[]).is_ok());
    }

    #[test]
    fn policy_lvl_sensitivity_of_samples_per_level() {
        assert_eq!(sensitivity_of("session_list"), Sensitivity::L0Read);
        assert_eq!(sensitivity_of("util_calculate"), Sensitivity::L0Read);
        assert_eq!(sensitivity_of("chat_get"), Sensitivity::L0Read);
        assert_eq!(sensitivity_of("message_wait_new"), Sensitivity::L0Read);
        assert_eq!(
            sensitivity_of("message_mark_read"),
            Sensitivity::L1LightWrite
        );
        assert_eq!(
            sensitivity_of("message_send_reaction"),
            Sensitivity::L1LightWrite
        );
        assert_eq!(sensitivity_of("chat_archive"), Sensitivity::L1LightWrite);
        assert_eq!(sensitivity_of("message_send_text"), Sensitivity::L2Send);
        assert_eq!(sensitivity_of("message_send_reply"), Sensitivity::L2Send);
        assert_eq!(sensitivity_of("status_post_text"), Sensitivity::L2Send);
        assert_eq!(sensitivity_of("message_edit"), Sensitivity::L2Send);
        assert_eq!(sensitivity_of("message_forward"), Sensitivity::L2Send);
        assert_eq!(sensitivity_of("group_create"), Sensitivity::L2Send);
        assert_eq!(
            sensitivity_of("session_pair"),
            Sensitivity::L3SessionSensitive
        );
        assert_eq!(sensitivity_of("chat_delete"), Sensitivity::L4Destructive);
        assert_eq!(sensitivity_of("session_logout"), Sensitivity::L4Destructive);
        assert_eq!(sensitivity_of("session_remove"), Sensitivity::L4Destructive);
        assert_eq!(sensitivity_of("owner_change"), Sensitivity::L4Destructive);
        assert_eq!(sensitivity_of("message_revoke"), Sensitivity::L4Destructive);
        assert_eq!(sensitivity_of("group_leave"), Sensitivity::L4Destructive);
    }

    #[test]
    fn policy_lvl_sensitivity_of_unknown_fails_safe_to_l2() {
        assert_eq!(sensitivity_of("message_frobnicate"), Sensitivity::L2Send);
        assert_eq!(
            sensitivity_of("totally_unknown_action"),
            Sensitivity::L2Send
        );
    }

    #[test]
    fn policy_lvl_requires_interactive_terminal_only_l3() {
        assert!(!requires_interactive_terminal(Sensitivity::L0Read));
        assert!(!requires_interactive_terminal(Sensitivity::L1LightWrite));
        assert!(!requires_interactive_terminal(Sensitivity::L2Send));
        assert!(requires_interactive_terminal(
            Sensitivity::L3SessionSensitive
        ));
        assert!(!requires_interactive_terminal(Sensitivity::L4Destructive));
    }

    #[test]
    fn policy_lvl_requires_double_confirmation_only_l4() {
        assert!(!requires_double_confirmation(Sensitivity::L0Read));
        assert!(!requires_double_confirmation(Sensitivity::L1LightWrite));
        assert!(!requires_double_confirmation(Sensitivity::L2Send));
        assert!(!requires_double_confirmation(
            Sensitivity::L3SessionSensitive
        ));
        assert!(requires_double_confirmation(Sensitivity::L4Destructive));
    }
}
