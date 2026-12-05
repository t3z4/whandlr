//! Pure helpers for the interactive pairing wizard.
//!
//! Pairing and other session sensitive (L3) work is only allowed from an
//! interactive local terminal, never from `--json` or a pipe. The helpers
//! here are pure and unit tested; the flow that uses them lives in main.rs.

/// Fail when the caller is not an interactive terminal.
pub fn ensure_interactive(is_tty: bool) -> Result<(), String> {
    if is_tty {
        Ok(())
    } else {
        Err("this action is L3 session sensitive: run it in an interactive terminal".to_owned())
    }
}

/// The wizard never runs in JSON mode.
pub fn wizard_rejects_json(json: bool) -> bool {
    json
}

fn trim_newline(input: &str) -> &str {
    input.trim_end_matches(['\n', '\r'])
}

/// True only for an exact typed `yes` (a trailing newline is ignored,
/// letter case and any other characters are not).
pub fn confirm_typed_yes(input: &str) -> bool {
    trim_newline(input) == "yes"
}

/// True only when the typed input is exactly `expected`.
pub fn confirm_type_name(input: &str, expected: &str) -> bool {
    trim_newline(input) == expected
}

/// The plain statement of the trusted owner shown at the wizard save
/// step, before the user types `yes`: pairing binds the paired
/// account itself as the trusted owner principal of the session.
/// `phone` is the paired account number, digits with or without a
/// leading `+`.
pub fn trusted_owner_statement(phone: &str) -> String {
    let digits: String = phone.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return "Trusted owner: the paired account itself (its number could not be read)"
            .to_owned();
    }
    format!(
        "Trusted owner: +{digits} (the paired account itself; only a local user can change this later)"
    )
}

/// The trusted owner the pairing completion flow read back from
/// the session after the pairing bind attempt, relative to the
/// account that was just paired. The bind is first bind wins, so
/// re-pairing a session that already has an owner bound leaves the
/// earlier owner in place, and the wizard statement must reflect
/// that instead of naming the just paired account.
pub enum BoundOwner {
    /// The just paired account is the bound owner.
    PairedAccount,
    /// A different account is the bound owner. The string is that
    /// owner's number as it may be shown in this local interactive
    /// context: the full number from a local read, or the masked
    /// form a token surface reports.
    Earlier(String),
    /// An owner is bound, shown in the string, but the read back
    /// cannot establish whether it is the account that just paired
    /// (the paired number itself is unknown, or a token surface
    /// only reports the owner masked, so a matching mask is not
    /// proof of the same account). The statement names the bound
    /// owner without claiming either way.
    Known(String),
    /// No bound owner could be read back for the session.
    Unknown,
}

/// What the read of the bound owner before a pairing started
/// found, as a token surface reports it. A failed read is kept
/// separate from a confirmed absence: after a failed read, a
/// matching mask after pairing proves nothing, because an owner
/// may have been bound all along. (After any read a matching
/// mask proves nothing on its own: the read and the bind are
/// not serialized, so an owner can be bound in between.)
pub enum PriorBoundOwner {
    /// The pre-pairing read failed; whether an owner was bound
    /// before this pairing is unknown.
    Unread,
    /// The pre-pairing read succeeded and no owner was bound.
    Unbound,
    /// The pre-pairing read succeeded and an owner was bound.
    Bound,
}

/// Classify the bound owner from the masked presentations a token
/// surface reports: `current_masked` is the bound owner read back
/// after pairing, `prior` what the pre-pairing read found, and
/// `paired_masked` the masked form of the account that just
/// paired. A mask keeps only the first two and last four digits,
/// so two different numbers can share a mask, and a matching mask
/// is never proof that the bound owner is the paired account: the
/// pre-pairing read and the bind at link time are not serialized,
/// so another pairing on the same session can bind a different
/// account that shares the mask inside that interval, and the
/// first bind wins. A masked match therefore classifies as
/// `Known` whatever the pre-pairing read found; `PairedAccount`
/// requires the exact full number comparison only a local read
/// can make. `prior` stays a parameter so the decision point
/// records what the pre-pairing read found, even though it can no
/// longer upgrade a masked match.
pub fn bound_owner_from_masked(
    paired_masked: Option<&str>,
    prior: &PriorBoundOwner,
    current_masked: Option<&str>,
) -> BoundOwner {
    let Some(current) = current_masked else {
        return BoundOwner::Unknown;
    };
    let Some(paired) = paired_masked else {
        return BoundOwner::Known(current.to_owned());
    };
    if current != paired {
        return BoundOwner::Earlier(current.to_owned());
    }
    let _ = prior;
    BoundOwner::Known(current.to_owned())
}

/// The trusted owner statement shown at the wizard save step,
/// decided from the bound owner read back after pairing. When the
/// just paired account is the bound owner the statement is exactly
/// `trusted_owner_statement`; when a different account is the bound
/// owner the statement names that account instead, without claiming
/// how it was bound (a pairing or a confirmed local owner change
/// read back the same), and when no bound owner could be read back
/// it names no account at all.
pub fn trusted_owner_statement_decided(paired_phone: &str, bound: &BoundOwner) -> String {
    match bound {
        BoundOwner::PairedAccount => trusted_owner_statement(paired_phone),
        BoundOwner::Earlier(shown) => format!(
            "Trusted owner: {shown} (already bound to this session; pairing a different account does not change it, only a local user can change it later)"
        ),
        BoundOwner::Known(shown) => format!(
            "Trusted owner: {shown} (only a local user can change this later)"
        ),
        BoundOwner::Unknown => {
            "Trusted owner: could not be read back for this session".to_owned()
        }
    }
}

/// Mask a phone number for non-interactive output: first 4 characters,
/// then `***`, then the last 3. Short values keep only their last 2
/// characters visible.
pub fn mask_phone(full: &str) -> String {
    let chars: Vec<char> = full.chars().collect();
    if chars.len() > 7 {
        let head: String = chars.iter().take(4).collect();
        let tail: String = chars.iter().skip(chars.len() - 3).collect();
        format!("{head}***{tail}")
    } else if chars.len() > 2 {
        let tail: String = chars.iter().skip(chars.len() - 2).collect();
        format!("***{tail}")
    } else {
        "***".to_owned()
    }
}

/// Human instructions for linking with a pairing code on the phone.
pub fn pairing_code_instructions(code: &str) -> String {
    format!(
        "Pairing code: {code}\n\
         On your phone, open WhatsApp > Settings > Linked devices > Link a device > \
         Link with phone number instead, then enter the code above."
    )
}

/// Render a QR payload as terminal text. An empty payload is an error.
pub fn render_qr_ascii(payload: &str) -> Result<String, String> {
    if payload.trim().is_empty() {
        return Err("cannot render an empty QR payload".to_owned());
    }
    let code = qrcode::QrCode::new(payload.as_bytes())
        .map_err(|e| format!("building the QR code failed: {e}"))?;
    Ok(code
        .render::<qrcode::render::unicode::Dense1x2>()
        .dark_color(qrcode::render::unicode::Dense1x2::Light)
        .light_color(qrcode::render::unicode::Dense1x2::Dark)
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wizard_rejects_non_tty() {
        assert!(ensure_interactive(false).is_err());
        assert_eq!(
            ensure_interactive(false).err(),
            Some(
                "this action is L3 session sensitive: run it in an interactive terminal".to_owned()
            )
        );
        assert!(ensure_interactive(true).is_ok());
    }

    #[test]
    fn wizard_json_rejected() {
        assert!(wizard_rejects_json(true));
        assert!(!wizard_rejects_json(false));
    }

    #[test]
    fn pair_rejects_non_tty_and_json() {
        // The top level `whandlr pair` command applies the same gates as
        // the pairing wizard, through these same helpers.
        assert!(ensure_interactive(false).is_err());
        assert_eq!(
            ensure_interactive(false).err(),
            Some(
                "this action is L3 session sensitive: run it in an interactive terminal".to_owned()
            )
        );
        assert!(wizard_rejects_json(true));
        assert!(ensure_interactive(true).is_ok());
        assert!(!wizard_rejects_json(false));
    }

    #[test]
    fn wizard_typed_yes_exact() {
        assert!(confirm_typed_yes("yes"));
        assert!(confirm_typed_yes("yes\n"));
        assert!(!confirm_typed_yes("Yes"));
        assert!(!confirm_typed_yes("y"));
        assert!(!confirm_typed_yes(""));
        assert!(!confirm_typed_yes("yes "));
        assert!(!confirm_typed_yes(" yes"));
    }

    #[test]
    fn wizard_type_name_exact() {
        assert!(confirm_type_name("main", "main"));
        assert!(confirm_type_name("main\n", "main"));
        assert!(!confirm_type_name("Main", "main"));
        assert!(!confirm_type_name("", "main"));
        assert!(!confirm_type_name("main ", "main"));
        assert!(!confirm_type_name("other", "main"));
    }

    #[test]
    fn wizard_trusted_owner_statement_shows_the_number() {
        let statement = trusted_owner_statement("6281234567890");
        assert!(statement.contains("+6281234567890"), "{statement}");
        assert!(statement.contains("paired account itself"), "{statement}");
        // A leading plus or spacing in the input does not double it.
        let statement = trusted_owner_statement("+62 812-3456-7890");
        assert!(statement.contains("+6281234567890"), "{statement}");
        assert!(!statement.contains("++"), "{statement}");
        // No readable number still states the binding, without one.
        let statement = trusted_owner_statement("");
        assert!(statement.contains("paired account itself"), "{statement}");
    }

    #[test]
    fn wizard_trusted_owner_statement_decided_from_the_bound_owner() {
        // The paired account is bound: the long standing statement,
        // byte for byte.
        assert_eq!(
            trusted_owner_statement_decided("6281234567890", &BoundOwner::PairedAccount),
            trusted_owner_statement("6281234567890")
        );
        // A different owner is bound: the statement names that
        // owner, in the presentation it was read back with (full
        // number from a local read, masked from a token surface),
        // and never claims the just paired account. It also makes
        // no claim about how the owner was bound: the read back
        // cannot tell a first bind at pairing from a confirmed
        // local owner change, so neither history may be stated.
        let statement = trusted_owner_statement_decided(
            "6285553332222",
            &BoundOwner::Earlier("+6281112221111".to_owned()),
        );
        assert!(statement.contains("+6281112221111"), "{statement}");
        assert!(
            statement.contains("already bound to this session"),
            "{statement}"
        );
        assert!(!statement.contains("6285553332222"), "{statement}");
        assert!(!statement.contains("paired account itself"), "{statement}");
        assert!(!statement.contains("earlier pairing"), "{statement}");
        let statement = trusted_owner_statement_decided(
            "6285553332222",
            &BoundOwner::Earlier("+62 *** *** 1111".to_owned()),
        );
        assert!(statement.contains("+62 *** *** 1111"), "{statement}");
        assert!(
            statement.contains("already bound to this session"),
            "{statement}"
        );
        assert!(!statement.contains("6285553332222"), "{statement}");
        assert!(!statement.contains("paired account itself"), "{statement}");
        assert!(!statement.contains("earlier pairing"), "{statement}");
        // Nothing read back: no account is named as the owner,
        // and the statement does not claim the session is unbound
        // either, since the read itself may have failed while an
        // owner is bound.
        let statement = trusted_owner_statement_decided("6285553332222", &BoundOwner::Unknown);
        assert!(!statement.contains("6285553332222"), "{statement}");
        assert!(!statement.contains("paired account itself"), "{statement}");
        assert!(!statement.contains("not bound"), "{statement}");
        // A bound owner whose sameness with the paired account
        // cannot be established: named as read back, with no claim
        // that it is, or is not, the paired account.
        let statement =
            trusted_owner_statement_decided("", &BoundOwner::Known("+6281112221111".to_owned()));
        assert!(statement.contains("+6281112221111"), "{statement}");
        assert!(!statement.contains("earlier pairing"), "{statement}");
        assert!(!statement.contains("paired account itself"), "{statement}");
    }

    #[test]
    fn wizard_bound_owner_from_masked_a_mask_match_is_never_proof() {
        let paired = "+62 *** *** 2222";
        let other = "+62 *** *** 1111";
        // No owner read back after pairing: unknown.
        assert!(matches!(
            bound_owner_from_masked(Some(paired), &PriorBoundOwner::Unbound, None),
            BoundOwner::Unknown
        ));
        // The paired number itself is unknown: the bound owner is
        // named as read back, with no sameness claim either way.
        assert!(matches!(
            bound_owner_from_masked(None, &PriorBoundOwner::Unbound, Some(other)),
            BoundOwner::Known(shown) if shown == other
        ));
        // A different masked owner: the earlier, different owner.
        assert!(matches!(
            bound_owner_from_masked(Some(paired), &PriorBoundOwner::Unbound, Some(other)),
            BoundOwner::Earlier(shown) if shown == other
        ));
        // The pre-pairing read confirmed no owner was bound and
        // the masks match: still not proof of the same account.
        // The read and the bind are not serialized, so another
        // pairing on the same session can bind a different number
        // that shares the mask inside the interval, and the first
        // bind wins.
        assert!(matches!(
            bound_owner_from_masked(Some(paired), &PriorBoundOwner::Unbound, Some(paired)),
            BoundOwner::Known(shown) if shown == paired
        ));
        // An owner was already bound before this pairing and the
        // masks match: two different numbers can share a mask, so
        // this is not proof of the same account.
        assert!(matches!(
            bound_owner_from_masked(
                Some(paired),
                &PriorBoundOwner::Bound,
                Some(paired)
            ),
            BoundOwner::Known(shown) if shown == paired
        ));
        // The pre-pairing read failed and the masks match: the
        // failed read proves nothing either, an owner may have
        // been bound all along.
        assert!(matches!(
            bound_owner_from_masked(Some(paired), &PriorBoundOwner::Unread, Some(paired)),
            BoundOwner::Known(shown) if shown == paired
        ));
    }

    #[test]
    fn wizard_mask_phone() {
        let masked = mask_phone("6281234567890");
        assert_eq!(masked, "6281***890");
        assert!(!masked.contains("234567"));
        assert_eq!(mask_phone("12345"), "***45");
        assert_eq!(mask_phone("12"), "***");
    }

    #[test]
    fn wizard_pairing_instructions_content() {
        let text = pairing_code_instructions("ABCD1234");
        assert!(text.contains("ABCD1234"));
        assert!(text.contains("Linked devices"));
        assert!(text.contains("Link with phone number instead"));
    }

    #[test]
    fn wizard_qr_render_nonempty() {
        let rendered = render_qr_ascii("FAKE-QR-PAYLOAD").unwrap_or_default();
        assert!(!rendered.is_empty());
        assert!(rendered.lines().count() > 1);
        assert!(render_qr_ascii("").is_err());
        assert!(render_qr_ascii("   ").is_err());
    }
}
