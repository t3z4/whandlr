// Adversarial tests written by the independent critic for whandlr PR #49,
// kept in the branch as the regression suite for the four breaks they
// reproduce (B30-B33). Each test asserts the invariant the design claims;
// a failure is a reproduced break.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use whandlr_core::{Jid, MediaMeta, MessageId, MessageKind, NormalizedMessage, SessionId};
use whandlr_store::{EditAuthor, EditOutcome, Store};

fn msg(
    id: &str,
    chat: &Jid,
    sender: &Jid,
    ts: i64,
    body: Option<&str>,
    from_me: bool,
) -> NormalizedMessage {
    NormalizedMessage {
        id: MessageId(id.to_owned()),
        chat_jid: chat.clone(),
        sender_jid: sender.clone(),
        timestamp_unix: ts,
        kind: MessageKind::Text,
        body: body.map(|text| text.to_owned()),
        media: None,
        is_from_me: from_me,
        quoted_id: None,
        sender_alt: None,
        recipient_alt: None,
        edit_of: None,
        edit_timestamp_ms: None,
    }
}

fn author(sender: &Jid) -> EditAuthor {
    EditAuthor {
        sender_jid: sender.clone(),
        sender_alt: None,
        is_from_me: false,
    }
}

fn media_meta(mime: &str, size: u64) -> MediaMeta {
    MediaMeta {
        kind: MessageKind::Image,
        mime: Some(mime.to_owned()),
        size_bytes: Some(size),
        file_name: None,
    }
}

fn setup() -> (Store, SessionId) {
    let store = Store::open_in_memory().unwrap();
    let session = SessionId::new("alpha").unwrap();
    store.register_session(&session, false).unwrap();
    (store, session)
}

/// A4 (CodeRabbit arch, run 75104535): a persist-only upsert can commit a
/// pairing merge that changes the surviving message's media, publish
/// nothing, and leave no later plain redelivery able to publish the
/// merged result, because the enrichment comparison starts from the
/// already-merged row.
#[test]
fn critic_a4_overflow_merge_result_is_never_published_by_a_later_redelivery() {
    let (store, session) = setup();
    let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
    let lid = Jid::parse("27170734866654@lid").unwrap();
    let mut original = msg("m1", &lid, &lid, 100, Some("caption a"), false);
    original.kind = MessageKind::Image;
    original.media = Some(media_meta("image/jpeg", 100));
    store.upsert_message(&session, &original).unwrap();
    assert_eq!(
        store
            .apply_edit_delivery_from(
                &session,
                &lid,
                &MessageId("m1".to_owned()),
                "caption a",
                Some(&MessageId("e-gif".to_owned())),
                Some(200_000),
                MessageKind::Image,
                Some(&media_meta("image/gif", 300)),
                &author(&lid),
            )
            .unwrap(),
        EditOutcome::Applied
    );
    // The persist-only route: PNG delivery teaching the pairing.
    let mut delivery = msg("m1", &pn, &pn, 300, Some("caption a"), false);
    delivery.kind = MessageKind::Image;
    delivery.media = Some(media_meta("image/png", 200));
    delivery.sender_alt = Some(lid.clone());
    let stored = store.upsert_message(&session, &delivery).unwrap();
    assert!(
        !stored,
        "the PNG delivery is refused by the merged GIF edit"
    );
    let held = store
        .get_message(&session, &pn, &MessageId("m1".to_owned()))
        .unwrap()
        .expect("the merged row must sit under the phone number thread");
    assert_eq!(held.media, Some(media_meta("image/gif", 300)));
    // A later normal redelivery of the same PNG is the only live chance
    // to surface the merged GIF. If it publishes nothing, the GIF was
    // committed silently and is unrecoverable through the live path.
    let (stored2, enriched, _seq) = store.upsert_message_snapshot(&session, &delivery).unwrap();
    assert!(!stored2);
    assert!(
        enriched.is_some(),
        "the merged GIF was never published: the persist-only call committed the merge and the redelivery publishes nothing"
    );
    assert_eq!(enriched.unwrap().media, Some(media_meta("image/gif", 300)));
}

/// A1 (CodeRabbit, run 75104535, lib.rs:2948): the inherited-media fill
/// checks the nested media kind but not the outer message kind, so a
/// delivery whose outer kind contradicts the stored row can still fill
/// a missing filename into the stored description.
#[test]
fn critic_a1_metadata_fill_must_not_cross_outer_kinds() {
    let (store, session) = setup();
    let chat = Jid::parse("120207012345678901@g.us").unwrap();
    let sender = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
    let mut original = msg("m1", &chat, &sender, 100, Some("caption a"), false);
    original.kind = MessageKind::Image;
    let mut pdf = media_meta("application/pdf", 100);
    pdf.kind = MessageKind::Document;
    original.media = Some(pdf);
    store.upsert_message(&session, &original).unwrap();
    // Caption-only edit: the media stays inherited (media_from_edit 0).
    assert_eq!(
        store
            .apply_edit_delivery_from(
                &session,
                &chat,
                &MessageId("m1".to_owned()),
                "caption b",
                None,
                Some(200_000),
                MessageKind::Image,
                None,
                &author(&sender),
            )
            .unwrap(),
        EditOutcome::Applied
    );
    // Same nested attachment (Document/pdf/100) plus a filename, but the
    // outer kind is Document while the stored row is an Image message.
    let mut conflicting = media_meta("application/pdf", 100);
    conflicting.kind = MessageKind::Document;
    conflicting.file_name = Some("report.pdf".to_owned());
    let mut redelivery = msg("m1", &chat, &sender, 100, Some("caption b"), false);
    redelivery.kind = MessageKind::Document;
    redelivery.media = Some(conflicting);
    let (_stored, _enriched, _seq) = store
        .upsert_message_snapshot(&session, &redelivery)
        .unwrap();
    let held = store
        .get_message(&session, &chat, &MessageId("m1".to_owned()))
        .unwrap()
        .expect("row must exist");
    assert_eq!(held.kind, MessageKind::Image);
    assert_eq!(
        held.media.as_ref().and_then(|m| m.file_name.clone()),
        None,
        "a delivery whose outer kind contradicts the stored row must not fill the filename"
    );
}

/// A3/B1 (CodeRabbit, lib.rs:3759-3761): the edit fallback's accept
/// paths never set edit_keyed, so a fallback caption accepted at an
/// explicit key keeps the keyless marker (0). A later merge then skips
/// the body discard for that caption, and a no-ID replay of it can
/// replace the merge winner's media.
#[test]
fn critic_a3_fallback_caption_discarded_by_merge_must_not_replay_over_winner() {
    let (store, session) = setup();
    let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
    let lid = Jid::parse("27170734866654@lid").unwrap();
    // LID copy: image JPEG, caption A.
    let mut original = msg("m1", &lid, &lid, 100, Some("caption a"), false);
    original.kind = MessageKind::Image;
    original.media = Some(media_meta("image/jpeg", 100));
    store.upsert_message(&session, &original).unwrap();
    // Keyless caption edit: B, no key, leaves edit_keyed = 0.
    assert_eq!(
        store
            .apply_edit_delivery_from(
                &session,
                &lid,
                &MessageId("m1".to_owned()),
                "caption b",
                None,
                None,
                MessageKind::Image,
                None,
                &author(&lid),
            )
            .unwrap(),
        EditOutcome::Applied
    );
    // Fallback edit with a fresh edit id, caption D, explicit key 0,
    // replacing B on the existing LID row. The fallback message carries
    // the target id (as the actor sends it); the edit id rides along.
    let mut fallback = msg("m1", &lid, &lid, 0, Some("caption d"), false);
    fallback.kind = MessageKind::Image;
    fallback.edit_of = Some(MessageId("m1".to_owned()));
    fallback.edit_timestamp_ms = Some(0);
    let (fallback_stored, _, _seq) = store
        .upsert_edited_message_snapshot(&session, &fallback, Some(&MessageId("e-d".to_owned())))
        .unwrap();
    assert!(fallback_stored, "the fallback edit D at key 0 must land");
    let lid_row = store
        .get_message(&session, &lid, &MessageId("m1".to_owned()))
        .unwrap()
        .expect("lid row must exist");
    assert_eq!(lid_row.body.as_deref(), Some("caption d"));
    // PN copy: caption C, then a confirmed edit to C2 at explicit key 0.
    let mut pn_original = msg("m1", &pn, &pn, 100, Some("caption c"), false);
    pn_original.kind = MessageKind::Image;
    pn_original.media = Some(media_meta("image/jpeg", 100));
    store.upsert_message(&session, &pn_original).unwrap();
    assert_eq!(
        store
            .apply_edit_delivery_from(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "caption c2",
                Some(&MessageId("e-c2".to_owned())),
                Some(0),
                MessageKind::Image,
                None,
                &author(&pn),
            )
            .unwrap(),
        EditOutcome::Applied
    );
    // Learn the pairing: the merge must pick the PN copy (C2) and
    // record D as discarded at key 0.
    let mut pair = msg("m2", &lid, &pn, 300, Some("pair"), false);
    pair.sender_alt = Some(lid.clone());
    store.learn_message_pairings(&session, &pair).unwrap();
    let winner = store
        .get_message(&session, &pn, &MessageId("m1".to_owned()))
        .unwrap()
        .expect("winner must sit under pn");
    assert_eq!(
        winner.body.as_deref(),
        Some("caption c2"),
        "the confirmed PN copy must win the merge"
    );
    // No-ID replay of the discarded D with PNG media at key 0: it must
    // be refused, not overwrite the winner's media.
    let mut replay = msg("m1", &pn, &pn, 300, Some("caption d"), false);
    replay.kind = MessageKind::Image;
    replay.media = Some(media_meta("image/png", 200));
    replay.edit_of = Some(MessageId("m1".to_owned()));
    replay.edit_timestamp_ms = Some(0);
    let (replay_stored, _, _seq) = store
        .upsert_edited_message_snapshot(&session, &replay, None)
        .unwrap();
    assert!(
        !replay_stored,
        "a replay of the merge-discarded D must not overwrite the winner"
    );
    let winner_after = store
        .get_message(&session, &pn, &MessageId("m1".to_owned()))
        .unwrap()
        .expect("winner must still sit under pn");
    assert_eq!(winner_after.body.as_deref(), Some("caption c2"));
    assert_eq!(
        winner_after.media,
        Some(media_meta("image/jpeg", 100)),
        "the winner's media must survive the replay"
    );
}

/// B3 (CodeRabbit, run 5dfeae2b, lib.rs:2182): the migration leaves
/// legacy_key NULL when a same-key body discard exists, so when a later
/// GIF edit at that key displaces the legacy PNG, the displaced-payload
/// write (which requires legacy_key to equal the key) records nothing,
/// and a replay of the superseded PNG at the same key must still be
/// refused. The fixture starts from the pre-upgrade database (a legacy
/// edited PNG row plus the same-key body discard, in the old schema
/// without the provenance columns) and drives the real path: opening
/// the store runs the migration, the GIF edit displaces the PNG, and
/// only then does the PNG replay arrive.
#[test]
fn critic_b3_superseded_legacy_photo_replay_must_not_replace_newer_edit() {
    let dir = std::path::PathBuf::from(format!(
        "/tmp/whandlr-store-critic-b3-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    let db = dir.join("whandlr.db");
    let session = SessionId::new("alpha").unwrap();
    let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
    let png_json = serde_json::to_string(&media_meta("image/png", 200)).unwrap();
    {
        // Pre-upgrade schema: no media_legacy, legacy_key, payload
        // identity, keyed, or media_form columns yet.
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE messages (\
                 session TEXT NOT NULL, chat_jid TEXT NOT NULL, id TEXT NOT NULL, \
                 sender_jid TEXT NOT NULL, ts INTEGER NOT NULL, \
                 kind TEXT NOT NULL DEFAULT 'text', body TEXT, media_json TEXT, \
                 is_from_me INTEGER NOT NULL DEFAULT 0, quoted_id TEXT, \
                 read_flag INTEGER NOT NULL DEFAULT 0, \
                 edited INTEGER NOT NULL DEFAULT 0, \
                 edit_ts INTEGER NOT NULL DEFAULT 0, \
                 PRIMARY KEY (session, chat_jid, id));\
             CREATE TABLE superseded_edits (\
                 session TEXT NOT NULL, chat_jid TEXT NOT NULL, \
                 msg_id TEXT NOT NULL, edit_ts INTEGER NOT NULL, \
                 body_hash TEXT NOT NULL, \
                 PRIMARY KEY (session, chat_jid, msg_id, edit_ts, body_hash));",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO messages \
             (session, chat_jid, id, sender_jid, ts, kind, body, media_json, edited, edit_ts) \
             VALUES ('alpha', ?1, 'm1', ?1, 100, 'image', 'caption a', ?2, 1, 200000)",
            rusqlite::params![pn.as_str(), png_json],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO superseded_edits \
             (session, chat_jid, msg_id, edit_ts, body_hash) \
             VALUES ('alpha', ?1, 'm1', 200000, ?2)",
            rusqlite::params![pn.as_str(), whandlr_store::hash_token("caption b")],
        )
        .unwrap();
    }
    // Opening the store runs the real migration over that state.
    {
        let store = Store::open(&db).unwrap();
        store.register_session(&session, false).unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let (media_legacy, legacy_key): (i64, Option<i64>) = conn
            .query_row(
                "SELECT media_legacy, legacy_key FROM messages WHERE id = 'm1'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(media_legacy, 1, "the migration must mark the legacy row");
        assert_eq!(
            legacy_key, None,
            "the same-key body discard must leave the legacy key unknown"
        );
    }
    let store = Store::open(&db).unwrap();
    // The GIF edit at the same key displaces the legacy PNG through
    // the real edit path.
    assert_eq!(
        store
            .apply_edit_delivery_from(
                &session,
                &pn,
                &MessageId("m1".to_owned()),
                "caption a",
                None,
                Some(200_000),
                MessageKind::Image,
                Some(&media_meta("image/gif", 300)),
                &author(&pn),
            )
            .unwrap(),
        EditOutcome::Applied,
        "the GIF edit must displace the legacy PNG"
    );
    let held = store
        .get_message(&session, &pn, &MessageId("m1".to_owned()))
        .unwrap()
        .expect("row must exist");
    assert_eq!(held.media, Some(media_meta("image/gif", 300)));
    {
        // With legacy_key unknown, the displacement records no
        // payload discard: this missing record is the B3 hole the
        // replay below must not slip through.
        let conn = rusqlite::Connection::open(&db).unwrap();
        let recorded: i64 = conn
            .query_row("SELECT COUNT(*) FROM superseded_edit_payloads", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            recorded, 0,
            "the unknown legacy key must leave the displacement unrecorded"
        );
    }
    let outcome = store
        .apply_edit_delivery_from(
            &session,
            &pn,
            &MessageId("m1".to_owned()),
            "caption a",
            None,
            Some(200_000),
            MessageKind::Image,
            Some(&media_meta("image/png", 200)),
            &author(&pn),
        )
        .unwrap();
    assert_ne!(
        outcome,
        EditOutcome::Applied,
        "a replay of the superseded legacy PNG at the same key must not replace the GIF edit"
    );
    let held = store
        .get_message(&session, &pn, &MessageId("m1".to_owned()))
        .unwrap()
        .expect("row must exist");
    assert_eq!(held.body.as_deref(), Some("caption a"));
    assert_eq!(
        held.media,
        Some(media_meta("image/gif", 300)),
        "the GIF edit must survive the PNG replay"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// B42 (CodeRabbit review 6215659391, inline 4820908301): a merge-set
/// pending_publish is not recovered by an edit redelivery; only a plain
/// redelivery recovers it. The trigger: an edit lands under the LID
/// thread, a bodyless edit teaches the pairing (here via
/// learn_message_pairings, its store effect), the merge moves the row
/// and its alias to the phone number thread and marks the survivor
/// pending, and the readable edit redelivers as a Duplicate. The
/// redelivery must publish the survivor.
#[test]
fn b42_edit_redelivery_publishes_a_merge_marked_survivor() {
    let (store, session) = setup();
    let pn = Jid::parse("6285196519731@s.whatsapp.net").unwrap();
    let lid = Jid::parse("27170734866654@lid").unwrap();
    store
        .upsert_message(
            &session,
            &msg("m1", &lid, &lid, 100, Some("original"), false),
        )
        .unwrap();
    assert_eq!(
        store
            .apply_edit_delivery_from(
                &session,
                &lid,
                &MessageId("m1".to_owned()),
                "edited wording",
                Some(&MessageId("edit-1".to_owned())),
                Some(200_000),
                MessageKind::Text,
                None,
                &author(&lid),
            )
            .unwrap(),
        EditOutcome::Applied
    );
    // The bodyless edit's store effect: teach the pairing, so the
    // merge moves the edited row and its alias to the phone number
    // thread and marks the survivor pending.
    let mut pair = msg("m2", &lid, &pn, 300, Some("pair"), false);
    pair.sender_alt = Some(lid.clone());
    store.learn_message_pairings(&session, &pair).unwrap();
    let held = store
        .get_message(&session, &pn, &MessageId("m1".to_owned()))
        .unwrap()
        .expect("the merged row must sit under the phone number thread");
    assert_eq!(held.body.as_deref(), Some("edited wording"));
    // The readable edit redelivers under the LID thread; the alias
    // moved with the merge, so it is a Duplicate. The marked
    // survivor must publish with it, not stay silent.
    let (outcome, snapshot, seq) = store
        .apply_edit_delivery_snapshot_from(
            &session,
            &lid,
            &MessageId("m1".to_owned()),
            "edited wording",
            Some(&MessageId("edit-1".to_owned())),
            Some(200_000),
            MessageKind::Text,
            None,
            &author(&lid),
        )
        .unwrap();
    assert_eq!(outcome, EditOutcome::Duplicate);
    assert_eq!(
        snapshot.as_ref().and_then(|snap| snap.body.as_deref()),
        Some("edited wording"),
        "the merge-marked survivor must publish on the edit redelivery"
    );
    // The publisher clears the mark after the hub send; a further
    // redelivery is then a silent duplicate, not a republication.
    store
        .clear_pending_publish(
            &session,
            &pn,
            &MessageId("m1".to_owned()),
            Some("edited wording"),
            MessageKind::Text,
            None,
            seq,
        )
        .unwrap();
    let (outcome, snapshot, _seq) = store
        .apply_edit_delivery_snapshot_from(
            &session,
            &lid,
            &MessageId("m1".to_owned()),
            "edited wording",
            Some(&MessageId("edit-1".to_owned())),
            Some(200_000),
            MessageKind::Text,
            None,
            &author(&lid),
        )
        .unwrap();
    assert_eq!(outcome, EditOutcome::Duplicate);
    assert!(
        snapshot.is_none(),
        "a cleared mark must not publish the survivor again"
    );
}

/// B46 (CodeRabbit review 6215659391, body-only): an edit commits
/// content and alias and the actor publishes after; an interruption
/// between the commit and the hub send leaves the repeat delivery a
/// Duplicate with no event. The delivery route's own apply marks the
/// row, so the redelivery surfaces the edit; clearing the mark (the
/// publisher's job after the send) ends the recovery.
#[test]
fn b46_edit_redelivery_publishes_after_an_interrupted_publish() {
    let (store, session) = setup();
    let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
    let sender = chat.clone();
    store
        .upsert_message(
            &session,
            &msg("m1", &chat, &sender, 100, Some("original"), false),
        )
        .unwrap();
    let (outcome, snapshot, _seq) = store
        .apply_edit_delivery_snapshot_from(
            &session,
            &chat,
            &MessageId("m1".to_owned()),
            "edited wording",
            Some(&MessageId("edit-1".to_owned())),
            Some(200_000),
            MessageKind::Text,
            None,
            &author(&chat),
        )
        .unwrap();
    assert_eq!(outcome, EditOutcome::Applied);
    assert_eq!(
        snapshot.as_ref().and_then(|snap| snap.body.as_deref()),
        Some("edited wording")
    );
    // No clear_pending_publish call: the publish never reached the
    // hub, exactly as an interruption between the commit and the
    // send leaves it.
    let (outcome, snapshot, seq) = store
        .apply_edit_delivery_snapshot_from(
            &session,
            &chat,
            &MessageId("m1".to_owned()),
            "edited wording",
            Some(&MessageId("edit-1".to_owned())),
            Some(200_000),
            MessageKind::Text,
            None,
            &author(&chat),
        )
        .unwrap();
    assert_eq!(outcome, EditOutcome::Duplicate);
    assert_eq!(
        snapshot.as_ref().and_then(|snap| snap.body.as_deref()),
        Some("edited wording"),
        "the interrupted edit must surface on redelivery"
    );
    store
        .clear_pending_publish(
            &session,
            &chat,
            &MessageId("m1".to_owned()),
            Some("edited wording"),
            MessageKind::Text,
            None,
            seq,
        )
        .unwrap();
    let (outcome, snapshot, _seq) = store
        .apply_edit_delivery_snapshot_from(
            &session,
            &chat,
            &MessageId("m1".to_owned()),
            "edited wording",
            Some(&MessageId("edit-1".to_owned())),
            Some(200_000),
            MessageKind::Text,
            None,
            &author(&chat),
        )
        .unwrap();
    assert_eq!(outcome, EditOutcome::Duplicate);
    assert!(
        snapshot.is_none(),
        "a cleared mark must not publish the edit again"
    );
}

/// B46, fallback shape, under author arbitration: the edit's target
/// was never stored, so the actor stores the edited body under the
/// target id with authorship unproven and holds it unpublished. A
/// redelivery of the edit surfaces nothing while unproven; the
/// author's original confirms the row and surfaces the edited body
/// with its mark, and a cleared mark does not publish it again.
#[test]
fn b46_fallback_edit_surfaces_when_the_original_confirms_it() {
    let (store, session) = setup();
    let chat = Jid::parse("6281234567890@s.whatsapp.net").unwrap();
    let sender = chat.clone();
    let mut fallback = msg("m1", &chat, &sender, 200, Some("edited wording"), false);
    fallback.edit_timestamp_ms = Some(200_000);
    let (stored, snapshot, _seq) = store
        .upsert_edited_message_snapshot(&session, &fallback, Some(&MessageId("edit-1".to_owned())))
        .unwrap();
    assert!(stored, "the fallback edit must land");
    assert!(
        snapshot.as_ref().is_some_and(|snap| snap.author_unproven),
        "the fallback row carries unproven authorship"
    );
    // A redelivery while unproven surfaces nothing to publish.
    let (outcome, snapshot, _seq) = store
        .apply_edit_delivery_snapshot_from(
            &session,
            &chat,
            &MessageId("m1".to_owned()),
            "edited wording",
            Some(&MessageId("edit-1".to_owned())),
            Some(200_000),
            MessageKind::Text,
            None,
            &author(&chat),
        )
        .unwrap();
    assert_eq!(outcome, EditOutcome::Duplicate);
    assert!(
        snapshot.is_none(),
        "an unproven fallback edit must not surface on redelivery"
    );
    // The author's original confirms the row: the edited body
    // surfaces as the enrichment, marked for its ack.
    let original = msg("m1", &chat, &sender, 100, Some("original wording"), false);
    let (stored, enriched, seq) = store.upsert_message_snapshot(&session, &original).unwrap();
    assert!(
        !stored,
        "the original body does not replace the edited body"
    );
    assert_eq!(
        enriched.as_ref().and_then(|snap| snap.body.as_deref()),
        Some("edited wording"),
        "the confirming original must surface the edited body"
    );
    assert!(seq > 0, "the confirmation mark carries a sequence");
    store
        .clear_pending_publish(
            &session,
            &chat,
            &MessageId("m1".to_owned()),
            Some("edited wording"),
            MessageKind::Text,
            None,
            seq,
        )
        .unwrap();
    let (outcome, snapshot, _seq) = store
        .apply_edit_delivery_snapshot_from(
            &session,
            &chat,
            &MessageId("m1".to_owned()),
            "edited wording",
            Some(&MessageId("edit-1".to_owned())),
            Some(200_000),
            MessageKind::Text,
            None,
            &author(&chat),
        )
        .unwrap();
    assert_eq!(outcome, EditOutcome::Duplicate);
    assert!(
        snapshot.is_none(),
        "a cleared mark must not publish the fallback edit again"
    );
}
