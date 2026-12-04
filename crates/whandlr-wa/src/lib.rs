//! WhatsApp adapter implementations for whandlr.
//!
//! `FakeWaAdapter` is deterministic and used by tests. `UpstreamAdapter` is
//! backed by whatsapp-rust 0.8.0. Both implement `whandlr_core::WaPort`.

// The port traits use RPITIT on purpose: the returned futures must carry an
// explicit Send bound for the session actor, which async fn syntax cannot
// express in a trait.
#![allow(clippy::manual_async_fn)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

mod fake;
mod upstream;

use std::future::Future;
use std::path::{Path, PathBuf};

use whandlr_core::{
    BusinessProfile, CatalogProduct, ContactInfo, EventSink, GroupInfo, GroupJoinOutcome, Jid,
    LabelInfo, MediaDownload, MessageId, MessageKind, MessageTarget, NewsletterInfo, OwnInfo,
    QuickReplyInfo, QuoteRef, ReadGroup, RegisteredCheck, SendOutcome, SessionId, SessionState,
    WaError, WaPort,
};

pub use fake::{FakeHandle, FakeWaAdapter};
pub use upstream::UpstreamAdapter;

#[derive(Clone, Debug)]
pub struct AdapterConfig {
    pub session_id: SessionId,
    pub data_dir: PathBuf,
    pub device_os_name: String,
}

impl AdapterConfig {
    pub fn new(session_id: SessionId, data_dir: PathBuf) -> Self {
        Self {
            session_id,
            data_dir,
            device_os_name: "whandlr".to_owned(),
        }
    }
}

pub enum WaAdapter {
    Fake(FakeWaAdapter),
    Upstream(UpstreamAdapter),
}

impl WaAdapter {
    pub fn fake(cfg: AdapterConfig) -> (Self, FakeHandle) {
        let adapter = FakeWaAdapter::new(cfg);
        let handle = adapter.handle();
        (Self::Fake(adapter), handle)
    }

    pub fn upstream(cfg: AdapterConfig) -> Self {
        Self::Upstream(UpstreamAdapter::new(cfg))
    }
}

impl WaPort for WaAdapter {
    fn connect<'a>(
        &'a mut self,
        sink: EventSink,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.connect(sink).await,
                Self::Upstream(adapter) => adapter.connect(sink).await,
            }
        }
    }

    fn shutdown<'a>(&'a mut self) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.shutdown().await,
                Self::Upstream(adapter) => adapter.shutdown().await,
            }
        }
    }

    fn set_pair_phone(&mut self, phone: Option<String>) {
        match self {
            Self::Fake(adapter) => adapter.set_pair_phone(phone),
            Self::Upstream(adapter) => adapter.set_pair_phone(phone),
        }
    }

    fn send_text<'a>(
        &'a mut self,
        chat: &'a Jid,
        text: &'a str,
        quote: Option<&'a QuoteRef>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.send_text(chat, text, quote).await,
                Self::Upstream(adapter) => adapter.send_text(chat, text, quote).await,
            }
        }
    }

    fn send_media<'a>(
        &'a mut self,
        chat: &'a Jid,
        path: &'a Path,
        kind: MessageKind,
        caption: Option<&'a str>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.send_media(chat, path, kind, caption).await,
                Self::Upstream(adapter) => adapter.send_media(chat, path, kind, caption).await,
            }
        }
    }

    fn send_reaction<'a>(
        &'a mut self,
        chat: &'a Jid,
        message_id: &'a MessageId,
        target: &'a MessageTarget,
        emoji: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.send_reaction(chat, message_id, target, emoji).await,
                Self::Upstream(adapter) => {
                    adapter.send_reaction(chat, message_id, target, emoji).await
                }
            }
        }
    }

    fn mark_read<'a>(
        &'a mut self,
        chat: &'a Jid,
        groups: &'a [ReadGroup],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.mark_read(chat, groups).await,
                Self::Upstream(adapter) => adapter.mark_read(chat, groups).await,
            }
        }
    }

    fn send_typing<'a>(
        &'a mut self,
        chat: &'a Jid,
        composing: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.send_typing(chat, composing).await,
                Self::Upstream(adapter) => adapter.send_typing(chat, composing).await,
            }
        }
    }

    fn group_info<'a>(
        &'a mut self,
        group: &'a Jid,
    ) -> impl Future<Output = Result<GroupInfo, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.group_info(group).await,
                Self::Upstream(adapter) => adapter.group_info(group).await,
            }
        }
    }

    fn business_catalog<'a>(
        &'a mut self,
        business: &'a Jid,
    ) -> impl Future<Output = Result<Vec<CatalogProduct>, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.business_catalog(business).await,
                Self::Upstream(adapter) => adapter.business_catalog(business).await,
            }
        }
    }

    fn business_profile<'a>(
        &'a mut self,
        business: &'a Jid,
    ) -> impl Future<Output = Result<BusinessProfile, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.business_profile(business).await,
                Self::Upstream(adapter) => adapter.business_profile(business).await,
            }
        }
    }

    fn labels<'a>(
        &'a mut self,
    ) -> impl Future<Output = Result<Vec<LabelInfo>, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.labels().await,
                Self::Upstream(adapter) => adapter.labels().await,
            }
        }
    }

    fn quick_replies<'a>(
        &'a mut self,
    ) -> impl Future<Output = Result<Vec<QuickReplyInfo>, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.quick_replies().await,
                Self::Upstream(adapter) => adapter.quick_replies().await,
            }
        }
    }

    fn own_info<'a>(&'a mut self) -> impl Future<Output = Result<OwnInfo, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.own_info().await,
                Self::Upstream(adapter) => adapter.own_info().await,
            }
        }
    }

    fn contact_check<'a>(
        &'a mut self,
        phone: &'a str,
    ) -> impl Future<Output = Result<RegisteredCheck, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.contact_check(phone).await,
                Self::Upstream(adapter) => adapter.contact_check(phone).await,
            }
        }
    }

    fn contact_info<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<ContactInfo, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.contact_info(jid).await,
                Self::Upstream(adapter) => adapter.contact_info(jid).await,
            }
        }
    }

    fn contact_about<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<Option<String>, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.contact_about(jid).await,
                Self::Upstream(adapter) => adapter.contact_about(jid).await,
            }
        }
    }

    fn contact_picture<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<Option<String>, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.contact_picture(jid).await,
                Self::Upstream(adapter) => adapter.contact_picture(jid).await,
            }
        }
    }

    fn contact_devices<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<Vec<Jid>, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.contact_devices(jid).await,
                Self::Upstream(adapter) => adapter.contact_devices(jid).await,
            }
        }
    }

    fn chat_archive<'a>(
        &'a mut self,
        jid: &'a Jid,
        archived: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.chat_archive(jid, archived).await,
                Self::Upstream(adapter) => adapter.chat_archive(jid, archived).await,
            }
        }
    }

    fn chat_pin_chat<'a>(
        &'a mut self,
        jid: &'a Jid,
        pinned: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.chat_pin_chat(jid, pinned).await,
                Self::Upstream(adapter) => adapter.chat_pin_chat(jid, pinned).await,
            }
        }
    }

    fn chat_mute<'a>(
        &'a mut self,
        jid: &'a Jid,
        muted: bool,
        until_ms: Option<i64>,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.chat_mute(jid, muted, until_ms).await,
                Self::Upstream(adapter) => adapter.chat_mute(jid, muted, until_ms).await,
            }
        }
    }

    fn chat_lock<'a>(
        &'a mut self,
        jid: &'a Jid,
        locked: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.chat_lock(jid, locked).await,
                Self::Upstream(adapter) => adapter.chat_lock(jid, locked).await,
            }
        }
    }

    fn chat_delete<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.chat_delete(jid).await,
                Self::Upstream(adapter) => adapter.chat_delete(jid).await,
            }
        }
    }

    fn chat_clear<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.chat_clear(jid).await,
                Self::Upstream(adapter) => adapter.chat_clear(jid).await,
            }
        }
    }

    fn chat_set_ephemeral<'a>(
        &'a mut self,
        jid: &'a Jid,
        seconds: u32,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.chat_set_ephemeral(jid, seconds).await,
                Self::Upstream(adapter) => adapter.chat_set_ephemeral(jid, seconds).await,
            }
        }
    }

    fn chat_set_read_state<'a>(
        &'a mut self,
        jid: &'a Jid,
        read: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.chat_set_read_state(jid, read).await,
                Self::Upstream(adapter) => adapter.chat_set_read_state(jid, read).await,
            }
        }
    }

    fn send_location<'a>(
        &'a mut self,
        jid: &'a Jid,
        latitude: f64,
        longitude: f64,
        name: Option<&'a str>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.send_location(jid, latitude, longitude, name).await,
                Self::Upstream(adapter) => {
                    adapter.send_location(jid, latitude, longitude, name).await
                }
            }
        }
    }

    fn send_contact_card<'a>(
        &'a mut self,
        jid: &'a Jid,
        display_name: &'a str,
        phone: &'a str,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.send_contact_card(jid, display_name, phone).await,
                Self::Upstream(adapter) => {
                    adapter.send_contact_card(jid, display_name, phone).await
                }
            }
        }
    }

    fn edit_message<'a>(
        &'a mut self,
        chat: &'a Jid,
        id: &'a MessageId,
        text: &'a str,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.edit_message(chat, id, text).await,
                Self::Upstream(adapter) => adapter.edit_message(chat, id, text).await,
            }
        }
    }

    fn revoke_message<'a>(
        &'a mut self,
        chat: &'a Jid,
        id: &'a MessageId,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.revoke_message(chat, id).await,
                Self::Upstream(adapter) => adapter.revoke_message(chat, id).await,
            }
        }
    }

    fn pin_message<'a>(
        &'a mut self,
        chat: &'a Jid,
        id: &'a MessageId,
        target: &'a MessageTarget,
        pinned: bool,
        duration_days: Option<u32>,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => {
                    adapter
                        .pin_message(chat, id, target, pinned, duration_days)
                        .await
                }
                Self::Upstream(adapter) => {
                    adapter
                        .pin_message(chat, id, target, pinned, duration_days)
                        .await
                }
            }
        }
    }

    fn forward_message<'a>(
        &'a mut self,
        from_chat: &'a Jid,
        id: &'a MessageId,
        to_chat: &'a Jid,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.forward_message(from_chat, id, to_chat).await,
                Self::Upstream(adapter) => adapter.forward_message(from_chat, id, to_chat).await,
            }
        }
    }

    fn star_message<'a>(
        &'a mut self,
        chat: &'a Jid,
        id: &'a MessageId,
        target: &'a MessageTarget,
        starred: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.star_message(chat, id, target, starred).await,
                Self::Upstream(adapter) => adapter.star_message(chat, id, target, starred).await,
            }
        }
    }

    fn download_media<'a>(
        &'a mut self,
        chat: &'a Jid,
        id: &'a MessageId,
    ) -> impl Future<Output = Result<MediaDownload, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.download_media(chat, id).await,
                Self::Upstream(adapter) => adapter.download_media(chat, id).await,
            }
        }
    }

    fn group_create<'a>(
        &'a mut self,
        subject: &'a str,
        participants: &'a [Jid],
    ) -> impl Future<Output = Result<GroupInfo, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.group_create(subject, participants).await,
                Self::Upstream(adapter) => adapter.group_create(subject, participants).await,
            }
        }
    }

    fn group_add_participants<'a>(
        &'a mut self,
        group: &'a Jid,
        participants: &'a [Jid],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.group_add_participants(group, participants).await,
                Self::Upstream(adapter) => {
                    adapter.group_add_participants(group, participants).await
                }
            }
        }
    }

    fn group_remove_participants<'a>(
        &'a mut self,
        group: &'a Jid,
        participants: &'a [Jid],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.group_remove_participants(group, participants).await,
                Self::Upstream(adapter) => {
                    adapter.group_remove_participants(group, participants).await
                }
            }
        }
    }

    fn group_set_admin<'a>(
        &'a mut self,
        group: &'a Jid,
        participants: &'a [Jid],
        admin: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.group_set_admin(group, participants, admin).await,
                Self::Upstream(adapter) => {
                    adapter.group_set_admin(group, participants, admin).await
                }
            }
        }
    }

    fn group_set_subject<'a>(
        &'a mut self,
        group: &'a Jid,
        subject: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.group_set_subject(group, subject).await,
                Self::Upstream(adapter) => adapter.group_set_subject(group, subject).await,
            }
        }
    }

    fn group_set_description<'a>(
        &'a mut self,
        group: &'a Jid,
        description: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.group_set_description(group, description).await,
                Self::Upstream(adapter) => adapter.group_set_description(group, description).await,
            }
        }
    }

    fn group_set_picture<'a>(
        &'a mut self,
        group: &'a Jid,
        path: &'a Path,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.group_set_picture(group, path).await,
                Self::Upstream(adapter) => adapter.group_set_picture(group, path).await,
            }
        }
    }

    fn group_invite_link<'a>(
        &'a mut self,
        group: &'a Jid,
        revoke: bool,
    ) -> impl Future<Output = Result<String, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.group_invite_link(group, revoke).await,
                Self::Upstream(adapter) => adapter.group_invite_link(group, revoke).await,
            }
        }
    }

    fn group_join<'a>(
        &'a mut self,
        target: &'a str,
    ) -> impl Future<Output = Result<GroupJoinOutcome, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.group_join(target).await,
                Self::Upstream(adapter) => adapter.group_join(target).await,
            }
        }
    }

    fn group_leave<'a>(
        &'a mut self,
        group: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.group_leave(group).await,
                Self::Upstream(adapter) => adapter.group_leave(group).await,
            }
        }
    }

    fn group_set_announce<'a>(
        &'a mut self,
        group: &'a Jid,
        enabled: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.group_set_announce(group, enabled).await,
                Self::Upstream(adapter) => adapter.group_set_announce(group, enabled).await,
            }
        }
    }

    fn group_set_locked<'a>(
        &'a mut self,
        group: &'a Jid,
        enabled: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.group_set_locked(group, enabled).await,
                Self::Upstream(adapter) => adapter.group_set_locked(group, enabled).await,
            }
        }
    }

    fn presence_set<'a>(
        &'a mut self,
        available: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.presence_set(available).await,
                Self::Upstream(adapter) => adapter.presence_set(available).await,
            }
        }
    }

    fn presence_subscribe<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.presence_subscribe(jid).await,
                Self::Upstream(adapter) => adapter.presence_subscribe(jid).await,
            }
        }
    }

    fn send_recording<'a>(
        &'a mut self,
        jid: &'a Jid,
        recording: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.send_recording(jid, recording).await,
                Self::Upstream(adapter) => adapter.send_recording(jid, recording).await,
            }
        }
    }

    fn business_update_profile<'a>(
        &'a mut self,
        jid: &'a Jid,
        name: Option<&'a str>,
        description: Option<&'a str>,
        email: Option<&'a str>,
        websites: &'a [String],
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => {
                    adapter
                        .business_update_profile(jid, name, description, email, websites)
                        .await
                }
                Self::Upstream(adapter) => {
                    adapter
                        .business_update_profile(jid, name, description, email, websites)
                        .await
                }
            }
        }
    }

    fn catalog_product<'a>(
        &'a mut self,
        jid: &'a Jid,
        product_id: &'a str,
    ) -> impl Future<Output = Result<CatalogProduct, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.catalog_product(jid, product_id).await,
                Self::Upstream(adapter) => adapter.catalog_product(jid, product_id).await,
            }
        }
    }

    fn quick_reply_save<'a>(
        &'a mut self,
        id: Option<&'a str>,
        shortcut: &'a str,
        text: &'a str,
    ) -> impl Future<Output = Result<QuickReplyInfo, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.quick_reply_save(id, shortcut, text).await,
                Self::Upstream(adapter) => adapter.quick_reply_save(id, shortcut, text).await,
            }
        }
    }

    fn quick_reply_delete<'a>(
        &'a mut self,
        id: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.quick_reply_delete(id).await,
                Self::Upstream(adapter) => adapter.quick_reply_delete(id).await,
            }
        }
    }

    fn label_save<'a>(
        &'a mut self,
        id: Option<&'a str>,
        name: &'a str,
        color: Option<i64>,
    ) -> impl Future<Output = Result<LabelInfo, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.label_save(id, name, color).await,
                Self::Upstream(adapter) => adapter.label_save(id, name, color).await,
            }
        }
    }

    fn label_delete<'a>(
        &'a mut self,
        id: &'a str,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.label_delete(id).await,
                Self::Upstream(adapter) => adapter.label_delete(id).await,
            }
        }
    }

    fn label_assign<'a>(
        &'a mut self,
        label_id: &'a str,
        chat: &'a Jid,
        assigned: bool,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.label_assign(label_id, chat, assigned).await,
                Self::Upstream(adapter) => adapter.label_assign(label_id, chat, assigned).await,
            }
        }
    }

    fn status_post_text<'a>(
        &'a mut self,
        text: &'a str,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.status_post_text(text).await,
                Self::Upstream(adapter) => adapter.status_post_text(text).await,
            }
        }
    }

    fn status_post_media<'a>(
        &'a mut self,
        path: &'a Path,
        caption: Option<&'a str>,
    ) -> impl Future<Output = Result<SendOutcome, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.status_post_media(path, caption).await,
                Self::Upstream(adapter) => adapter.status_post_media(path, caption).await,
            }
        }
    }

    fn newsletter_list<'a>(
        &'a mut self,
    ) -> impl Future<Output = Result<Vec<NewsletterInfo>, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.newsletter_list().await,
                Self::Upstream(adapter) => adapter.newsletter_list().await,
            }
        }
    }

    fn newsletter_info<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<NewsletterInfo, WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.newsletter_info(jid).await,
                Self::Upstream(adapter) => adapter.newsletter_info(jid).await,
            }
        }
    }

    fn newsletter_subscribe<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.newsletter_subscribe(jid).await,
                Self::Upstream(adapter) => adapter.newsletter_subscribe(jid).await,
            }
        }
    }

    fn newsletter_unsubscribe<'a>(
        &'a mut self,
        jid: &'a Jid,
    ) -> impl Future<Output = Result<(), WaError>> + Send + 'a {
        async move {
            match self {
                Self::Fake(adapter) => adapter.newsletter_unsubscribe(jid).await,
                Self::Upstream(adapter) => adapter.newsletter_unsubscribe(jid).await,
            }
        }
    }

    fn adapter_state(&self) -> SessionState {
        match self {
            Self::Fake(adapter) => adapter.adapter_state(),
            Self::Upstream(adapter) => adapter.adapter_state(),
        }
    }
}
