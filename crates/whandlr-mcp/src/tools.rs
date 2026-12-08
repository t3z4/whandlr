//! Tool catalog for the whandlr MCP server: names, titles, descriptions,
//! input schemas, and annotations for every registered tool.
//!
//! Tool names follow the pattern <domain>_<verb>[_<qualifier>] with no
//! server prefix. Read tools are always listed; write tools are listed
//! only when the caller can write (see `caller_can_write` in lib.rs).

use serde_json::{json, Value};

pub(crate) fn str_prop(description: &str) -> Value {
    json!({ "type": "string", "description": description })
}

pub(crate) fn int_prop(description: &str) -> Value {
    json!({ "type": "integer", "description": description })
}

pub(crate) fn num_prop(description: &str) -> Value {
    json!({ "type": "number", "description": description })
}

pub(crate) fn bool_prop(description: &str) -> Value {
    json!({ "type": "boolean", "description": description })
}

pub(crate) fn str_array_prop(description: &str) -> Value {
    json!({ "type": "array", "items": { "type": "string" }, "description": description })
}

fn tool(
    name: &str,
    title: &str,
    description: &str,
    properties: Value,
    required: &[&str],
    read_only: bool,
    idempotent: bool,
) -> Value {
    tool_full(
        name,
        title,
        description,
        properties,
        required,
        read_only,
        idempotent,
        false,
    )
}

fn tool_destructive(
    name: &str,
    title: &str,
    description: &str,
    properties: Value,
    required: &[&str],
    idempotent: bool,
) -> Value {
    tool_full(
        name,
        title,
        description,
        properties,
        required,
        false,
        idempotent,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn tool_full(
    name: &str,
    title: &str,
    description: &str,
    properties: Value,
    required: &[&str],
    read_only: bool,
    idempotent: bool,
    destructive: bool,
) -> Value {
    json!({
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false
        },
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": idempotent,
            "openWorldHint": true
        }
    })
}

pub(crate) fn account_prop() -> Value {
    str_prop("Session (account) id, for example second-number.")
}

pub(crate) fn chat_prop() -> Value {
    str_prop("Chat JID, for example 6281234567890@s.whatsapp.net or a group JID ending in @g.us.")
}

pub(crate) fn group_prop() -> Value {
    str_prop("Group JID ending in @g.us.")
}

pub(crate) fn contact_prop() -> Value {
    str_prop("Contact JID, for example 6281234567890@s.whatsapp.net.")
}

pub(crate) fn operation_prop() -> Value {
    str_prop("Client generated UUID for this operation. Retrying with the same id is safe and does not send twice.")
}

pub(crate) fn message_id_prop() -> Value {
    str_prop("Id of the message this call acts on.")
}

pub fn tool_definitions(include_write: bool) -> Vec<Value> {
    let mut tools = vec![
        tool("session_list", "List sessions",
            "List the WhatsApp sessions (accounts) this caller can access, with their connection state and whether writes are enabled.",
            json!({ "only_connected": bool_prop("Only return sessions that are currently online."), "limit": int_prop("Maximum number of sessions to return (default 100, maximum 500)."), "cursor": str_prop("Pagination cursor from a previous call. Pass it back unchanged to get the next page; results carry next_cursor, null on the last page.") }),
            &[], true, true),
        tool("session_get_status", "Get session status",
            "Get the connection state and write setting of one session.",
            json!({ "account_id": account_prop() }), &["account_id"], true, true),
        tool("session_get_health", "Get session health",
            "Get health details for one session: its view, the adapter state, and how many messages and chats are stored for it.",
            json!({ "account_id": account_prop() }), &["account_id"], true, true),
        tool("daemon_get_status", "Get daemon status",
            "Get daemon level status: version, uptime in seconds, session count, and the unix time the daemon started. Takes no account.",
            json!({}), &[], true, true),
        tool("daemon_doctor", "Run daemon diagnostics",
            "Run the daemon self checks and return one entry per check with its name, whether it passed, and a detail string. Takes no account.",
            json!({}), &[], true, true),
        tool("chat_list", "List chats",
            "List chats for a session, most recent first. Optionally filter to chats with unread messages or by a name or JID query.",
            json!({ "account_id": account_prop(), "limit": int_prop("Maximum number of chats to return (default 50, maximum 500)."), "cursor": str_prop("Pagination cursor from a previous call. Pass it back unchanged to get the next page; results carry next_cursor, null on the last page."), "only_unread": bool_prop("Only return chats with unread messages."), "query": str_prop("Only return chats whose name or JID contains this text.") }),
            &["account_id"], true, true),
        tool("chat_get", "Get chat",
            "Get the summary of a single chat by JID: kind, name, unread count, and last message preview. The name and preview are wrapped as untrusted data.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop() }),
            &["account_id", "chat_jid"], true, true),
        tool("message_list_in_chat", "List messages in a chat",
            "List recent messages in one chat, newest first. Message bodies from other people are wrapped as untrusted data.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "limit": int_prop("Maximum number of messages to return (default 50, maximum 500)."), "cursor": str_prop("Pagination cursor from a previous call (the last message id of the previous page). Pass it back unchanged; results carry next_cursor, null on the last page."), "before_message_id": str_prop("Legacy alias for cursor: only return messages older than this message id.") }),
            &["account_id", "chat_jid"], true, true),
        tool("message_get", "Get message",
            "Get a single stored message by chat and message id. The body is wrapped as untrusted data when it came from someone else.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "message_id": message_id_prop() }),
            &["account_id", "chat_jid", "message_id"], true, true),
        tool("message_search", "Search messages",
            "Full text search over stored messages for a session, with optional chat, sender, and time range filters.",
            json!({ "account_id": account_prop(), "query": str_prop("Search text."), "chat_jid": chat_prop(), "sender_jid": str_prop("Only return messages from this sender JID."), "after": int_prop("Only return messages at or after this unix timestamp."), "before": int_prop("Only return messages at or before this unix timestamp."), "limit": int_prop("Maximum number of messages to return (default 50, maximum 500)."), "cursor": str_prop("Pagination cursor from a previous call. Pass it back unchanged to get the next page; results carry next_cursor, null on the last page.") }),
            &["account_id", "query"], true, true),
        tool("message_list_unread", "List unread messages",
            "List unread incoming messages grouped by chat. Bodies and names are wrapped as untrusted data.",
            json!({ "account_id": account_prop(), "limit": int_prop("Maximum number of chats to return."), "per_chat_limit": int_prop("Maximum number of unread messages per chat.") }),
            &["account_id"], true, true),
        tool("message_download_media", "Download message media",
            "Resolve the downloadable media attached to a stored message and return its download metadata (file name, mime type, size, and local reference) as stored by the daemon. Not available on the live path in 0.6.1: the upstream download API needs the original message object, which the live adapter does not retain, so a live call is rejected.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "message_id": message_id_prop() }),
            &["account_id", "chat_jid", "message_id"], true, true),
        tool("message_wait_new", "Wait for a new message",
            "Wait until a new incoming message arrives, optionally restricted to one chat, or until the timeout passes. Returns found=false when nothing arrived in time. timeout_secs defaults to 30 and must be between 1 and 300; an out-of-range value is rejected with a validation error. A returned message body is wrapped as untrusted data.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "timeout_secs": int_prop("How long to wait, in seconds (default 30, valid range 1 to 300).") }),
            &["account_id"], true, true),
        tool("contact_search", "Search contacts",
            "Search known contacts by name or JID, derived from the chats this session already knows.",
            json!({ "account_id": account_prop(), "query": str_prop("Name or JID fragment to search for."), "limit": int_prop("Maximum number of contacts to return (default 100, maximum 500)."), "cursor": str_prop("Pagination cursor from a previous call. Pass it back unchanged to get the next page; results carry next_cursor, null on the last page.") }),
            &["account_id", "query"], true, true),
        tool("contact_check_registered", "Check number registration",
            "Check whether a phone number is registered on WhatsApp. The phone is given as digits, with or without a leading plus.",
            json!({ "account_id": account_prop(), "phone": str_prop("Phone number to check, digits only or with a leading plus.") }),
            &["account_id", "phone"], true, true),
        tool("contact_get_info", "Get contact info",
            "Get stored information about a contact. Names and other text from the other party are wrapped as untrusted data.",
            json!({ "account_id": account_prop(), "contact_jid": contact_prop() }),
            &["account_id", "contact_jid"], true, true),
        tool("contact_get_about", "Get contact about text",
            "Get the about (status) text a contact has set, or null when none is known. The text is wrapped as untrusted data.",
            json!({ "account_id": account_prop(), "contact_jid": contact_prop() }),
            &["account_id", "contact_jid"], true, true),
        tool("contact_get_profile_picture", "Get contact profile picture",
            "Get the profile picture reference for a contact, or null when the contact has none or it is not visible.",
            json!({ "account_id": account_prop(), "contact_jid": contact_prop() }),
            &["account_id", "contact_jid"], true, true),
        tool("contact_get_business_info", "Get contact business info",
            "Get the WhatsApp business profile of a contact: name, description, email, and websites. Text from the other party is wrapped as untrusted data.",
            json!({ "account_id": account_prop(), "contact_jid": contact_prop() }),
            &["account_id", "contact_jid"], true, true),
        tool("contact_list_devices", "List contact devices",
            "List the device JIDs linked to a contact account, as reported by WhatsApp.",
            json!({ "account_id": account_prop(), "contact_jid": contact_prop() }),
            &["account_id", "contact_jid"], true, true),
        tool("identity_get_own_info", "Get own identity info",
            "Get the identity of the account this session is logged in as: its own JID and profile fields, plus the configured owner (configured_owner: status configured, not_configured, or invalid, with the owner JID when configured) and own_is_configured_owner, which says whether this account is the configured owner and is null when no owner is configured. Own profile text is wrapped as untrusted data where it can be set by others.",
            json!({ "account_id": account_prop() }), &["account_id"], true, true),
        tool("group_list", "List groups",
            "List the group chats this session takes part in. Group subjects and previews are wrapped as untrusted data.",
            json!({ "account_id": account_prop(), "limit": int_prop("Maximum number of groups to return (default 50, maximum 500)."), "cursor": str_prop("Pagination cursor from a previous call. Pass it back unchanged to get the next page; results carry next_cursor, null on the last page.") }),
            &["account_id"], true, true),
        tool("group_get_info", "Get group info",
            "Get information about a WhatsApp group, such as its subject and participants.",
            json!({ "account_id": account_prop(), "group_jid": group_prop() }),
            &["account_id", "group_jid"], true, true),
        tool("group_get_participants", "Get group participants",
            "List the participants of a group with their admin flags. Set admins_only to list only the group admins and super admins.",
            json!({ "account_id": account_prop(), "group_jid": group_prop(), "admins_only": bool_prop("Only return participants with the admin flag.") }),
            &["account_id", "group_jid"], true, true),
        tool("group_get_invite_link", "Get group invite link",
            "Get the current invite link for a group. Only works when the account is allowed to see it, usually as a group admin.",
            json!({ "account_id": account_prop(), "group_jid": group_prop() }),
            &["account_id", "group_jid"], true, true),
        tool("business_list_catalog", "List business catalog",
            "List products from a WhatsApp business account catalog. Product names come from the other party and are wrapped as untrusted data.",
            json!({ "account_id": account_prop(), "business_jid": str_prop("Business account JID."), "limit": int_prop("Maximum number of products to return."), "cursor": str_prop("Pagination cursor from a previous call: pass the next_cursor of the previous page back unchanged. Omit it to start from the top.") }),
            &["account_id", "business_jid"], true, true),
        tool("business_get_profile", "Get business profile",
            "Get the WhatsApp business profile of an account: name, description, email, and websites. Text from the other party is wrapped as untrusted data.",
            json!({ "account_id": account_prop(), "business_jid": str_prop("Business account JID.") }),
            &["account_id", "business_jid"], true, true),
        tool("business_get_product", "Get catalog product",
            "Get one product from a WhatsApp business account catalog by product id. The product name comes from the other party and is wrapped as untrusted data.",
            json!({ "account_id": account_prop(), "business_jid": str_prop("Business account JID."), "product_id": str_prop("Product id inside the catalog.") }),
            &["account_id", "business_jid", "product_id"], true, true),
        tool("business_list_quick_replies", "List quick replies",
            "List the quick replies configured on the business account of this session. Not available on the live path in 0.6.1: upstream exposes quick reply save and delete but no list read, so a live call is rejected.",
            json!({ "account_id": account_prop() }), &["account_id"], true, true),
        tool("business_list_labels", "List labels",
            "List the labels configured on the business account of this session.",
            json!({ "account_id": account_prop() }), &["account_id"], true, true),
        tool("newsletter_list", "List newsletters",
            "List the newsletters (channels) this session follows or can see. Names and descriptions come from the channel owners and are wrapped as untrusted data.",
            json!({ "account_id": account_prop() }), &["account_id"], true, true),
        tool("newsletter_get_info", "Get newsletter info",
            "Get information about one newsletter (channel). Its name and description come from the channel owner and are wrapped as untrusted data.",
            json!({ "account_id": account_prop(), "newsletter_jid": str_prop("Newsletter JID ending in @newsletter.") }),
            &["account_id", "newsletter_jid"], true, true),
        tool("util_get_weather", "Get weather",
            "Get the current weather report for a place. Give either a location name or both latitude and longitude. This tool uses no WhatsApp account; it still needs a valid MCP token like every other tool.",
            json!({ "location": str_prop("Place name to look up, for example Balikpapan."), "latitude": num_prop("Latitude in decimal degrees. Give together with longitude."), "longitude": num_prop("Longitude in decimal degrees. Give together with latitude.") }),
            &[], true, true),
        tool("util_get_datetime", "Get date and time",
            "Get the current date and time, optionally in an IANA timezone such as Asia/Makassar. Defaults to the daemon local timezone. This tool uses no WhatsApp account; it still needs a valid MCP token like every other tool.",
            json!({ "timezone": str_prop("IANA timezone name, for example Asia/Makassar.") }),
            &[], true, true),
        tool("util_calculate", "Calculate expression",
            "Evaluate a simple arithmetic expression and return the numeric result. This tool uses no WhatsApp account; it still needs a valid MCP token like every other tool.",
            json!({ "expression": str_prop("Arithmetic expression, for example 2+3*4.") }),
            &["expression"], true, true),
        // presence_subscribe changes server side subscription state, so it
        // is not read only, but it is listed with the read class tools and
        // never asks for confirmation (Light/Ephemeral write class).
        tool_full("presence_subscribe", "Subscribe to presence",
            "Subscribe to presence updates for a contact so the daemon receives their online and typing state. Write class: Light. No confirmation is asked.",
            json!({ "account_id": account_prop(), "contact_jid": contact_prop() }),
            &["account_id", "contact_jid"], false, true, false),
    ];
    if include_write {
        tools.extend(write_tool_definitions());
    }
    tools
}

fn write_tool_definitions() -> Vec<Value> {
    vec![
        tool("session_stop", "Stop session",
            "Stop a running session without logging it out; stored credentials are kept. Write class: Light.",
            json!({ "account_id": account_prop() }), &["account_id"], false, true),
        tool_destructive("session_logout", "Log out session",
            "Log a session out of WhatsApp and drop its linked device. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED.",
            json!({ "account_id": account_prop() }), &["account_id"], false),
        tool_destructive("session_remove", "Remove session",
            "Remove a session from the daemon entirely, including its stored data. With retained_dir=true, delete a retained session directory whose session is already gone instead; a plain removal never deletes a retained directory. This is the most destructive session action. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED.",
            json!({ "account_id": account_prop(), "retained_dir": bool_prop("True to delete a retained session directory whose session is already gone, instead of removing a live session.") }), &["account_id"], false),
        tool("chat_archive", "Archive or unarchive chat",
            "Archive a chat, or unarchive it with archived=false. Write class: Light. The chat must be in the session write allowlist.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "archived": bool_prop("True to archive (default), false to unarchive.") }),
            &["account_id", "chat_jid"], false, true),
        tool("chat_pin", "Pin or unpin chat",
            "Pin a chat to the top of the chat list, or unpin it with pinned=false. Write class: Light. The chat must be in the session write allowlist.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "pinned": bool_prop("True to pin (default), false to unpin.") }),
            &["account_id", "chat_jid"], false, true),
        tool("chat_mute", "Mute or unmute chat",
            "Mute notifications for a chat, optionally until a unix time in milliseconds, or unmute it with muted=false. Write class: Light. The chat must be in the session write allowlist.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "muted": bool_prop("True to mute (default), false to unmute."), "until_unix_ms": int_prop("Mute until this unix timestamp in milliseconds. Omit to mute indefinitely.") }),
            &["account_id", "chat_jid"], false, true),
        tool("chat_lock", "Lock or unlock chat",
            "Move a chat behind the WhatsApp chat lock, or remove the lock with locked=false. Write class: Light. The chat must be in the session write allowlist.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "locked": bool_prop("True to lock (default), false to unlock.") }),
            &["account_id", "chat_jid"], false, true),
        tool("chat_mark_unread", "Mark chat unread",
            "Mark a chat as unread so it shows an unread badge again. Returns how many messages were affected. Write class: Light. The chat must be in the session write allowlist.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop() }),
            &["account_id", "chat_jid"], false, true),
        tool_destructive("chat_delete", "Delete chat",
            "Delete a chat and its local history for this session. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED. The chat must be in the session write allowlist.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop() }),
            &["account_id", "chat_jid"], true),
        tool_destructive("chat_clear", "Clear chat history",
            "Remove all messages from a chat while keeping the chat itself. Returns how many messages were removed. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED. The chat must be in the session write allowlist.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop() }),
            &["account_id", "chat_jid"], true),
        tool("chat_set_ephemeral", "Set disappearing messages",
            "Set the disappearing message timer for a chat in seconds; 0 turns disappearing messages off. Write class: Light. The chat must be in the session write allowlist.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "duration_seconds": int_prop("Disappearing timer in seconds, for example 86400 for 24 hours, or 0 to disable.") }),
            &["account_id", "chat_jid", "duration_seconds"], false, true),
        tool("message_send_text", "Send text message",
            "Send a text message to a chat. The chat must be in the session write allowlist. Write class: Confirmed send. The user is asked to confirm the exact message first when the client supports elicitation.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "text": str_prop("Message text to send."), "operation_id": operation_prop() }),
            &["account_id", "chat_jid", "text", "operation_id"], false, false),
        tool("message_send_media", "Send media message",
            "Send a media file to a chat in the write allowlist. The path is relative to the daemon media root. Write class: Confirmed send. The user is asked to confirm first when the client supports elicitation.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "media_path": str_prop("Path of the media file, relative to the daemon media root."), "media_kind": str_prop("Media kind: image, video, audio, document, or sticker. Inferred from the file extension when omitted."), "caption": str_prop("Optional caption sent with the media."), "operation_id": operation_prop() }),
            &["account_id", "chat_jid", "media_path", "operation_id"], false, false),
        tool("message_send_reply", "Send reply",
            "Send a text reply quoting an existing message, to a chat in the write allowlist. Write class: Confirmed send. The user is asked to confirm first when the client supports elicitation.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "message_id": message_id_prop(), "text": str_prop("Reply text to send."), "operation_id": operation_prop() }),
            &["account_id", "chat_jid", "message_id", "text", "operation_id"], false, false),
        tool("message_send_reaction", "Send reaction",
            "React to a message with an emoji. The chat must be in the session write allowlist. Write class: Light.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "message_id": message_id_prop(), "emoji": str_prop("Emoji to react with."), "operation_id": operation_prop() }),
            &["account_id", "chat_jid", "message_id", "emoji", "operation_id"], false, true),
        tool("message_mark_read", "Mark messages read",
            "Mark incoming messages in a chat as read. Without message_ids, all unread messages in the chat are marked. Write class: Light.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "message_ids": str_array_prop("Message ids to mark as read. Omit to mark every unread message in the chat."), "operation_id": str_prop("Optional client generated UUID for this operation.") }),
            &["account_id", "chat_jid"], false, true),
        tool("message_send_location", "Send location",
            "Send a location pin to a chat in the write allowlist, with an optional place name. Write class: Confirmed send. The user is asked to confirm first when the client supports elicitation.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "latitude": num_prop("Latitude in decimal degrees."), "longitude": num_prop("Longitude in decimal degrees."), "name": str_prop("Optional place name shown with the pin."), "operation_id": operation_prop() }),
            &["account_id", "chat_jid", "latitude", "longitude", "operation_id"], false, false),
        tool("message_send_contact", "Send contact card",
            "Send a contact card (vCard) to a chat in the write allowlist. Write class: Confirmed send. The user is asked to confirm first when the client supports elicitation.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "display_name": str_prop("Name shown on the contact card."), "phone": str_prop("Phone number on the contact card, digits with country code."), "operation_id": operation_prop() }),
            &["account_id", "chat_jid", "display_name", "phone", "operation_id"], false, false),
        tool("message_send_sticker", "Send sticker",
            "Send a sticker file to a chat in the write allowlist. The path is relative to the daemon media root and the file is sent with media kind sticker. Write class: Confirmed send. The user is asked to confirm first when the client supports elicitation.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "media_path": str_prop("Path of the sticker file, relative to the daemon media root."), "operation_id": operation_prop() }),
            &["account_id", "chat_jid", "media_path", "operation_id"], false, false),
        tool("message_edit", "Edit message",
            "Replace the text of a message this account sent earlier. Write class: Confirmed send. The user is asked to confirm first when the client supports elicitation. The chat must be in the session write allowlist.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "message_id": message_id_prop(), "text": str_prop("New message text."), "operation_id": operation_prop() }),
            &["account_id", "chat_jid", "message_id", "text", "operation_id"], false, false),
        tool_destructive("message_revoke", "Revoke message",
            "Revoke (delete for everyone) a message this account sent. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED. The chat must be in the session write allowlist.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "message_id": message_id_prop(), "operation_id": operation_prop() }),
            &["account_id", "chat_jid", "message_id", "operation_id"], false),
        tool("message_pin", "Pin or unpin message",
            "Pin a message inside its chat, optionally for a limited number of days, or unpin it with pinned=false. Write class: Light. The chat must be in the session write allowlist.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "message_id": message_id_prop(), "pinned": bool_prop("True to pin (default), false to unpin."), "duration_days": int_prop("How many days the pin lasts. Omit for the chat default duration.") }),
            &["account_id", "chat_jid", "message_id"], false, true),
        tool("message_forward", "Forward message",
            "Forward a message from one chat to another chat in the write allowlist. Not available on the live path in 0.6.1: upstream forwarding needs the original message object, which the adapter does not retain, so a live call is rejected. Write class: Confirmed send. The user is asked to confirm first when the client supports elicitation.",
            json!({ "account_id": account_prop(), "from_chat_jid": str_prop("JID of the chat the message currently lives in."), "message_id": message_id_prop(), "to_chat_jid": str_prop("JID of the chat to forward the message to."), "operation_id": operation_prop() }),
            &["account_id", "from_chat_jid", "message_id", "to_chat_jid", "operation_id"], false, false),
        tool("message_star", "Star or unstar message",
            "Star a message, or remove the star with starred=false. Write class: Light. The chat must be in the session write allowlist.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "message_id": message_id_prop(), "starred": bool_prop("True to star (default), false to unstar.") }),
            &["account_id", "chat_jid", "message_id"], false, true),
        tool("group_create", "Create group",
            "Create a new WhatsApp group with the given subject and participants. Returns the new group info. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED.",
            json!({ "account_id": account_prop(), "subject": str_prop("Group subject (name)."), "participant_jids": str_array_prop("JIDs of the initial participants.") }),
            &["account_id", "subject", "participant_jids"], false, false),
        tool("group_add_participants", "Add group participants",
            "Add participants to a group. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED. Usually requires being a group admin.",
            json!({ "account_id": account_prop(), "group_jid": group_prop(), "participant_jids": str_array_prop("JIDs of the participants to add.") }),
            &["account_id", "group_jid", "participant_jids"], false, true),
        tool_destructive("group_remove_participants", "Remove group participants",
            "Remove participants from a group. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED. Usually requires being a group admin.",
            json!({ "account_id": account_prop(), "group_jid": group_prop(), "participant_jids": str_array_prop("JIDs of the participants to remove.") }),
            &["account_id", "group_jid", "participant_jids"], false),
        tool("group_promote_participants", "Promote group participants",
            "Promote participants to group admin. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED. Requires being a group admin.",
            json!({ "account_id": account_prop(), "group_jid": group_prop(), "participant_jids": str_array_prop("JIDs of the participants to promote.") }),
            &["account_id", "group_jid", "participant_jids"], false, true),
        tool("group_demote_participants", "Demote group participants",
            "Demote participants from group admin back to regular member. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED. Requires being a group admin.",
            json!({ "account_id": account_prop(), "group_jid": group_prop(), "participant_jids": str_array_prop("JIDs of the participants to demote.") }),
            &["account_id", "group_jid", "participant_jids"], false, true),
        tool("group_set_name", "Set group name",
            "Change the subject (name) of a group. Write class: Light.",
            json!({ "account_id": account_prop(), "group_jid": group_prop(), "subject": str_prop("New group subject.") }),
            &["account_id", "group_jid", "subject"], false, true),
        tool("group_set_description", "Set group description",
            "Change the description of a group. Write class: Light.",
            json!({ "account_id": account_prop(), "group_jid": group_prop(), "description": str_prop("New group description.") }),
            &["account_id", "group_jid", "description"], false, true),
        tool("group_set_picture", "Set group picture",
            "Set the picture of a group from a media file. The path is relative to the daemon media root. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED.",
            json!({ "account_id": account_prop(), "group_jid": group_prop(), "media_path": str_prop("Path of the image file, relative to the daemon media root.") }),
            &["account_id", "group_jid", "media_path"], false, true),
        tool("group_revoke_invite_link", "Revoke group invite link",
            "Revoke the current group invite link and issue a new one; the new link is returned. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED. Requires being a group admin.",
            json!({ "account_id": account_prop(), "group_jid": group_prop() }),
            &["account_id", "group_jid"], false, true),
        tool("group_join", "Join group",
            "Join a group given either its group JID or a full invite link as the target. If the group requires admin approval, the result reports joined as false and pending_approval as true until an admin approves. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED.",
            json!({ "account_id": account_prop(), "target": str_prop("Group JID ending in @g.us, or a WhatsApp group invite link.") }),
            &["account_id", "target"], false, true),
        tool_destructive("group_leave", "Leave group",
            "Leave a group. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED.",
            json!({ "account_id": account_prop(), "group_jid": group_prop() }),
            &["account_id", "group_jid"], false),
        tool("group_set_announce", "Set group announce mode",
            "Turn announce mode on so only admins can send messages in the group, or off with announce=false so everyone can send. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED. Requires being a group admin.",
            json!({ "account_id": account_prop(), "group_jid": group_prop(), "announce": bool_prop("True for admin only sending (default), false to let everyone send.") }),
            &["account_id", "group_jid"], false, true),
        tool("group_set_locked", "Set group locked mode",
            "Lock a group so only admins can edit its info, or unlock it with locked=false. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED. Requires being a group admin.",
            json!({ "account_id": account_prop(), "group_jid": group_prop(), "locked": bool_prop("True to lock group info to admins (default), false to unlock.") }),
            &["account_id", "group_jid"], false, true),
        tool("presence_send_typing", "Send typing presence",
            "Send a typing (composing) or paused presence update to a chat in the write allowlist. Write class: Ephemeral.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "state": str_prop("Presence state: composing (default) or paused. stopped and stop are accepted as aliases for paused; any other value is a validation error.") }),
            &["account_id", "chat_jid"], false, false),
        tool("presence_set", "Set own presence",
            "Set the availability presence of this account: available=true shows the account as available, false as unavailable. Write class: Light.",
            json!({ "account_id": account_prop(), "available": bool_prop("True to appear available, false to appear unavailable.") }),
            &["account_id", "available"], false, true),
        tool("presence_record_voice", "Send recording presence",
            "Send a recording voice message presence update to a chat in the write allowlist: recording=true while recording, false when done. Write class: Ephemeral.",
            json!({ "account_id": account_prop(), "chat_jid": chat_prop(), "recording": bool_prop("True while recording, false when stopped.") }),
            &["account_id", "chat_jid", "recording"], false, false),
        tool("business_update_profile", "Update business profile",
            "Update the WhatsApp business profile of an account: description, email, and websites. The profile name cannot be changed on the companion path. The target defaults to the session own JID when business_jid is omitted. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED.",
            json!({ "account_id": account_prop(), "business_jid": str_prop("Business account JID to update. Defaults to the session own JID."), "name": str_prop("New business name. Unsupported on the companion path: a call that sets it is rejected."), "description": str_prop("New business description."), "email": str_prop("New contact email."), "websites": str_array_prop("New list of website URLs. Replaces the current list.") }),
            &["account_id"], false, true),
        tool("business_save_quick_reply", "Save quick reply",
            "Create a quick reply, or update the one with the given id. Write class: Light.",
            json!({ "account_id": account_prop(), "id": str_prop("Id of the quick reply to update. Omit to create a new one."), "shortcut": str_prop("Shortcut text that expands to the quick reply."), "text": str_prop("Full quick reply text.") }),
            &["account_id", "shortcut", "text"], false, true),
        tool_destructive("business_delete_quick_reply", "Delete quick reply",
            "Delete a quick reply from the business account. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED.",
            json!({ "account_id": account_prop(), "quick_reply_id": str_prop("Id of the quick reply to delete.") }),
            &["account_id", "quick_reply_id"], false),
        tool("business_save_label", "Save label",
            "Create a label, or update the one with the given id. Write class: Light.",
            json!({ "account_id": account_prop(), "id": str_prop("Id of the label to update. Omit to create a new one."), "name": str_prop("Label name."), "color": int_prop("Label color index as reported by WhatsApp.") }),
            &["account_id", "name"], false, true),
        tool_destructive("business_delete_label", "Delete label",
            "Delete a label from the business account. Write class: Confirmed. The user is asked to confirm first when the client supports elicitation; without elicitation support the call fails with CONFIRMATION_REQUIRED.",
            json!({ "account_id": account_prop(), "label_id": str_prop("Id of the label to delete.") }),
            &["account_id", "label_id"], false),
        tool("business_assign_label", "Assign label to chat",
            "Assign a label to a chat, or remove it with assigned=false. Write class: Light.",
            json!({ "account_id": account_prop(), "label_id": str_prop("Id of the label to assign."), "chat_jid": chat_prop(), "assigned": bool_prop("True to assign (default), false to remove the label from the chat.") }),
            &["account_id", "label_id", "chat_jid"], false, true),
        tool("status_post_text", "Post text status",
            "Post a text status (story) visible to this account contacts. Not available on the live path in 0.6.1: upstream status sending needs an explicit recipient list, which this tool does not take, so a live call is rejected. Write class: Confirmed send. The user is asked to confirm first when the client supports elicitation.",
            json!({ "account_id": account_prop(), "text": str_prop("Status text to post."), "operation_id": operation_prop() }),
            &["account_id", "text", "operation_id"], false, false),
        tool("status_post_media", "Post media status",
            "Post a media status (story) from a file. The path is relative to the daemon media root. Not available on the live path in 0.6.1: upstream status sending needs an explicit recipient list, which this tool does not take, so a live call is rejected. Write class: Confirmed send. The user is asked to confirm first when the client supports elicitation.",
            json!({ "account_id": account_prop(), "media_path": str_prop("Path of the media file, relative to the daemon media root."), "caption": str_prop("Optional caption sent with the media."), "operation_id": operation_prop() }),
            &["account_id", "media_path", "operation_id"], false, false),
        tool("newsletter_subscribe", "Subscribe to newsletter",
            "Subscribe this session to a newsletter (channel). Write class: Light.",
            json!({ "account_id": account_prop(), "newsletter_jid": str_prop("Newsletter JID ending in @newsletter.") }),
            &["account_id", "newsletter_jid"], false, true),
        tool("newsletter_unsubscribe", "Unsubscribe from newsletter",
            "Unsubscribe this session from a newsletter (channel). Write class: Light.",
            json!({ "account_id": account_prop(), "newsletter_jid": str_prop("Newsletter JID ending in @newsletter.") }),
            &["account_id", "newsletter_jid"], false, true),
    ]
}

/// Look up one tool definition by name from the full catalog (write
/// tools included, regardless of caller visibility).
pub(crate) fn tool_definition(name: &str) -> Option<Value> {
    tool_definitions(true)
        .into_iter()
        .find(|tool| tool.get("name").and_then(Value::as_str) == Some(name))
}

/// Whether a tool is a write tool: its readOnlyHint annotation is
/// false. This is the same classification tools/list filtering uses.
pub(crate) fn is_write_tool(name: &str) -> bool {
    match tool_definition(name) {
        Some(tool) => {
            tool.get("annotations")
                .and_then(|annotations| annotations.get("readOnlyHint"))
                .and_then(Value::as_bool)
                == Some(false)
        }
        None => false,
    }
}

/// Argument keys present in `args` but not declared in the tool input
/// schema. Every tool schema sets additionalProperties: false, so any
/// such key must be rejected. Returns an empty list for unknown tools
/// (the dispatcher reports those separately). Non-object args never
/// reach this helper: `call_tool` rejects them first.
pub(crate) fn unknown_arguments(name: &str, args: &Value) -> Vec<String> {
    let Some(obj) = args.as_object() else {
        return Vec::new();
    };
    let Some(tool) = tool_definition(name) else {
        return Vec::new();
    };
    let properties = tool
        .get("inputSchema")
        .and_then(|schema| schema.get("properties"))
        .and_then(Value::as_object);
    let mut unknown: Vec<String> = obj
        .keys()
        .filter(|key| {
            properties
                .map(|props| !props.contains_key(*key))
                .unwrap_or(true)
        })
        .cloned()
        .collect();
    unknown.sort();
    unknown
}
