# Meta Cloud API parity

whandlr is a free alternative to the Meta WhatsApp Business Cloud API.
It is powered by whatsapp-rust and reaches WhatsApp by linking as a
companion device to an existing account, instead of registering a
number with Meta. That different path is why some Cloud API concepts
map cleanly, some map partially, and some do not exist here at all.
This table states the status plainly, capability by capability. There
is no blanket parity claim: read the row for the capability you need.

| Cloud API capability | whandlr equivalent | Status |
|---|---|---|
| Send text messages | `POST /v1/sessions/{id}/send` with body `kind` set to `text` (the same endpoint dispatches on `kind`: text, media, location, contact, sticker, reply, reaction), tool `message_send_text` | Parity |
| Send media messages | `POST /v1/sessions/{id}/send` with body `kind` set to `media`, tool `message_send_media` | Parity |
| Receive messages | WebSocket event stream plus tool `message_wait_new` | Partial: push is over WebSocket, there is no HTTP webhook callback in 0.5.0 |
| Message status and read receipts | WebSocket receipt events, tool `message_mark_read` | Parity |
| Download received media | `GET /v1/sessions/{id}/messages/{mid}/media`, tool `message_download_media` | Not available in 0.5.0: the upstream download API needs the original message object, which the live adapter does not retain |
| Upload media before sending | Media is sent inline with the send call | Partial: no separate media id upload step |
| Template messages | None | Not possible on the companion path: templates and approval are Cloud API concepts; whandlr sends free-form messages instead |
| Interactive buttons and lists | None in 0.5.0 | Not available in 0.5.0 |
| Flows | None | Not possible on the companion path in 0.5.0 |
| Business profile | `business_get_profile`, `business_update_profile` tools and REST equivalents | Partial: description, email, and websites can be updated; the profile name cannot be changed on the companion path |
| Catalog | `business_list_catalog`, `business_get_product` | Partial: read-only on the companion path |
| Groups | Full group management tools and endpoints | Beyond the Cloud API: the Cloud API has no group support |
| Multiple numbers | Multi-session daemon, one process manages many linked accounts | Parity, with a different model: companion links instead of registered numbers |
| Pricing | Free, no per-message fees | Different: the Cloud API charges per conversation; whandlr has no messaging fees |
| Messaging window | None | Different: no 24 hour window on the companion path |

## Honest limits

- whandlr uses the unofficial companion path. It is not affiliated with
  WhatsApp LLC or Meta Platforms, Inc., and it is not the Cloud API.
- The account must stay linked as a companion device. If the link is
  removed on the phone, the session stops working until it is paired
  again.
- Ban risk exists. Using an unofficial client can lead to account
  restrictions, including temporary or permanent bans. Read the
  warnings in the README before pairing a real account, keep volumes
  low, and use a number you can afford to lose.
