# Using whandlr with AI agents

This page is the setup reference for connecting an AI agent harness to
whandlr: the MCP connection, the bundled skills, and what to check when
something does not connect.

## Prerequisites

- whandlr installed (see the Install section of the README) and at least
  one account paired.
- The daemon running. Start it with:

  ```sh
  whandlr daemon serve
  ```

  The daemon binds to `127.0.0.1:9741` by default and serves MCP, REST,
  and WebSocket from that one address. On a non-loopback (LAN) bind the
  same surfaces are served over HTTPS with a self-signed certificate
  instead of plaintext HTTP; see LAN mode below.
- The paired session online in the daemon. The daemon only auto-starts
  sessions created with `--autostart`; for any other session, run
  `whandlr session connect <name>` once after the daemon starts.
  Stored reads work either way, but a stopped session does not sync
  new messages and live calls against it fail.
- A bearer token for the client. For an MCP or other agent client,
  create a session-scoped token for the paired session (replace
  `<name>` with that session name):

  ```sh
  whandlr token create --scope session --session <name> --json
  ```

  A session-scoped token can only use that one session, so a leaked
  client config cannot control other sessions or mint new tokens.
  Admin tokens can do all of that, so they stay local to the CLI
  (created with `whandlr token create --scope admin --save-cli`) and
  must not be used for MCP. The first time a given admin token is
  used over MCP, the daemon logs a warning and writes one audit row
  for that token (once per token per daemon lifetime, not on every
  use). The row is daemon-level, carries the token fingerprint, and
  shows up in the per-session audit listing
  (`whandlr audit list <name>`) for any session.

## Pairing a new account through the daemon

Pairing runs in the daemon, so an agent with an admin token can drive
it over REST while the daemon is running. The user never opens a
terminal: the agent does every step below, and the user's only action
is approving the link on their phone.

1. Create the session: `POST /v1/sessions` with `{"id": "<name>"}`.
2. Start an attempt: `POST /v1/sessions/<name>/pair` with
   `{"method": "qr"}` to get the QR payload string, or
   `{"method": "code", "phone": "<international format>"}` to get an
   8 digit pairing code back.
3. Show it to the user:
   - QR: the payload is a standard QR string. Render it into a QR
     image with any QR encoder (a qrcode library, the `qrencode`
     tool, or an equivalent) and show the user the image, for
     example in chat. The user scans it with WhatsApp: Settings,
     Linked devices, Link a device.
   - Code: relay the 8 digit code and tell the user to open
     WhatsApp, go to Settings, Linked devices, Link a device, tap
     "Link with phone number instead", and type the code there.
4. Wait for the result: `GET /v1/sessions/<name>/pair/wait?timeout_secs=120`
   blocks until the attempt is `linked`, `expired`, or `failed`;
   `GET /v1/sessions/<name>/pair/status` is the non-blocking form.
   On `expired`, start a fresh attempt and show the new code or QR;
   the previous one stops working at once.
5. On `linked`, connect the session (`whandlr session connect <name>`,
   or `POST /v1/sessions/<name>/start` with the
   `x-whandlr-confirm: true` header, which that route requires) and
   confirm the session state is `online`.

Rules that matter: one active attempt per session name, and starting
a new attempt replaces the previous code at once. Attempts expire
after 120 seconds. Pairing starts are rate limited per session.
Pairing codes and QR payloads are secrets: they appear only in the
start response, never in status responses, logs, or the audit log.
Pairing is never an MCP tool. The interactive alternative is
`whandlr session add <name>`, which drives the same daemon endpoints
when the daemon is running and pairs in-process when it is stopped.

## Updating whandlr

When the user asks you to update whandlr to the new version, run:

```sh
whandlr update
```

It checks the latest GitHub release of whandlr and, when a newer
version exists, downloads the build for the current platform, verifies
it against the release `SHA256SUMS`, and replaces the running binary
in place, printing the version before and after. When the installed
version is already the latest it says so and exits without changing
anything. A checksum mismatch, a missing build, or a network error
stops the update and leaves the current binary untouched; report the
error instead of working around it. Release builds are Linux (x86_64
and aarch64) only, so on other platforms the command reports that no
build exists. After a successful update, restart the daemon so it
runs the new binary.

A prerelease (a version with a prerelease suffix such as `-rc.1`) is
never an update target: the command refuses it and leaves the current
binary untouched. A prerelease install is offered the stable release
of its own version when it ships: `1.0.0-rc.1` updates to `1.0.0`.
Build metadata (a suffix such as `+build.5`) is not a prerelease and
is ignored when versions are compared. Downloads are size capped and
time out rather than running forever.

With `--json`, the command prints the standard envelope
`{"ok":true,"data":{...}}` like every other command. The `data`
fields are `previous` (the version installed when the command
started), `current` (the version installed when it finished),
`latest` (the newest stable version offered), `updated` (whether
the binary was replaced), and, only after a successful update,
`path` (the replaced binary). Errors print
`{"ok":false,"error":{"code":...,"message":...}}` as usual.

## Connect over MCP (HTTP only)

The daemon serves MCP over HTTP only. Clients send requests to
`POST http://127.0.0.1:9741/mcp` with an
`Authorization: Bearer <token>` header.

There is no stdio mode in 0.6.1. The daemon is the MCP server; do not
configure your harness to launch a whandlr command as a stdio server. A
stdio shim is a roadmap item, not a feature of this release.

Generic MCP config, using the server name `whandlr`:

```json
{
  "mcpServers": {
    "whandlr": {
      "url": "http://127.0.0.1:9741/mcp",
      "headers": {
        "Authorization": "Bearer <token>"
      }
    }
  }
}
```

Replace `<token>` with a real session-scoped token (see
Prerequisites), then restart the harness. On a
successful connect the server lists 86 tools. Tool names have no prefix:
they are registered exactly as `message_send_text`, `chat_list`,
`group_get_info`, and so on. The full catalog, grouped by category with
read, write, and confirmed classes, is in
[mcp-tools.md](mcp-tools.md).

## LAN mode (HTTPS)

When the daemon binds to a non-loopback address, MCP, REST, and
WebSocket are served over HTTPS with a self-signed certificate, never
plaintext HTTP. The daemon creates the certificate on first LAN start
and reuses it from `<data-dir>/tls/cert.pem` and
`<data-dir>/tls/key.pem`; it is not a public CA certificate. At
startup the daemon prints the certificate SHA-256 fingerprint, and
the interactive menu header shows it as well.

To connect a harness from another machine on the LAN:

- Use the `https://<host>:9741/mcp` URL form in the MCP config.
- Trust the daemon certificate: import `<data-dir>/tls/cert.pem` as a
  trusted root on the client machine, or check with
  `curl --cacert <data-dir>/tls/cert.pem https://<host>:9741/v1/health`
  before relying on it.
- Only use LAN mode on a trusted network, and keep the bearer token
  secret as usual.

## Confirmations for write tools

Read tools run freely. Write tools are gated by the daemon, not by the
prompt: the session must have writes opted in, the recipient must be on
the session allowlist, and the sensitive classes ask a human first. L2
(send class) tools such as sending a message run only after the user
confirms through MCP elicitation; without confirmation the daemon
refuses. L4 (destructive class) tools need the highest-class elicitation
with a second confirmation.
Pairing is never an MCP tool, and token management is not one either;
pairing stays on the daemon REST surface (admin token) and the local
CLI, token management on the local CLI. Logout and remove are the exception:
`session_logout` and `session_remove` are MCP tools, guarded by the L4
double elicitation, and the daemon runs them only for admin or local
callers: a session-scoped token is refused for both, even for its own
session.

One limit to know about elicitation: the daemon cannot verify that a
human actually answered. It trusts the MCP client's answer, so the
confirmation only protects you when your client or harness really
shows the prompt to a person. A client that answers its own
elicitations automatically (some autonomous agents do) approves
writes and destructive actions with no human involved. The controls
that hold regardless of the client are the bearer token scopes, the
per-session write opt-in and allowlist, the send rate limits, and
the audit log.

## Install the skills

The bundled skills follow the agentskills.io standard and install with
the vercel-labs skills CLI. This installs all whandlr skills to all
detected harnesses (OpenCode, Hermes, OpenBot, Claude Code, and other
harnesses that read the agentskills standard):

```sh
npx skills add t3z4/whandlr --all
```

To install one skill only, name it after the `@`:

```sh
npx skills add t3z4/whandlr@check-inbox
```

The bundled skills are `check-inbox`, `draft-reply`,
`daily-summary`, `search-messages`, and `load-context`.

## Tell the agent who the owner is

Pairing binds the session's trusted owner principal: by default the
paired account itself, recorded in phone number form with its LID
alongside. Read it with `whandlr session owner <id>`, or from the
`owner_jid` field of the session status: this bound owner is
always masked on token surfaces (REST and MCP); the full number
is only shown by the local owner view with the daemon stopped.
Only a local user can change it, with
`whandlr session owner-set <id> <number>` in an
interactive terminal while the daemon is stopped; token callers are
refused. The full model is in [auth-model.md](auth-model.md).

Separately, an agent that replies in chats should know whose account
it is acting for on the identity surface. Set the account owner's own
JID in the daemon environment before starting it:

```sh
WHANDLR_OWNER_JID=15550100001@s.whatsapp.net whandlr daemon serve
```

Use the owner's user JID (number at `s.whatsapp.net`). The daemon
reads the variable once at startup and reports it on the identity
surface: the MCP tool `identity_get_own_info`, the REST route
`GET /v1/sessions/{id}/identity`, and `whandlr session identity <id>`
all return `configured_owner` (status `configured`, `not_configured`,
or `invalid`, plus the JID when configured) and
`own_is_configured_owner`. That JID is the `WHANDLR_OWNER_JID`
env value shown in full by design. It is a separate reporting
surface from the bound owner principal above, and
`whandlr session owner-set` does not change it. When the variable
is unset the status is `not_configured` and the daemon never
guesses an owner; when the value is not a valid user JID the
status is `invalid` and the raw value is not echoed anywhere.
The `load-context` skill teaches the
agent to read this, the group participants and admins, and the recent
chat history before replying.

## Troubleshooting

- Daemon not running: tool calls fail to connect to `127.0.0.1:9741`.
  Start the daemon with `whandlr daemon serve`, then run
  `whandlr doctor` and check that the health checks pass.
- 401 responses: the token is missing, wrong, or revoked. Create a fresh
  session-scoped token with
  `whandlr token create --scope session --session <name> --json`, put it in the
  `Authorization: Bearer <token>` header exactly as issued, and restart
  the harness so it reloads the config.
- MCP disabled in settings: the daemon is up and REST works, but the
  `/mcp` endpoint does not answer. Enable the MCP surface in the daemon
  settings, restart the daemon, and reconnect the harness.
- Server connects but no tools appear: confirm the config uses the
  server name `whandlr`, the URL `http://127.0.0.1:9741/mcp`, and a valid
  token, then restart the harness.
