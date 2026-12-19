# whandlr setup protocol for agents

# Set up whandlr on this machine

You are setting up whandlr, a WhatsApp backend for AI agents. Follow the steps in order. Do not skip a step, and run each step's check before moving on. Setup is read-only: do not send any WhatsApp message during setup.

## 1. Install the binary

First check whether whandlr is already installed: run `whandlr --version`.

- If it prints a version, this run is an update, not a fresh install. Run `whandlr update`: it checks the latest GitHub release and, when a newer version exists, downloads the build for this machine, verifies it against the release SHA256SUMS, and replaces the binary in place, keeping the data directory, so existing sessions and tokens survive. If it reports the installed version is already the latest, continue. If `whandlr update` fails (for example on a platform with no Linux build), re-run the installer for this machine's OS (below) instead and report any error it prints. Verify the new version with `whandlr --version`. If a daemon is running, restart it so it runs the new binary (`whandlr daemon stop`, then start it as in step 2), and bring the existing session back online with `whandlr session connect <name>` if it is not online already. Do not pair an existing session again. Then continue at step 5.
- If the command is not found, install fresh:

Linux or macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/t3z4/whandlr/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/t3z4/whandlr/main/install.ps1 | iex
```

The 0.6.1 release ships Linux builds (x86_64 and aarch64) only. On macOS or Windows the installer stops with a clear error because this release has no build for that platform yet; report that instead of working around it.

Check: open a new terminal if needed, then run `whandlr --version`. It must print a version (0.6.1 or newer). If the command is not found, fix the PATH first; do not continue without it.

## 2. Start the daemon

Run `whandlr daemon serve` in the background. It binds to 127.0.0.1:9741 only.

Check: `curl http://127.0.0.1:9741/v1/health` answers with `"ok": true`.

## 3. Create the CLI token

```sh
whandlr token create --scope admin --save-cli
```

This stores the admin token the local CLI uses. Pairing through the daemon needs an admin token: keep the value from `whandlr token create --scope admin --json` (or the saved CLI token) for the pairing calls in the next step. Treat it like a password. Keep admin tokens local to this machine only: an admin token can control every session, so it must never go into an MCP config or any other agent client config. Step 5 mints a separate session-scoped token for MCP instead.

## 4. Pair a WhatsApp account (the user only touches their phone)

Pairing runs in the daemon, so you drive it end to end over REST. The user never opens a terminal: your only ask of them is to approve the link on their phone. Ask the user for a session name (for example `main`), then create the session and start a pairing attempt:

```sh
curl -s -X POST http://127.0.0.1:9741/v1/sessions -H "Authorization: Bearer <admin-token>" -H "Content-Type: application/json" -d '{"id": "<name>"}'
curl -s -X POST http://127.0.0.1:9741/v1/sessions/<name>/pair -H "Authorization: Bearer <admin-token>" -H "Content-Type: application/json" -d '{"method": "qr"}'
```

Two methods:

- QR (default): the start response carries the `qr` payload. The payload is a standard QR string: render it into a QR image with any QR encoder (a qrcode library, the `qrencode` tool, or an equivalent) and show the image to the user, for example in chat. The user scans it with WhatsApp: Settings, Linked devices, Link a device.
- Code: send `{"method": "code", "phone": "<user phone, international format>"}` instead. The start response carries an 8 digit `code`. Relay the code to the user and tell them to open WhatsApp, go to Settings, Linked devices, Link a device, tap "Link with phone number instead", and type the code there.

An attempt expires after 120 seconds, and starting a new attempt replaces the previous code or QR at once (the old one stops working). Pairing codes and QR payloads are secrets: they appear only in the start response, so never log them, paste them anywhere else, or repeat them back after the link completes.

Then block until the attempt finishes:

```sh
curl -s "http://127.0.0.1:9741/v1/sessions/<name>/pair/wait?timeout_secs=120" -H "Authorization: Bearer <admin-token>"
```

The wait returns a status of `linked`, `expired`, or `failed` (with a reason). On `expired`, start a fresh attempt and show the new code or QR. On `linked`, run `whandlr session connect <name>` and confirm the session state is `online`, then tell the user the account is linked. `GET /v1/sessions/<name>/pair/status` is the non-blocking form of the same status and never returns a payload. Pairing is never an MCP tool; do not look for it in the MCP catalog.

When the link completes, pairing also binds the trusted owner of the session: by default the paired account itself, recorded in phone number form with its LID alongside. This bound owner is the session's trusted principal (see `docs/auth-model.md`). Check: `whandlr session owner <name>` prints the bound owner, and the session status carries it as `owner_jid`; both are masked while the daemon is running, because they read through REST, and the full number is only shown locally with the daemon stopped. The trusted owner can only be changed locally by the human, never by a token: `whandlr session owner-set <name> <number>` (interactive terminal, daemon stopped, the number typed back to confirm). Do not try to change it over REST or MCP; the daemon refuses token callers.

The interactive wizard is the fallback for a human at a terminal: `whandlr session add <name>` works with the daemon running (it drives the same daemon endpoints) and with the daemon stopped (it pairs in-process in the local CLI). At the end the wizard asks the user to type `yes` to save the session; an answer that is not an exact `yes` is asked again (up to three answers), so a stray Enter does not throw away a completed link, and the wizard re-checks that the session is online before it saves. It ends with `Session saved: <name>`.

Check: the wait answers `"status": "linked"`, and `whandlr session list --json` lists the session with state `online`.

## 5. Register the MCP server in your own config

Create a dedicated token for MCP, scoped to the paired session (replace `<name>` with that session name, from step 4 or, on an update run, the existing session):

```sh
whandlr token create --scope session --session <name> --json
```

A session-scoped token can only use that one session, so a leaked MCP config cannot control other sessions or mint new tokens. An admin token can do all of that, which is why admin tokens stay local to the CLI (step 3) and must not be used for MCP. The first time a given admin token is used over MCP, the daemon logs a warning and writes one audit row for that token (once per token per daemon lifetime, not on every use). The row is daemon-level, carries the token fingerprint, and shows up in the per-session audit listing (`whandlr audit list <name>`) for any session.

Add this server to your harness MCP config, replacing `<token>` with the value from the command above:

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

Restart yourself or reload your config if your harness needs it.

Check: the `whandlr` MCP server connects and lists its tools (plain names such as `session_list` and `message_list_unread`, no prefix).

## 6. Install the skills, then learn them

```sh
npx skills add t3z4/whandlr --all
```

Check: the skills CLI reports these skills installed: `check-inbox`, `draft-reply`, `daily-summary`, `search-messages`, `load-context`.

Then read all five skills before you finish: open the `SKILL.md` of each installed skill (`check-inbox`, `draft-reply`, `daily-summary`, `search-messages`, `load-context`, wherever your harness installed them) and learn what each one does and when to use it. Setup is not complete until you have read them.

## 7. Verify and report

```sh
whandlr doctor
whandlr session list --json
```

Then make one read-only MCP call (for example `message_list_unread` on the paired session) to prove the full path works.

Report back to the user, briefly: the installed version, the session name, the daemon address, how many MCP tools you can see, the doctor result, which skills were installed and read, and anything that failed with its exact error message. If a step failed, stop there and report it instead of working around it silently.

## 8. Optional: configure the account owner for reporting

The trusted owner bound at pairing (step 4) needs no configuration: for a session paired with this release, it is the account bound at first pairing, and re-pairing a different account does not change it. A session paired before owner binding existed is bound on upgrade to its stored session account instead, which may not be the first account it was paired with, unless that stored account is LID-only with no phone number mapping, in which case it stays unbound until the human binds an owner with `session owner-set`, a later daemon start resolves that LID to a phone number, or a reconnect or link binds the live session account. Only the human changing it locally with `session owner-set` changes a bound owner. Separately, if the human wants the agent to know who the account owner is on the identity surface, they set the owner's own JID in the daemon environment before starting the daemon (step 2), for example `WHANDLR_OWNER_JID=15550100001@s.whatsapp.net`. Restart the daemon after changing it. Check: `identity_get_own_info` over MCP (or `whandlr session identity <name>`) returns `configured_owner.status` as `configured`. When it reports `not_configured`, the variable was not set; when it reports `invalid`, the value is not a valid user JID. Never guess an owner when it is not configured. This variable is reporting only; it does not change the bound trusted owner.
