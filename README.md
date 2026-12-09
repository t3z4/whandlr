<p align="center">
  <img src="docs/assets/icon.png" width="160" alt="whandlr icon">
</p>

<h1 align="center">whandlr</h1>

<p align="center">WhatsApp, but for AI agents.</p>

<p align="center">
  <a href="https://github.com/t3z4/whandlr/releases"><img src="https://img.shields.io/github/v/release/t3z4/whandlr" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/built%20with-Rust-000000?logo=rust&logoColor=white" alt="Built with Rust">
</p>

whandlr is a headless WhatsApp backend in a single Rust binary. A daemon owns your WhatsApp sessions and serves them through a CLI, a REST API, a WebSocket event stream, and a native MCP server, so scripts and AI agents can read your messages and, only with your confirmation, reply. It links to your account as a companion device, the way WhatsApp Web does: no Meta Cloud API account, no per-message fees, and up to 20 accounts in one daemon.

## Install

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/t3z4/whandlr/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/t3z4/whandlr/main/install.ps1 | iex
```

Open a new terminal so the PATH change takes effect, then run `whandlr --version`. Prefer a manual install? Download an archive from [Releases](https://github.com/t3z4/whandlr/releases) and verify it against the `SHA256SUMS` file from the same release.

The 0.6.1 release ships Linux builds (x86_64 and aarch64) only. The macOS and Windows installers are ready, but this release has no macOS or Windows builds yet, so on those platforms the installer stops with a clear error instead of installing anything.

### Update

Run `whandlr update`. It checks the latest GitHub release, and when a newer version exists it downloads the build for your platform, verifies it against the release `SHA256SUMS`, and replaces the running binary in place, printing the version before and after. If you are already on the latest version it says so and changes nothing. On a checksum mismatch, a missing build, or a network error it stops and leaves the current binary untouched. Release builds are Linux (x86_64 and aarch64) only, so `whandlr update` reports that on other platforms instead of guessing. Re-running the installer from the Install section above does the same job. Either way your data directory is kept (sessions and tokens survive); after updating, verify with `whandlr --version` and restart the daemon so it runs the new binary.

### Let your agent install it

Paste this prompt into your own agent (Claude Code, Hermes, OpenCode, or any harness with shell access) and it sets everything up itself:

```text
Set up whandlr on this machine for me.

Read the full setup protocol here before starting:
https://raw.githubusercontent.com/t3z4/whandlr/main/FOR_YOUR_AGENT.md

Follow it exactly, step by step, and run every check it lists. Setup is read-only: do not send any WhatsApp message during setup. When you are done, report back: the installed version, the session name, the daemon address, how many MCP tools you can see, the doctor result, and which skills you installed and read.
```

Full agent setup details, including how write confirmations work, are in [docs/agents.md](docs/agents.md).

## See it in action

Real sessions, captured from a live account. Phone numbers are masked; everything else is unedited.

Inbox:

![An agent checking the WhatsApp inbox with whandlr](docs/assets/shot-inbox.png)

Search:

![An agent searching WhatsApp messages with whandlr](docs/assets/shot-search.png)

Daily summary:

![An agent summarizing the day's WhatsApp activity with whandlr](docs/assets/shot-summary.png)

Draft reply:

![An agent drafting a WhatsApp reply with whandlr](docs/assets/shot-draft.png)

Session status:

![An agent checking the whandlr session status](docs/assets/shot-status.png)

## Quick start

```sh
whandlr session add main
whandlr daemon serve &
whandlr token create --scope admin --save-cli
whandlr session connect main
whandlr messages unread --session main --json
```

The first command pairs an account (keep your phone nearby to scan the QR code or type the pairing code) and creates the session in one flow; with the daemon stopped it pairs in-process, and with the daemon running it drives the daemon pairing endpoints instead. `session connect` then brings the paired account online in the daemon so new messages sync. The daemon listens on `127.0.0.1:9741`.

If the daemon is already running when you add a session, the wizard talks to it over the API and needs a saved admin token: run the `token create` command first, then `session add`.

## Features

- One binary, terminal first: a daemon plus a thin CLI, no browser, no GUI
- Multi-session: up to 20 WhatsApp accounts in one daemon, each with its own store, lock, and state machine
- REST API and a WebSocket event stream with the same normalized message schema everywhere
- A native MCP server with a full tool catalog: agents read freely, sends need human confirmation
- Five bundled agent Skills in the agentskills.io standard layout: check inbox, draft a reply, daily summary, search messages, load context before replying
- WhatsApp Business through the companion path: business profile, catalog reading, labels, and quick reply save and delete
- Guardrails in daemon code, not in prompts: per-session tokens, a recipient allowlist, send rate limits, idempotent sends, and an audit log
- Realtime without polling: WebSocket push for new messages and receipts, plus a blocking wait-for-new-message call

## Architecture

One daemon process owns every session. Clients never talk to WhatsApp directly; they talk to the daemon, and the daemon talks to the protocol library through a single adapter crate.

```mermaid
flowchart LR
    CLI[CLI] --> Daemon
    REST[REST API] --> Daemon
    WS[WebSocket] --> Daemon
    MCP[MCP server] --> Daemon
    Daemon --> Sessions["Session actors"]
    Sessions --> Adapter["whandlr-wa"]
    Adapter --> Upstream["whatsapp-rust"]
```

| Crate | What it does |
| --- | --- |
| `whandlr-core` | Domain types, identifiers, the session state machine, and the adapter port |
| `whandlr-wa` | The WhatsApp adapter; the only crate that depends on whatsapp-rust |
| `whandlr-store` | SQLite persistence for sessions, messages, tokens, operations, and the audit log |
| `whandlr-policy` | Caller scope, write allowlist, confirmation, and rate limit policy |
| `whandlr-session` | Per-session actors, supervision, idempotent writes, and the event hub |
| `whandlr-api` | The REST API, built on axum |
| `whandlr-ws` | The WebSocket event stream |
| `whandlr-mcp` | The MCP server, Streamable HTTP |
| `whandlr-cli` | The `whandlr` binary: CLI, interactive menu, and daemon entry point |

## Skills and MCP

The MCP server runs at `http://127.0.0.1:9741/mcp` (Streamable HTTP, bearer token) and exposes the full tool catalog with plain names such as `session_list` and `message_list_unread`. The catalog is in [docs/mcp-tools.md](docs/mcp-tools.md).

The bundled Skills install to every detected agent harness in one command:

```sh
npx skills add t3z4/whandlr --all
```

## Notes

- whandlr is unofficial and is not affiliated with WhatsApp LLC or Meta Platforms, Inc. It links to an existing account as a companion device, like WhatsApp Web.
- Using an unofficial client can get an account restricted or banned. Use a number you can afford to lose, and keep volumes low.
- Credential export is not supported. Session credentials never leave the daemon data directory.
- Removing a session deletes its directory under `<data-dir>/sessions/<id>`. A removal that keeps the directory (the failed-add cleanup, or `DELETE /v1/sessions/<id>?keep_dir=true`) leaves a `.whandlr-retained` record in it when the directory accepts one. Delete that retained directory later only by asking for it explicitly: `whandlr session remove <id> --retained-dir`, `DELETE /v1/sessions/<id>/retained-dir`, or the MCP `session_remove` tool with `retained_dir` set, each with the usual admin or local caller and its confirmation: typing the session id on the CLI (unless `--yes` supplies it) and REST, double elicitation on MCP. A plain removal of an id that is already gone stays not found and never deletes a retained directory as a side effect. REST callers should check `GET /v1/health` for the `session_remove_retained_dir` feature first: an older daemon has no such route and rejects the request. The local cleanup is to stop all whandlr processes, including CLI commands that can start an in-process daemon, keep them stopped until the check and deletion are complete, and delete `<data-dir>/sessions/<id>` by hand, but only when no registry row exists for the id: the `.whandlr-retained` marker does not prove that, because a later create can reuse the directory and keep the marker. Prefer `whandlr session remove <id> --retained-dir` while the daemon can run, since it refuses when a row exists. If a failed purge is followed by manual directory deletion, its purge record under `<data-dir>/retained-purges/<id>` can remain and block session creation; after restarting the daemon, retry `whandlr session remove <id> --retained-dir` so the missing-directory recovery clears the record. Finish any retained cleanup before rolling back to an older binary: an older daemon knows neither the retained-dir route nor the purge quarantine, and can adopt a partly cleaned directory.
- The daemon binds to 127.0.0.1 by default. LAN mode serves HTTPS only, with a self-signed certificate, and still requires a token; use it only on a trusted network.

## Documentation

- [Agent setup](docs/agents.md)
- [MCP tool catalog](docs/mcp-tools.md)
- [Meta Cloud API parity](docs/meta-api-parity.md)
- [Pagination standard](docs/pagination.md)

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the module map and the house rules, and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a pull request.

## License

MIT. See [LICENSE](LICENSE).
