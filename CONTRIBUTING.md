# Contributing to whandlr

Thank you for helping build whandlr. This document is the contract every
contribution follows. It exists so the project stays readable, testable,
and safe as more people join.

whandlr is an original project by t3z4, built from scratch.
By contributing you agree your work is licensed under the project's MIT
license.

---

## 1. Module map

The workspace is nine crates with one-way dependencies. The rules that
keep the split clean: only `whandlr-wa` may depend on the WhatsApp
protocol library, surfaces never hold session logic, and guardrails live
in one place (`whandlr-policy`) below every surface.

| Crate | Role |
|---|---|
| `crates/whandlr-core` | Pure domain types: validated identifiers, the normalized message and event schema, the session state machine, and the adapter port trait. No I/O, no async runtime. |
| `crates/whandlr-wa` | The only crate that talks to the protocol library. Holds the real adapter and the deterministic fake adapter used by tests. |
| `crates/whandlr-store` | whandlr's own persistence on SQLite: session registry, message index with full-text search, unread tracking, token hashes, idempotency records, audit log. Never reads the protocol session database. |
| `crates/whandlr-policy` | Pure guardrail decisions: token scope, recipient allowlist, rate limits, write classification. Returns decisions, executes nothing. |
| `crates/whandlr-session` | The SessionHandler: one actor per session, a supervisor, the event hub. Store first, publish second. |
| `crates/whandlr-api` | The REST surface. Translates HTTP to service calls, owns the error code contract. |
| `crates/whandlr-ws` | The WebSocket surface: per-session subscriptions, live only with no replay, backpressure policy. |
| `crates/whandlr-mcp` | The MCP surface: the tool catalog, elicitation for send confirmation, untrusted-content wrapping. Holds no protocol client and no database handle. |
| `crates/whandlr-cli` | The `whandlr` binary: daemon bootstrap, the CLI, pairing. The only crate that may use `anyhow` or print to stdout. |

Skills live in `skills/` as plain `SKILL.md` playbooks. They hold no
credentials and no authority; authorization always lives in the daemon.
Skills follow the agentskills.io layout: one folder per skill, the folder
name matches the frontmatter `name`, and the frontmatter contains only
`name` and `description`.

## 2. Hard rules

- English only, everywhere: code, comments, docs, commit messages.
- Comments are minimal. Comment the reason, never narrate the code.
- No `unwrap`, `expect`, `panic`, or unchecked indexing in library code.
  The workspace lints deny them; a per-line allow needs a proof comment.
- Every channel is bounded. There is no unbounded channel in this workspace.
- One session database is owned by one process, enforced with an OS file
  lock, never with convention.
- A new surface feature is not done until it has tests: unit tests in its
  crate, a row in the integration suite, and, for MCP tools, a contract
  snapshot of its name, description, schema, and annotations.
- Never log message bodies, tokens, credentials, or full phone numbers.

## 3. Branch flow

Three long-lived branches, one direction:

- `nightly` is the first integration target. Every feature branch opens
  its pull request into `nightly`.
- `beta` receives merges from `nightly` only, after the work has passed
  review and the gate on `nightly`.
- `main` is stable, released code only. It receives merges from `beta`
  only, and releases are tagged from `main`.

Feature branch -> `nightly` -> `beta` -> `main`. Never open a feature
pull request against `beta` or `main`, and never merge a lower branch
backwards. CodeRabbit reviews at all three gates: the pull request into
`nightly` is the first check, the one into `beta` is the second check,
and the one into `main` is the final check.

## 4. Commits and pull requests

- Conventional Commits: `type(scope): lowercase imperative summary`, no
  trailing period. One logical step per commit.
- Run the full gate before asking for review:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
bash scripts/check-deps.sh
sh scripts/check-public-text.sh
```

- Pull requests describe what changed, why, and how it was tested. A
  change to a public contract (REST error codes, MCP tool schemas, CLI
  output shapes) must call itself out as a contract change.

## 5. Testing notes

Most of the suite runs against the deterministic fake adapter and needs
no WhatsApp account. Live tests are marked `#[ignore]`, run manually,
and never run in CI. Never commit a real phone number, a pairing code,
or session credentials, in code, fixtures, or test output.

## 6. Continuous integration and builds

GitHub Actions runs automatically, with no manual trigger needed:

- A push to `main` runs the CI gate in `.github/workflows/ci.yml`:
  format, clippy, tests, and the dependency boundary check.
- A pull request whose base is `nightly`, `beta`, or `main` runs the
  same CI gate, so code is checked before it merges.
- A push to `main` also runs the build job in
  `.github/workflows/release.yml`. It builds the release binary for
  every target, packages each archive, and uploads the archives as
  workflow artifacts. A branch push does not publish a GitHub Release.
- A push of a version tag (`v*`) runs the same build, then the publish
  job builds `SHA256SUMS` and creates the GitHub Release for that tag.
  For a tag push or a dispatch, the build job asserts the resolved tag
  matches the `v*` shape and fails before building otherwise, and the
  publish job asserts the same shape again before anything is
  published. A push to `main` is a branch push, not a release tag, so
  the `v*` assertion does not apply to it.
- `workflow_dispatch` stays available for both workflows. Dispatching
  the release workflow takes an explicit tag and publishes the same
  way a tag push does, under the same `v*` assertion.
