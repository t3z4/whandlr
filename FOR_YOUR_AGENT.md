# whandlr setup protocol for agents

# Set up whandlr on this machine

You are setting up whandlr, a WhatsApp backend for AI agents. Follow the steps in order. Do not skip a step, and run each step's check before moving on. Setup is read-only: do not send any WhatsApp message during setup.

## 1. Install the binary

Linux or macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/t3z4/whandlr/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/t3z4/whandlr/main/install.ps1 | iex
```

Check: open a new terminal if needed, then run `whandlr --version`. It must print a version (0.5.0 or newer). If the command is not found, fix the PATH first; do not continue without it.

## 2. Start the daemon

Run `whandlr daemon serve` in the background. It binds to 127.0.0.1:9741 only.

Check: `curl http://127.0.0.1:9741/v1/health` answers, or `whandlr session list --json` runs without a connection error after step 3.

## 3. Create the CLI token

```sh
whandlr token create --scope admin --save-cli
```

This stores the token the local CLI uses. Keep the daemon running from here on.

## 4. Pair a WhatsApp account (needs the human)

Pairing is interactive on purpose and cannot be automated. Ask the user for a session name (for example `main`), then run:

```sh
whandlr session add <name>
```

The user scans the QR code (or types the pairing code) with their phone and confirms. Wait for them; do not invent a session or skip this.

Check: `whandlr session list --json` lists the paired session.

## 5. Register the MCP server in your own config

Create a dedicated token for MCP:

```sh
whandlr token create --scope admin --json
```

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

## 6. Install the skills

```sh
npx skills add t3z4/whandlr --all
```

Check: the skills CLI reports these skills installed: `check-inbox`, `draft-reply`, `daily-summary`, `search-messages`.

## 7. Verify and report

```sh
whandlr doctor
whandlr session list --json
```

Then make one read-only MCP call (for example `message_list_unread` on the paired session) to prove the full path works.

Report back to the user, briefly: the installed version, the session name, the daemon address, how many MCP tools you can see, the doctor result, and anything that failed with its exact error message. If a step failed, stop there and report it instead of working around it silently.
