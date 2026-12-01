# Using Kibisis with Claude Code (2-Minute Setup)

Give Claude Code (or Codex, OpenCode, or any stdio MCP client) local, encrypted, auditable memory with zero cloud APIs or external services.

## Why Kibisis instead of plain markdown or a cloud memory API?

- **Encrypted at rest on your machine:** SQLCipher encrypts the entire vault file; no memories leave your laptop.
- **Tamper-evident audit chain:** Every write, edit, archive, and tombstone is chained with SHA-256 in the same SQLite transaction (`kibisis_verify_ledger`).
- **Agents cannot self-verify or erase human decisions:** Everything Claude writes is stored as an unreviewed `candidate`. Only you can promote a memory to `verified` from a real terminal (`kibisis-review`), and the agent is refused if it tries to delete reviewed facts or escape its configured scope.
- **Forgetting sticks:** Tombstoned facts cannot be re-written under another key or spelling.

---

## Step 1: Generate a local vault key (once)

Using `uvx` (no permanent virtualenv needed) or a local `pip install kibisis==0.1.0a18` (prebuilt native wheels cover Linux `x86_64` and macOS `universal2` in `0.1.0a18`, adding Linux `aarch64` and Windows `x86_64` from `0.1.0a19`):

```bash
mkdir -p ~/.config/kibisis
uvx --from kibisis==0.1.0a18 kibisis-keygen ~/.config/kibisis/kibisis.key
```

This creates a mode `0600` random key file. Keep it out of git.

---

## Step 2: Register Kibisis in Claude Code

### Option A: User-level CLI registration (one command)

```bash
claude mcp add --transport stdio kibisis \
  -e KIBISIS_PASSPHRASE_FILE="$HOME/.config/kibisis/kibisis.key" \
  -e KIBISIS_VERIFICATION_QUORUM=1 \
  -- uvx --from kibisis==0.1.0a18 kibisis-mcp
```

*Notes:*
- Leave `KIBISIS_SCOPE` unset to isolate each git repository automatically into its own project scope, or pass `-e KIBISIS_SCOPE=my-project` to pin one explicitly.
- `KIBISIS_VERIFICATION_QUORUM=1` lets your own OS account verify candidate memories solo. Omit it for multi-account vaults (default quorum is 2).

### Option B: Project-scoped `.mcp.json`

Check this into a project (it contains only the key file path, never the key itself):

```json
{
  "mcpServers": {
    "kibisis": {
      "command": "uvx",
      "args": ["--from", "kibisis==0.1.0a18", "kibisis-mcp"],
      "env": {
        "KIBISIS_PASSPHRASE_FILE": "${HOME}/.config/kibisis/kibisis.key",
        "KIBISIS_VERIFICATION_QUORUM": "1"
      }
    }
  }
}
```

---

## Step 3: Verify it works in 30 seconds

Start Claude Code (`claude`) and run:

> Check `kibisis_health`, store a note under category `convention` key `deploy_day` saying `"Deployments go out on Tuesdays after CI is green"`, recall it, and run `kibisis_verify_ledger`.

You should see:
1. `kibisis_health`: `"status": "healthy"`, `"encryption": {"whole_file": true, "entry_key": true, "plaintext_entries": 0}`, and `"client": {"name": "claude-code", ...}` (the `"client"` field requires `>=0.1.0a19`).
2. `kibisis_remember`: stored as `epistemic_state: "candidate"`.
3. `kibisis_recall`: returns the memory labeled `state="candidate"` as escaped data.
4. `kibisis_verify_ledger`: valid SHA-256 chain with zero tampering.

---

## Step 4: Promote or reject what the agent learned (from your terminal)

Because models cannot verify their own writes, review candidates directly in a terminal. Run `kibisis-review` from the same git repository directory as Claude Code (or set the same `KIBISIS_SCOPE`) so both commands inspect the same project scope:

```bash
export KIBISIS_PASSPHRASE_FILE=~/.config/kibisis/kibisis.key
export KIBISIS_VERIFICATION_QUORUM=1

# List unreviewed candidates written by Claude Code
uvx --from kibisis==0.1.0a18 kibisis-review list

# Promote a keeper to verified (Claude can no longer delete it via MCP)
uvx --from kibisis==0.1.0a18 kibisis-review approve convention deploy_day

# Or permanently tombstone something wrong
uvx --from kibisis==0.1.0a18 kibisis-review reject convention deploy_day
```

---

## Using the same vault from Codex, OpenCode, or another MCP client

Point any stdio MCP client at the same `uvx --from kibisis==0.1.0a18 kibisis-mcp` command with `KIBISIS_PASSPHRASE_FILE`. SQLCipher and SQLite WAL serialize writes safely across local processes on the same machine (`kibisis-mcp` does not open a fencing lease coordinator; `FileLeaseCoordinator` is an explicit library API), and `kibisis_health` reports which client harness connected via MCP `initialize` (`>=0.1.0a19`).
