# gemini-intrupt-hook

A Gemini CLI `BeforeTool` hook that gates high-risk tool calls behind a human approval. Before Gemini CLI executes a destructive command, it pauses, notifies your approver via Slack (or any intrupt channel), and waits. The tool only runs if a human clicks **Approve**.

```
Gemini CLI
  └─ wants to run: git push origin main
        │
        ▼
  BeforeTool hook fires
        │
        ▼
  POST /org/{id}/approval  ──►  intrupt API  ──►  Slack message
        │                                              │
        │  poll every 5s                     human clicks Approve / Reject
        │                                              │
        ▼                                              ▼
  GET /approval/{id}  ◄──────────────────────  status = "approved"
        │
        ▼
  {}                       →  Gemini continues
  {"decision":"deny",...}  →  Gemini is blocked
```

---

## Prerequisites

- Gemini CLI with hooks support (`~/.gemini/settings.json`)
- Python 3.10+
- An [Aegmis](https://aegmis.com) account with an API key
- Slack workspace connected to your Aegmis org (for the default channel)

---

## Installation

Install with a single command — no clone required:

```bash
curl -fsSL https://raw.githubusercontent.com/Aegmis/gemini-intrupt-hook/main/install.sh | bash
```

<details>
<summary>Prefer to clone first?</summary>

```bash
git clone https://github.com/Aegmis/gemini-intrupt-hook.git
cd gemini-intrupt-hook
bash install.sh
```

</details>

`install.sh` does three things:

1. Copies `hook.py` to `~/.gemini/hooks/intrupt_hook.py`
2. Merges the hook trigger into `~/.gemini/settings.json`
3. Creates `~/.gemini/.env.intrupt` with placeholder env vars

Then fill in your credentials:

```bash
# Edit the generated env file
nano ~/.gemini/.env.intrupt

# Source it (add this line to ~/.zshrc or ~/.bashrc too)
source ~/.gemini/.env.intrupt
```

`.env.intrupt`:
```bash
export AEGMIS_BASE_URL=https://api.aegmis.com
export AEGMIS_API_KEY=sk_org_xxxx_yyyy    # Account → API Keys
```

---

## How it works

### 1. Gemini CLI fires the hook

Whenever Gemini CLI is about to call the `run_shell_command`, `write_file`, or `replace` tool, it passes a JSON payload to `hook.py` on stdin **before** executing anything (the `BeforeTool` event):

```json
{
  "session_id": "sess_abc123",
  "cwd": "/home/you/project",
  "hook_event_name": "BeforeTool",
  "tool_name": "run_shell_command",
  "tool_input": { "command": "git push origin main" }
}
```

### 2. The hook decides whether to gate

Not every shell command is dangerous. The hook checks the command against a list of patterns before asking for approval. Low-risk commands (`ls`, `git status`, `cat`, `grep`, etc.) pass through immediately.

Commands that **always require approval**:

| Pattern | Example |
|---|---|
| **catastrophic delete** (home / root / system dir, or bare `*` `.` `..`) | `rm -rf ~`, `rm -rf /`, `rm -rf /Users/you`, `rm *` — **not** `rm file` or `rm -rf node_modules` |
| `git push` | `git push origin main --force` |
| `git reset --hard` | `git reset --hard HEAD~3` |
| `gh pr merge` / `gh release` | `gh pr merge 42` |
| `npm publish` | `npm publish --access public` |
| `deploy` | `npm run deploy`, `./deploy.sh` |
| `kubectl delete` / `kubectl apply` | `kubectl delete pod my-pod` |
| `terraform apply` / `terraform destroy` | `terraform destroy -auto-approve` |
| `DROP TABLE` / `TRUNCATE TABLE` | SQL run via CLI |
| `sudo` | `sudo systemctl restart nginx` |
| `curl ... \| sh` | piped install scripts |
| `dd if=` / `mkfs` | disk operations |

`write_file` and `replace` always require approval regardless of the file path.

### 3. Approval is requested

The hook calls the intrupt API to create a pending approval:

```
POST /org/{org_id}/approval
{
  "thread_id":   "<uuid>",
  "action":      "bash_command",
  "message":     "Run: `git push origin main`",
  "channel":     "slack",
  "tool_name":   "run_shell_command",
  "tool_kwargs": { "command": "git push origin main" }
}
```

Your Slack channel receives an interactive message:

```
Gemini CLI wants to run:
  git push origin main

[ ✅ Approve ]  [ ❌ Reject ]
```

### 4. The hook polls for a decision

The hook polls `GET /org/{org_id}/approval/{approval_id}` every 5 seconds until:

| Outcome | Hook stdout | Gemini CLI |
|---|---|---|
| Human clicks **Approve** | `{}` | Tool runs normally |
| Human clicks **Reject** | `{"decision":"deny","reason":...}` | Tool is blocked, reason shown to Gemini |
| Timeout (default 10 min) | `{"decision":"deny","reason":...}` | Tool is blocked with timeout message |
| API unreachable | `{"decision":"deny","reason":...}` | Tool is blocked (fail closed) |

The hook always exits `0` — Gemini's `BeforeTool` contract signals a block via the
`decision` field on stdout, not via the exit code. On approve or a non-gated
call the hook emits an empty object `{}`, which carries no decision and simply
defers to Gemini CLI's own confirmation flow. **This hook only ever adds a gate.**

---

## Configuration

All configuration is via environment variables.

| Variable | Required | Default | Description |
|---|---|---|---|
| `AEGMIS_BASE_URL` | yes | — | intrupt API base URL |
| `AEGMIS_API_KEY` | yes | — | API key from Account → API Keys |
| `AEGMIS_APPROVAL` | no | `true` | Master kill switch — set `false` to disable the gate entirely (allow all) |
| `AEGMIS_GATED_TOOLS` | no | `run_shell_command,write_file,replace` | Comma-separated tool names to gate |
| `AEGMIS_TIMEOUT` | no | `600` | Max seconds to wait for a decision |
| `AEGMIS_POLL_INTERVAL` | no | `5` | Seconds between status polls |
| `AEGMIS_BYPASS_PATTERNS` | no | — | Comma-separated regex patterns; matching shell commands skip approval |
| `AEGMIS_PROTECTED_PATHS` | no | `re:^$HOME$` (set by installer) | Comma-separated dir(s) to also gate `rm` on — each dir **and everything under it**, cwd-resolved. List **one or many** (e.g. `~/work,~/secrets`). Prefix an entry with **`re:`** for a regex tested against the resolved absolute path, e.g. `re:^$HOME$` (home dir only) or `re:^$HOME/(work\|important)(/\|$)` |

> **Hook timeout:** Gemini's default per-hook timeout is 60 s, which would kill
> the poll loop long before a human responds. The bundled `settings.json` sets
> `"timeout": 630000` (630 s) so it comfortably exceeds `AEGMIS_TIMEOUT`
> (600 s). If you raise `AEGMIS_TIMEOUT`, raise the hook `timeout` to match.

### Allow-listing specific commands

If you want to exclude certain commands from approval even when they match a gated pattern, use `AEGMIS_BYPASS_PATTERNS`:

```bash
# Allow git push to a specific remote only
export AEGMIS_BYPASS_PATTERNS="git push staging"

# Allow terraform apply only in a non-prod directory
export AEGMIS_BYPASS_PATTERNS="terraform apply.*-var-file=dev\.tfvars"
```

Bypass patterns are checked first — they take precedence over gate patterns.

### Gating only specific tools

```bash
# Only gate shell commands, not file writes/edits
export AEGMIS_GATED_TOOLS=run_shell_command

# Gate shell + file writes + edits (default)
export AEGMIS_GATED_TOOLS=run_shell_command,write_file,replace
```

---

## Gemini CLI settings

`install.sh` writes the following to `~/.gemini/settings.json`:

```json
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "run_shell_command|write_file|replace",
        "hooks": [
          {
            "name": "intrupt-approval-gate",
            "type": "command",
            "command": "python3 ~/.gemini/hooks/intrupt_hook.py",
            "timeout": 630000
          }
        ]
      }
    ]
  }
}
```

The `matcher` is a regex compared against the tool name. To add it manually, merge this block into your existing `settings.json`.

---

## Example: catastrophic-deletion gate + protecting your own paths

In **local mode** (`AEGMIS_FORWARD_ALL=false`) the hook gates only *catastrophic*
deletions and lets routine ones run untouched:

```bash
rm abc.txt                 # runs   — routine single-file delete
rm -rf node_modules        # runs   — project-local
rm -rf ~                   # ⛔ approval — wipes home
rm -rf /                   # ⛔ approval — wipes root
rm *                       # ⛔ approval — bare glob
```

To also require approval before deleting **specific dirs of yours**, list them:

```bash
export AEGMIS_PROTECTED_PATHS=/Users/you/work,/Users/you/important
```

### `AEGMIS_PROTECTED_PATHS` — literal paths and `re:` regexes

Comma-separated entries — each a **literal** dir or a **`re:`**-prefixed **regex** (the regex is tested against the resolved absolute `rm` target):

| Entry | Effect |
|---|---|
| `re:^$HOME$` | gate `rm` of the **home dir itself only** — `rm -rf ~` gates, but `rm -rf ~/project` and `rm ~/notes.txt` run free *(installer default)* |
| `re:^$HOME/(work\|important)(/\|$)` | gate the `work` + `important` **subtrees** |
| `~/work,re:^$HOME$` | **mixed** — literal `work` subtree *and* regex home-exact both gate; anything else runs free |
| `~/work` | plain **literal** — that dir and everything under it |

Anchor a regex with `^…$` to match a dir exactly (not its contents). Invalid regexes are skipped with a stderr warning.

**Worked examples** (write these as `AEGMIS_PROTECTED_PATHS` entries; `$HOME` expands when the env file is sourced):

| Intent | Entry |
|---|---|
| Protect **only the home dir itself**, not its contents | `re:^$HOME$` |
| Protect `work` + `important` (and their subtrees) | `re:^$HOME/(work\|important)(/\|$)` |
| Protect `project/demo` **except** `project/demo/scratch` | `re:^$HOME/project/demo/(?!scratch(/\|$)).*` |
| Protect any `.env` / secrets file anywhere under home | `re:^$HOME/.*(\.env(\|\.)\|/secrets?/)` |
| Multiple, mixed with literal | `$HOME/work,re:^$HOME$` |


Targets are resolved against the command's working directory, so relative refs are
caught too:

```bash
# with AEGMIS_PROTECTED_PATHS=/Users/you/work
cd /Users/you && rm -rf ./work     # ⛔ approval  (./work → /Users/you/work)
rm -rf /Users/you/work/build       # ⛔ approval  (under a protected dir)
rm -rf /Users/you/other            # runs        — not protected
```

---

## Testing

Run the included smoke tests — no real API credentials needed:

```bash
python3 test_hook.py
```

Expected output:

```
[PASS] run_shell_command — git push (gated)
[PASS] run_shell_command — ls (allowed)
[PASS] run_shell_command — rm -rf ~ (catastrophic, gated)
[PASS] run_shell_command — git status (allowed)
[PASS] write_file — any file (gated)
[PASS] replace — source file (gated)
[PASS] read_file — not gated
[PASS] run_shell_command — deploy (gated)
[PASS] run_shell_command — sudo apt (gated)
[PASS] run_shell_command — curl | sh (gated)

Results: 10/10 passed ✓
```

To test with a real approval request, set your credentials and run:

```bash
echo '{"tool_name":"run_shell_command","tool_input":{"command":"git push origin main"}}' \
  | python3 hook.py
```

You should see a Slack message appear within a few seconds.

---

## Security notes

- The hook **fails closed**: if the API is unreachable, the env vars are missing, or the request times out, the tool call is denied — not allowed.
- `AEGMIS_API_KEY` is sent as a `Bearer` token. Keep it out of your shell history and `.bashrc` — use a secrets manager or the `.env.intrupt` file with `600` permissions.
- The hook never stores or logs the tool input beyond what is sent to the API.

---

## Project structure

```
gemini-intrupt-hook/
├── hook.py          # BeforeTool hook script (zero runtime dependencies)
├── test_hook.py     # Smoke tests for gating logic
├── install.sh       # One-line installer (curl-pipe or from a clone)
├── settings.json    # Gemini CLI settings snippet
├── policies.example.sh  # Example Aegmis approval policies
├── .env.example     # Environment variable template
└── README.md
```

---

## Uninstalling

```bash
rm ~/.gemini/hooks/intrupt_hook.py
```

Then remove the `BeforeTool` block from `~/.gemini/settings.json`.
