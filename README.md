# Outpost

An agent that lives on a server, takes plain-language instructions from a browser, and makes file changes there, inside the workspace folders an admin set up. It reaches the AI only through our AI gateway (`POST /v1/respond`). The AI only answers in JSON; Outpost's own code checks every request and runs every tool. The plan is in "Remote server agent through the AI gateway MVP plan".

## Layout

| Folder | What |
| --- | --- |
| `packages/agent` | The agent loop on `/v1/respond`, the gateway client, the path guard, the MCP bridge and the tools. Used by the server and the spike |
| `packages/shared` | Browser and server messages (zod) |
| `apps/server` | NestJS (Fastify): login, WebSocket, conversations, approvals, audit log; serves the page |
| `apps/web` | Next.js chat page, built as static files that the server serves |
| `spikes/01-gateway-tool` | Command-line version of the loop, for quick checks against the gateway |

## Set up

Requires Node.js 22+ and pnpm.

1. Run `pnpm install`.
2. Create the folder the agent may work in, e.g. `C:\OutpostSandbox`. Use a test folder, not real documents.
3. Copy `.env.example` to `.env` at the repo root and fill it in:
   - `AI_GATEWAY_KEY`: your `air_` key.
   - `OUTPOST_ALLOWED_ROOT`: the folder from step 2. It becomes the first workspace.
   - `OUTPOST_WORKSPACE_ROOTS` (optional): the folders that workspaces may be in, comma-separated. Defaults to `OUTPOST_ALLOWED_ROOT`.
   - `OUTPOST_USERNAME`: the first admin's username.
   - `OUTPOST_PASSWORD_HASH`: build once (`pnpm build`), then run `pnpm hash-password` and paste the line it prints.

   These two only create the first admin, on the very first start (when the database has no users). After that, manage users in the admin page.
4. Build and start:

```powershell
pnpm build
```

```powershell
pnpm start
```

Then open http://localhost:3000.

## Use

- Type an instruction, e.g. "Create notes/todo.md with a short checklist", "In notes/todo.md mark the first item done", "Find all .md files" or "Rename notes/todo.md to notes/week-1.md".
- The step log shows what the AI wants to do and what Outpost did.
- Every change asks for approval first. The card shows the resolved path, warnings, and the exact change (the new file's content, or a diff for edits and overwrites), all worked out by Outpost's code, not by the AI. Approvals expire after 5 minutes and can be used once.
- **Stop** ends the running instruction and rejects any open approvals.
- Reloading the page keeps the conversation, including open approvals. The address (`/#<id>`) points at the open conversation.

## Saved conversations and models

- Conversations are saved on the server (`data/outpost.db`, SQLite) and survive restarts. The sidebar lists yours, newest first; **+ New conversation** starts another.
- Each conversation has its own **model** (picker in the header). Switching applies from the next instruction; the whole conversation is sent again each time, since the gateway keeps no history.
- **Tokens** used are shown per reply, per conversation and in the sidebar.
- **Rename**, **Export** (Markdown) and **Delete** are above the open conversation. Delete is permanent.
- An approval that was open when the server stopped is shown as expired after the restart; it can't be used. An instruction that was running is marked as stopped.
- Conversations not used for the retention period (30 days by default) are deleted automatically.
- You only ever see your own conversations.

## Undo

- Every approved change runs between two **git snapshots** of its workspace, so Outpost knows exactly which files it touched. A card under the change lists them, with an **Undo** button. The approval card says beforehand whether the change can be undone.
- **Undo** puts those files back as they were just before the change: edited files get their old content, new files are removed, moved files go back, and a new empty folder is removed.
- Undo refuses if any of those files changed since (by a later change, or by hand), so later work is never overwritten. Undo the later changes first.
- The snapshots live outside the workspace, in `data/snapshots` (`OUTPOST_SNAPSHOTS_DIR`), one git repository per workspace. The workspace gets no `.git` folder, and a workspace that already is a git repository is left alone. Secrets (`.env`, keys...) are never copied into a snapshot.
- Undo needs git on the server. Workspaces with more than 20,000 files or 500 MB get no snapshots; their approval cards say so.
- Each undo is written to the audit log and kept in the conversation, so it still shows after a restart.
- Undoing a delete brings back the files and the folders, empty ones included.
- Not covered: files inside a nested git repository in the workspace, and an empty folder moved on its own.

## Workspaces and the file browser

- A **workspace** is a folder Outpost may work in. Pick one in the header before the first instruction. A conversation stays in the workspace it started in; picking another starts a new conversation, so one history never mixes two folders.
- Each workspace is **read and write** or **read only**. A read-only workspace offers the AI no tools that change anything. A workspace can also allow fewer file types than the server does.
- Each workspace gets its own path guard and its own Filesystem MCP server, started on first use and stopped after 10 idle minutes.
- **Files** (header) opens a read-only browser of the workspace: folders, and text files up to 512 KB. It reads straight from the server: no AI call, no tokens, nothing sent to the gateway. The same rules as the AI's tools apply (no `..`, no links out, protected names hidden, secrets in file text hidden). Every file opened is written to the audit log.
- Admins add, rename, archive or restore workspaces, set read only, and narrow the file types on the admin page. Only folders that already exist inside a workspace root can be added; the roots are set in `.env` (`OUTPOST_WORKSPACE_ROOTS`), never from the browser.
- Archiving stops new instructions; the workspace's conversations stay readable and exportable, and nothing in the folder is touched. Users see workspace names only, never server paths.
- On the first start after updating, `OUTPOST_ALLOWED_ROOT` becomes the first workspace and existing conversations move into it.

## Users, roles and the admin page

- Two roles: **user** (chat, pick a model, approve changes) and **admin** (the same, plus the **Admin** page).
- The admin page manages users (add, make admin or user, disable, reset password), workspaces, which models users may pick, and how long conversations are kept.
- Every admin change asks for your password again (and your authenticator code, if you have two-factor sign-in on) and is written to the audit log with the values before and after.
- The admin page can only work inside the limits set in the server's configuration: it can't raise the retention above `OUTPOST_MAX_RETENTION_DAYS`, add a workspace outside the workspace roots, allow file types the server doesn't, or add MCP servers.
- The last active admin can't be demoted or disabled.
- Forgot the only admin password? On the server, run `pnpm set-password <username> --admin`. It sets the password straight in the database (and creates the user if needed). This needs access to the machine, on purpose.

## Two-factor sign-in

Optional, for every account. Click your username at the top of the page to open **Your account**, then **Set up**:

1. Confirm with your password.
2. Add the key shown to an authenticator app on your phone (Google Authenticator, Microsoft Authenticator, a password manager...). On a phone, the link opens the app directly. There is no QR code yet.
3. Enter the 6-digit code the app shows. Only then is it turned on.
4. Save the 10 recovery codes shown. They are shown once.

With it on:

- **Sign-in** asks for the code after the right password. Before that, no session exists.
- **Every admin change** (and turning 2FA off, or making new recovery codes) asks for the password and a code.
- **A recovery code** works anywhere a code is asked for, once each. Using one is audited.
- **Each app code works once.** The server accepts one 30-second step of clock drift either way.
- **Wrong codes** count towards the same limit as wrong passwords (5 per IP per 15 minutes).
- **Your other sessions end** when you turn it on, since they were signed in without a code.

Lost your phone and your recovery codes?

- **An admin** can click **Reset 2FA** for you on the admin page. That ends your sessions; you then sign in with your password and set it up again.
- **The only admin** can run `pnpm set-password <username> --reset-2fa` on the server instead.

Codes follow TOTP (RFC 6238: SHA-1, 6 digits, 30 seconds), made with Node's own crypto. Recovery codes are kept only as hashes. The app keys are stored in the database as they are, so treat `data/outpost.db` as secret.

## File tools (MCP bridge)

Outpost starts the official Filesystem MCP server (`@modelcontextprotocol/server-filesystem`, pinned, run with `node` from `node_modules`, never `npx`) as a child process on the same machine, one per workspace, limited to that folder. The bridge offers the AI only these tools:

- read: `read_text_file`, `read_multiple_files`, `list_directory`, `list_directory_with_sizes`, `directory_tree`, `search_files`, `get_file_info`
- write (each needs approval): `create_directory`, `write_file`, `append_file`, `edit_file`, `move_file`, `copy_file`

Not offered: the MCP server's own tools for binary reads and `list_allowed_directories` (it would show the real local path).

Outpost adds its own **`delete_path`** (one file, or one folder with everything in it). It is offered only in read-and-write workspaces where undo works, so every delete can be undone. It needs approval like every write; the card shows the file's content or the list of files in the folder. It refuses, without asking:

- links, and folders with a link inside;
- protected names (`.env`, `.git`, keys...) and folders holding one: snapshots never copy those, so they could not come back;
- file types the workspace may not change, and folders holding one;
- folders with more than 200 files; delete smaller parts;
- the workspace folder itself.

Everything is checked again just before deleting, in case the folder changed while the approval was open.

Outpost is the barrier, not the MCP server:

- every path goes through the path guard and is replaced by the resolved path before the MCP server sees it; search patterns may not be absolute or contain `..`;
- writes only to allowed file types (`OUTPOST_WRITE_EXTENSIONS`, default `txt, md, csv, tsv, json, yaml, yml, xml, log`), at most 1 MB per write; files over 2 MB are not read;
- output is cleaned before it goes to the AI (and so to the gateway): local paths become relative, protected names are hidden from listings, and things that look like secrets (private keys, API keys, tokens, `password=` lines) are redacted;
- the MCP server gets a minimal environment (not the gateway key), no MCP "roots", a 30-second timeout per call, and is restarted if it stops.

Set `OUTPOST_MCP_FILESYSTEM=false` to use only the two built-in folder tools. If the MCP server fails to start, Outpost falls back to them and logs why.

## Extra MCP servers (`mcp.json`)

More MCP servers are listed in `mcp.json` at the repo root (or `OUTPOST_MCP_CONFIG`). Only that file, on the server, can add one. The admin page only turns the listed servers on or off per workspace, under **Extra tools**, with the password again; each change is audited.

The first one is the official **Git** server (`mcp-server-git` 2026.12.18, Python), with read tools only: `git_status`, `git_diff_unstaged`, `git_diff_staged`, `git_diff`, `git_log`, `git_show`, `git_branch`. It can't commit, stage, reset, check out, branch or merge. It works on git repositories inside the workspace: the AI names the repository's folder, such as `my-project`.

Install it once, pinned (Python 3.10+), from the repo root. On Windows:

```powershell
python -m venv mcp\git\.venv
```

```powershell
mcp\git\.venv\Scripts\python -m pip install -r mcp\git\requirements.lock
```

On Linux the second step is `mcp/git/.venv/bin/python -m pip install -r mcp/git/requirements.lock`. The environment (about 80 MB) is git-ignored. Until it is installed, the admin page shows the server as "not installed".

Each server needs a policy in `mcp.json` before any of its tools is offered. The labels a server puts on its own tools ("read only" and so on) are not trusted.

- **Only the tools listed are offered.** A tool that is listed but missing from the server is logged and skipped.
- **Every text argument must be covered:**
  - `paths`: checked by the path guard.
  - `repoPaths`: must be a repository's top folder, with a real `.git` folder inside the workspace.
  - `refs`: branch, tag or commit names. No spaces, no leading `-`, and no `rev:path`, which could read any file in the history, `.env` included.
  - `text`: short, no leading `-`.

  If a tool has an argument the policy doesn't cover, it isn't offered.
- **`max` caps number arguments**, such as the number of log entries.
- **Output is cleaned** like file-tool output: local paths become relative, and secrets are redacted. Diffs drop the sections of protected files, and listings (`git status`) drop lines that name one.
- **No tools that change things yet.** A policy with `"writes": true` stops the start; such tools would need approval, a preview and undo first.
- **Never fetched at run time.** `npx`, `uvx` and similar commands are refused; servers are installed ahead of time, pinned.
- **One process per workspace** that has the server turned on, started in that folder with the minimal environment plus the `env` from `mcp.json`, and stopped when idle like the Filesystem server. One that fails to start is left out and logged.

The Git server's environment turns off what a repository's own `.git/config` could make git run, such as an `fsmonitor` command on every `git status`, hooks, external diff programs and network access.

## Security in this build

- **Path guard inside every tool:** real paths only, so `..`, symlinks and junctions can't escape. Protected names are refused and hidden: `.env`, `.git`, `.ssh`, key files.
- **Writes need approval.** If the guard would refuse a write anyway, Outpost doesn't even ask.
- **AI answers are validated.** Unknown tools and bad arguments are refused. Tool output goes back to the AI marked as data.
- **Login:**
  - scrypt password hashes, stored in the database;
  - session cookie: `httpOnly`, `SameSite=Strict`, `Secure` when not on localhost;
  - 5 failed attempts per IP per 15 minutes (password confirmations on the admin page count too);
  - the same error for a wrong user, a wrong password and a disabled user;
  - the role and disabled state are read again on every request, so changes take effect at once. Disabling a user or resetting their password closes their open tabs.
- **Every state-changing `/api` request** must come from the app's own address (`Origin` check), on top of `SameSite=Strict`.
- **Roles are checked on the server** for every admin route, never only in the page. A user asking for someone else's conversation gets "not found".
- **Database:** `data/outpost.db` must be outside every workspace root (checked at start-up). Deleted rows are overwritten (`secure_delete`). Saved conversations contain what the AI read (already redacted); treat the file like the audit log.
- **WebSocket:** checked before the connection is accepted (path, `Origin` and session). Messages are validated and rate-limited. Logout closes the socket.
- **Headers:** a Content-Security-Policy that only allows the app's own scripts and connections, plus `frame-ancestors 'none'`, `nosniff` and no referrer.
- **Network:** listens on `127.0.0.1` only. On a server, put a tunnel or VPN in front of it and list its address in `OUTPOST_PUBLIC_ORIGINS`.
- **Audit log:** every login, instruction, AI answer, approval, result, recorded change, undo, conversation created or deleted, model change, file opened in the file browser and admin change goes to `logs/audit.jsonl`, with the workspace. The log must be outside every workspace root; the server checks this at start-up.
- **Extra MCP servers:** only from `mcp.json` on the server, only the tools its policy covers, read only for now (see "Extra MCP servers").

- **Two-factor sign-in:** optional per account; when on, needed at sign-in and for every admin change (see "Two-factor sign-in").

Not yet in place: making 2FA required (for admins), limiting the admin pages to the VPN, running as a limited service user. These are in build step 6 of the plan.

## Tests

```powershell
pnpm test
```

This runs 112 agent tests (42 of them drive the real Filesystem MCP server in a temp folder, including escape and secret checks; 5 drive the real Git MCP server, and are skipped if it isn't installed) and 89 server tests (9 of them run undo against real git in a temp folder; 2FA is checked against the RFC 6238 test values). The server tests include an end-to-end run of the compiled server against a fake gateway, with a restart in the middle, so no key is needed. Tests use temporary databases, never `data/outpost.db`.

## Spike (command line)

```powershell
pnpm spike:health
```

```powershell
pnpm spike "create a folder named Research"
```
