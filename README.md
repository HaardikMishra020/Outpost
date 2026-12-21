# Outpost

An agent that lives on a server, takes plain-language instructions from a browser, and makes file changes there, inside one allowed folder. It reaches the AI only through our AI gateway (`POST /v1/respond`). The AI only answers in JSON; Outpost's own code checks every request and runs every tool. The plan is in "Remote server agent through the AI gateway MVP plan".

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
2. Create the folder the agent may touch, e.g. `C:\OutpostSandbox`. Use a test folder, not real documents.
3. Copy `.env.example` to `.env` at the repo root and fill it in:
   - `AI_GATEWAY_KEY`: your `air_` key.
   - `OUTPOST_ALLOWED_ROOT`: the folder from step 2.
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

## Users, roles and the admin page

- Two roles: **user** (chat, pick a model, approve changes) and **admin** (the same, plus the **Admin** page).
- The admin page manages users (add, make admin or user, disable, reset password), which models users may pick, and how long conversations are kept.
- Every admin change asks for your password again and is written to the audit log with the values before and after.
- The admin page can only work inside the limits set in the server's configuration: it can't raise the retention above `OUTPOST_MAX_RETENTION_DAYS`, add folders or add MCP servers.
- The last active admin can't be demoted or disabled.
- Forgot the only admin password? On the server, run `pnpm set-password <username> --admin`. It sets the password straight in the database (and creates the user if needed). This needs access to the machine, on purpose.

## File tools (MCP bridge)

Outpost starts the official Filesystem MCP server (`@modelcontextprotocol/server-filesystem`, pinned, run with `node` from `node_modules`, never `npx`) as a child process on the same machine, limited to the allowed folder. The bridge offers the AI only these tools:

- read: `read_text_file`, `read_multiple_files`, `list_directory`, `list_directory_with_sizes`, `directory_tree`, `search_files`, `get_file_info`
- write (each needs approval): `create_directory`, `write_file`, `append_file`, `edit_file`, `move_file`, `copy_file`

Not offered: delete, binary reads, and `list_allowed_directories` (it would show the real local path).

Outpost is the barrier, not the MCP server:

- every path goes through the path guard and is replaced by the resolved path before the MCP server sees it; search patterns may not be absolute or contain `..`;
- writes only to allowed file types (`OUTPOST_WRITE_EXTENSIONS`, default `txt, md, csv, tsv, json, yaml, yml, xml, log`), at most 1 MB per write; files over 2 MB are not read;
- output is cleaned before it goes to the AI (and so to the gateway): local paths become relative, protected names are hidden from listings, and things that look like secrets (private keys, API keys, tokens, `password=` lines) are redacted;
- the MCP server gets a minimal environment (not the gateway key), no MCP "roots", a 30-second timeout per call, and is restarted if it stops.

Set `OUTPOST_MCP_FILESYSTEM=false` to use only the two built-in folder tools. If the MCP server fails to start, Outpost falls back to them and logs why.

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
- **Database:** `data/outpost.db` must be outside the allowed folder (checked at start-up). Deleted rows are overwritten (`secure_delete`). Saved conversations contain what the AI read (already redacted); treat the file like the audit log.
- **WebSocket:** checked before the connection is accepted (path, `Origin` and session). Messages are validated and rate-limited. Logout closes the socket.
- **Headers:** a Content-Security-Policy that only allows the app's own scripts and connections, plus `frame-ancestors 'none'`, `nosniff` and no referrer.
- **Network:** listens on `127.0.0.1` only. On a server, put a tunnel or VPN in front of it and list its address in `OUTPOST_PUBLIC_ORIGINS`.
- **Audit log:** every login, instruction, AI answer, approval, result, conversation created or deleted, model change and admin change goes to `logs/audit.jsonl`. The log must be outside the allowed folder; the server checks this at start-up.

Not yet in place: 2FA, git rollback of the allowed folder, running as a limited service user. These are in build step 6 of the plan.

## Tests

```powershell
pnpm test
```

This runs 98 agent tests (42 of them drive the real Filesystem MCP server in a temp folder, including escape and secret checks) and 51 server tests. The server tests include an end-to-end run of the compiled server against a fake gateway, with a restart in the middle, so no key is needed. Tests use temporary databases, never `data/outpost.db`.

## Spike (command line)

```powershell
pnpm spike:health
```

```powershell
pnpm spike "create a folder named Research"
```
