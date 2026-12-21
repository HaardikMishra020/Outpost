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
   - `OUTPOST_USERNAME`: the name you'll log in with.
   - `OUTPOST_PASSWORD_HASH`: build once (`pnpm build`), then run `pnpm hash-password` and paste the line it prints.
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
- **Stop** ends the running instruction and rejects any open approvals. **New** starts a fresh conversation.
- Reloading the page keeps the conversation, including open approvals.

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
  - scrypt password hash;
  - session cookie: `httpOnly`, `SameSite=Strict`, `Secure` when not on localhost;
  - 5 failed attempts per IP per 15 minutes;
  - the same error for a wrong user and a wrong password.
- **WebSocket:** checked before the connection is accepted (path, `Origin` and session). Messages are validated and rate-limited. Logout closes the socket.
- **Headers:** a Content-Security-Policy that only allows the app's own scripts and connections, plus `frame-ancestors 'none'`, `nosniff` and no referrer.
- **Network:** listens on `127.0.0.1` only. On a server, put a tunnel or VPN in front of it and list its address in `OUTPOST_PUBLIC_ORIGINS`.
- **Audit log:** every login, instruction, AI answer, approval and result goes to `logs/audit.jsonl`. The log must be outside the allowed folder; the server checks this at start-up.

Not yet in place: 2FA, git rollback of the allowed folder, running as a limited service user. These are in build step 6 of the plan.

## Tests

```powershell
pnpm test
```

This runs 98 agent tests (42 of them drive the real Filesystem MCP server in a temp folder, including escape and secret checks) and 26 server tests. The server tests include an end-to-end run of the compiled server against a fake gateway, so no key is needed.

## Spike (command line)

```powershell
pnpm spike:health
```

```powershell
pnpm spike "create a folder named Research"
```
