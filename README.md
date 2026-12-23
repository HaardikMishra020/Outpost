# Outpost

An agent that lives on a server, takes plain-language instructions from a browser, and does the work there: it starts in a workspace folder an admin set up, and can reach the rest of the server, narrowed by permissions (see "Access and rules"). It reaches the AI only through our AI gateway (`POST /v1/respond`). The AI only answers in JSON; Outpost's own code checks every request and runs every tool. The plan is in "Remote server agent through the AI gateway MVP plan".

## Layout

| Folder | What |
| --- | --- |
| `packages/agent` | The agent loop on `/v1/respond`, the gateway client, the path guard, the MCP bridge, the tools and the permission rules. Used by the agent app and the spike |
| `packages/shared` | Browser messages and the gateway–agent link messages (zod) |
| `apps/gateway` | The central gateway, NestJS (Fastify): sign-in, 2FA, users and roles, the admin API, saved conversations, approvals in the browser, its audit log; serves the page. Holds the AI key and calls the AI for the agents' running tasks; never touches workspace files |
| `apps/agent` | The agent, on the server whose files change: the loop (asking the gateway to call the AI; it holds no key), the tools and path guard, MCP servers, the permission mode on every change, git snapshots for undo, the file browser's reads and its own audit log. It dials the gateway and listens on no port |
| `apps/web` | Next.js chat page, built as static files that the gateway serves |
| `spikes/01-gateway-tool` | Command-line version of the loop, for quick checks against the gateway |
| `deploy` | Gateway install on Linux (`install.sh`), agent installers for Linux, macOS and Windows, the hardened systemd unit, and Docker files for the Linux check and an install rehearsal |

## Gateway and agent

Outpost is two programs. The **gateway** is what browsers talk to. The **agent** runs on the server whose files change; it opens one WebSocket out to the gateway (`wss://localhost:3001/agent` by default) and keeps it open, reconnecting by itself. Only fixed messages cross that link: start an instruction, a change of permission mode, an approval's answer, stop, and requests for information (workspace checks, the file browser, the tool list, undo). There is no message that runs a command.

The agent has the final say. It checks every workspace the gateway sends against its own limits (its roots, file types and MCP servers), applies the permission mode to every change, and keeps the changes and snapshots for undo. ### The link

- **Mutual TLS 1.3.** On its first start the gateway makes its own private CA (`data/ca`, key mode 0600, valid 10 years) and a 90-day certificate for the agent port, renewed by itself. The agent trusts only that CA, and shows a certificate the CA issued to it. Plain `ws://`, a certificate from anywhere else, or a revoked one is refused and audited.
- **Enrolment.** The admin page's **Server** card makes a one-time code (it works once, for 60 minutes, and is stored only as a hash). On the server: `pnpm enrol <code>` (or `OUTPOST_ENROL=<code>` before the first start). The code carries the gateway's address and its CA's fingerprint: the agent checks the gateway shows a certificate from that CA *before* it sends the code. The agent makes its P-256 key itself; the key never leaves the server (`data/identity/identity.json`, mode 0600). On one machine nothing is needed: with no server enrolled, the gateway leaves a code in `data/agent-enrol` and the local agent uses it and deletes it.
- **One server for now:** enrolling a new one revokes the old one.
- **Renewal and revocation.** Certificates last 30 days; with under 10 days left the agent makes a new key and gets a new certificate over the link, and the old one stops working once the new one is used. **Revoke** on the Server card cuts the server off at once; it must be enrolled again with a new code.
- **Resume.** Messages are numbered and acknowledged. If the link drops (a network blip; a gateway restart starts a new session instead), the agent dials again and both sides resend what the other missed; running instructions and their approvals carry on. After 30 seconds without it, running instructions stop and every workspace shows as unavailable until the agent is back. Each side pings every 15 seconds to notice a dead link.
- **Limits.** Messages per second on both sides, 4 instructions at once per server, 8 KB enrolment requests and 10 tries per address per 15 minutes, and a cap on what may wait to be resent.

## Set up

Requires Node.js 22+ and pnpm. On a laptop the gateway and the agent run together and share one `.env`.

1. Run `pnpm install`.
2. Create the folder the agent may work in, e.g. `C:\OutpostSandbox`. Use a test folder, not real documents.
3. Copy `.env.example` to `.env` at the repo root and fill it in:
   - `AI_GATEWAY_KEY`: your `air_` key. Only the gateway uses it; it calls the AI for the agent.
   - `OUTPOST_ALLOWED_ROOT`: the folder from step 2. It becomes the first workspace when the agent first connects.
   - `OUTPOST_SCOPE` (optional): what the agent may reach, comma-separated. On a Linux server it defaults to the whole system, `/`; on a laptop it defaults to `OUTPOST_WORKSPACE_ROOTS`, then `OUTPOST_ALLOWED_ROOT`, so it stays in the test folder.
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

Then open http://localhost:3000. `pnpm start` runs both; `pnpm start:gateway` and `pnpm start:agent` run one each (on separate machines, enrol the agent with a code from the admin page's Server card and set `OUTPOST_AGENT_PUBLIC_URL` on the gateway to the address agents use). The admin page's Workspaces card shows whether the agent is connected.

## Use

The browser app is dark, with a violet accent (design canvas: "Outpost UI design" in Claude). A sidebar on every signed-in page has **New instruction**, Chat, Files, Account, Admin (admins only), your conversations grouped by day, and sign out. On a phone the sidebar opens from the menu button. The app loads no fonts or anything else from outside the server: it uses Inter if the computer has it, else the system font.

- Type an instruction, e.g. "Create notes/todo.md with a short checklist", "In notes/todo.md mark the first item done", "Find all .md files" or "Rename notes/todo.md to notes/week-1.md".
- The step log shows what the AI wants to do and what Outpost did.
- Whether a change asks for approval first depends on the conversation's **permission mode** (below). When it asks, the card shows the resolved path, warnings, and the exact change (the new file's content, or a diff for edits and overwrites), all worked out by Outpost's code, not by the AI. Approvals expire after 5 minutes and can be used once.
- **Stop** ends the running instruction and rejects any open approvals.
- Reloading the page keeps the conversation, including open approvals. The address (`/#<id>`) points at the open conversation.

## Permission modes

Each conversation has a mode, picked next to the model in the message box. It applies from the next step, so you can switch while an instruction runs.

| Mode | Runs without asking | Asks first |
| --- | --- | --- |
| **Plan only** | Reading | Nothing can change: only reading tools are offered, and the AI finishes with a plan of the changes it would make |
| **Ask every time** | Reading | Every change |
| **Ask for risky only** (default) | Reading, and changes that can be undone (create, write, edit, append, move, copy) | Deleting, any change that can't be undone (no snapshots in that workspace), and any tool that changes something but isn't on Outpost's list |
| **Auto for 15 minutes, 30 minutes or 1 hour** | Every change | Nothing; it switches back to the previous mode when the time is up, and the header shows the time left |

- The risk of each tool is a fixed rule in Outpost's code; the AI never judges its own risk. What the guard refuses (Outpost's own files, secrets, paths outside the scope, file types the workspace may not change) is refused in every mode, Auto included. Critical changes (below) ask in every mode, Auto included.
- Changes that ran without asking show in the step log with a » mark and "ran without asking (mode)", go into the audit log with the mode that allowed them, and can be undone like any other change.
- Admins set a **permission limit** per workspace (Ask every time, Ask for risky only, or Auto allowed); users can pick any mode up to it. New workspaces get Ask for risky only. Lowering the limit lowers every conversation above it straight away, with a note in each.
- Mode changes, Auto ending, and the limit lowering a conversation are all noted in the conversation and the audit log.

## Approvals: a click, or your passkey

By default, approving a change is **a click** on the card, as in Claude Code, and Auto and rules need no more than that. The click goes through the gateway, so the gateway's word is enough: whoever controls the gateway, or a signed-in browser session, can approve on the server. With the gateway on your own machine (or behind password and 2FA), that is usually fine.

For servers where it isn't, require a **passkey** (fingerprint, face or device PIN): set `OUTPOST_SIGNED_APPROVALS=required` in the server's settings and restart it, or install with `--passkey-user <you>`. Then approving a change, turning on Auto and loosening rules need your passkey's signature. The server's agent keeps the passkeys it trusts and checks every signature itself, so the gateway in between can pass approvals on but can't make them. To add a passkey:

1. On the server, someone with access makes a one-time code for you: `pnpm passkey-code <username>` (it works once, for 15 minutes).
2. In the browser, open **Account → Passkeys for approvals**, name the passkey and type the code. Your device makes the passkey; the code never leaves the browser (only an HMAC of it, tied to the new key, is sent), so a gateway that swapped in its own key couldn't use it.
3. From then on, **Approve with passkey** signs that one request (the agent made its challenge), and picking **Auto** signs a grant for that workspace and time.

- Without a passkey's grant, a conversation set to Auto runs as Ask for risky only, with a note. Ask for risky only itself needs no signature: what it runs without asking can be undone.
- `pnpm passkeys` lists the trusted passkeys; `pnpm passkeys remove <id>` removes one (or **Remove** on the Account page). Removing one ends the Auto it granted.
- The agent accepts signatures only from the addresses in `OUTPOST_APPROVAL_ORIGINS` (default `http://localhost:3000`). Passkeys need https, except on localhost.
- `OUTPOST_SIGNED_APPROVALS=off` (the default) goes back to a click. Passkeys added earlier stay saved and are used again if it is set to `required`.
- What it doesn't cover: the gateway also serves the page, so a gateway taken over could show one change and have you sign another. It stops approvals made without you, not a page that misleads you.

## Access and rules

Like a developer's own agent, Outpost starts with broad access and is narrowed by permissions; it doesn't start locked in and get widened. On a server the agent runs as root and may reach the whole system (`OUTPOST_SCOPE`, default `/`). A workspace is the folder it starts in, not a cage: relative paths start there, and changes there are ordinary work that can be undone. Every action is checked in this order, strongest first:

| Layer | What | Can it be loosened? |
| --- | --- | --- |
| **Never** | Outpost's own files: its code, settings, databases, keys, snapshots, audit logs, systemd units and the `outpost-admin` helper (`OUTPOST_FLOOR` adds more). Secrets: protected names (`.env`, keys), `/etc/shadow`, SSH host keys, TLS private keys, `/proc/*/environ`, `.aws`, `.kube`, `.docker`, `.netrc`, `.pgpass`... The cloud metadata service | Secrets only, by path, in the agent's settings (`OUTPOST_SECRETS_ALLOW`) |
| **Always asks**, even in Auto | **Critical:** SSH access, sudoers, users and groups, PAM, `/etc/fstab`, the network and firewall, `/boot`, GRUB, `/dev`, `/proc`, `/sys`, rebooting, disks, and any command line Outpost can't check part by part (`$(...)`, backticks, loops, a variable as the program, piping into a shell, `eval`) | No |
| **Rules** | The admins' allow / ask / deny rules (admin page, **Access and rules**): `Command(apt install *)`, `Write(/etc/nginx/**)`, `Read(/var/lib/postgresql/**)` (deny only), `Host(github.com)`. Deny beats ask beats allow; an allow only counts when it covers every part of the action, and never skips a critical one. The package mirrors, PyPI and npm come allowed | Admins only, with their password again; with passkeys required, adding an allow or removing a deny or ask also needs the admin's passkey, checked on the agent |
| **Mode** | Each conversation's permission mode (above). Outside the working folder a change counts as risky | Up to the workspace's limit |

- **Kept on the agent.** The rules live in `agent.db` and every change is in the agent's audit log. A gateway taken over could tighten them, never loosen them.
- **Undo outside workspaces.** Changes in `/etc` (`OUTPOST_SYSTEM_SNAPSHOTS`) are snapshotted and can be undone like work in a workspace; `/etc`'s secrets and Outpost's own settings are never copied. Other changes outside workspaces (packages, services, data) can't be undone, and approval cards say so.
- **No AI key on servers.** The agent asks the gateway to call the AI (`ai_call` over the link, for a task the gateway started, with that task's model); the gateway adds its key. So nothing the AI runs on a server can reach the key. A key left in a server's settings by an older install is never used, and the installer removes it.
- **Honestly:** the "never" layer is Outpost's checks plus a few guards the kernel keeps (read-only code and settings, no metadata service). Against a root shell they are not a wall. What keeps the AI from getting one is that every command line is checked part by part, and that anything it can't check asks, with an approval signed by your passkey.
- Not yet: rules per workspace (they are per server), and a list of everything touched outside workspaces.

## Commands

Where an admin turns commands on for a workspace (admin page, **Commands** column), the AI gets more tools:

- `shell`: a bash command line on the server itself, as the agent's user, not sandboxed: installing packages, restarting services, editing config, reading logs. Pipes, `&&`, `;` and redirections work. Outpost checks each part of the line (the program, its arguments, the files it reads and writes, the sites it reaches) against the layers in "Access and rules", and the approval card lists every part with its verdict. It runs with a clean environment (no AI key, no credentials), non-interactively (`DEBIAN_FRONTEND=noninteractive`, no pagers; editors and `&` are refused), with a time limit. `OUTPOST_SHELL` on the agent: `auto` (bash if it is there), `off`, or a path. Changes it makes in the workspace or `/etc` can be undone. Before it runs, a line that copies or moves from a path that doesn't exist is refused, unless an earlier part of the line could make it (then the card warns). If a line that deletes or moves things fails, the task stops there and says what it may have removed, instead of trying again with another guess. The AI is told the working folder's full path, and that details about any other machine (such as a working directory from the system that runs it) are not about this server.

- `check_environment`: the system, Python and whether venv and pip work, Node, git, free disk and the network rules. It changes nothing.
- `run_command`: one program and its arguments in the workspace's sandbox, for example `python3 app.py` or `.venv/bin/pip install flask`. There is no shell, so no pipes, `&&`, `;`, `$(...)` or redirection; the AI runs steps one by one. This is for the project's own programs and tests.

**Fixed rules judge every sandboxed command** (`packages/agent/src/commands.ts`), and the permission mode decides whether to ask:

| Risk | Examples | Asks in |
| --- | --- | --- |
| Safe | `ls`, `cat`, `python3 --version`, `git status`, `pip list` | never |
| Normal | `python3 app.py`, `python3 -m venv .venv`, `pip install flask`, `pytest`, `npm test`, `mkdir` | Ask every time |
| Risky | anything not on the lists, `rm`, `python3 -c ...`, `sh`, `curl`, git commits, `pip install` from a URL | Ask every time, Ask for risky only |
| Blocked | `sudo`, `su`, `docker`, `systemctl`, `apt`, `bwrap`, any path outside the workspace, protected files such as `.env` | never runs |

Without undo in that workspace, a normal command counts as risky.

**The sandbox (bubblewrap, Linux).** Each sandboxed command runs in fresh namespaces, with no capabilities even though the agent runs as root:

- the system is read-only, and home folders and the rest of the machine aren't there;
- `/tmp` is empty;
- the workspace is the only thing that can be changed. Its protected files are hidden, and `.git` is read-only;
- the environment is empty apart from a few plain settings, so it has no AI key and no credentials;
- there is no network. A workspace can allow some sites (admin page, **Network**), only from the agent's own list, `OUTPOST_COMMAND_HOSTS` (default `pypi.org,files.pythonhosted.org`). Then the only way out is the agent's gate: HTTPS to those names only, never to a private address;
- each command has a time limit (default 120 s, at most `OUTPOST_COMMAND_MAX_SECONDS`, 600) and limits on processes, file size and output. Memory is capped for the agent and everything it runs by its service.

Output streams into the chat while the command runs. The result line keeps the exit code and the start and end of the output, which is also what the AI gets, with secrets redacted. **Stop** ends the command and everything it started. Files a command changes are snapshotted like any other change and can be undone; `.venv`, `node_modules` and caches are left out of snapshots.

On Windows and macOS the sandboxed tools are off, and work goes through the `shell` tool: PowerShell on Windows, where only plain commands with literal arguments are followed and anything else (variables, script blocks, .NET calls, pipes into code) is critical and always asks.

`OUTPOST_COMMAND_SANDBOX` on the agent: `auto` (the default: bubblewrap when it is installed and works, otherwise commands are off and the admin page says why), `bwrap` (refuse to start without it), `off`, or `none`. `none` runs commands with no sandbox and no network rules, for development on a laptop only (Windows has no bubblewrap); the admin page and every approval say so. The tools never install system packages: `check_environment` tells the AI to ask an admin.

### Programs that keep running

For a web app or anything else that keeps running, a task has four more tools, wherever commands are on:

- `start_process` starts a program with the same rules and the same sandbox as `run_command`. It always counts as **risky**, so it asks unless the mode is Auto. At most 3 run per task, and **all of them stop when the task ends**: finished, stopped, or at a limit. The reply then says so in Outpost's own words, since the AI may think its app still runs.
- `read_process_output` returns the new output since the last read, and whether the program still runs. Output is kept in a 64 KB buffer; older lines are dropped, and the result says how many characters were left out.
- `stop_process` stops one.
- `http_check` sends `GET http://127.0.0.1:<port><path>` as the program sees it, retrying for a few seconds while it starts, and can check that the page contains some text. It never reaches any other address. With bubblewrap every program has its own network, so the app's port isn't open on the server at all. The check goes through a socket that the sandbox's starter offers, which relays only to the sandbox's own 127.0.0.1. Without a sandbox (development) it goes to the machine's 127.0.0.1.

A passing `http_check` counts as proof, like a command's exit code: the reply shows "GET http://127.0.0.1:8765/ · HTTP 200". Files a running program changes between steps are recorded as their own change before the next step and when it stops, so they can be undone too.

## Long tasks

A task is one instruction and the steps the AI takes for it. Fixed code on the agent keeps long tasks cheap and honest; none of it asks the AI anything extra.

- **Limits.** Each workspace has a limit on steps, tokens and minutes per task (admin page, **Limits**; default 25 steps, 400k tokens, 20 minutes). The agent's settings cap what a workspace may set: `OUTPOST_TASK_MAX_STEPS` (100), `OUTPOST_TASK_MAX_TOKENS` (2,000,000), `OUTPOST_TASK_MAX_MINUTES` (120). While a task runs, the chat shows "Step 4 of 25 · 38k of 400k tokens · 1:12 of 20 min". A task that reaches a limit stops (a running command too) and says so; "go on" continues it. `OUTPOST_MAX_STEPS` is no longer used.
- **Proof.** The agent keeps its own record of the last command each task ran. When the task finishes, the reply shows it: the command, its exit code and the end of its output, marked **Checked by Outpost**. If the last run failed, or files changed after it, the AI is sent back to fix it and run it again (twice at most); after that the reply is marked **Not verified**, with the reason. A task that ran no commands has no proof box. Proof shows that the code ran and what it printed, not that it does what was asked: read the output.
- **Repeats.** If the same step gives the same result three times, or the same error comes back three times (numbers and times ignored), the task stops and asks how to go on, instead of spending its budget.
- **Size.** Every AI call resends the conversation, so it is kept small: Outpost describes the file tools in its own short words with a compact argument list (13.7k characters of tool descriptions became 2.7k); each tool result keeps its first 4,000 and last 8,000 characters; and past about 60,000 characters, older tool results shrink to their first line, then earlier instructions are left out, never the current one. The same question ("What is in the notes folder?") went from 11.7k tokens to 5k.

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
- The snapshots and the list of changes live on the agent, outside the workspace: `data/snapshots` (`OUTPOST_SNAPSHOTS_DIR`), one git repository per workspace, and `data/agent.db`. The gateway only asks the agent to undo a change of the conversation it belongs to. The workspace gets no `.git` folder, and a workspace that already is a git repository is left alone. Secrets (`.env`, keys...) are never copied into a snapshot.
- Undo needs git on the server. Workspaces with more than 20,000 files or 500 MB get no snapshots; their approval cards say so.
- Each undo is written to both audit logs and kept in the conversation, so it still shows after a restart.
- Changes made before the gateway and agent were split were listed in the gateway's database, so the agent doesn't know them and can't undo them.
- Undoing a delete brings back the files and the folders, empty ones included.
- Not covered: files inside a nested git repository in the workspace, and an empty folder moved on its own.

## Workspaces and the file browser

- A **workspace** is a folder Outpost may work in. Pick one in the header before the first instruction. A conversation stays in the workspace it started in; picking another starts a new conversation, so one history never mixes two folders.
- Each workspace is **read and write** or **read only**. A read-only workspace offers the AI no tools that change anything. A workspace can also allow fewer file types than the server does.
- Each workspace gets its own path guard and its own Filesystem MCP server, started on first use and stopped after 10 idle minutes.
- **Files** (header) opens a read-only browser of the workspace: folders, and text files up to 512 KB. It reads straight from the server: no AI call, no tokens, nothing sent to the gateway. The same rules as the AI's tools apply (no `..`, no links out, protected names hidden, secrets in file text hidden). Every file opened is written to the audit log.
- Admins add, rename, archive or restore workspaces, set read only, and narrow the file types on the admin page (by default the AI may write any text file). Only folders that already exist inside the scope can be added, never one of Outpost's own; the scope is set in the agent's settings (`OUTPOST_SCOPE`), never from the browser.
- Archiving stops new instructions; the workspace's conversations stay readable and exportable, and nothing in the folder is touched. Users see workspace names only, never server paths.
- On the first start after updating, `OUTPOST_ALLOWED_ROOT` becomes the first workspace and existing conversations move into it.

## Users, roles and the admin page

- Two roles: **user** (chat, pick a model, approve changes) and **admin** (the same, plus the **Admin** page).
- The admin page manages users (add, make admin or user, disable, reset password), workspaces, which models users may pick, and how long conversations are kept.
- Every admin change asks for your password again (and your authenticator code, if you have two-factor sign-in on) and is written to the audit log with the values before and after.
- The admin page can only work inside the limits set in the server's configuration: it can't raise the retention above `OUTPOST_MAX_RETENTION_DAYS`, add a workspace outside the workspace roots, allow file types the server doesn't, or add MCP servers.
- The last active admin can't be demoted or disabled.
- The **Tools** page (admins) shows every tool the AI can be given, grouped by where it comes from (Outpost's file tools, each extra MCP server). Each card says in plain words what the tool does, whether it only reads, changes files or deletes, whether it asks first and can be undone, which workspaces offer it (and, for one that doesn't, why), about how many tokens it adds to every call to the gateway, and the exact text the AI is told. Search, a Read/Change filter and a workspace picker narrow it down. It reads each workspace's real tool list, so idle workspaces start their tools for it (they stop again after 10 idle minutes).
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
- write (approval as the permission mode says): `create_directory`, `write_file`, `append_file`, `edit_file`, `move_file`, `copy_file`

Not offered: the MCP server's own tools for binary reads and `list_allowed_directories` (it would show the real local path).

Outpost adds its own **`delete_path`** (one file, or one folder with everything in it). It is offered only in read-and-write workspaces where undo works, so every delete can be undone. It is risky, so it asks unless the conversation is in Auto; the card shows the file's content or the list of files in the folder. It refuses, without asking:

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

## Run on servers

Two parts, usually on two machines:

- **The gateway** (website, sign-in, admin, the agents' link) on one machine, e.g. an EC2 instance, installed from the source with `deploy/install.sh`. It runs as the limited user `outpost` in a sandboxed service, behind Caddy for HTTPS.
- **An agent** on each server Outpost works on, installed with **one command** copied from the gateway's admin page. It runs as root with broad access narrowed by permissions (see "Access and rules").

Tested on Ubuntu 24.04 in containers running real systemd: a gateway installed from source and an agent installed with the one-line command from it, on two machines (see "Rehearsal" below). An agent also runs on an EC2 instance with Ubuntu 26.04 (kernel 7.0), installed with the one-line command from a gateway on a laptop over an SSH tunnel (`ssh -R 127.0.0.1:3000:127.0.0.1:3000 -R 127.0.0.1:3001:127.0.0.1:3001 …`; the laptop then runs only the gateway, `pnpm start:gateway`, since the enrolled server replaces its own agent).

### The gateway (EC2)

**What it needs:** Linux with systemd, Node.js 24 or newer (the official build also needs `libatomic1` on minimal images), `curl` and `xz-utils`, about 2 GB of disk while building, a domain name pointing at it, and ports 443 and 80 (the website and its certificates) and 3001 (agents) open in the security group.

```bash
sudo apt install curl xz-utils libatomic1
```

**Copy the code over.** The repo has no remote yet, so pack it on the laptop:

```powershell
git archive --format=tar.gz -o outpost.tar.gz HEAD
```

Copy `outpost.tar.gz` to the machine (for example with `scp`), then unpack it into a new folder and run the installer with the domain:

```bash
mkdir outpost-src && tar -xzf outpost.tar.gz -C outpost-src && cd outpost-src && sudo ./deploy/install.sh --domain outpost.example.com
```

It builds as the `outpost` user, also builds the agent bundles servers will download (`deploy/build-agent-bundles.sh`: one each for Linux, macOS and Windows on x64 and arm64, with only the agent's production packages, a pinned Node.js 26.13.1 checked against nodejs.org's SHA-256 list, a pinned portable git on Windows, and a manifest of their SHA-256), installs Caddy, and writes:

| Path | What | Owner |
| --- | --- | --- |
| `/opt/outpost` | The code and `dist-bundles/`, read-only | root |
| `/etc/outpost/gateway.env` | Settings (mode 0640): the AI key (the only place it lives), the domain, 2FA required, the agents' port | root, readable by outpost |
| `/var/lib/outpost` | The database and the private CA (`ca/`) | outpost |
| `/var/log/outpost` | The audit log | outpost |
| `/etc/caddy/Caddyfile` | HTTPS for the website (Let's Encrypt), forwarding to `127.0.0.1:3000` | root |

Agents don't go through Caddy: they dial `wss://<domain>:3001/agent` straight to the gateway, which ends their TLS itself so it can check their client certificates.

**The first time:**

1. `sudo outpost-admin hash-password`, and copy the line it prints.
2. `sudo editor /etc/outpost/gateway.env`: set `AI_GATEWAY_KEY` (your `air_` key; its IP allow-list needs only this machine), `OUTPOST_USERNAME` and `OUTPOST_PASSWORD_HASH`.
3. `sudo systemctl start outpost`.
4. Open `https://<domain>`, sign in, and set up two-factor sign-in: **every account must** (`OUTPOST_REQUIRE_2FA=true`); until it does, it can only reach its Account page.

### The gateway in Docker (one port, behind any HTTPS proxy)

Use this where the gateway sits behind a proxy you don't control, or where a second open port is a problem: a shared server whose router only forwards to containers, a platform router, a load balancer. The image runs the website, sign-in, admin and the agents' link all on **one port (3000)**, with the **sealed link** (`OUTPOST_AGENT_LINK=sealed`). Agents connect to `wss://<your address>/agent` through the same HTTPS proxy as the website, so you open only 443, and agent servers open nothing (they always dial out).

The proxy can't impersonate the gateway or read the link. Agents still pin the gateway's own CA, and the link is end-to-end encrypted and signed inside the WebSocket (see "Security in this build").

```bash
cp deploy/docker.env.example outpost.env      # fill in OUTPOST_PUBLIC_ORIGINS, the AI key, the first admin
docker compose run --rm -it outpost node apps/gateway/scripts/hash-password.mjs   # paste into OUTPOST_PASSWORD_HASH
docker compose up -d --build
```

- Data, the private CA and the audit log are in the `outpost-data` volume (`/data`). Keep it and back it up: losing the CA means re-enrolling every server.
- The compose file publishes `127.0.0.1:3000` only. Point your HTTPS proxy at it, and let it pass WebSocket upgrades (`Upgrade`/`Connection` headers) for `/ws` (the browser) and `/agent` (agents). Keep its read timeout above a minute.
- Outpost reads `outpost.env` itself (mounted read-only), so write values as they are, including the `$` in the password hash. On Linux the container runs as uid 1000: `sudo chown 1000 outpost.env && chmod 600 outpost.env`.
- The image believes `X-Forwarded-For` only from private ranges (Docker networks). To narrow `OUTPOST_TRUSTED_PROXIES` to your proxy's address, set it under `environment:` in `docker-compose.yml`, since the image's own settings win over `outpost.env`.
- Update: `git pull && docker compose up -d --build`.

### An agent (each server)

On the admin page, **Server → Add a server**: name it, confirm, and copy the command it shows. It has a command for each kind of system (x64 or arm64).

**Linux (with systemd) or macOS**, in a terminal:

```bash
sudo bash -c "$(curl -fsSL https://outpost.example.com/install-agent.sh)" install-agent --code <one-time code>
```

**Windows** (Windows 10 / Server 2016 or newer), in PowerShell opened with "Run as administrator":

```powershell
[Net.ServicePointManager]::SecurityProtocol='Tls12'; & ([scriptblock]::Create((Invoke-RestMethod https://outpost.example.com/install-agent.ps1))) -Code <one-time code>
```

**No maintenance.** The agent starts with the machine, before anyone signs in, is started again whenever it stops, and keeps dialling the gateway until it answers.

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Kept running by | systemd (`Restart=always`, 5 s) | launchd (`KeepAlive`) | Task Scheduler: at startup, and a check every minute |
| Runs as | root | root | SYSTEM |
| The `shell` tool speaks | bash | bash or zsh | PowerShell |
| Files, undo, web pages, risk checks | yes | yes (undo needs Apple's command line tools) | yes |
| Sandboxed commands (`run_command`, `start_process`, `http_check`) | yes (bubblewrap) | no | no |

Not supported: Linux without systemd (Alpine, most containers). On macOS, the system itself keeps every background program, root included, out of Documents, Desktop and Downloads unless you allow it under Privacy & Security → Full Disk Access.

What follows describes Linux; the differences are in "On macOS and Windows" below.

The script comes from the gateway with its address and each bundle's SHA-256 written in. It:

1. installs git, python3-venv and bubblewrap (apt, dnf, yum, zypper or pacman);
2. downloads the agent bundle for the server's CPU and checks its SHA-256 (nothing changes if it doesn't match);
3. writes `/etc/outpost/agent.env` (root only, 0600) with the whole system as its scope and the gateway as the only place passkey signatures may come from. Nothing is asked: the server gets no AI key, because the gateway calls the AI for it;
4. installs to `/opt/outpost/agent` with the `outpost-agent` service and helper, enrols with the one-time code (it checks the gateway's CA fingerprint first), starts it and waits until it is connected, putting the previous version back if the new one doesn't start;
5. leaves approvals as a click. With `--passkey-user <you>` it requires passkeys on this server instead, and prints a one-time code to add yours (Account → Passkeys for approvals).

The whole script is downloaded before `bash` starts (not piped into it, which on Ubuntu 26.04 freezes the key prompt under `sudo`), and everything is inside one function called on the last line, so a download cut off halfway runs nothing. To read it first: `curl -fsSL https://<domain>/install-agent.sh -o install-agent.sh`, read it, then `sudo bash install-agent.sh --code …`.

Options: `--scope /srv,/var/www` (what the agent may reach; default `/`), `--workspace <folder>` (the first working folder; default `/srv/outpost`), `--no-packages`, `--replace` (enrol again after a revoke). **Update:** run the same command again (settings, data and enrolment stay; the used code is ignored). **Remove:** the same command with `--uninstall` in place of `--code …` (add `--purge` to delete its data too), then revoke it on the admin page.

| Path | What |
| --- | --- |
| `/opt/outpost/agent` | The agent and its own Node.js, read-only to it |
| `/etc/outpost/agent.env` | Its settings, no secrets (root, 0600) |
| `/var/lib/outpost/agent` | Its database, undo snapshots, and key and certificate (`identity/`) (root, 0700) |
| `/var/log/outpost/agent` | Its audit log (root, 0700) |

**On macOS and Windows.** The same script does macOS, with the same folders; the service is `/Library/LaunchDaemons/online.outpost.agent.plist`, nothing is installed with a package manager, and the first folder is `/Users/Shared/outpost`. On Windows the options are `-Code`, `-Scope`, `-Workspace` (default `C:\outpost`), `-PasskeyUser`, `-Replace`, `-Uninstall` and `-Purge`, the scope is every fixed drive, and:

| Path | What |
| --- | --- |
| `C:\Program Files\Outpost\agent` | The agent with its own Node.js and git |
| `C:\ProgramData\Outpost` | Settings (`agent.env`), database, snapshots, key and certificate, logs: SYSTEM and administrators only |
| Task Scheduler → "Outpost Agent" | What starts it and keeps it running |

The kernel guards in the next paragraph are Linux's; elsewhere Outpost's own checks do the work alone.

The service runs as root. The kernel keeps a few guards for it and everything it runs: `/opt/outpost`, `/etc/outpost`, the units and helpers are read-only, the cloud metadata address is blocked, and memory (4 GB) and tasks (2048) are capped. The rest is Outpost's own checks (see "Access and rules").

### Day to day

- **Logs:** `journalctl -u outpost` on the gateway, `sudo outpost-agent logs` on a server. Audit logs: `/var/log/outpost/audit.jsonl` (gateway), `/var/log/outpost/agent/audit.jsonl` (agent).
- **Update the gateway:** unpack the new version and run `install.sh` again (it rebuilds the agent bundles too). If the new version doesn't start, the installer puts the previous one back. Then update each agent with its command.
- **Reset a password or 2FA:** `sudo outpost-admin set-password <user> [--admin | --reset-2fa]` on the gateway.
- **Passkeys for approvals:** `sudo outpost-agent passkey-code <user>` on the server makes a one-time code; `sudo outpost-agent passkeys` lists them.
- **Narrow what an agent reaches:** `OUTPOST_SCOPE=/srv,/var/www` in `/etc/outpost/agent.env`, then `sudo outpost-agent restart`. On Windows: `C:\ProgramData\Outpost\agent.env`, then `outpost-agent restart` as administrator.
- **Back up** `/var/lib/outpost` and `/etc/outpost` on each machine.

**The gateway's sandbox.** `systemd-analyze security outpost` rates it 1.3 ("OK"; 0 is best, 10 worst). It:

- runs with no capabilities and can't gain any;
- has a system-call filter;
- has a read-only system, with no home folders and private `/tmp` and devices;
- can write only its own data and log folders;
- is limited to 1 GB of memory and 256 tasks.

**Behind Caddy, a tunnel or a proxy.** Every request reaches Outpost from 127.0.0.1, so two things are set in the env file (`install.sh --domain` sets both):

- **`OUTPOST_PUBLIC_ORIGINS`:** the tunnel's https address. This also turns on `Secure` cookies and HSTS.
- **`OUTPOST_TRUST_PROXY=true`:** each browser's own address is then used for the login limit and the audit log. Outpost reads the forwarded address only from requests that come from this machine.

Without the second, every sign-in shares one attempt limit; the server warns about this at start-up.

**Linux check** (on the laptop, with Docker): this builds Outpost and runs every test on Linux as a non-root user.

```powershell
docker build -f deploy/linux-check.Dockerfile -t outpost-linux-check .
```

```powershell
docker run --rm outpost-linux-check
```

**Install check.** `scripts/check-agent-install.mjs --this-machine` installs the agent for real with the admin page's command, runs a command through it, kills it and waits for it to come back, updates it and removes it. It is for throwaway machines. `.github/workflows/agent-install.yml` runs it on fresh Linux, macOS and Windows machines when the agent or its installers change.

**Rehearsal.** `deploy/rehearse.Dockerfile` is a stand-in Ubuntu 24.04 server with systemd; how to run it is at the top of the file. Two of them on one Docker network stand in for the gateway and a server: `install.sh` on one, then the one-line command on the other, downloading from the first.

## Security in this build

- **Path guard inside every tool:** real paths only, so `..`, symlinks and junctions can't escape. Protected names are refused and hidden: `.env`, `.git`, `.ssh`, key files.
- **Changes follow the permission mode;** risky ones (deleting, anything that can't be undone) ask unless the conversation is in Auto, which needs the workspace's limit to allow it. If the guard would refuse a write anyway, Outpost doesn't even ask.
- **Approvals are a click by default**, so the gateway (and a signed-in session) can approve. With `OUTPOST_SIGNED_APPROVALS=required`, **approvals and Auto are signed** with the person's passkey and checked on the agent (WebAuthn: the agent's own challenge, the allowed origin and site, user verification, the counter). New passkeys need a one-time code made on the server (see "Approvals: a click, or your passkey").
- **AI answers are validated.** Unknown tools and bad arguments are refused. Tool output goes back to the AI marked as data.
- **Login:**
  - scrypt password hashes, stored in the database;
  - session cookie: `httpOnly`, `SameSite=Strict`, `Secure` when not on localhost;
  - 5 failed attempts per IP per 15 minutes (password confirmations on the admin page count too);
  - the same error for a wrong user, a wrong password and a disabled user;
  - the role and disabled state are read again on every request, so changes take effect at once. Disabling a user or resetting their password closes their open tabs.
- **Every state-changing `/api` request** must come from the app's own address (`Origin` check), on top of `SameSite=Strict`.
- **Roles are checked on the server** for every admin route, never only in the page. A user asking for someone else's conversation gets "not found".
- **Gateway and agent:** the gateway holds the AI key and makes every AI call (only for a task it started on that agent, with that task's model, at most `OUTPOST_AI_CALLS_PER_AGENT` at once, each audited with tokens but not content), and never touches workspace files. A gateway taken over could spend the key or change the AI's replies; the agent treats replies as untrusted anyway, checks every tool call itself, and risky steps still need a passkey signature. The agent connects out to it over mutual TLS 1.3 with certificates from the gateway's own CA (enrolled with a one-time code it checks against the CA's fingerprint, renewed automatically, revocable from the admin page), accepts only the fixed numbered link messages, validated with zod, and checks every workspace, mode and change itself. While both run on one machine as one user, the agent could read the CA key; step 8 puts them on separate machines.
- **The sealed link** (`OUTPOST_AGENT_LINK=sealed`, the Docker image's default) gives the same guarantees through a proxy that ends TLS. Inside an ordinary WebSocket, the agent and gateway run a signed ephemeral ECDH handshake (P-256). The gateway signs with its link key from its own CA, for the host and path the agent dialled, and the agent checks it against the CA it pinned at enrolment. The agent signs with its enrolled key, and the gateway checks the certificate, its expiry and revocation. Every later frame is AES-256-GCM with a key per direction and a strict counter, so anything read, changed, replayed, reordered or dropped by the proxy is useless or closes the link. Enrolment runs inside it too, so the one-time code is never visible to the proxy. Tests: `apps/gateway/test/seal.test.ts`, and `sealed-e2e.test.ts` through a TLS-terminating proxy.
- **Database:** `data/outpost.db` (gateway) and `data/agent.db` (agent) are among Outpost's own files, which the AI never reads or changes, wherever they are. Deleted rows are overwritten (`secure_delete`). Saved conversations contain what the AI read (already redacted); treat the file like the audit log.
- **WebSocket:** checked before the connection is accepted (path, `Origin` and session). Messages are validated and rate-limited. Logout closes the socket.
- **Headers:** a Content-Security-Policy that only allows the app's own scripts and connections, plus `frame-ancestors 'none'`, `nosniff` and no referrer.
- **Network:** listens on `127.0.0.1` only. On a server, put a tunnel or VPN in front of it, list its address in `OUTPOST_PUBLIC_ORIGINS` and set `OUTPOST_TRUST_PROXY=true`.
- **On a Linux server:** the gateway as a limited user in a sandboxed service; the agent as root with read-only code and settings and no metadata service (see "Run on servers").
- **Broad access, narrowed:** Outpost's own files and secrets are never touched, critical changes always ask, admins' rules are kept on the agent and loosening them needs the password again (and a passkey where required; see "Access and rules").
- **Audit logs:** the gateway's `logs/audit.jsonl` has who did what: every login, instruction, approval, result, undo, conversation created or deleted, model and mode change, file opened in the file browser, admin change, and the agent connecting or being refused. The agent's `logs/agent-audit.jsonl` has what ran: every instruction, AI answer, tool call, change made without asking, recorded change and undo. Both are among Outpost's own files, which the AI never reads or changes.
- **Extra MCP servers:** only from `mcp.json` on the server, only the tools its policy covers, read only for now (see "Extra MCP servers").
- **Commands:** off until an admin turns them on per workspace. System commands go through `shell`, each part of each line checked; project programs through `run_command`, one at a time with no shell, in a bubblewrap sandbox with no network except the sites allowed (see "Commands"). A file-type limit doesn't stop a command from writing other files.
- **Long tasks:** every task stops at its workspace's step, token and time limits, and when it repeats itself; a reply's proof is the agent's own record of the last run, not the AI's claim (see "Long tasks").

- **Two-factor sign-in:** optional per account; when on, needed at sign-in and for every admin change (see "Two-factor sign-in").

- **The one-line install:** the script and bundles hold no secret and are public; what makes a server trusted is the one-time code, made only by an admin. The script carries each bundle's SHA-256 and checks it before using anything; it all runs from one function called on its last line. Nothing secret is typed on the server: it gets no AI key.
- **2FA required** for every account on a deployed gateway (`OUTPOST_REQUIRE_2FA`): an account without it can only set it up, and can't turn it off.

Not yet in place: limiting the admin pages to a VPN or to some addresses, signing the bundles (today their SHA-256 comes from the same gateway that serves them, so it guards against a broken or cut-off download, not a gateway taken over), and a security sign-off before the site is opened to anyone.

## Tests

```powershell
pnpm test
```

This runs:

- 176 tests of the agent library (`packages/agent`): a tool ending the task after a failed delete, and the rule not to guess after one; 17 check shell lines part by part (wrappers, `bash -c`, packages, services, the firewall, hosts and uploads, what can't be checked) and 12 check the scope, Outpost's own files, secrets, the critical list and rules; 42 drive the real Filesystem MCP server in a temp folder, including escape and secret checks; 5 drive the real Git MCP server, and are skipped if it isn't installed; 6 cover the command rules; 13 cover long tasks (each limit, sending back a finish without proof, repeats, trimming and shortening the conversation, the short tool descriptions).
- 79 agent app tests (`apps/agent`): copies from a path that isn't there refused before anything runs (or flagged on the card when an earlier part could make it), and a failed line that deletes or moves things ending the task; AI calls through the gateway (sent for the task, answered, refused, cancelled when stopped, failed when the link ends), the scope and Outpost's own files in the settings, rules (tightening freely, loosening only with a passkey signature for exactly that change), `/etc`-style snapshots that leave secrets and Outpost's settings out and undo, the shell tool running a checked line (refusing Outpost's files, asking for what it can't check, no AI key in its environment), workspace checks, the file browser's reads, the permission mode, the agent's saved identity, passkey signatures (ES256, EdDSA and RS256 from a software authenticator, and every way one should be refused), pairing codes and Auto grants, 10 that run undo against real git in a temp folder, 20 for commands, and 10 for programs that keep running (a web app started, checked through its own network, read and stopped; one that ends at once; the limit of 3, stopping all at the end; the output buffer; the rules). Thirteen of those need Linux with bubblewrap; besides the five program ones, under bubblewrap the app's port must not be open on the server itself, only through the check socket: they check the sandbox from inside (only the workspace can be written, `.env` and home folders are hidden, no secrets in the environment, no network, the gate refuses other sites, a venv works, Stop ends child processes). One more installs a package from PyPI through the gate when `OUTPOST_TEST_NETWORK=1`.
- 121 gateway tests (`apps/gateway`): the AI called from the gateway (none without a key, only the task's model, a cap per server, tokens audited, cancelled with the session), the install script and its manifest checks, 2FA required, the admin rules routes (the password again, the passkey for loosening, checked on the agent); 2FA is checked against the RFC 6238 test values; the private CA's certificates are checked with OpenSSL's own parser and a real mutual-TLS handshake; enrolment codes, renewal and revocation in the database; numbered messages with drops, duplicates and gaps. They include an end-to-end run of the compiled gateway and agent as two linked processes against a fake AI gateway: the agent enrols itself, renews its certificate, and resumes after the link is cut mid-approval; a gateway restart, the agent dropping out for longer than the grace period, codes refused for the wrong CA or a second use, revocation, and certificates from another CA; adding a passkey with a code made on the server, approvals refused without a valid signature (and kept open), and Auto running as Ask for risky only until a signed grant; and commands: turned on per workspace within the agent's sites, a normal command running without asking with its output streamed and its change recorded, inline code asking, `sudo` refused, and the tools gone again when commands are off; the reply's proof of the last run and progress while it runs; task limits set per workspace within the agent's caps, with a task stopping at them; and a web app started (asking, as risky), checked over HTTP as proof, its file changes recorded and undone, and stopped when the task ends; every AI call made by the gateway with its key, the agent never having one; and the AI told the working folder's real path. No real key is needed.

On Linux, with the sandbox (Docker's default profiles block the namespaces bubblewrap needs; a real server doesn't need these flags):

```powershell
docker build -f deploy/linux-check.Dockerfile -t outpost-linux-check .
docker run --rm --security-opt seccomp=unconfined --security-opt apparmor=unconfined outpost-linux-check
```

Tests use temporary databases, never the ones in `data/`.

## Spike (command line)

```powershell
pnpm spike:health
```

```powershell
pnpm spike "create a folder named Research"
```
