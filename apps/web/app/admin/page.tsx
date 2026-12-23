"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { ConfirmDialog, type Confirmation } from "../ConfirmDialog";
import { PageShell } from "../Nav";
import { Select } from "../Select";
import { signChallenge } from "../passkey";

const ROLE_OPTIONS = [
  { value: "user", label: "user", hint: "Gives instructions" },
  { value: "admin", label: "admin", hint: "Also manages Outpost" },
];
const MODE_OPTIONS = [
  { value: "write", label: "read and write", hint: "Can change files, as the permission limit allows" },
  { value: "read", label: "read only", hint: "No tools that change files" },
];
/** The most automatic permission mode users may pick in a workspace. */
const LIMIT_OPTIONS = [
  { value: "ask", label: "Ask every time", hint: "Every change waits for approval" },
  { value: "risky", label: "Ask for risky only", hint: "Changes that can be undone may run without asking" },
  { value: "auto", label: "Auto allowed", hint: "Users may let it run without asking, for up to an hour" },
];
const LIMIT_LABEL: Record<string, string> = { ask: "Ask every time", risky: "Ask for risky only", auto: "Auto allowed" };
import { api, formatTokens, toTwoFactorSetup } from "../useOutpost";

type User = { id: number; username: string; role: "admin" | "user"; disabled: boolean; twoFactor: boolean; createdAt: string };
type Settings = {
  models: { known: string[]; keyAllows: string[] | null; allowed: string[]; default: string };
  retentionDays: number;
  maxRetentionDays: number;
};
type AdminWorkspace = {
  id: number;
  name: string;
  path: string;
  mode: "read" | "write";
  writeExtensions: string[] | null;
  mcpServers: string[];
  maxMode: "ask" | "risky" | "auto";
  commands: boolean;
  commandHosts: string[];
  taskLimits: TaskLimits | null;
  archived: boolean;
  available: boolean;
  problem: string | null;
};
type TaskLimits = { steps: number; tokens: number; minutes: number };
type McpServerView = { id: string; label: string; description: string; installed: boolean; install?: string; tools: string[] };
type Workspaces = {
  /** The agent on the server: the folders, tools and undo live there. */
  agent: { connected: boolean; version: string | null };
  roots: string[];
  serverWriteExtensions: string[];
  mcpServers: McpServerView[];
  /** Commands on the agent: its sandbox, and the sites a workspace may let commands reach. */
  commands: {
    sandbox: "bwrap" | "none" | "off";
    reason: string | null;
    hosts: string[];
    maxSeconds: number;
    shell?: { available: true; user: string } | { available: false; reason: string };
  };
  /** Task limits: the defaults, and the most a workspace may set (the agent's settings). */
  taskLimits: { defaults: TaskLimits; caps: TaskLimits };
  items: AdminWorkspace[];
  suggestions: string[];
};
type Pending = { label: string; run: (c: Confirmation) => Promise<unknown> };
type RuleEffect = "allow" | "ask" | "deny";
type RuleKind = "write" | "read" | "command" | "host";
type RuleView = { id: string; effect: RuleEffect; kind: RuleKind; pattern: string; createdBy: string; createdAt: string; signed: boolean; text: string };
type Rules = {
  rules: RuleView[];
  /** What the agent may reach, and what it never touches (set in the server's settings). */
  access: { scope: string[]; floor: string[]; secretsAllowed: string[]; systemSnapshots: string[]; runsAs: string };
};
type AgentRecord = {
  id: string;
  name: string;
  status: "pending" | "active" | "revoked";
  certExpires: string | null;
  createdAt: string;
  enrolledAt: string | null;
  lastSeen: string | null;
  revokedAt: string | null;
  codeExpires: string | null;
  connected: boolean;
  version: string | null;
};
type Agents = {
  items: AgentRecord[];
  url: string;
  /** The one-line install this gateway offers (null: no agent bundles built). */
  install: { version: string; arches: string[]; origin: string } | null;
};

/**
 * Admin area: users and roles, models, retention. The server checks the role
 * and the password on every change; this page only shows what it allows.
 */
export default function AdminPage() {
  const [me, setMe] = useState<{ user: string; role: string; twoFactor: boolean } | null>(null);
  const [users, setUsers] = useState<User[]>([]);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [workspaces, setWorkspaces] = useState<Workspaces | null>(null);
  const [agents, setAgents] = useState<Agents | null>(null);
  const [rules, setRules] = useState<Rules | null>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [pending, setPending] = useState<Pending | null>(null);

  const load = useCallback(async () => {
    const [u, s, w, a] = await Promise.all([
      api("GET", "/api/admin/users"),
      api("GET", "/api/admin/settings"),
      api("GET", "/api/admin/workspaces"),
      api("GET", "/api/admin/agents"),
    ]);
    setAgents(a as Agents);
    // Kept on the server's agent: not there while it is disconnected.
    setRules((await api("GET", "/api/admin/rules").catch(() => null)) as Rules | null);
    setUsers(u as User[]);
    setSettings(s as Settings);
    setWorkspaces(w as Workspaces);
  }, []);

  useEffect(() => {
    fetch("/api/me", { credentials: "same-origin" })
      .then(async (r) => {
        if (r.status === 401) return window.location.replace("/login/");
        const m = (await r.json()) as { user: string; role: string; twoFactor: boolean; twoFactorRequired?: boolean };
        if (m.twoFactorRequired) return toTwoFactorSetup();
        setMe(m);
        if (m.role === "admin") await load();
      })
      .catch((err) => setMessage({ ok: false, text: String(err) }));
  }, [load]);

  /** Every change goes through the password dialog. */
  const confirm = (label: string, run: Pending["run"]) => setPending({ label, run });

  if (!me)
    return (
      <PageShell active="admin">
        <p className="muted">Loading…</p>
      </PageShell>
    );
  if (me.role !== "admin") {
    return (
      <PageShell active="admin" user={me.user} role={me.role}>
        <header className="page-head">
          <h1>Admin</h1>
          <p>Only an admin can open this page.</p>
        </header>
      </PageShell>
    );
  }

  return (
    <PageShell active="admin" user={me.user} role={me.role}>
      <header className="page-head">
        <h1>Admin</h1>
        <p>
          Changes here need your password again{me.twoFactor ? " and a code" : ""} and are written to the audit log. What the agent may reach,
          MCP servers and the outer limits are set in the server&rsquo;s configuration, not here. The tools the AI can use are on the{" "}
          <a href="/admin/tools/">Tools</a> page.
        </p>
      </header>
      {message && (
        <div className={`banner ${message.ok ? "ok" : "bad"}`} role="status">
          {message.text}
        </div>
      )}

      {agents && <ServersCard data={agents} confirm={confirm} />}
      <Users users={users} me={me.user} confirm={confirm} />
      {workspaces && <WorkspacesCard data={workspaces} confirm={confirm} />}
      {rules && <RulesCard data={rules} confirm={confirm} />}
      {settings && <SettingsForm settings={settings} confirm={confirm} />}

      {pending && (
        <ConfirmDialog
          label={pending.label}
          withCode={me.twoFactor}
          onCancel={() => setPending(null)}
          onConfirm={async (c) => {
            try {
              await pending.run(c);
              setPending(null);
              setMessage({ ok: true, text: `${pending.label}: saved.` });
              await load();
            } catch (err) {
              return err instanceof Error ? err.message : String(err);
            }
            return null;
          }}
        />
      )}
    </PageShell>
  );
}

const day = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "—");
const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "—");

/** The server whose agent may connect, its certificate, and the one-time codes that enrol a server. */
function ServersCard({ data, confirm }: { data: Agents; confirm: (l: string, r: Pending["run"]) => void }) {
  const [created, setCode] = useState<{ agentId: string; name: string; code: string; minutes: number; command: string | null; commandWindows: string | null } | null>(null);
  const [system, setSystem] = useState<"unix" | "windows">("unix");
  // Shown while its code still waits: gone once used, cancelled or expired.
  const code = created && data.items.some((a) => a.id === created.agentId && a.status === "pending") ? created : null;
  const [copied, setCopied] = useState(false);
  const shown = data.items.filter((a) => a.status !== "revoked" || data.items.length <= 3).slice(0, 8);
  const hasActive = data.items.some((a) => a.status === "active");

  const create = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const name = String(new FormData(form).get("name") ?? "").trim();
    confirm(`New enrolment code for ${name}`, async (c) => {
      const r = (await api("POST", "/api/admin/agents", { name, ...c })) as { agentId: string; code: string; minutes: number; command: string | null; commandWindows: string | null };
      setCode({ name, ...r });
      setCopied(false);
      form.reset();
    });
  };

  const command = system === "windows" && code?.commandWindows ? code.commandWindows : code?.command;
  return (
    <section className="card">
      <h2>Server</h2>
      <p className="muted small">
        The agent on the server connects out to this gateway over mutual TLS: it shows a certificate this gateway issued to it, and trusts only
        this gateway&rsquo;s own CA. Certificates renew themselves; revoking one cuts the server off at once. One server for now: enrolling a new
        one replaces the current one.
      </p>
      {shown.length > 0 && (
        <div className="table-box">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Status</th>
                <th>Certificate until</th>
                <th>Last seen</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {shown.map((a) => (
                <tr key={a.id} className={a.status === "revoked" ? "disabled" : undefined}>
                  <td>{a.name}</td>
                  <td>
                    {a.status === "active" ? (
                      a.connected ? (
                        <span className="badge ok">Connected{a.version ? ` · v${a.version}` : ""}</span>
                      ) : (
                        <span className="badge warn">Not connected</span>
                      )
                    ) : a.status === "pending" ? (
                      <span className="badge read">Waiting for its code · until {when(a.codeExpires)}</span>
                    ) : (
                      <span className="badge bad">Revoked {day(a.revokedAt)}</span>
                    )}
                  </td>
                  <td className="small">{a.status === "active" ? day(a.certExpires) : "—"}</td>
                  <td className="small">{a.connected ? "now" : when(a.lastSeen)}</td>
                  <td className="row-actions">
                    {a.status !== "revoked" && (
                      <button
                        className="danger"
                        onClick={() => confirm(`${a.status === "pending" ? "Cancel the code for" : "Revoke"} ${a.name}`, (c) => api("POST", `/api/admin/agents/${a.id}/revoke`, c))}
                      >
                        {a.status === "pending" ? "Cancel code" : "Revoke"}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {code ? (
        <div className="enrol-code">
          <h3>Add {code.name}</h3>
          <p className="small">
            Shown only now. The code in it works once, within {code.minutes} minutes{hasActive ? ", and using it replaces the current server" : ""}.{" "}
            {!code.command
              ? "On the server, run:"
              : system === "windows"
                ? "On the server (Windows 10 / Server 2016 or newer), open PowerShell with “Run as administrator” and paste:"
                : "In the server’s terminal (Linux with systemd, or macOS), run:"}
          </p>
          {code.command && code.commandWindows && (
            <div className="row-actions start" role="group" aria-label="The server's system">
              <button type="button" aria-pressed={system === "unix"} onClick={() => (setSystem("unix"), setCopied(false))}>
                Linux or macOS
              </button>
              <button type="button" aria-pressed={system === "windows"} onClick={() => (setSystem("windows"), setCopied(false))}>
                Windows
              </button>
            </div>
          )}
          <pre className="mono">{command ?? `pnpm enrol ${code.code}`}</pre>
          {code.command && system === "windows" ? (
            <p className="muted small">
              It downloads agent {data.install?.version} with its own Node.js and git from this gateway, checks its SHA-256, enrols it and starts it. It
              starts with Windows, before anyone signs in, and is started again if it stops. The server gets no AI key. To require your passkey for
              approvals, add <code>-PasskeyUser &lt;your username&gt;</code>. To read it first: download <code>{data.install?.origin}/install-agent.ps1</code>.
              The same command updates the agent later; with <code>-Uninstall</code> in place of <code>-Code …</code> it removes it.
            </p>
          ) : code.command ? (
            <p className="muted small">
              It installs git, python3-venv and bubblewrap (Linux), downloads agent {data.install?.version} with its own Node.js from this gateway, checks its
              SHA-256, enrols it and starts it as a service that comes back after every restart. Nothing to type: the server gets no AI key, because this gateway calls the AI
              for it. Approving a change there is a click in the browser; to require your passkey as well, add <code>--passkey-user &lt;your username&gt;</code>. To read it first: download <code>{data.install?.origin}/install-agent.sh</code>, read it, then run{" "}
              <code>sudo bash install-agent.sh --code …</code>. The same command updates the agent later; with <code>--uninstall</code> in place of <code>--code …</code> it removes it.
            </p>
          ) : (
            <p className="muted small">
              (No agent bundles on this gateway, so there is no one-line install: build them with <code>deploy/build-agent-bundles.sh</code>.) Or set{" "}
              <code>OUTPOST_ENROL</code> to it before the agent&rsquo;s first start.
            </p>
          )}
          <p className="muted small">
            The agent checks it is talking to this gateway (by its CA&rsquo;s fingerprint, which the code carries) before it sends the code, then keeps
            its key on the server and connects to <code>{data.url}</code>.
          </p>
          <div className="row-actions start">
            <button
              onClick={async () => {
                await navigator.clipboard.writeText(command ?? code.code);
                setCopied(true);
              }}
            >
              {copied ? "Copied" : code.command ? "Copy command" : "Copy code"}
            </button>
            <button onClick={() => setCode(null)}>Done</button>
          </div>
        </div>
      ) : (
        <form className="add-workspace" onSubmit={create}>
          <h3>{hasActive ? "Add a different server" : "Add a server"}</h3>
          <label>
            Name
            <input name="name" required maxLength={60} placeholder="e.g. Production VPS" autoComplete="off" />
          </label>
          <button type="submit" className="primary">
            {data.install ? "Make the install command" : "Create a one-time code"}
          </button>
        </form>
      )}
    </section>
  );
}

function Users({ users, me, confirm }: { users: User[]; me: string; confirm: (l: string, r: Pending["run"]) => void }) {
  const [newRole, setNewRole] = useState("user");
  const add = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const f = new FormData(form);
    const username = String(f.get("username") ?? "").trim();
    const password = String(f.get("password") ?? "");
    const role = String(f.get("role") ?? "user");
    confirm(`Add user ${username}`, async (c) => {
      await api("POST", "/api/admin/users", { username, password, role, ...c });
      form.reset();
      setNewRole("user");
    });
  };
  const update = (u: User, label: string, changes: Partial<Pick<User, "role" | "disabled">> & { password?: string; resetTwoFactor?: true }) =>
    confirm(`${label} (${u.username})`, (c) => api("PATCH", `/api/admin/users/${u.id}`, { ...changes, ...c }));

  return (
    <section className="card">
      <h2>Users</h2>
      <div className="table-box">
      <table>
        <thead>
          <tr>
            <th>User</th>
            <th>Role</th>
            <th>Status</th>
            <th>Two-factor</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {users.map((u) => (
            <tr key={u.id} className={u.disabled ? "disabled" : undefined}>
              <td>
                {u.username}
                {u.username === me && <span className="muted"> (you)</span>}
              </td>
              <td>
                <Select
                  label={`Role of ${u.username}`}
                  value={u.role}
                  options={ROLE_OPTIONS}
                  onChange={(v) => update(u, `Make ${v}`, { role: v as User["role"] })}
                />
              </td>
              <td>{u.disabled ? "Disabled" : "Active"}</td>
              <td className="small">{u.twoFactor ? "On" : <span className="muted">Off</span>}</td>
              <td className="row-actions">
                <button onClick={() => update(u, u.disabled ? "Enable" : "Disable", { disabled: !u.disabled })}>
                  {u.disabled ? "Enable" : "Disable"}
                </button>
                <button
                  onClick={() => {
                    const password = window.prompt(`New password for ${u.username} (12+ characters):`) ?? "";
                    if (password) update(u, "Reset password", { password });
                  }}
                >
                  Reset password
                </button>
                {u.twoFactor && u.username !== me && (
                  <button onClick={() => update(u, "Turn off two-factor sign-in", { resetTwoFactor: true })} title="For a lost phone: they sign in with the password and can set it up again.">
                    Reset 2FA
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>

      <form className="add-user" onSubmit={add}>
        <h3>Add a user</h3>
        <label>
          Username
          <input name="username" required pattern="[A-Za-z0-9._\-]{2,40}" autoComplete="off" />
        </label>
        <label>
          Password
          <input name="password" type="password" required minLength={12} autoComplete="new-password" />
        </label>
        <label>
          Role
          <Select name="role" value={newRole} options={ROLE_OPTIONS} onChange={setNewRole} />
        </label>
        <button className="primary" type="submit">
          Add
        </button>
      </form>
    </section>
  );
}

function WorkspacesCard({ data, confirm }: { data: Workspaces; confirm: (l: string, r: Pending["run"]) => void }) {
  const [newMode, setNewMode] = useState("write");
  const [newLimit, setNewLimit] = useState("risky");
  const [newCommands, setNewCommands] = useState(true);
  const cmd = data.commands;
  /** Commands can be turned on when either works: the sandbox (project programs) or the shell (system commands). */
  const shellOn = cmd.shell?.available === true;
  const commandsPossible = cmd.sandbox !== "off" || shellOn;
  const parseHosts = (raw: string) => raw.split(/[\s,]+/).filter(Boolean);
  const limitsText = (l: TaskLimits) => `${l.steps} steps · ${formatTokens(l.tokens)} tokens · ${l.minutes} min`;
  /** "40, 800k, 30" -> limits; empty -> the defaults; null when it can't be read. */
  const parseLimits = (raw: string): TaskLimits | null | undefined => {
    if (!raw.trim()) return null;
    const n = raw.split(/[\s,;]+/).filter(Boolean).map((x) => {
      const m = /^(\d+(?:\.\d+)?)(k|m)?$/i.exec(x);
      return m ? Math.round(Number(m[1]) * (m[2]?.toLowerCase() === "m" ? 1e6 : m[2] ? 1e3 : 1)) : NaN;
    });
    if (n.length !== 3 || n.some((v) => !Number.isInteger(v) || v < 1)) return undefined;
    return { steps: n[0]!, tokens: n[1]!, minutes: n[2]! };
  };
  const types = (w: { writeExtensions: string[] | null }) => (w.writeExtensions ? w.writeExtensions.join(", ") : "all the server allows");
  const parseTypes = (raw: string) => {
    const list = raw.split(/[\s,]+/).filter(Boolean);
    return list.length ? list : null;
  };
  const update = (w: AdminWorkspace, label: string, changes: Partial<Pick<AdminWorkspace, "name" | "mode" | "writeExtensions" | "mcpServers" | "maxMode" | "commands" | "commandHosts" | "taskLimits" | "archived">>) =>
    confirm(`${label} (${w.name})`, (c) => api("PATCH", `/api/admin/workspaces/${w.id}`, { ...changes, ...c }));

  const add = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const f = new FormData(form);
    const name = String(f.get("name") ?? "").trim();
    const body = {
      name,
      path: String(f.get("path") ?? "").trim(),
      mode: String(f.get("mode") ?? "write"),
      maxMode: String(f.get("maxMode") ?? "risky"),
      writeExtensions: parseTypes(String(f.get("types") ?? "")),
      commands: f.get("commands") === "on",
      commandHosts: parseHosts(String(f.get("hosts") ?? "")),
    };
    confirm(`Add workspace ${name}`, async (c) => {
      await api("POST", "/api/admin/workspaces", { ...body, ...c });
      form.reset();
      setNewMode("write");
      setNewLimit("risky");
      setNewCommands(true);
    });
  };

  return (
    <section className="card">
      <h2>Workspaces</h2>
      <p className="small">
        {data.agent.connected ? (
          <span className="badge ok">Server agent connected{data.agent.version ? ` · v${data.agent.version}` : ""}</span>
        ) : (
          <span className="badge warn">Server agent not connected: workspaces can't be used or added until it is back</span>
        )}
      </p>
      <p className="muted small">
        The working folders conversations start in: relative paths start there, and changes there are ordinary work that can be undone. The AI
        can also reach the rest of what this server lets Outpost reach,{" "}
        {data.roots.map((r) => (
          <code key={r}>{r} </code>
        ))}
        (set in the agent's settings), asking more often outside the working folder. A workspace must be a folder that already exists there.
      </p>
      <div className="table-box">
      <table>
        <thead>
          <tr>
            <th>Name</th>
            <th>Folder</th>
            <th>Access</th>
            <th title="The most users may let it run without asking. Deletes and changes that can't be undone are risky.">Permission limit</th>
            <th>File types it may write</th>
            {data.mcpServers.length > 0 && <th>Extra tools</th>}
            <th title="Run commands: project programs in the sandbox (run_command), and system commands with the shell tool, under the rules">Commands</th>
            <th title="A task stops when it reaches any of these">Task limits</th>
            <th>Status</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {data.items.map((w) => (
            <tr key={w.id} className={w.archived ? "disabled" : undefined}>
              <td>{w.name}</td>
              <td>
                <code className="path" title={w.path}>
                  {w.path}
                </code>
              </td>
              <td>
                <Select
                  label={`Access of ${w.name}`}
                  value={w.mode}
                  options={MODE_OPTIONS}
                  onChange={(v) => update(w, v === "read" ? "Make read only" : "Allow changes", { mode: v as AdminWorkspace["mode"] })}
                />
              </td>
              <td>
                {w.mode === "read" ? (
                  <span className="muted small">nothing to ask</span>
                ) : (
                  <Select
                    label={`Permission limit of ${w.name}`}
                    value={w.maxMode}
                    options={LIMIT_OPTIONS}
                    onChange={(v) => update(w, `Set the permission limit to ${LIMIT_LABEL[v]}`, { maxMode: v as AdminWorkspace["maxMode"] })}
                  />
                )}
              </td>
              <td className="small">{w.mode === "read" ? <span className="muted">none (read only)</span> : types(w)}</td>
              {data.mcpServers.length > 0 && (
                <td className="small">
                  {data.mcpServers.map((m) => {
                    const on = w.mcpServers.includes(m.id);
                    return (
                      <label key={m.id} className="check" title={m.description}>
                        <input
                          type="checkbox"
                          checked={on}
                          disabled={!on && !m.installed}
                          onChange={() =>
                            update(w, on ? `Turn off ${m.label}` : `Turn on ${m.label}`, {
                              mcpServers: on ? w.mcpServers.filter((x) => x !== m.id) : [...w.mcpServers, m.id],
                            })
                          }
                        />
                        {m.label}
                        {!m.installed && <span className="muted"> (not installed)</span>}
                      </label>
                    );
                  })}
                </td>
              )}
              <td className="small">
                {w.mode === "read" ? (
                  <span className="muted">none (read only)</span>
                ) : (
                  <>
                    <label className="check">
                      <input
                        type="checkbox"
                        checked={w.commands}
                        disabled={!w.commands && !commandsPossible}
                        title={!commandsPossible ? `Off on this server: ${cmd.reason}` : undefined}
                        onChange={() => update(w, w.commands ? "Turn off commands" : "Turn on commands", { commands: !w.commands })}
                      />
                      {w.commands ? "On" : "Off"}
                    </label>
                    {w.commands && cmd.sandbox !== "off" && (
                      <div className="muted" title="Sites commands may reach (HTTPS only)">
                        Sandbox network: {cmd.sandbox === "none" ? "not limited (no sandbox)" : w.commandHosts.length ? w.commandHosts.join(", ") : "none"}
                      </div>
                    )}
                  </>
                )}
              </td>
              <td className="small nowrap">
                {(({ steps, tokens, minutes }) => (
                  <>
                    <div>{steps} steps</div>
                    <div>{formatTokens(tokens)} tokens</div>
                    <div>{minutes} min</div>
                  </>
                ))(w.taskLimits ?? data.taskLimits.defaults)}
                {!w.taskLimits && <div className="muted">default</div>}
              </td>
              <td className="small">{w.archived ? "Archived" : w.available ? "Active" : <span className="bad">{w.problem}</span>}</td>
              <td className="row-actions">
                <button
                  onClick={() => {
                    const name = window.prompt("New name:", w.name)?.trim();
                    if (name && name !== w.name) update(w, "Rename", { name });
                  }}
                >
                  Rename
                </button>
                <button
                  onClick={() => {
                    const raw = window.prompt(
                      `File types the agent may write here, separated by commas. Leave empty for all the server allows (${data.serverWriteExtensions.join(", ")}).`,
                      w.writeExtensions?.join(", ") ?? "",
                    );
                    if (raw !== null) update(w, "Change file types", { writeExtensions: parseTypes(raw) });
                  }}
                >
                  File types
                </button>
                {w.commands && (
                  <button
                    onClick={() => {
                      const raw = window.prompt(
                        `Sites commands may reach over HTTPS, separated by commas. Leave empty for no network. The server allows: ${cmd.hosts.join(", ") || "none"}.`,
                        w.commandHosts.join(", "),
                      );
                      if (raw !== null) update(w, "Change the sites commands may reach", { commandHosts: parseHosts(raw) });
                    }}
                  >
                    Network
                  </button>
                )}
                <button
                  onClick={() => {
                    const c = data.taskLimits.caps;
                    const now = w.taskLimits ?? data.taskLimits.defaults;
                    const raw = window.prompt(
                      `Task limits: steps, tokens, minutes (e.g. 40, 800k, 30). Leave empty for the defaults (${limitsText(data.taskLimits.defaults)}). This server allows at most ${limitsText(c)}.`,
                      `${now.steps}, ${formatTokens(now.tokens)}, ${now.minutes}`,
                    );
                    if (raw === null) return;
                    const l = parseLimits(raw);
                    if (l === undefined) return window.alert("Give three whole numbers: steps, tokens, minutes. Tokens may end in k or m.");
                    update(w, "Change task limits", { taskLimits: l });
                  }}
                >
                  Limits
                </button>
                <button onClick={() => update(w, w.archived ? "Restore" : "Archive", { archived: !w.archived })}>{w.archived ? "Restore" : "Archive"}</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      </div>
      <p className="muted small">
        Archiving stops new instructions in a workspace. Its conversations stay readable, and nothing in the folder is deleted.
      </p>
      <div className="mcp-servers small">
        <h3>Commands</h3>
        {shellOn && (
          <p className="muted">
            Where commands are on, the AI can run system commands on the server with <code>bash</code>, as{" "}
            <code>{cmd.shell?.available ? cmd.shell.user : ""}</code>: installing packages, restarting services, reading logs. Outpost checks
            every part of each line before it runs: it never touches Outpost&rsquo;s own files or reads secrets, always asks for SSH, sudo, users,
            the firewall and the like, and anything it can&rsquo;t check part by part (<code>$(...)</code>, loops, piping into a shell) always asks.
            The rules below and each conversation&rsquo;s mode decide the rest.
          </p>
        )}
        {cmd.sandbox === "bwrap" && (
          <p className="muted">
            Project programs such as <code>python3</code>, <code>pip</code> and <code>pytest</code>, and programs that keep running (a web app),
            run one at a time and without a shell, in a sandbox on the server: only the workspace can be changed, its protected files are hidden, there is no network
            except the sites you allow (from the server's list: {cmd.hosts.join(", ") || "none"}), and each command stops after at most{" "}
            {cmd.maxSeconds} s. Fixed rules decide what is safe, normal or risky; <code>sudo</code> and the like never run.
          </p>
        )}
        {cmd.sandbox === "none" && (
          <p className="bad">
            This server runs commands without a sandbox (OUTPOST_COMMAND_SANDBOX=none): with the agent's own access to the machine and no
            network rules. Use it only for development.
          </p>
        )}
        {cmd.sandbox === "off" && (
          <p className="muted">
            {shellOn ? "There is no sandbox for project programs on this server" : "Commands are off on this server"}: {cmd.reason}.
          </p>
        )}
      </div>
      {data.mcpServers.length > 0 && (
        <div className="mcp-servers small">
          <h3>Extra tools (MCP servers)</h3>
          <p className="muted">
            These come from <code>mcp.json</code> on the server; only that file can add one. Each runs as its own process for a workspace it
            is turned on in, and only the tools listed there are offered, all read only.
          </p>
          <ul>
            {data.mcpServers.map((m) => (
              <li key={m.id}>
                <strong>{m.label}</strong>: {m.description} <span className="muted">Tools: {m.tools.join(", ")}.</span>
                {!m.installed && (
                  <span className="bad">
                    {" "}
                    Not installed on the server{m.install ? `: ${m.install}` : ""}.
                  </span>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}

      <form className="add-workspace" onSubmit={add}>
        <h3>Add a workspace</h3>
        <label>
          Name
          <input name="name" required maxLength={40} pattern="[\p{L}\p{N} ._\-]{1,40}" autoComplete="off" />
        </label>
        <label className="wide">
          Folder (full path)
          <input name="path" required list="workspace-folders" autoComplete="off" placeholder={data.roots[0]} />
          <datalist id="workspace-folders">
            {data.suggestions.map((p) => (
              <option key={p} value={p} />
            ))}
          </datalist>
        </label>
        <label>
          Access
          <Select name="mode" value={newMode} options={MODE_OPTIONS} onChange={setNewMode} />
        </label>
        <label>
          Permission limit
          <Select name="maxMode" value={newLimit} options={LIMIT_OPTIONS} onChange={setNewLimit} />
        </label>
        <label className="wide">
          File types it may write <span className="muted small">(empty: all the server allows)</span>
          <input name="types" autoComplete="off" placeholder={data.serverWriteExtensions.join(", ")} />
        </label>
        {newMode === "write" && commandsPossible && (
          <label className="check">
            <input type="checkbox" name="commands" checked={newCommands} onChange={(e) => setNewCommands(e.target.checked)} />
            Allow commands
          </label>
        )}
        {newMode === "write" && newCommands && cmd.sandbox !== "off" && (
          <label className="wide">
            Sites sandboxed commands may reach <span className="muted small">(HTTPS only; empty: no network)</span>
            <input name="hosts" autoComplete="off" placeholder={cmd.hosts.join(", ")} />
          </label>
        )}
        <button className="primary" type="submit">
          Add
        </button>
      </form>
    </section>
  );
}

function SettingsForm({ settings, confirm }: { settings: Settings; confirm: (l: string, r: Pending["run"]) => void }) {
  const [allowed, setAllowed] = useState<string[]>(settings.models.allowed);
  const [def, setDef] = useState(settings.models.default);
  const [days, setDays] = useState(settings.retentionDays);
  useEffect(() => {
    setAllowed(settings.models.allowed);
    setDef(settings.models.default);
    setDays(settings.retentionDays);
  }, [settings]);

  const toggle = (m: string) => setAllowed((a) => (a.includes(m) ? a.filter((x) => x !== m) : [...a, m]));
  const save = (e: FormEvent) => {
    e.preventDefault();
    confirm("Save settings", (c) =>
      api("PUT", "/api/admin/settings", { allowedModels: allowed, defaultModel: def, retentionDays: days, ...c }),
    );
  };

  return (
    <section className="card">
      <h2>Settings</h2>
      <form onSubmit={save} className="settings">
        <fieldset>
          <legend>Models users may pick</legend>
          {settings.models.known.map((m) => {
            const keyOk = !settings.models.keyAllows || settings.models.keyAllows.includes(m);
            return (
              <label key={m} className="check">
                <input type="checkbox" checked={allowed.includes(m)} onChange={() => toggle(m)} />
                {m}
                {!keyOk && <span className="muted small"> (the gateway key may not use it)</span>}
              </label>
            );
          })}
          <label>
            Default for new conversations
            <Select value={def} options={allowed.map((m) => ({ value: m, label: m }))} onChange={setDef} />
          </label>
        </fieldset>
        <fieldset>
          <legend>Saved conversations</legend>
          <label>
            Delete conversations not used for
            <span className="inline">
              <input type="number" min={1} max={settings.maxRetentionDays} value={days} onChange={(e) => setDays(Number(e.target.value))} />
              days
            </span>
            <span className="muted small">At most {settings.maxRetentionDays} (set in the server configuration).</span>
          </label>
        </fieldset>
        <button className="primary" type="submit" disabled={!allowed.length || !allowed.includes(def)}>
          Save settings
        </button>
      </form>
    </section>
  );
}

const EFFECT_OPTIONS = [
  { value: "allow", label: "allow", hint: "Runs without asking (except critical ones). Needs your passkey if the server requires passkeys." },
  { value: "ask", label: "ask", hint: "Always asks, even in Auto" },
  { value: "deny", label: "deny", hint: "Never runs" },
];
const KIND_OPTIONS = [
  { value: "command", label: "command", hint: "systemctl restart nginx · apt install * (a last * = any further words)" },
  { value: "write", label: "write", hint: "Changing files: /etc/nginx/** (a folder and everything in it)" },
  { value: "read", label: "read", hint: "Reading, and so changing: /var/lib/postgresql/** (deny only)" },
  { value: "host", label: "host", hint: "A site commands reach: pypi.org, or .example.org with its subdomains" },
];
const KIND_LABEL: Record<RuleKind, string> = { command: "Command", write: "Write", read: "Read", host: "Host" };
const PLACEHOLDER: Record<RuleKind, string> = { command: "systemctl restart nginx", write: "/etc/nginx/**", read: "/var/lib/postgresql/**", host: "github.com" };

/**
 * The admins' allow / ask / deny rules, kept and checked on the server's agent,
 * and what it may reach. A change that loosens anything (an allow rule, or
 * removing a deny or ask rule) is signed with the admin's passkey, which the
 * agent checks: a gateway taken over could tighten the rules, never loosen them.
 */
function RulesCard({ data, confirm }: { data: Rules; confirm: (l: string, r: Pending["run"]) => void }) {
  const [effect, setEffect] = useState<RuleEffect>("ask");
  const [kind, setKind] = useState<RuleKind>("command");
  const a = data.access;

  /** Password first (the dialog), then the agent's challenge, signed when the change loosens anything. */
  const change = async (c: Confirmation, body: { op: "add"; rule: { effect: RuleEffect; kind: RuleKind; pattern: string } } | { op: "remove"; id: string }) => {
    const ch = (await api("POST", "/api/admin/rules/challenge", { change: body })) as { required: boolean; challenge?: string; credentials?: string[] };
    const signed = ch.required && ch.challenge ? { challenge: ch.challenge, assertion: await signChallenge({ challenge: ch.challenge, credentials: ch.credentials ?? [] }) } : {};
    await api("POST", "/api/admin/rules", { change: body, ...signed, ...c });
  };

  const add = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const pattern = String(new FormData(form).get("pattern") ?? "").trim();
    confirm(`Add rule: ${effect} ${KIND_LABEL[kind]}(${pattern})`, async (c) => {
      await change(c, { op: "add", rule: { effect, kind, pattern } });
      form.reset();
    });
  };

  return (
    <section className="card">
      <h2>Access and rules</h2>
      <p className="muted small">
        The agent runs as <code>{a.runsAs}</code> and may reach {a.scope.map((r, i) => <span key={r}>{i > 0 && ", "}<code>{r}</code></span>)}.
        Strongest first: <strong>never</strong> Outpost&rsquo;s own files, secrets
        {a.secretsAllowed.length ? (
          <>
            {" "}
            (except{" "}
            {a.secretsAllowed.map((p) => (
              <code key={p}>{p} </code>
            ))}
            )
          </>
        ) : null}{" "}
        or the cloud metadata service; <strong>always asks</strong> for SSH access, sudo, users, the firewall, networking, disks and rebooting,
        even in Auto; then the rules below; then each conversation&rsquo;s mode.{" "}
        {a.systemSnapshots.length ? (
          <>
            Changes in {a.systemSnapshots.map((p, i) => <span key={p}>{i > 0 && ", "}<code>{p}</code></span>)} can be undone like work in a workspace;
            other changes outside workspaces can&rsquo;t.
          </>
        ) : (
          "Changes outside workspaces can't be undone."
        )}{" "}
        The scope, Outpost&rsquo;s own files and allowed secrets are set in the agent&rsquo;s settings, not here.
      </p>
      <div className="table-box">
        <table>
          <thead>
            <tr>
              <th>Rule</th>
              <th>Effect</th>
              <th>Added by</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data.rules.map((r) => (
              <tr key={r.id}>
                <td>
                  <code>
                    {KIND_LABEL[r.kind]}({r.pattern})
                  </code>
                </td>
                <td>
                  <span className={`badge ${r.effect === "deny" ? "bad" : r.effect === "ask" ? "warn" : "ok"}`}>{r.effect}</span>
                </td>
                <td className="small">
                  {r.createdBy}
                  {r.signed ? " · signed" : ""} · {day(r.createdAt)}
                </td>
                <td>
                  <button
                    onClick={() => confirm(`Remove rule ${r.text}`, (c) => change(c, { op: "remove", id: r.id }))}
                    title={r.effect === "allow" ? "Removing it makes Outpost ask again" : "Removing it loosens the rules: your passkey signs it"}
                  >
                    Remove
                  </button>
                </td>
              </tr>
            ))}
            {!data.rules.length && (
              <tr>
                <td colSpan={4} className="muted">
                  No rules: the modes decide.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <form className="add-user" onSubmit={add}>
        <h3>Add a rule</h3>
        <label>
          Effect
          <Select value={effect} options={EFFECT_OPTIONS} onChange={(v) => setEffect(v as RuleEffect)} />
        </label>
        <label>
          About
          <Select value={kind} options={KIND_OPTIONS} onChange={(v) => setKind(v as RuleKind)} />
        </label>
        <label>
          Pattern
          <input name="pattern" required maxLength={300} autoComplete="off" placeholder={PLACEHOLDER[kind]} />
        </label>
        <button className="primary" type="submit">
          Add
        </button>
      </form>
    </section>
  );
}
