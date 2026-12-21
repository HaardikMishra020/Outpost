"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { api } from "../useOutpost";

type User = { id: number; username: string; role: "admin" | "user"; disabled: boolean; createdAt: string };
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
  archived: boolean;
  available: boolean;
  problem: string | null;
};
type McpServerView = { id: string; label: string; description: string; installed: boolean; install?: string; tools: string[] };
type Workspaces = {
  roots: string[];
  serverWriteExtensions: string[];
  mcpServers: McpServerView[];
  items: AdminWorkspace[];
  suggestions: string[];
};
type Pending = { label: string; run: (confirmPassword: string) => Promise<unknown> };

/**
 * Admin area: users and roles, models, retention. The server checks the role
 * and the password on every change; this page only shows what it allows.
 */
export default function AdminPage() {
  const [me, setMe] = useState<{ user: string; role: string } | null>(null);
  const [users, setUsers] = useState<User[]>([]);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [workspaces, setWorkspaces] = useState<Workspaces | null>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [pending, setPending] = useState<Pending | null>(null);

  const load = useCallback(async () => {
    const [u, s, w] = await Promise.all([
      api("GET", "/api/admin/users"),
      api("GET", "/api/admin/settings"),
      api("GET", "/api/admin/workspaces"),
    ]);
    setUsers(u as User[]);
    setSettings(s as Settings);
    setWorkspaces(w as Workspaces);
  }, []);

  useEffect(() => {
    fetch("/api/me", { credentials: "same-origin" })
      .then(async (r) => {
        if (r.status === 401) return window.location.replace("/login/");
        const m = (await r.json()) as { user: string; role: string };
        setMe(m);
        if (m.role === "admin") await load();
      })
      .catch((err) => setMessage({ ok: false, text: String(err) }));
  }, [load]);

  /** Every change goes through the password dialog. */
  const confirm = (label: string, run: Pending["run"]) => setPending({ label, run });

  if (!me) return <main className="admin">Loading…</main>;
  if (me.role !== "admin") {
    return (
      <main className="admin">
        <h1>Admin</h1>
        <p>Only an admin can open this page.</p>
        <a className="button" href="/">
          Back to Outpost
        </a>
      </main>
    );
  }

  return (
    <main className="admin">
      <header className="admin-top">
        <h1>Admin</h1>
        <span className="spacer" />
        <span className="muted">{me.user}</span>
        <a className="button" href="/">
          Back to Outpost
        </a>
      </header>
      <p className="muted">
        Changes here need your password again and are written to the audit log. The workspace roots, MCP servers and the outer limits
        are set in the server&rsquo;s configuration, not here.
      </p>
      {message && (
        <div className={`banner ${message.ok ? "ok" : "bad"}`} role="status">
          {message.text}
        </div>
      )}

      <Users users={users} me={me.user} confirm={confirm} />
      {workspaces && <WorkspacesCard data={workspaces} confirm={confirm} />}
      {settings && <SettingsForm settings={settings} confirm={confirm} />}

      {pending && (
        <ConfirmDialog
          label={pending.label}
          onCancel={() => setPending(null)}
          onConfirm={async (password) => {
            try {
              await pending.run(password);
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
    </main>
  );
}

function Users({ users, me, confirm }: { users: User[]; me: string; confirm: (l: string, r: Pending["run"]) => void }) {
  const add = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const f = new FormData(form);
    const username = String(f.get("username") ?? "").trim();
    const password = String(f.get("password") ?? "");
    const role = String(f.get("role") ?? "user");
    confirm(`Add user ${username}`, async (confirmPassword) => {
      await api("POST", "/api/admin/users", { username, password, role, confirmPassword });
      form.reset();
    });
  };
  const update = (u: User, label: string, changes: Partial<Pick<User, "role" | "disabled">> & { password?: string }) =>
    confirm(`${label} (${u.username})`, (confirmPassword) => api("PATCH", `/api/admin/users/${u.id}`, { ...changes, confirmPassword }));

  return (
    <section className="card">
      <h2>Users</h2>
      <table>
        <thead>
          <tr>
            <th>User</th>
            <th>Role</th>
            <th>Status</th>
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
                <select value={u.role} onChange={(e) => update(u, `Make ${e.target.value}`, { role: e.target.value as User["role"] })}>
                  <option value="user">user</option>
                  <option value="admin">admin</option>
                </select>
              </td>
              <td>{u.disabled ? "Disabled" : "Active"}</td>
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
              </td>
            </tr>
          ))}
        </tbody>
      </table>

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
          <select name="role" defaultValue="user">
            <option value="user">user</option>
            <option value="admin">admin</option>
          </select>
        </label>
        <button className="primary" type="submit">
          Add
        </button>
      </form>
    </section>
  );
}

function WorkspacesCard({ data, confirm }: { data: Workspaces; confirm: (l: string, r: Pending["run"]) => void }) {
  const types = (w: { writeExtensions: string[] | null }) => (w.writeExtensions ? w.writeExtensions.join(", ") : "all the server allows");
  const parseTypes = (raw: string) => {
    const list = raw.split(/[\s,]+/).filter(Boolean);
    return list.length ? list : null;
  };
  const update = (w: AdminWorkspace, label: string, changes: Partial<Pick<AdminWorkspace, "name" | "mode" | "writeExtensions" | "mcpServers" | "archived">>) =>
    confirm(`${label} (${w.name})`, (confirmPassword) => api("PATCH", `/api/admin/workspaces/${w.id}`, { ...changes, confirmPassword }));

  const add = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const f = new FormData(form);
    const name = String(f.get("name") ?? "").trim();
    const body = {
      name,
      path: String(f.get("path") ?? "").trim(),
      mode: String(f.get("mode") ?? "write"),
      writeExtensions: parseTypes(String(f.get("types") ?? "")),
    };
    confirm(`Add workspace ${name}`, async (confirmPassword) => {
      await api("POST", "/api/admin/workspaces", { ...body, confirmPassword });
      form.reset();
    });
  };

  return (
    <section className="card">
      <h2>Workspaces</h2>
      <p className="muted small">
        The folders conversations work in. Each conversation stays in the workspace it started in. A workspace must be a folder that already
        exists inside {data.roots.length === 1 ? "the workspace root" : "one of the workspace roots"}:{" "}
        {data.roots.map((r) => (
          <code key={r}>{r} </code>
        ))}
      </p>
      <table>
        <thead>
          <tr>
            <th>Name</th>
            <th>Folder</th>
            <th>Access</th>
            <th>File types it may write</th>
            {data.mcpServers.length > 0 && <th>Extra tools</th>}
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
                <select value={w.mode} onChange={(e) => update(w, e.target.value === "read" ? "Make read only" : "Allow changes", { mode: e.target.value as AdminWorkspace["mode"] })}>
                  <option value="write">read and write</option>
                  <option value="read">read only</option>
                </select>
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
                <button onClick={() => update(w, w.archived ? "Restore" : "Archive", { archived: !w.archived })}>{w.archived ? "Restore" : "Archive"}</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="muted small">
        Archiving stops new instructions in a workspace. Its conversations stay readable, and nothing in the folder is deleted.
      </p>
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
          <select name="mode" defaultValue="write">
            <option value="write">read and write</option>
            <option value="read">read only</option>
          </select>
        </label>
        <label className="wide">
          File types it may write <span className="muted small">(empty: all the server allows)</span>
          <input name="types" autoComplete="off" placeholder={data.serverWriteExtensions.join(", ")} />
        </label>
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
    confirm("Save settings", (confirmPassword) =>
      api("PUT", "/api/admin/settings", { allowedModels: allowed, defaultModel: def, retentionDays: days, confirmPassword }),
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
            <select value={def} onChange={(e) => setDef(e.target.value)}>
              {allowed.map((m) => (
                <option key={m}>{m}</option>
              ))}
            </select>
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

function ConfirmDialog({
  label,
  onCancel,
  onConfirm,
}: {
  label: string;
  onCancel: () => void;
  onConfirm: (password: string) => Promise<string | null>;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    ref.current?.showModal();
  }, []);

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const password = String(new FormData(e.currentTarget).get("password") ?? "");
    setBusy(true);
    setError(await onConfirm(password));
    setBusy(false);
  };

  return (
    <dialog ref={ref} className="confirm" onCancel={onCancel}>
      <form onSubmit={submit}>
        <h3>{label}</h3>
        <label>
          Your password, to confirm
          <input name="password" type="password" autoComplete="current-password" required autoFocus />
        </label>
        {error && (
          <div className="error" role="alert">
            {error}
          </div>
        )}
        <div className="actions">
          <button type="button" onClick={onCancel}>
            Cancel
          </button>
          <button className="primary" type="submit" disabled={busy}>
            {busy ? "Saving…" : "Confirm"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
