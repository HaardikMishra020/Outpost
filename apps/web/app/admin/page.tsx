"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { api } from "../useOutpost";

type User = { id: number; username: string; role: "admin" | "user"; disabled: boolean; createdAt: string };
type Settings = {
  models: { known: string[]; keyAllows: string[] | null; allowed: string[]; default: string };
  retentionDays: number;
  maxRetentionDays: number;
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
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [pending, setPending] = useState<Pending | null>(null);

  const load = useCallback(async () => {
    const [u, s] = await Promise.all([api("GET", "/api/admin/users"), api("GET", "/api/admin/settings")]);
    setUsers(u as User[]);
    setSettings(s as Settings);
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
        Changes here need your password again and are written to the audit log. Folders, MCP servers and the outer limits are set in
        the server&rsquo;s configuration, not here.
      </p>
      {message && (
        <div className={`banner ${message.ok ? "ok" : "bad"}`} role="status">
          {message.text}
        </div>
      )}

      <Users users={users} me={me.user} confirm={confirm} />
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
