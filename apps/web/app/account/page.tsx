"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ConfirmDialog, type Confirmation } from "../ConfirmDialog";
import { ShieldIcon } from "../icons";
import { PageShell } from "../Nav";
import { createPasskey, passkeysSupported } from "../passkey";
import { api } from "../useOutpost";

type Me = { user: string; role: string; twoFactor: boolean; recoveryCodesLeft: number; twoFactorRequired?: boolean; twoFactorMandatory?: boolean };
type Pending = { label: string; withCode: boolean; run: (c: Confirmation) => Promise<void> };

type PasskeyItem = { id: string; name: string; createdAt: string; lastUsed: string | null };
type Passkeys = { required: boolean; origins: string[]; items: PasskeyItem[] };

const day = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "never");

/**
 * Passkeys that approve changes. They live on the server's agent, which checks
 * every approval's signature: the gateway in between can pass them on, not make them.
 */
function PasskeysCard({ user }: { user: string }) {
  const [data, setData] = useState<Passkeys | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null);

  const load = useCallback(async () => {
    try {
      setData((await api("GET", "/api/passkeys")) as Passkeys);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  const add = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const f = new FormData(form);
    setBusy(true);
    setNote(null);
    try {
      const reg = await createPasskey(user, String(f.get("name") ?? "").trim(), String(f.get("code") ?? ""));
      await api("POST", "/api/passkeys", reg);
      form.reset();
      setNote({ ok: true, text: "Passkey added. The server now accepts your approvals signed with it." });
      await load();
    } catch (err) {
      setNote({ ok: false, text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  };

  const remove = async (k: PasskeyItem) => {
    if (!window.confirm(`Remove the passkey "${k.name}"? It will no longer approve changes on this server.`)) return;
    try {
      await api("DELETE", `/api/passkeys/${encodeURIComponent(k.id)}`);
      await load();
    } catch (err) {
      setNote({ ok: false, text: err instanceof Error ? err.message : String(err) });
    }
  };

  const here = typeof window !== "undefined" ? window.location.origin : "";
  return (
    <section className="card">
      <h2>Passkeys for approvals</h2>
      <p className="muted small">
        {data?.required === false
          ? "Approving a change on this server is a click: no passkey needed. To require one, the server's admin sets OUTPOST_SIGNED_APPROVALS=required in its settings (or reinstalls with --passkey-user); then the agent itself checks your passkey's signature on every approval, so not even a gateway taken over could approve for you."
          : "The server only makes a change you approve, or runs Auto, when your passkey signed it (fingerprint, face or device PIN). The server's agent keeps these passkeys and checks each signature itself, so not even the gateway in between can approve for you."}
      </p>
      {error && <div className="banner bad">{error}</div>}
      {data && data.required !== false && here && !data.origins.includes(here) && (
        <div className="banner bad">
          The server accepts passkey signatures only from {data.origins.join(", ")}, not from this page ({here}). Open Outpost at that address, or add this one to
          OUTPOST_APPROVAL_ORIGINS on the server.
        </div>
      )}
      {data && data.items.length > 0 && (
        <div className="table-box">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Added</th>
                <th>Last used</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.items.map((k) => (
                <tr key={k.id}>
                  <td>{k.name}</td>
                  <td className="small">{day(k.createdAt)}</td>
                  <td className="small">{day(k.lastUsed)}</td>
                  <td className="row-actions">
                    <button className="danger" onClick={() => void remove(k)}>
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {data && data.items.length === 0 && data.required && <p className="small">You have no passkey on this server yet, so you can't approve changes.</p>}

      {data?.required === false ? null : passkeysSupported() ? (
        <form className="add-workspace" onSubmit={add}>
          <h3>Add a passkey</h3>
          <p className="muted small wide-row">
            Someone with access to the server makes a one-time code for you there: <code>pnpm passkey-code {user}</code>. It works once, for 15 minutes,
            and never leaves this browser: only proof of it is sent.
          </p>
          <label>
            Name
            <input name="name" required maxLength={60} placeholder="e.g. This laptop" autoComplete="off" />
          </label>
          <label>
            Code from the server
            <input name="code" required maxLength={20} placeholder="XXXX-XXXX-XXXX" autoComplete="one-time-code" spellCheck={false} />
          </label>
          <button type="submit" className="primary" disabled={busy}>
            {busy ? "Waiting for your passkey…" : "Add a passkey"}
          </button>
        </form>
      ) : (
        <p className="small">This browser can&rsquo;t use passkeys on this page (they need https, or localhost).</p>
      )}
      {note && (
        <div className={`banner ${note.ok ? "ok" : "bad"}`} role="status">
          {note.text}
        </div>
      )}
    </section>
  );
}

/** Your own account: two-factor sign-in with an authenticator app, and passkeys for approvals. */
export default function AccountPage() {
  const [me, setMe] = useState<Me | null>(null);
  const [pending, setPending] = useState<Pending | null>(null);
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const r = await fetch("/api/me", { credentials: "same-origin" });
    if (r.status === 401) return window.location.replace("/login/");
    setMe((await r.json()) as Me);
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  if (!me)
    return (
      <PageShell active="account">
        <p className="muted">Loading…</p>
      </PageShell>
    );

  const start = () =>
    setPending({
      label: "Set up two-factor sign-in",
      withCode: false,
      run: async (c) => setSetup((await api("POST", "/api/account/two-factor/start", c)) as { secret: string; uri: string }),
    });

  const finish = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const code = String(new FormData(e.currentTarget).get("code") ?? "").trim();
    setError(null);
    try {
      const res = (await api("POST", "/api/account/two-factor/finish", { code })) as { recoveryCodes: string[] };
      setSetup(null);
      setCodes(res.recoveryCodes);
      setMessage({ ok: true, text: "Two-factor sign-in is on. You were signed out everywhere else." });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const renew = () =>
    setPending({
      label: "Make new recovery codes",
      withCode: true,
      run: async (c) => {
        const res = (await api("POST", "/api/account/two-factor/recovery-codes", c)) as { recoveryCodes: string[] };
        setCodes(res.recoveryCodes);
        setMessage({ ok: true, text: "New recovery codes made. The old ones no longer work." });
      },
    });

  const disable = () =>
    setPending({
      label: "Turn off two-factor sign-in",
      withCode: true,
      run: async (c) => {
        await api("POST", "/api/account/two-factor/disable", c);
        setCodes(null);
        setMessage({ ok: true, text: "Two-factor sign-in is off." });
      },
    });

  return (
    <PageShell active="account" user={me.user} role={me.role}>
      <header className="page-head">
        <h1>Account</h1>
        <p>
          Signed in as {me.user} ({me.role}).{" "}
          {me.twoFactorRequired
            ? "This server requires two-factor sign-in: set it up below to continue. It asks for a code from an authenticator app after your password."
            : "Two-factor sign-in asks for a code from an authenticator app after your password."}
        </p>
      </header>

      {message && (
        <div className={`banner ${message.ok ? "ok" : "bad"}`} role="status">
          {message.text}
        </div>
      )}

      <section className={`card ${setup ? "accent" : ""}`}>
        <div className="tf-status">
          <div className="left">
            <span className="mark" aria-hidden="true">
              <ShieldIcon size={22} />
            </span>
            <div>
              <h2>Two-factor sign-in</h2>
              <div className="state">
                {me.twoFactor ? (
                  <>
                    <span className="badge ok">On</span>{" "}
                    <span className={me.recoveryCodesLeft <= 2 ? "bad" : undefined}>
                      {me.recoveryCodesLeft} recovery code{me.recoveryCodesLeft === 1 ? "" : "s"} left
                    </span>
                  </>
                ) : setup ? (
                  "Setting up: finish the two steps below."
                ) : (
                  <span className="badge read">Off</span>
                )}
              </div>
            </div>
          </div>
          {!me.twoFactor && !setup && (
            <button className="primary" onClick={start}>
              Set up
            </button>
          )}
          {me.twoFactor && (
            <div className="actions">
              <button onClick={renew}>New recovery codes</button>
              {!me.twoFactorMandatory && (
                <button className="danger" onClick={disable}>
                  Turn off
                </button>
              )}
            </div>
          )}
        </div>
        <p className="muted small">
          With it on, signing in{me.role === "admin" ? " and every admin change" : ""} also needs a 6-digit code from an authenticator app on your
          phone (such as Google Authenticator, Microsoft Authenticator or a password manager).
        </p>

        {codes && (
          <div className="recovery">
            <h3>Your recovery codes</h3>
            <p className="small">
              Each works once, instead of a code from the app, if you lose your phone. Save them somewhere safe now: they are not shown again.
            </p>
            <ul>
              {codes.map((c) => (
                <li key={c}>
                  <code>{c}</code>
                </li>
              ))}
            </ul>
            <div className="actions">
              <button onClick={() => void navigator.clipboard.writeText(codes.join("\n"))}>Copy</button>
              <button className="primary" onClick={() => setCodes(null)}>
                I have saved them
              </button>
            </div>
          </div>
        )}

        {setup && (
          <form className="setup" onSubmit={finish}>
            <ol className="small">
              <li>
                In your authenticator app, add an account and enter this key (type: time-based):
                <div className="secret">
                  <code>{setup.secret.match(/.{1,4}/g)?.join(" ")}</code>
                  <button type="button" onClick={() => void navigator.clipboard.writeText(setup.secret)}>
                    Copy
                  </button>
                </div>
                <span className="muted">
                  On a phone you can instead <a href={setup.uri}>open it in the authenticator app</a>.
                </span>
              </li>
              <li>Enter the 6-digit code the app shows. The key is saved only once this code is right.</li>
            </ol>
            <label>
              Code
              <input name="code" inputMode="numeric" pattern="[0-9 ]{6,7}" autoComplete="one-time-code" required autoFocus />
            </label>
            {error && (
              <div className="error" role="alert">
                {error}
              </div>
            )}
            <div className="actions">
              <button type="button" onClick={() => setSetup(null)}>
                Cancel
              </button>
              <button className="primary" type="submit">
                Turn on
              </button>
            </div>
          </form>
        )}

        <p className="muted small">
          Lost your phone and your recovery codes? An admin can turn it off for you{me.role === "admin" ? ", or, on the server, run " : "."}
          {me.role === "admin" && (
            <>
              <code>pnpm set-password {me.user} --reset-2fa</code>.
            </>
          )}
        </p>
      </section>

      {!me.twoFactorRequired && <PasskeysCard user={me.user} />}

      {pending && (
        <ConfirmDialog
          label={pending.label}
          withCode={pending.withCode}
          onCancel={() => setPending(null)}
          onConfirm={async (c) => {
            try {
              await pending.run(c);
              setPending(null);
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
