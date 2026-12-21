"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ConfirmDialog, type Confirmation } from "../ConfirmDialog";
import { ShieldIcon } from "../icons";
import { PageShell } from "../Nav";
import { api } from "../useOutpost";

type Me = { user: string; role: string; twoFactor: boolean; recoveryCodesLeft: number };
type Pending = { label: string; withCode: boolean; run: (c: Confirmation) => Promise<void> };

/** Your own account: two-factor sign-in with an authenticator app. */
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
          Signed in as {me.user} ({me.role}). Two-factor sign-in is optional, and asks for a code from an authenticator app after your password.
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
              <button className="danger" onClick={disable}>
                Turn off
              </button>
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
