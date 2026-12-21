"use client";

import { useRef, useState, type FormEvent } from "react";
import { Beacon } from "../icons";

export default function LoginPage() {
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  /** The password was right and the account has 2FA: ask for the code next. */
  const [needCode, setNeedCode] = useState(false);
  const creds = useRef<{ username: string; password: string } | null>(null);

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    if (!needCode) creds.current = { username: String(form.get("username") ?? ""), password: String(form.get("password") ?? "") };
    const code = needCode ? String(form.get("code") ?? "").trim() : undefined;
    setPending(true);
    setError(null);
    try {
      const res = await fetch("/api/login", {
        method: "POST",
        headers: { "content-type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ ...creds.current, code }),
      });
      const body = (await res.json().catch(() => null)) as { message?: string; codeRequired?: boolean } | null;
      if (res.ok && body?.codeRequired) {
        setNeedCode(true);
        return;
      }
      if (res.ok) {
        creds.current = null;
        window.location.replace("/");
        return;
      }
      setError(body?.message ?? "Login failed.");
    } catch {
      setError("Could not reach Outpost.");
    } finally {
      setPending(false);
    }
  }

  const back = () => {
    creds.current = null;
    setNeedCode(false);
    setError(null);
  };

  return (
    <main className="login glow">
      <form onSubmit={submit} key={needCode ? "code" : "password"}>
        <div className="login-head">
          <span className="logo big" style={{ width: 60, height: 60, borderRadius: 18 }}>
            <Beacon size={30} />
          </span>
          <h1>Sign in to Outpost</h1>
          <p>{needCode ? "One more step: your two-factor code." : "Give plain-language instructions to the server."}</p>
        </div>
        {needCode ? (
          <>
            <div className="step">STEP 2 · CODE</div>
            <p>Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p>
            <label>
              Code
              <input className="code" name="code" inputMode="text" autoComplete="one-time-code" required autoFocus maxLength={40} />
            </label>
          </>
        ) : (
          <>
            <label>
              Username
              <input name="username" autoComplete="username" required autoFocus />
            </label>
            <label>
              Password
              <input name="password" type="password" autoComplete="current-password" required />
            </label>
          </>
        )}
        {error && <div className="error" role="alert">{error}</div>}
        <button className="primary" type="submit" disabled={pending}>
          {pending ? "Signing in…" : needCode ? "Verify and continue" : "Sign in"}
        </button>
        {needCode && (
          <button type="button" className="link" onClick={back}>
            Back
          </button>
        )}
      </form>
    </main>
  );
}
