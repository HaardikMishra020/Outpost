"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";

/** What the server needs to confirm a sensitive change: the password, and the code if 2FA is on. */
export type Confirmation = { confirmPassword: string; confirmCode?: string };

/** Asks for the password again (and the authenticator code when `withCode`). Returns an error to show, or null when done. */
export function ConfirmDialog({
  label,
  withCode,
  onCancel,
  onConfirm,
}: {
  label: string;
  withCode: boolean;
  onCancel: () => void;
  onConfirm: (c: Confirmation) => Promise<string | null>;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    ref.current?.showModal();
  }, []);

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const code = String(f.get("code") ?? "").trim();
    setBusy(true);
    setError(await onConfirm({ confirmPassword: String(f.get("password") ?? ""), ...(withCode ? { confirmCode: code } : {}) }));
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
        {withCode && (
          <label>
            Code from your authenticator app (or a recovery code)
            <input name="code" autoComplete="one-time-code" required maxLength={40} />
          </label>
        )}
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
