/**
 * Passkeys in the browser (WebAuthn). The server's agent checks every
 * signature; this only asks the person's device to make one.
 */
import { normalPairCode, passkeyProofText, type PasskeyAssertion, type PasskeyChallenge, type PasskeyRegistration } from "@outpost/shared";

const toB64url = (b: ArrayBuffer | Uint8Array) => {
  const bytes = b instanceof Uint8Array ? b : new Uint8Array(b);
  let s = "";
  for (const x of bytes) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const toB64 = (b: ArrayBuffer) => {
  const u = toB64url(b).replace(/-/g, "+").replace(/_/g, "/");
  return u.padEnd(Math.ceil(u.length / 4) * 4, "=");
};
const fromB64url = (s: string) => {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "="));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};

export const passkeysSupported = () => typeof window !== "undefined" && !!window.PublicKeyCredential && window.isSecureContext;

/** Plain words for what went wrong in the browser's passkey prompt. */
function explain(err: unknown): Error {
  const name = (err as { name?: string })?.name;
  if (name === "NotAllowedError") return new Error("The passkey prompt was cancelled or timed out.");
  if (name === "InvalidStateError") return new Error("This passkey is already added.");
  if (name === "SecurityError") return new Error("Passkeys need https (or localhost) and the site's own address.");
  return err instanceof Error ? err : new Error(String(err));
}

/** Sign the server's challenge with one of the person's passkeys. */
export async function signChallenge(s: PasskeyChallenge): Promise<PasskeyAssertion> {
  if (!passkeysSupported()) throw new Error("This browser can't use passkeys here.");
  if (!s.credentials.length) throw new Error("You have no passkey on this server yet. Add one on the Account page.");
  let cred: PublicKeyCredential | null;
  try {
    cred = (await navigator.credentials.get({
      publicKey: {
        challenge: fromB64url(s.challenge),
        rpId: location.hostname,
        allowCredentials: s.credentials.map((id) => ({ type: "public-key" as const, id: fromB64url(id) })),
        userVerification: "required",
        timeout: 120_000,
      },
    })) as PublicKeyCredential | null;
  } catch (err) {
    throw explain(err);
  }
  if (!cred) throw new Error("No passkey was used.");
  const r = cred.response as AuthenticatorAssertionResponse;
  return {
    id: toB64url(cred.rawId),
    clientDataJSON: toB64url(r.clientDataJSON),
    authenticatorData: toB64url(r.authenticatorData),
    signature: toB64url(r.signature),
  };
}

/** Make a new passkey on this device, proven with the one-time code from the server (the code itself is never sent). */
export async function createPasskey(user: string, name: string, code: string): Promise<PasskeyRegistration> {
  if (!passkeysSupported()) throw new Error("This browser can't use passkeys here.");
  let cred: PublicKeyCredential | null;
  try {
    cred = (await navigator.credentials.create({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rp: { name: "Outpost", id: location.hostname },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: user, displayName: user },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -8 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
        attestation: "none",
        timeout: 120_000,
      },
    })) as PublicKeyCredential | null;
  } catch (err) {
    throw explain(err);
  }
  if (!cred) throw new Error("No passkey was made.");
  const r = cred.response as AuthenticatorAttestationResponse;
  const spki = r.getPublicKey?.();
  if (!spki) throw new Error("This browser doesn't give the passkey's public key. Try a current Chrome, Edge, Firefox or Safari.");
  const id = toB64url(cred.rawId);
  const publicKey = toB64(spki);
  const alg = r.getPublicKeyAlgorithm();
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(normalPairCode(code)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(passkeyProofText(user, id, publicKey, alg)));
  return { id, publicKey, alg, name, proof: toB64url(mac) };
}
