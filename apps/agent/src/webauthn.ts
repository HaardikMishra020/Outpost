/**
 * Checks a WebAuthn assertion (a passkey's signature) on the agent, with
 * Node's crypto only. The agent made the challenge, so a valid assertion
 * means a person with that passkey answered this exact request, from a page
 * on an allowed origin, and proved they were present and verified (PIN or
 * biometric).
 *
 * Supported keys: ES256 (-7), EdDSA (-8) and RS256 (-257), sent by the
 * browser as SPKI (AuthenticatorAttestationResponse.getPublicKey()).
 */
import { createHash, createPublicKey, timingSafeEqual, verify } from "node:crypto";

export const SUPPORTED_ALGS = [-7, -8, -257] as const;

export type Assertion = {
  /** Credential id, base64url. */
  id: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
};

export type StoredKey = { publicKey: string; alg: number; signCount: number };

export class WebAuthnError extends Error {}

const b64url = (s: string) => Buffer.from(s, "base64url");
const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest();

/** Flags in authenticator data. */
const USER_PRESENT = 0x01;
const USER_VERIFIED = 0x04;

/**
 * Throws WebAuthnError when anything doesn't match; returns the new signature
 * counter to store.
 */
export function verifyAssertion(a: Assertion, key: StoredKey, expect: { challenge: Buffer; origins: string[] }): number {
  let client: { type?: unknown; challenge?: unknown; origin?: unknown; crossOrigin?: unknown };
  const clientData = b64url(a.clientDataJSON);
  try {
    client = JSON.parse(clientData.toString("utf8"));
  } catch {
    throw new WebAuthnError("The signature's client data is not readable.");
  }
  if (client.type !== "webauthn.get") throw new WebAuthnError("This is not a passkey signature.");
  if (typeof client.challenge !== "string" || !sameBytes(b64url(client.challenge), expect.challenge)) {
    throw new WebAuthnError("The signature is for a different request.");
  }
  if (typeof client.origin !== "string" || !expect.origins.includes(client.origin)) {
    throw new WebAuthnError(`The signature comes from a page this server doesn't accept (${String(client.origin).slice(0, 100)}).`);
  }
  if (client.crossOrigin === true) throw new WebAuthnError("The signature was made inside another site's frame.");

  const auth = b64url(a.authenticatorData);
  if (auth.length < 37) throw new WebAuthnError("The signature's authenticator data is too short.");
  const rpId = new URL(client.origin).hostname;
  if (!sameBytes(auth.subarray(0, 32), sha256(rpId))) throw new WebAuthnError("The passkey is for a different site.");
  const flags = auth[32]!;
  if (!(flags & USER_PRESENT)) throw new WebAuthnError("The passkey did not confirm a person was present.");
  if (!(flags & USER_VERIFIED)) throw new WebAuthnError("The passkey did not verify the person (PIN or biometric).");
  const count = auth.readUInt32BE(33);

  const data = Buffer.concat([auth, sha256(clientData)]);
  const publicKey = createPublicKey({ key: Buffer.from(key.publicKey, "base64"), format: "der", type: "spki" });
  const sig = b64url(a.signature);
  let ok = false;
  try {
    if (key.alg === -7) ok = verify("sha256", data, { key: publicKey, dsaEncoding: "der" }, sig);
    else if (key.alg === -257) ok = verify("sha256", data, publicKey, sig);
    else if (key.alg === -8) ok = verify(null, data, publicKey, sig);
    else throw new WebAuthnError("This passkey's algorithm is not supported.");
  } catch (err) {
    if (err instanceof WebAuthnError) throw err;
    ok = false;
  }
  if (!ok) throw new WebAuthnError("The passkey signature is not valid.");

  // A counter that goes back means a copied authenticator (passkeys that sync report 0 throughout).
  if ((count !== 0 || key.signCount !== 0) && count <= key.signCount) {
    throw new WebAuthnError("The passkey's counter went backwards; it may have been copied.");
  }
  return count;
}

/** The key type must match its algorithm, and be one we accept. */
export function checkPublicKey(spkiBase64: string, alg: number) {
  if (!(SUPPORTED_ALGS as readonly number[]).includes(alg)) throw new WebAuthnError("Use a passkey with ES256, EdDSA or RS256.");
  let k;
  try {
    k = createPublicKey({ key: Buffer.from(spkiBase64, "base64"), format: "der", type: "spki" });
  } catch {
    throw new WebAuthnError("The passkey's public key is not readable.");
  }
  const type = k.asymmetricKeyType;
  const fits =
    (alg === -7 && type === "ec" && k.asymmetricKeyDetails?.namedCurve === "prime256v1") ||
    (alg === -8 && type === "ed25519") ||
    (alg === -257 && type === "rsa" && (k.asymmetricKeyDetails?.modulusLength ?? 0) >= 2048);
  if (!fits) throw new WebAuthnError("The passkey's key does not match its algorithm.");
}

function sameBytes(a: Buffer, b: Buffer) {
  return a.length === b.length && timingSafeEqual(a, b);
}
