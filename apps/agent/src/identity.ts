/**
 * This agent's identity: a P-256 key made here (it never leaves the server),
 * the certificate the gateway's private CA issued for it, and that CA, which
 * is the only thing trusted for the gateway. Kept in one file, readable by
 * this user only, and replaced in one step so key and certificate always match.
 *
 * Enrolment: the admin page gives a one-time code with the gateway's address
 * and its CA's fingerprint. The agent checks the gateway shows a certificate
 * from that CA before sending the code, sends its public key with proof it
 * holds the private key, and gets its certificate back.
 */
import { createPrivateKey, generateKeyPairSync, sign, X509Certificate, type KeyObject } from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import path from "node:path";
import tls, { type TLSSocket } from "node:tls";
import { AGENT_ENROL_PATH, decodeEnrolment, enrolProofText, renewProofText, type EnrolResponse, type EnrolmentCode, type LinkMode } from "@outpost/shared";
import { sealAsAgent } from "@outpost/shared/seal";
import WebSocket from "ws";

export type Identity = {
  agentId: string;
  name: string;
  /** The gateway's link address, wss://... */
  url: string;
  /** How the link is made: missing means tls (identities from before the sealed link). */
  mode?: LinkMode;
  key: string;
  cert: string;
  ca: string;
};

const FILE = "identity.json";

export function loadIdentity(dir: string): Identity | null {
  try {
    const id = JSON.parse(fs.readFileSync(path.join(dir, FILE), "utf8")) as Identity;
    check(id);
    return id;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw new Error(`${path.join(dir, FILE)} is damaged (${err instanceof Error ? err.message : String(err)}). Remove it and enrol again.`);
  }
}

export function saveIdentity(dir: string, id: Identity) {
  check(id);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, FILE);
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(id, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
}

/** The certificate is from the CA and is for this key. */
function check(id: Identity) {
  const ca = new X509Certificate(id.ca);
  const cert = new X509Certificate(id.cert);
  if (!ca.ca || !cert.checkIssued(ca) || !cert.verify(ca.publicKey)) throw new Error("the certificate is not from the gateway's CA");
  if (!cert.checkPrivateKey(createPrivateKey(id.key))) throw new Error("the certificate is not for this key");
}

export function certExpiry(id: Identity): Date {
  return new Date(new X509Certificate(id.cert).validTo);
}

/** A fresh key pair, its public half as PEM, and a signature proving we hold it. */
export function newKey(proofFor: (publicKey: string) => string) {
  const kp = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const publicKey = kp.publicKey.export({ type: "spki", format: "pem" }) as string;
  const proof = sign("sha256", Buffer.from(proofFor(publicKey)), kp.privateKey).toString("base64");
  return { privateKey: kp.privateKey, publicKey, proof };
}

export const renewKey = (agentId: string) => newKey((pub) => renewProofText(agentId, pub));

/** After a renewal: the same identity with the new key and certificate (checked before saving). */
export function withNewCert(id: Identity, key: KeyObject, cert: string): Identity {
  return { ...id, key: key.export({ type: "pkcs8", format: "pem" }) as string, cert };
}

/** Turn an enrolment code into an identity. Nothing is sent unless the gateway proves it holds the expected CA. */
export async function enrol(text: string): Promise<Identity> {
  const e = decodeEnrolment(text);
  if (!e) throw new Error("That is not an Outpost enrolment code (it starts with outpost1.).");
  if (e.mode === "sealed") return enrolSealed(e);
  const link = new URL(e.url);
  const { privateKey, publicKey, proof } = newKey((pub) => enrolProofText(e.code, pub));
  const body = JSON.stringify({ code: e.code, publicKey, proof });

  const res = await new Promise<{ status: number; text: string }>((resolve, reject) => {
    const req = https.request({
      host: link.hostname.replace(/^\[|\]$/g, ""),
      port: Number(link.port || 443),
      path: AGENT_ENROL_PATH,
      method: "POST",
      agent: false,
      // Checked by hand below, against the fingerprint in the code, before the code is sent.
      rejectUnauthorized: false,
      minVersion: "TLSv1.3",
      headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
      timeout: 20_000,
    });
    req.on("socket", (socket) => {
      (socket as TLSSocket).once("secureConnect", () => {
        const problem = pinned(socket as TLSSocket, link.hostname.replace(/^\[|\]$/g, ""), e.ca);
        if (problem) return req.destroy(new Error(`Not sending the code: ${problem}`));
        req.end(body);
      });
    });
    req.on("response", (r) => {
      let text = "";
      r.setEncoding("utf8");
      r.on("data", (c) => (text += c));
      r.on("end", () => resolve({ status: r.statusCode ?? 0, text }));
    });
    req.on("timeout", () => req.destroy(new Error("The gateway did not answer.")));
    req.on("error", reject);
  });

  let parsed: EnrolResponse & { message?: string };
  try {
    parsed = JSON.parse(res.text);
  } catch {
    throw new Error(`The gateway answered ${res.status} with something unexpected.`);
  }
  if (res.status !== 200) throw new Error(parsed.message ?? `The gateway refused (${res.status}).`);
  if (new X509Certificate(parsed.ca).fingerprint256 !== e.ca) throw new Error("The gateway sent a different CA than the code names.");
  const id: Identity = {
    agentId: parsed.agentId,
    name: parsed.name,
    url: e.url,
    key: privateKey.export({ type: "pkcs8", format: "pem" }) as string,
    cert: parsed.cert,
    ca: parsed.ca,
  };
  check(id);
  return id;
}

/** Why the gateway's certificate isn't the one the code promised, or null. */
function pinned(socket: TLSSocket, host: string, fingerprint: string): string | null {
  const leaf = socket.getPeerCertificate(true);
  if (!leaf?.raw) return "it showed no certificate";
  const issuer = leaf.issuerCertificate;
  if (!issuer?.raw) return "it showed no CA certificate";
  const ca = new X509Certificate(issuer.raw);
  if (ca.fingerprint256 !== fingerprint) return "its CA is not the one in the code";
  const cert = new X509Certificate(leaf.raw);
  if (!cert.checkIssued(ca) || !cert.verify(ca.publicKey)) return "its certificate is not from that CA";
  if (tls.checkServerIdentity(host, leaf)) return `its certificate is not for ${host}`;
  if (Date.parse(cert.validTo) < Date.now()) return "its certificate has expired";
  return null;
}

/**
 * Enrolment over the sealed link: an ordinary WebSocket (through whatever HTTPS proxy is in
 * front), where the gateway proves it holds a key from the CA in the code before the code is sent.
 */
async function enrolSealed(e: EnrolmentCode): Promise<Identity> {
  const { privateKey, publicKey, proof } = newKey((pub) => enrolProofText(e.code, pub));
  const raw = new WebSocket(e.url, { handshakeTimeout: 20_000 });
  try {
    await new Promise<void>((resolve, reject) => {
      raw.once("open", () => resolve());
      raw.once("error", reject);
      raw.once("unexpected-response", (_req, res) => reject(new Error(`The gateway answered ${res.statusCode} instead of opening the link.`)));
    });
    let seal: Awaited<ReturnType<typeof sealAsAgent>>;
    try {
      seal = await sealAsAgent(raw, e.url, { fingerprint: e.ca });
    } catch (err) {
      throw new Error(`Not sending the code: ${err instanceof Error ? err.message : String(err)}`);
    }
    const verdict = await seal.authenticate({ t: "enrol", code: e.code, publicKey, proof });
    if (verdict.t === "refused") throw new Error(verdict.message);
    if (verdict.t !== "enrolled") throw new Error("The gateway answered something unexpected.");
    if (new X509Certificate(verdict.ca).fingerprint256 !== e.ca) throw new Error("The gateway sent a different CA than the code names.");
    const id: Identity = {
      agentId: verdict.agentId,
      name: verdict.name,
      url: e.url,
      mode: "sealed",
      key: privateKey.export({ type: "pkcs8", format: "pem" }) as string,
      cert: verdict.cert,
      ca: verdict.ca,
    };
    check(id);
    return id;
  } finally {
    raw.close();
  }
}
