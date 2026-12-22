/**
 * The gateway's private certificate authority. It signs one certificate for
 * the gateway's agent listener and one for each enrolled agent; nothing else
 * trusts it. Its key stays in caDir (readable by this user only) and never
 * leaves the gateway.
 *
 * Agents trust only this CA for the gateway (its fingerprint is in the
 * enrolment code), and the gateway accepts only agent certificates it issued
 * and has not revoked (checked against the database on every connection).
 */
import { createPrivateKey, generateKeyPairSync, X509Certificate, type KeyObject } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Inject, Injectable, Logger } from "@nestjs/common";
import { CONFIG, type ServerConfig } from "../config.js";
import { issue, p256PublicKey } from "./x509.js";

const CA_NAME = "Outpost private CA";
const CA_YEARS = 10;
const SERVER_DAYS = 90;
/** Renew the gateway's own certificate when less than this is left. */
const SERVER_RENEW_DAYS = 30;
/** Clocks differ a little between machines. */
const SKEW_MS = 5 * 60_000;
const DAY = 24 * 3600_000;

export type Issued = { pem: string; serial: string; notAfter: Date };

@Injectable()
export class CaService {
  private readonly logger = new Logger("CA");
  private key!: KeyObject;
  private publicKey!: KeyObject;
  private cert!: X509Certificate;
  /** PEM of the CA certificate, for agents and TLS. */
  caPem = "";

  constructor(@Inject(CONFIG) private readonly cfg: ServerConfig) {
    this.load();
  }

  /** sha256 of the CA certificate, as Node prints it (AB:CD:...): goes into enrolment codes. */
  get fingerprint() {
    return this.cert.fingerprint256;
  }

  private file(name: string) {
    return path.join(this.cfg.caDir, name);
  }

  private load() {
    fs.mkdirSync(this.cfg.caDir, { recursive: true, mode: 0o700 });
    if (fs.existsSync(this.file("ca.key")) && fs.existsSync(this.file("ca.pem"))) {
      this.key = createPrivateKey(fs.readFileSync(this.file("ca.key")));
      this.caPem = fs.readFileSync(this.file("ca.pem"), "utf8");
    } else {
      const kp = generateKeyPairSync("ec", { namedCurve: "P-256" });
      this.key = kp.privateKey;
      const now = Date.now();
      this.caPem = issue({
        subject: CA_NAME,
        publicKey: kp.publicKey,
        notBefore: new Date(now - SKEW_MS),
        notAfter: new Date(now + CA_YEARS * 365 * DAY),
        issuer: { name: CA_NAME, key: kp.privateKey, publicKey: kp.publicKey },
        kind: "ca",
      }).pem;
      writePrivate(this.file("ca.key"), kp.privateKey.export({ type: "pkcs8", format: "pem" }) as string);
      fs.writeFileSync(this.file("ca.pem"), this.caPem);
      this.logger.log(`Created the private CA in ${this.cfg.caDir}`);
    }
    this.cert = new X509Certificate(this.caPem);
    this.publicKey = this.cert.publicKey;
    if (!this.cert.ca || !this.cert.verify(this.publicKey)) throw new Error(`${this.file("ca.pem")} is not a valid CA certificate.`);
  }

  private issuer() {
    return { name: CA_NAME, key: this.key, publicKey: this.publicKey };
  }

  /**
   * Key and certificate chain for the agent listener. Made again when missing, close to its end,
   * not from this CA, or not naming the address agents use.
   */
  serverIdentity(): { key: string; cert: string; notAfter: Date } {
    const names = [...new Set(["localhost", "127.0.0.1", "::1", this.cfg.agentHostname])];
    try {
      const cert = new X509Certificate(fs.readFileSync(this.file("server.pem"), "utf8"));
      const key = fs.readFileSync(this.file("server.key"), "utf8");
      const notAfter = new Date(cert.validTo);
      const fresh = notAfter.getTime() - Date.now() > SERVER_RENEW_DAYS * DAY;
      if (fresh && cert.checkIssued(this.cert) && cert.verify(this.publicKey) && names.every((n) => cert.checkHost(n) || cert.checkIP(n))) {
        return { key, cert: cert.toString() + this.caPem, notAfter };
      }
    } catch {
      // missing or unreadable: make a new one
    }
    const kp = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const now = Date.now();
    const notAfter = new Date(now + SERVER_DAYS * DAY);
    const { pem } = issue({
      subject: this.cfg.agentHostname,
      publicKey: kp.publicKey,
      notBefore: new Date(now - SKEW_MS),
      notAfter,
      issuer: this.issuer(),
      kind: "server",
      altNames: names,
    });
    const key = kp.privateKey.export({ type: "pkcs8", format: "pem" }) as string;
    writePrivate(this.file("server.key"), key);
    fs.writeFileSync(this.file("server.pem"), pem);
    this.logger.log(`Issued the gateway's link certificate for ${names.join(", ")}, valid until ${notAfter.toISOString().slice(0, 10)}`);
    return { key, cert: pem + this.caPem, notAfter };
  }

  /** A client certificate for an agent's own key (made on the agent). */
  issueAgent(agentId: string, publicKeyPem: string): Issued {
    const now = Date.now();
    const notAfter = new Date(now + this.cfg.agentCertHours * 3600_000);
    const { pem, serial } = issue({
      subject: agentId,
      publicKey: p256PublicKey(publicKeyPem),
      notBefore: new Date(now - SKEW_MS),
      notAfter,
      issuer: this.issuer(),
      kind: "client",
    });
    return { pem, serial, notAfter };
  }
}

/** Write a private key so only this user can read it, replacing the old one in one step. */
export function writePrivate(file: string, text: string) {
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, file);
}
