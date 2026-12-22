/**
 * Just enough X.509 to run Outpost's private certificate authority: build and
 * sign certificates with ECDSA P-256 / SHA-256. Node can parse and verify
 * certificates (X509Certificate, TLS) but not create them, and this saves a
 * dependency. Only creation lives here: every check is done by Node's own
 * TLS stack (OpenSSL) and X509Certificate, which the tests use as the judge.
 */
import { createHash, createPublicKey, randomBytes, sign, type KeyObject } from "node:crypto";
import net from "node:net";

// ---------- DER ----------

function len(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag: number, body: Buffer) => Buffer.concat([Buffer.from([tag]), len(body.length), body]);
const seq = (...items: Buffer[]) => tlv(0x30, Buffer.concat(items));
const set = (...items: Buffer[]) => tlv(0x31, Buffer.concat(items));
const octets = (b: Buffer) => tlv(0x04, b);
const bool = (v: boolean) => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const utf8 = (s: string) => tlv(0x0c, Buffer.from(s, "utf8"));
const explicit = (n: number, body: Buffer) => tlv(0xa0 + n, body);

function int(value: Buffer | number): Buffer {
  let b = typeof value === "number" ? Buffer.from([value]) : value;
  let i = 0;
  while (i < b.length - 1 && b[i] === 0 && (b[i + 1]! & 0x80) === 0) i++;
  b = b.subarray(i);
  if (b[0]! & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return tlv(0x02, b);
}

function oid(dotted: string): Buffer {
  const parts = dotted.split(".").map(Number);
  const out = [40 * parts[0]! + parts[1]!];
  for (const p of parts.slice(2)) {
    const chunk: number[] = [];
    let v = p;
    do {
      chunk.unshift(v & 0x7f);
      v = Math.floor(v / 128);
    } while (v > 0);
    for (let i = 0; i < chunk.length - 1; i++) chunk[i]! |= 0x80;
    out.push(...chunk);
  }
  return tlv(0x06, Buffer.from(out));
}

/** BIT STRING of whole bytes, or of flags (first byte = unused trailing bits). */
function bits(b: Buffer, unused = 0) {
  return tlv(0x03, Buffer.concat([Buffer.from([unused]), b]));
}
function flagBits(byte: number) {
  let unused = 0;
  while (unused < 7 && !(byte & (1 << unused))) unused++;
  return bits(Buffer.from([byte]), unused);
}

function time(d: Date): Buffer {
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  const rest = `${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  const y = d.getUTCFullYear();
  // UTCTime up to 2049, GeneralizedTime after (RFC 5280).
  return y < 2050 ? tlv(0x17, Buffer.from(`${p(y % 100)}${rest}`)) : tlv(0x18, Buffer.from(`${p(y, 4)}${rest}`));
}

// ---------- certificates ----------

const ECDSA_SHA256 = seq(oid("1.2.840.10045.4.3.2"));
const name = (cn: string) => seq(set(seq(oid("2.5.4.3"), utf8(cn))));
const ext = (id: string, critical: boolean, value: Buffer) => seq(oid(id), ...(critical ? [bool(true)] : []), octets(value));

const EKU = { serverAuth: "1.3.6.1.5.5.7.3.1", clientAuth: "1.3.6.1.5.5.7.3.2" };

export type CertSpec = {
  /** The subject's common name. */
  subject: string;
  publicKey: KeyObject;
  notBefore: Date;
  notAfter: Date;
  /** Who signs: the CA (or itself, for the CA certificate). */
  issuer: { name: string; key: KeyObject; publicKey: KeyObject };
  kind: "ca" | "server" | "client";
  /** For a server: the host names and addresses it answers to. */
  altNames?: string[];
};

/** A 128-bit positive serial, as Node prints it (upper-case hex). */
export function newSerial(): Buffer {
  const b = randomBytes(16);
  b[0]! &= 0x7f;
  if (b[0] === 0) b[0] = 0x01;
  return b;
}

const keyId = (k: KeyObject) => createHash("sha1").update(k.export({ type: "spki", format: "der" })).digest();

function altNames(names: string[]): Buffer {
  return seq(
    ...names.map((n) => {
      if (net.isIPv4(n)) return tlv(0x87, Buffer.from(n.split(".").map(Number)));
      if (net.isIPv6(n)) return tlv(0x87, ipv6(n));
      return tlv(0x82, Buffer.from(n, "ascii"));
    }),
  );
}

function ipv6(addr: string): Buffer {
  const [head, tail] = addr.split("::") as [string, string | undefined];
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = tail === undefined ? h : [...h, ...Array(8 - h.length - t.length).fill("0"), ...t];
  return Buffer.concat(groups.map((g) => Buffer.from(g.padStart(4, "0"), "hex")));
}

/** A signed certificate, as PEM, and its serial (upper-case hex, as Node reports it). */
export function issue(spec: CertSpec, serial = newSerial()): { pem: string; serial: string } {
  const exts: Buffer[] = [];
  if (spec.kind === "ca") {
    exts.push(ext("2.5.29.19", true, seq(bool(true), int(0)))); // CA, no intermediates
    exts.push(ext("2.5.29.15", true, flagBits(0x86))); // digitalSignature, keyCertSign, cRLSign
  } else {
    exts.push(ext("2.5.29.19", true, seq()));
    exts.push(ext("2.5.29.15", true, flagBits(0x80))); // digitalSignature
    exts.push(ext("2.5.29.37", false, seq(oid(spec.kind === "server" ? EKU.serverAuth : EKU.clientAuth))));
    if (spec.altNames?.length) exts.push(ext("2.5.29.17", false, altNames(spec.altNames)));
  }
  exts.push(ext("2.5.29.14", false, octets(keyId(spec.publicKey))));
  exts.push(ext("2.5.29.35", false, seq(tlv(0x80, keyId(spec.issuer.publicKey)))));

  const tbs = seq(
    explicit(0, int(2)), // v3
    int(serial),
    ECDSA_SHA256,
    name(spec.issuer.name),
    seq(time(spec.notBefore), time(spec.notAfter)),
    name(spec.subject),
    spec.publicKey.export({ type: "spki", format: "der" }),
    explicit(3, seq(...exts)),
  );
  const signature = sign("sha256", tbs, { key: spec.issuer.key, dsaEncoding: "der" });
  const der = seq(tbs, ECDSA_SHA256, bits(signature));
  const pem = `-----BEGIN CERTIFICATE-----\n${der.toString("base64").replace(/.{64}/g, "$&\n").replace(/\n?$/, "\n")}-----END CERTIFICATE-----\n`;
  return { pem, serial: serial.toString("hex").toUpperCase() };
}

/** The public key in a PEM (SPKI) string, refusing anything but P-256. */
export function p256PublicKey(pem: string): KeyObject {
  const k = createPublicKey(pem);
  if (k.asymmetricKeyType !== "ec" || k.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new Error("only P-256 keys");
  return k;
}
