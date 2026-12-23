/**
 * The sealed link: an authenticated, encrypted layer inside an ordinary
 * WebSocket, so agents can reach the gateway through any HTTPS proxy (nginx,
 * Caddy, a load balancer) on port 443 and still get what mutual TLS gave them:
 *
 *   - the agent only talks to a gateway holding a key certified by the
 *     gateway's private CA (pinned at enrolment), for the host it dialled;
 *   - the gateway only accepts an agent holding a key it certified, and not
 *     revoked (checked by the caller);
 *   - nothing in between (the proxy included) can read, change, replay,
 *     reorder or drop a frame without the link closing.
 *
 * Handshake (signed ephemeral ECDH on P-256, then AES-256-GCM per direction):
 *   agent   -> auth1 { v, e: ephemeral key, n: nonce }                 (text)
 *   gateway -> auth2 { e, n, chain: cert + CA, sig: over the transcript } (text)
 *   both derive keys; every later frame is sealed (binary).
 *   agent   -> first sealed message: "link" (its cert + signature) or "enrol".
 *
 * Node only (node:crypto): import from "@outpost/shared/seal", never from the
 * browser.
 */
import {
  X509Certificate,
  createCipheriv,
  createDecipheriv,
  createECDH,
  createHash,
  hkdfSync,
  randomBytes,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import { EventEmitter } from "node:events";
import { isIP } from "node:net";
import { z } from "zod";

export const SEAL_VERSION = 1;
const LABEL = "outpost-seal-v1";
/** The whole handshake must finish this soon. */
export const SEAL_HANDSHAKE_MS = 15_000;

const B64 = z.string().max(400).regex(/^[A-Za-z0-9+/]+={0,2}$/);

export const SealHello = z.object({ t: z.literal("auth1"), v: z.literal(SEAL_VERSION), e: B64, n: B64 });
export type SealHello = z.infer<typeof SealHello>;
export const SealReply = z.object({ t: z.literal("auth2"), e: B64, n: B64, chain: z.string().max(16_000), sig: B64 });
export type SealReply = z.infer<typeof SealReply>;

/** The agent's first sealed message. */
export const SealAuth = z.discriminatedUnion("t", [
  /** An enrolled agent: its certificate, and its key's signature over the transcript and the gateway's signature. */
  z.object({ t: z.literal("link"), cert: z.string().max(8_000), sig: B64 }),
  /** A new agent: the enrolment request (code, new public key, proof). */
  z.object({ t: z.literal("enrol"), code: z.string().min(20).max(100), publicKey: z.string().max(1_000), proof: z.string().max(400) }),
]);
export type SealAuth = z.infer<typeof SealAuth>;

/** The gateway's answer to it. After "ok" the link protocol (hello, welcome...) runs sealed. */
export const SealVerdict = z.discriminatedUnion("t", [
  z.object({ t: z.literal("ok") }),
  z.object({ t: z.literal("enrolled"), agentId: z.string().max(64), name: z.string().max(200), cert: z.string().max(8_000), ca: z.string().max(8_000), url: z.string().max(300) }),
  z.object({ t: z.literal("refused"), status: z.number().int(), message: z.string().max(500) }),
]);
export type SealVerdict = z.infer<typeof SealVerdict>;

// ---------- key schedule ----------

const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64");
const unb64 = (s: string) => Buffer.from(s, "base64");
const sha256 = (...parts: (string | Uint8Array)[]) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(typeof p === "string" ? Buffer.from(p) : p).update("\n");
  return h.digest();
};

/** What both sides sign: the host and path the agent dialled, both ephemeral keys and nonces, the gateway's certificates. */
export function transcriptHash(target: string, hello: SealHello, reply: Pick<SealReply, "e" | "n" | "chain">): Buffer {
  return sha256(LABEL, target, hello.e, hello.n, reply.e, reply.n, sha256(reply.chain));
}

/** "host/path", the part of the URL the gateway's signature binds (no port: a proxy may sit in front). */
export function sealTarget(url: string): string {
  const u = new URL(url);
  return `${u.hostname.replace(/^\[|\]$/g, "").toLowerCase()}${u.pathname}`;
}

const gatewaySigned = (th: Buffer) => Buffer.concat([Buffer.from("gateway\n"), th]);
const agentSigned = (th: Buffer, gatewaySig: string) => Buffer.concat([Buffer.from("agent\n"), th, Buffer.from(gatewaySig)]);

function deriveKeys(shared: Buffer, hello: SealHello, reply: SealReply, th: Buffer) {
  const salt = Buffer.concat([unb64(hello.n), unb64(reply.n)]);
  const okm = Buffer.from(hkdfSync("sha256", shared, salt, Buffer.concat([Buffer.from(LABEL + " keys\n"), th]), 64));
  return { agentToGateway: okm.subarray(0, 32), gatewayToAgent: okm.subarray(32, 64) };
}

// ---------- sealed frames ----------

const DIR_A2G = 1;
const DIR_G2A = 2;

/**
 * One direction each way: frames are [8-byte counter][ciphertext][16-byte tag].
 * The counter must be exactly the next one: anything replayed, reordered,
 * dropped or changed makes open() throw.
 */
export class SealedChannel {
  private sent = 0n;
  private got = 0n;

  constructor(
    private readonly sendKey: Buffer,
    private readonly sendDir: number,
    private readonly recvKey: Buffer,
    private readonly recvDir: number,
  ) {}

  private iv(dir: number, n: bigint) {
    const iv = Buffer.alloc(12);
    iv.writeUInt32BE(dir, 0);
    iv.writeBigUInt64BE(n, 4);
    return iv;
  }

  seal(text: string): Buffer {
    const n = ++this.sent;
    const head = Buffer.alloc(8);
    head.writeBigUInt64BE(n);
    const c = createCipheriv("aes-256-gcm", this.sendKey, this.iv(this.sendDir, n));
    c.setAAD(Buffer.concat([Buffer.from(LABEL), head]));
    const body = Buffer.concat([c.update(text, "utf8"), c.final()]);
    return Buffer.concat([head, body, c.getAuthTag()]);
  }

  open(frame: Buffer): string {
    if (frame.length < 8 + 16) throw new Error("sealed frame too short");
    const head = frame.subarray(0, 8);
    const n = head.readBigUInt64BE();
    if (n !== this.got + 1n) throw new Error(`sealed frame ${n} arrived, expected ${this.got + 1n}`);
    const d = createDecipheriv("aes-256-gcm", this.recvKey, this.iv(this.recvDir, n));
    d.setAAD(Buffer.concat([Buffer.from(LABEL), head]));
    d.setAuthTag(frame.subarray(frame.length - 16));
    const text = Buffer.concat([d.update(frame.subarray(8, frame.length - 16)), d.final()]).toString("utf8");
    this.got = n;
    return text;
  }
}

// ---------- frames in and out of a raw socket ----------

/** What a `ws` WebSocket offers that the handshake needs. */
export interface RawSocket {
  readonly readyState: number;
  send(data: string | Buffer): void;
  close(code?: number, reason?: string): void;
  terminate(): void;
  ping(): void;
  on(event: string, fn: (...args: any[]) => void): unknown;
  off(event: string, fn: (...args: any[]) => void): unknown;
}

/** Reads the handshake's frames one at a time. */
class FrameReader {
  private readonly queue: { data: Buffer; binary: boolean }[] = [];
  private waiter: ((f: { data: Buffer; binary: boolean } | null) => void) | null = null;
  private closed = false;
  private readonly onMessage = (data: Buffer | Buffer[] | ArrayBuffer, binary: boolean) => {
    const buf = Array.isArray(data) ? Buffer.concat(data) : Buffer.from(data as ArrayBuffer);
    this.push({ data: buf, binary });
  };
  private readonly onClose = () => {
    this.closed = true;
    this.push(null);
  };

  constructor(private readonly raw: RawSocket) {
    raw.on("message", this.onMessage);
    raw.on("close", this.onClose);
  }

  private push(f: { data: Buffer; binary: boolean } | null) {
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      w(f);
    } else if (f) this.queue.push(f);
  }

  next(deadline: number): Promise<{ data: Buffer; binary: boolean }> {
    const queued = this.queue.shift();
    if (queued) return Promise.resolve(queued);
    if (this.closed) return Promise.reject(new Error("the connection closed during the handshake"));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiter = null;
        reject(new Error("the handshake took too long"));
      }, Math.max(0, deadline - Date.now()));
      this.waiter = (f) => {
        clearTimeout(timer);
        if (f) resolve(f);
        else reject(new Error("the connection closed during the handshake"));
      };
    });
  }

  /** Stop reading; frames already queued (sent right after the handshake) are returned. */
  detach() {
    this.raw.off("message", this.onMessage);
    this.raw.off("close", this.onClose);
    return this.queue.splice(0);
  }
}

const jsonFrame = <T>(schema: z.ZodType<T>, f: { data: Buffer; binary: boolean }, what: string): T => {
  if (f.binary) throw new Error(`expected ${what}, got a binary frame`);
  const parsed = schema.safeParse(JSON.parse(f.data.toString("utf8")));
  if (!parsed.success) throw new Error(`expected ${what}`);
  return parsed.data;
};

/**
 * The link after the handshake, shaped like a `ws` WebSocket for the code that
 * used one before: "message" gives the opened text, send() seals it. A frame
 * that fails to open closes the link.
 */
export class SealedSocket extends EventEmitter {
  static readonly OPEN = 1;
  readonly OPEN = 1;

  constructor(
    private readonly raw: RawSocket,
    private readonly channel: SealedChannel,
    early: { data: Buffer; binary: boolean }[] = [],
  ) {
    super();
    // Frames that came in with the handshake's last one are delivered after the caller (which
    // may still be awaiting) has attached its listeners, on the next turn of the event loop;
    // anything arriving before then queues behind them, so the order never changes.
    let held: { data: Buffer; binary: boolean }[] | null = early.length ? [...early] : null;
    const onMessage = (data: Buffer | Buffer[] | ArrayBuffer, binary: boolean) => {
      const buf = Array.isArray(data) ? Buffer.concat(data) : Buffer.from(data as ArrayBuffer);
      if (held) held.push({ data: buf, binary });
      else this.deliver({ data: buf, binary });
    };
    raw.on("message", onMessage);
    raw.on("close", (code: number, reason: Buffer) => this.emit("close", code, reason));
    raw.on("error", (err: Error) => this.emit("error", err));
    raw.on("pong", () => this.emit("pong"));
    if (held) {
      setImmediate(() => {
        const frames = held!;
        held = null;
        for (const f of frames) this.deliver(f);
      });
    }
  }

  private deliver(f: { data: Buffer; binary: boolean }) {
    let text: string;
    try {
      if (!f.binary) throw new Error("plain frame on a sealed link");
      text = this.channel.open(f.data);
    } catch (err) {
      this.emit("sealError", err);
      this.raw.close(4400, "sealed frame refused");
      return;
    }
    this.emit("message", Buffer.from(text, "utf8"), false);
  }

  get readyState() {
    return this.raw.readyState;
  }

  send(text: string) {
    this.raw.send(this.channel.seal(text));
  }

  close(code?: number, reason?: string) {
    this.raw.close(code, reason);
  }

  terminate() {
    this.raw.terminate();
  }

  ping() {
    this.raw.ping();
  }
}

// ---------- the two sides ----------

function checkHostName(cert: X509Certificate, host: string): boolean {
  return isIP(host) ? cert.checkIP(host) !== undefined : cert.checkHost(host) !== undefined;
}

function splitPem(chain: string): string[] {
  return chain.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
}

const live = (c: X509Certificate, now = Date.now()) => Date.parse(c.validFrom) <= now + 5 * 60_000 && Date.parse(c.validTo) > now;

/** How the agent recognises its gateway: the CA it stored, or (enrolling) the CA fingerprint from the code. */
export type GatewayPin = { ca: string } | { fingerprint: string };

export type AgentSeal = {
  socket: SealedSocket;
  /** The gateway's CA as it showed it (for enrolment, already matched against the pin). */
  caPem: string;
  /** Send the first sealed message and read the gateway's verdict. */
  authenticate(auth: SealAuth): Promise<SealVerdict>;
};

/** Agent side: run the handshake on an open raw socket. Throws (and the caller closes) on any mismatch. */
export async function sealAsAgent(raw: RawSocket, url: string, pin: GatewayPin, keys?: { signKey?: KeyObject }): Promise<AgentSeal & { signLink(cert: string): SealAuth }> {
  const deadline = Date.now() + SEAL_HANDSHAKE_MS;
  const reader = new FrameReader(raw);
  try {
    const ecdh = createECDH("prime256v1");
    ecdh.generateKeys();
    const hello: SealHello = { t: "auth1", v: SEAL_VERSION, e: b64(ecdh.getPublicKey()), n: b64(randomBytes(32)) };
    raw.send(JSON.stringify(hello));
    const reply = jsonFrame(SealReply, await reader.next(deadline), "the gateway's handshake");

    // The gateway's certificate: from the pinned CA, for this host, current.
    const [leafPem, caPem] = splitPem(reply.chain);
    if (!leafPem || !caPem) throw new Error("the gateway showed no certificate chain");
    const leaf = new X509Certificate(leafPem);
    const ca = new X509Certificate(caPem);
    const pinned = "ca" in pin ? new X509Certificate(pin.ca).fingerprint256 : pin.fingerprint;
    if (ca.fingerprint256 !== pinned) throw new Error("the gateway's CA is not the one this agent trusts");
    if (!ca.ca || !leaf.checkIssued(ca) || !leaf.verify(ca.publicKey)) throw new Error("the gateway's certificate is not from its CA");
    const host = new URL(url).hostname.replace(/^\[|\]$/g, "");
    if (!checkHostName(leaf, host)) throw new Error(`the gateway's certificate is not for ${host}`);
    if (!live(leaf)) throw new Error("the gateway's certificate has expired or is not valid yet");

    const th = transcriptHash(sealTarget(url), hello, reply);
    if (!verify("sha256", gatewaySigned(th), leaf.publicKey, unb64(reply.sig))) throw new Error("the gateway's handshake signature does not match");

    const shared = ecdh.computeSecret(unb64(reply.e));
    const k = deriveKeys(shared, hello, reply, th);
    const channel = new SealedChannel(k.agentToGateway, DIR_A2G, k.gatewayToAgent, DIR_G2A);

    const authenticate = async (auth: SealAuth): Promise<SealVerdict> => {
      raw.send(channel.seal(JSON.stringify(auth)));
      const f = await reader.next(deadline);
      if (!f.binary) throw new Error("expected a sealed answer");
      const verdict = SealVerdict.safeParse(JSON.parse(channel.open(f.data)));
      if (!verdict.success) throw new Error("the gateway's answer was not understood");
      return verdict.data;
    };
    let socket: SealedSocket | null = null;
    return {
      caPem,
      authenticate: async (auth) => {
        const v = await authenticate(auth);
        socket = new SealedSocket(raw, channel, reader.detach());
        return v;
      },
      get socket() {
        if (!socket) throw new Error("authenticate first");
        return socket;
      },
      /** The "link" message: the agent's certificate and its key's signature. */
      signLink(cert: string): SealAuth {
        if (!keys?.signKey) throw new Error("no key to sign with");
        return { t: "link", cert, sig: b64(sign("sha256", agentSigned(th, reply.sig), keys.signKey)) };
      },
    };
  } catch (err) {
    reader.detach();
    throw err;
  }
}

export type GatewaySeal = {
  /** The agent's first sealed message. For "link", its signature is already checked against `cert`. */
  auth: SealAuth;
  /** For "link": the agent's certificate, parsed (issuer, dates and revocation are the caller's to check). */
  agentCert: X509Certificate | null;
  /** Answer the first message; after "ok" use `socket`. */
  answer(v: SealVerdict): void;
  socket(): SealedSocket;
};

/** Gateway side: answer the agent's handshake with our link certificate and key. */
export async function sealAsGateway(raw: RawSocket, opts: { target: string; chain: string; key: KeyObject | string }): Promise<GatewaySeal> {
  const deadline = Date.now() + SEAL_HANDSHAKE_MS;
  const reader = new FrameReader(raw);
  try {
    const hello = jsonFrame(SealHello, await reader.next(deadline), "the agent's handshake");
    const ecdh = createECDH("prime256v1");
    ecdh.generateKeys();
    const partial = { e: b64(ecdh.getPublicKey()), n: b64(randomBytes(32)), chain: opts.chain };
    const th = transcriptHash(opts.target, hello, partial);
    const sig = b64(sign("sha256", gatewaySigned(th), opts.key));
    const reply: SealReply = { t: "auth2", ...partial, sig };
    raw.send(JSON.stringify(reply));

    let shared: Buffer;
    try {
      shared = ecdh.computeSecret(unb64(hello.e));
    } catch {
      throw new Error("the agent's ephemeral key is not a P-256 point");
    }
    const k = deriveKeys(shared, hello, reply, th);
    const channel = new SealedChannel(k.gatewayToAgent, DIR_G2A, k.agentToGateway, DIR_A2G);

    const f = await reader.next(deadline);
    if (!f.binary) throw new Error("expected the agent's sealed first message");
    const parsed = SealAuth.safeParse(JSON.parse(channel.open(f.data)));
    if (!parsed.success) throw new Error("the agent's first message was not understood");
    const auth = parsed.data;

    let agentCert: X509Certificate | null = null;
    if (auth.t === "link") {
      agentCert = new X509Certificate(auth.cert);
      if (!verify("sha256", agentSigned(th, sig), agentCert.publicKey, unb64(auth.sig))) throw new Error("the agent's signature does not match its certificate");
    }

    let socket: SealedSocket | null = null;
    return {
      auth,
      agentCert,
      answer(v) {
        raw.send(channel.seal(JSON.stringify(v)));
        if (v.t === "ok") socket = new SealedSocket(raw, channel, reader.detach());
        else reader.detach();
      },
      socket() {
        if (!socket) throw new Error("answer ok first");
        return socket;
      },
    };
  } catch (err) {
    reader.detach();
    throw err;
  }
}

/** Is `cert` from `caPem`, current, and returns its serial (upper-case hex) when it is. */
export function agentCertSerial(cert: X509Certificate, caPem: string): string | null {
  const ca = new X509Certificate(caPem);
  if (!cert.checkIssued(ca) || !cert.verify(ca.publicKey) || !live(cert)) return null;
  return cert.serialNumber.toUpperCase();
}
