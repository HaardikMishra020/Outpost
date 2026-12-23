/**
 * The sealed link (@outpost/shared/seal) with real certificates from the gateway's CA
 * code and real WebSockets on localhost: what it must accept, and everything it must refuse.
 */
import { X509Certificate, generateKeyPairSync, randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import WebSocket, { WebSocketServer } from "ws";
import { SealedChannel, agentCertSerial, sealAsAgent, sealAsGateway, sealTarget, type GatewaySeal } from "@outpost/shared/seal";
import { CaService } from "../src/link/ca.service.js";
import type { ServerConfig } from "../src/config.js";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "outpost-seal-"));
const caFor = (name: string) => new CaService({ caDir: path.join(tmp, name), agentHostname: "gw.example.test", agentCertHours: 24 } as ServerConfig);
const ca = caFor("ca");
const otherCa = caFor("other");

function agentIdentity(issuer: CaService) {
  const kp = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const cert = issuer.issueAgent("agent-1", kp.publicKey.export({ type: "spki", format: "pem" }) as string);
  return { key: kp.privateKey, cert: cert.pem, serial: cert.serial };
}

let wss: WebSocketServer;
let port: number;
/** What the gateway side does with each connection in the current test. */
let onGateway: (raw: WebSocket) => void = () => undefined;

beforeAll(async () => {
  wss = new WebSocketServer({ port: 0, host: "127.0.0.1" });
  await new Promise<void>((r) => wss.once("listening", () => r()));
  port = (wss.address() as { port: number }).port;
  wss.on("connection", (raw) => onGateway(raw));
});
afterAll(() => {
  wss.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

const URL_PATH = "/agent";
const localUrl = () => `ws://localhost:${port}${URL_PATH}`;

function open(): Promise<WebSocket> {
  const raw = new WebSocket(localUrl());
  return new Promise((resolve, reject) => {
    raw.once("open", () => resolve(raw));
    raw.once("error", reject);
  });
}

/** Gateway side answering with `issuer`'s link certificate, signing for `target`. */
function gateway(issuer: CaService, target = sealTarget(localUrl())): Promise<GatewaySeal> {
  return new Promise((resolve, reject) => {
    onGateway = (raw) => {
      const id = issuer.serverIdentity();
      sealAsGateway(raw, { target, chain: id.cert, key: id.key }).then(resolve, (err) => {
        raw.close(4400);
        reject(err);
      });
    };
  });
}

describe("sealed link", () => {
  it("authenticates both sides and carries messages both ways, in order", async () => {
    const me = agentIdentity(ca);
    const gw = gateway(ca);
    const raw = await open();
    const seal = await sealAsAgent(raw, localUrl(), { ca: ca.caPem }, { signKey: me.key });
    const verdictP = seal.authenticate(seal.signLink(me.cert));

    const g = await gw;
    expect(g.auth.t).toBe("link");
    expect(agentCertSerial(g.agentCert!, ca.caPem)).toBe(me.serial.toUpperCase());
    g.answer({ t: "ok" });
    expect(await verdictP).toEqual({ t: "ok" });

    const gs = g.socket();
    const got: string[] = [];
    const done = new Promise<void>((r) => gs.on("message", (d: Buffer) => (got.push(d.toString()), got.length === 3 && r())));
    for (const m of ["one", "two", "three"]) seal.socket.send(m);
    await done;
    expect(got).toEqual(["one", "two", "three"]);

    const back = new Promise<string>((r) => seal.socket.once("message", (d: Buffer) => r(d.toString())));
    gs.send(JSON.stringify({ t: "welcome" }));
    expect(await back).toBe('{"t":"welcome"}');
    raw.close();
  });

  it("enrols with only the CA fingerprint from the code, and the gateway sees the request", async () => {
    const gw = gateway(ca);
    const raw = await open();
    const seal = await sealAsAgent(raw, localUrl(), { fingerprint: new X509Certificate(ca.caPem).fingerprint256 });
    expect(seal.caPem.trim()).toBe(ca.caPem.trim());
    const verdictP = seal.authenticate({ t: "enrol", code: "C".repeat(24), publicKey: "pk", proof: "pr" });
    const g = await gw;
    expect(g.auth).toMatchObject({ t: "enrol", code: "C".repeat(24) });
    g.answer({ t: "refused", status: 403, message: "unknown code" });
    expect(await verdictP).toEqual({ t: "refused", status: 403, message: "unknown code" });
    raw.close();
  });

  it("refuses a gateway from another CA (a proxy or impostor with its own certificate)", async () => {
    void gateway(otherCa).catch(() => undefined);
    const raw = await open();
    await expect(sealAsAgent(raw, localUrl(), { ca: ca.caPem })).rejects.toThrow(/CA is not the one/);
    raw.close();
  });

  it("refuses a gateway certificate that is not for the host the agent dialled", async () => {
    void gateway(ca, "evil.test/agent").catch(() => undefined);
    const raw = await open();
    await expect(sealAsAgent(raw, "wss://evil.test/agent", { ca: ca.caPem })).rejects.toThrow(/not for evil\.test/);
    raw.close();
  });

  it("refuses a gateway that signed for a different address (a relayed handshake)", async () => {
    void gateway(ca, "localhost/elsewhere").catch(() => undefined);
    const raw = await open();
    await expect(sealAsAgent(raw, localUrl(), { ca: ca.caPem })).rejects.toThrow(/signature does not match/);
    raw.close();
  });

  it("the gateway refuses a signature that is not from the certificate's key", async () => {
    const me = agentIdentity(ca);
    const someoneElse = agentIdentity(ca);
    const gw = gateway(ca);
    const raw = await open();
    const seal = await sealAsAgent(raw, localUrl(), { ca: ca.caPem }, { signKey: someoneElse.key });
    void seal.authenticate(seal.signLink(me.cert)).catch(() => undefined);
    await expect(gw).rejects.toThrow(/signature does not match/);
  });

  it("an agent certificate from another CA has no serial here", () => {
    const stranger = agentIdentity(otherCa);
    const cert = new X509Certificate(stranger.cert);
    expect(agentCertSerial(cert, ca.caPem)).toBeNull();
  });

  it("the gateway gives up on a handshake that never comes", async () => {
    const gw = gateway(ca);
    const raw = await open();
    raw.close();
    await expect(gw).rejects.toThrow(/closed during the handshake/);
  });
});

describe("sealed frames", () => {
  const k1 = randomBytes(32);
  const k2 = randomBytes(32);
  const pair = () => ({ a: new SealedChannel(k1, 1, k2, 2), g: new SealedChannel(k2, 2, k1, 1) });

  it("open what the other side sealed", () => {
    const { a, g } = pair();
    expect(g.open(a.seal("hello"))).toBe("hello");
    expect(a.open(g.seal("back"))).toBe("back");
  });

  it("refuse a changed frame", () => {
    const { a, g } = pair();
    const f = a.seal("approve change 1");
    f[12] = f[12]! ^ 1;
    expect(() => g.open(f)).toThrow();
  });

  it("refuse a replayed frame", () => {
    const { a, g } = pair();
    const f = a.seal("run once");
    g.open(f);
    expect(() => g.open(f)).toThrow(/expected 2/);
  });

  it("refuse frames out of order or with one dropped", () => {
    const { a, g } = pair();
    a.seal("first");
    const second = a.seal("second");
    expect(() => g.open(second)).toThrow(/expected 1/);
  });

  it("refuse a frame sent back to its own side (reflection)", () => {
    const { a } = pair();
    expect(() => a.open(a.seal("mine"))).toThrow();
  });
});
