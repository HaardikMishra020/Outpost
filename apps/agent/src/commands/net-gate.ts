/**
 * The only way out of the sandbox, when a workspace allows any sites: an
 * HTTPS proxy (CONNECT only, port 443) that lets through only the allowed
 * hosts. It listens on a Unix socket that is bound into the sandbox; the
 * sandbox has no network of its own. Names are looked up here, and a name
 * that leads to a private or local address is refused.
 */
import { lookup } from "node:dns/promises";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

export type GateReport = { allowed: string[]; refused: string[] };

/** "pypi.org" matches itself; ".pythonhosted.org" matches its subdomains. */
export function hostAllowed(host: string, allowed: string[]): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  return allowed.some((a) => (a.startsWith(".") ? h.endsWith(a) && h.length > a.length : h === a));
}

export function privateAddress(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number) as [number, number];
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || a >= 224;
  }
  const v = ip.toLowerCase();
  if (v.startsWith("::ffff:")) return privateAddress(v.slice(7));
  return v === "::" || v === "::1" || v.startsWith("fc") || v.startsWith("fd") || v.startsWith("fe8") || v.startsWith("fe9") || v.startsWith("fea") || v.startsWith("feb") || v.startsWith("ff");
}

export async function openGate(allowed: string[]): Promise<{ socket: string; dir: string; report: GateReport; close(): void }> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "outpost-gate-"));
  fs.chmodSync(dir, 0o700);
  const socket = path.join(dir, "gate.sock");
  const report: GateReport = { allowed: [], refused: [] };
  const note = (list: string[], host: string) => {
    if (!list.includes(host) && list.length < 50) list.push(host);
  };
  const open = new Set<net.Socket>();

  const server = http.createServer((_req, res) => {
    res.writeHead(403, { "content-type": "text/plain" }).end("Outpost: only HTTPS to allowed sites.\n");
  });
  server.on("connect", async (req, client: net.Socket, head) => {
    open.add(client);
    client.on("close", () => open.delete(client));
    client.on("error", () => undefined);
    const m = /^([a-z0-9.-]{1,253}):(\d{1,5})$/i.exec(req.url ?? "");
    const host = m?.[1]?.toLowerCase() ?? String(req.url).slice(0, 100);
    const refuse = (why: string) => {
      note(report.refused, host);
      client.end(`HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain\r\n\r\nOutpost: ${why}\n`);
    };
    if (!m || m[2] !== "443") return refuse("only HTTPS (port 443) to allowed sites");
    if (!hostAllowed(host, allowed)) return refuse(`${host} is not an allowed site for this workspace`);
    let address: string;
    try {
      const all = await lookup(host, { all: true });
      if (!all.length || all.some((a) => privateAddress(a.address))) return refuse(`${host} leads to a private address`);
      address = all[0]!.address;
    } catch {
      return refuse(`${host} could not be found`);
    }
    const upstream = net.connect(443, address);
    open.add(upstream);
    upstream.on("close", () => open.delete(upstream));
    upstream.on("error", () => client.destroy());
    upstream.on("connect", () => {
      note(report.allowed, host);
      client.write("HTTP/1.1 200 Connection established\r\n\r\n");
      if (head.length) upstream.write(head);
      client.pipe(upstream).pipe(client);
    });
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(socket, () => resolve());
  });
  return {
    socket,
    dir,
    report,
    close() {
      for (const s of open) s.destroy();
      server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}
