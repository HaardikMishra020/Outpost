/**
 * One local (stdio) MCP server, started by Outpost itself as a child process on
 * this machine. Restarted on demand if it crashes; every call has a timeout.
 *
 * Security notes:
 * - The client declares no capabilities: no "roots" (the Filesystem server
 *   could otherwise widen its allowed folders from them) and no elicitation.
 * - The child gets a minimal environment, not Outpost's (which holds the gateway key).
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

export type McpToolInfo = {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
};

export type McpCallResult = { isError: boolean; text: string };

export type McpServerOptions = {
  name: string;
  command: string;
  args: string[];
  cwd?: string;
  /** Extra environment variables, on top of the minimal one. Never Outpost's own environment. */
  env?: Record<string, string>;
  callTimeoutMs?: number;
  log?: (line: string) => void;
};

const MAX_RESTARTS_PER_MINUTE = 3;

/** Only what a Node child process needs to run. */
function minimalEnv(): Record<string, string> {
  const keep = process.platform === "win32" ? ["PATH", "SYSTEMROOT", "TEMP", "TMP"] : ["PATH", "HOME", "TMPDIR"];
  const env: Record<string, string> = {};
  for (const k of keep) if (process.env[k]) env[k] = process.env[k]!;
  return env;
}

export class McpServer {
  private client?: Client;
  private connecting?: Promise<Client>;
  private restarts: number[] = [];
  private closed = false;

  constructor(private readonly opts: McpServerOptions) {}

  get name() {
    return this.opts.name;
  }

  private async connect(): Promise<Client> {
    if (this.client) return this.client;
    if (this.connecting) return this.connecting;
    if (this.closed) throw new Error(`MCP server ${this.name} is closed`);

    const now = Date.now();
    this.restarts = this.restarts.filter((t) => t > now - 60_000);
    if (this.restarts.length >= MAX_RESTARTS_PER_MINUTE) {
      throw new Error(`MCP server ${this.name} keeps crashing; not restarting for a minute`);
    }
    this.restarts.push(now);

    this.connecting = (async () => {
      const transport = new StdioClientTransport({
        command: this.opts.command,
        args: this.opts.args,
        cwd: this.opts.cwd,
        env: { ...minimalEnv(), ...this.opts.env },
        stderr: "pipe",
      });
      transport.stderr?.on("data", (d: Buffer) => this.opts.log?.(`[${this.name}] ${d.toString().trim()}`));
      const client = new Client({ name: "outpost", version: "0.1.0" }, { capabilities: {} });
      client.onclose = () => {
        if (this.client === client) this.client = undefined;
        if (!this.closed) this.opts.log?.(`[${this.name}] stopped; it will be restarted on the next call`);
      };
      await client.connect(transport);
      this.client = client;
      return client;
    })();
    try {
      return await this.connecting;
    } finally {
      this.connecting = undefined;
    }
  }

  async start(): Promise<void> {
    await this.connect();
  }

  async listTools(): Promise<McpToolInfo[]> {
    const c = await this.connect();
    const { tools } = await c.listTools();
    return tools.map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema as Record<string, unknown> }));
  }

  async callTool(name: string, args: Record<string, unknown>): Promise<McpCallResult> {
    const c = await this.connect();
    const timeout = this.opts.callTimeoutMs ?? 30_000;
    try {
      const res = await c.callTool({ name, arguments: args }, undefined, { timeout });
      const content = (res.content ?? []) as Array<{ type: string; text?: string }>;
      const text = content
        .map((p) => (p.type === "text" ? (p.text ?? "") : `[${p.type} content not shown]`))
        .join("\n");
      return { isError: Boolean(res.isError), text };
    } catch (err) {
      // A hung or broken server: kill it so the next call starts a fresh one.
      if (/timed? ?out|closed|ECONN|EPIPE/i.test(String(err))) await this.kill();
      throw err;
    }
  }

  /** Stop the current process (it restarts on the next call). */
  async kill() {
    const c = this.client;
    this.client = undefined;
    await c?.close().catch(() => undefined);
  }

  async close() {
    this.closed = true;
    await this.kill();
  }
}
