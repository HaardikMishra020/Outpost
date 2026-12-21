/**
 * mcp.json: the extra MCP servers Outpost may start, and the policy for each
 * of their tools. Read once at start-up; only this file (on the server) can
 * add a server. The admin page only turns listed servers on or off per workspace.
 */
import fs from "node:fs";
import path from "node:path";
import { ToolPolicy } from "@outpost/agent";
import { z } from "zod";

const PerPlatform = z.union([z.string().min(1), z.object({ windows: z.string().min(1), posix: z.string().min(1) }).strict()]);
const pick = (v: z.infer<typeof PerPlatform>) => (typeof v === "string" ? v : process.platform === "win32" ? v.windows : v.posix);

/** Commands that fetch and run packages at run time: never allowed. */
const FETCHERS = /^(npx|uvx|pipx|bunx|pnpx|dlx)(\.(exe|cmd|bat))?$/i;

const ServerDef = z
  .object({
    label: z.string().min(1).max(60),
    description: z.string().max(300).default(""),
    install: z.string().max(500).optional(),
    command: PerPlatform,
    args: z.array(z.string()).default([]),
    env: z.record(z.string().regex(/^[A-Z_][A-Z0-9_]*$/), PerPlatform).default({}),
    tools: z.record(z.string(), ToolPolicy).refine((t) => Object.keys(t).length > 0, "List at least one tool."),
  })
  .strict();

const McpFile = z
  .object({
    $comment: z.string().optional(),
    servers: z.record(z.string().regex(/^[a-z][a-z0-9-]{0,30}$/, "Server ids are lowercase letters, digits and dashes."), ServerDef),
  })
  .strict();

export type McpServerDef = {
  id: string;
  label: string;
  description: string;
  install?: string;
  /** Absolute path, or a bare command looked up on PATH. */
  command: string;
  args: string[];
  env: Record<string, string>;
  tools: Record<string, ToolPolicy>;
  /** False when the command is a file that is not there (not installed yet). */
  installed: boolean;
};

export function loadMcpConfig(file: string): McpServerDef[] {
  if (!fs.existsSync(file)) return [];
  let raw: unknown;
  try {
    raw = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (err) {
    throw new Error(`${file} is not valid JSON: ${String(err)}`);
  }
  const parsed = McpFile.safeParse(raw);
  if (!parsed.success) {
    const issue = parsed.error.issues[0]!;
    // A bad record key carries the real reason one level down.
    const inner = "issues" in issue ? (issue.issues as { message: string }[] | undefined)?.[0]?.message : undefined;
    throw new Error(`${file}: ${issue.path.join(".")}: ${inner ?? issue.message}`);
  }
  const dir = path.dirname(file);
  return Object.entries(parsed.data.servers).map(([id, s]) => {
    const cmd = pick(s.command);
    if (FETCHERS.test(path.basename(cmd))) {
      throw new Error(`${file}: servers.${id}.command: ${cmd} fetches packages at run time; install the server pinned and start it directly.`);
    }
    const isPath = /[\\/]/.test(cmd);
    const command = isPath ? path.resolve(dir, cmd) : cmd;
    return {
      id,
      label: s.label,
      description: s.description,
      install: s.install,
      command,
      args: s.args,
      env: Object.fromEntries(Object.entries(s.env).map(([k, v]) => [k, pick(v)])),
      tools: s.tools,
      installed: !isPath || fs.existsSync(command),
    };
  });
}
