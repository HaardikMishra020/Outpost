/**
 * Allow / ask / deny rules, set by admins per server (like Claude Code's
 * permission settings). They sit between the hard floor and the modes:
 *
 * - deny: never runs (refused before anyone is asked);
 * - ask: always asks, in every mode, even Auto;
 * - allow: runs without asking, in every mode but Plan only.
 *
 * Deny wins over ask, ask over allow. No rule can reach below the hard floor,
 * read a secret, or skip the critical list: those are decided before rules.
 *
 * Kinds and patterns:
 * - write  /etc/nginx/**      changing files there (a folder: "/x/**")
 * - read   /var/lib/secret/** reading (and so changing) files there: deny only
 * - command  systemctl restart nginx   one command, word by word; a last "*"
 *            matches any further words, and "*" inside a word any characters
 * - host   example.com  /  .example.com  (that site and every subdomain)
 */
import { slashed } from "./access.js";

export const RULE_EFFECTS = ["allow", "ask", "deny"] as const;
export type RuleEffect = (typeof RULE_EFFECTS)[number];
export const RULE_KINDS = ["write", "read", "command", "host"] as const;
export type RuleKind = (typeof RULE_KINDS)[number];

export type RuleInput = { effect: RuleEffect; kind: RuleKind; pattern: string };
export type Rule = RuleInput & { id: string };

/** What an action touches, for the rules to judge. Paths are absolute. */
export type Subjects = {
  reads?: string[];
  writes?: string[];
  /** Each simple command's words, program first (no folders: "systemctl", not "/usr/bin/systemctl"). */
  commands?: string[][];
  hosts?: string[];
};

export type RuleDecision = { effect: RuleEffect; rule: Rule; text: string };

/** How a rule reads in messages and on the admin page. */
export function ruleText(r: RuleInput): string {
  const kind = r.kind === "command" ? "Command" : r.kind === "host" ? "Host" : r.kind === "write" ? "Write" : "Read";
  return `${r.effect} ${kind}(${r.pattern})`;
}

/** Checks a rule an admin entered; returns it cleaned, or throws an Error with a message for people. */
export function checkRule(input: RuleInput): RuleInput {
  if (!RULE_EFFECTS.includes(input.effect)) throw new Error("A rule's effect is allow, ask or deny.");
  if (!RULE_KINDS.includes(input.kind)) throw new Error("A rule is about write, read, command or host.");
  const pattern = input.pattern.trim().replace(/\s+/g, " ");
  if (!pattern || pattern.length > 300) throw new Error("Give a pattern of 1 to 300 characters.");
  if (/[\0\n\r]/.test(pattern)) throw new Error("A pattern is one line.");
  switch (input.kind) {
    case "read":
      if (input.effect !== "deny") throw new Error("Read rules can only deny: reading is allowed everywhere except secrets and Outpost's own files.");
    // falls through
    case "write":
      if (!/^(\/|[a-zA-Z]:[\\/])/.test(pattern)) throw new Error("A path pattern starts at the top: /etc/nginx/** (Windows: C:\\...).");
      if (pattern.split(/[\\/]/).includes("..")) throw new Error("A path pattern may not contain ..");
      if (input.effect === "allow" && /^\/?\*\*?$/.test(pattern.replace(/^[a-zA-Z]:/, ""))) throw new Error("Allowing every path would turn off asking: name a folder.");
      break;
    case "command": {
      const words = pattern.split(" ");
      if (words[0] === "*" || words[0]!.includes("/")) throw new Error('A command pattern starts with the program\'s name, like "systemctl restart nginx".');
      if (/[|&;<>`$()]/.test(pattern)) throw new Error("A command pattern is one command: no |, &, ;, redirection or $(...).");
      break;
    }
    case "host":
      if (!/^\.?[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$/.test(pattern.toLowerCase())) throw new Error("Give a site name like pypi.org, or .example.org for it and its subdomains.");
      return { ...input, pattern: pattern.toLowerCase() };
  }
  return { ...input, pattern };
}

/** Rules shipped with Outpost: the package mirrors and registries commands usually need. Admins can remove them. */
export const DEFAULT_RULES: RuleInput[] = [
  ...["deb.debian.org", "security.debian.org", ".archive.ubuntu.com", "archive.ubuntu.com", "security.ubuntu.com", "ports.ubuntu.com"].map(
    (pattern) => ({ effect: "allow" as const, kind: "host" as const, pattern }),
  ),
  ...["pypi.org", "files.pythonhosted.org", "registry.npmjs.org"].map((pattern) => ({ effect: "allow" as const, kind: "host" as const, pattern })),
];

const escape = (s: string) => s.replace(/[.+^${}()|[\]\\]/g, "\\$&");

/** A path glob as a regular expression: ** any characters, * any but "/", ? one. */
function pathRegex(pattern: string): RegExp {
  const p = slashed(pattern.replace(/\\/g, "/").replace(/\/+$/, "") || "/");
  let out = "";
  for (let i = 0; i < p.length; i++) {
    const c = p[i]!;
    if (c === "*" && p[i + 1] === "*") {
      // "/x/**" also matches "/x" itself.
      if (out.endsWith("/") && i + 2 === p.length) out = `${out.slice(0, -1)}(/.*)?`;
      else out += ".*";
      i++;
    } else if (c === "*") out += "[^/]*";
    else if (c === "?") out += "[^/]";
    else out += escape(c);
  }
  return new RegExp(`^${out}$`, process.platform === "win32" || process.platform === "darwin" ? "i" : "");
}

function wordMatch(pattern: string, word: string): boolean {
  // PowerShell and Windows programs ignore case: "restart-service" is Restart-Service.
  const i = process.platform === "win32";
  if (!pattern.includes("*")) return pattern === word || (i && pattern.toLowerCase() === word.toLowerCase());
  return new RegExp(`^${pattern.split("*").map(escape).join(".*")}$`, i ? "i" : "").test(word);
}

function commandMatch(pattern: string, words: string[]): boolean {
  const p = pattern.split(" ");
  const rest = p[p.length - 1] === "*" && p.length > 1;
  const fixed = rest ? p.slice(0, -1) : p;
  if (rest ? words.length < fixed.length : words.length !== fixed.length) return false;
  return fixed.every((w, i) => wordMatch(w, words[i]!));
}

export function hostMatch(pattern: string, host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  return pattern.startsWith(".") ? h.endsWith(pattern) || h === pattern.slice(1) : h === pattern;
}

const STRENGTH: Record<RuleEffect, number> = { allow: 1, ask: 2, deny: 3 };

export class RuleSet {
  private readonly compiled: Array<{ rule: Rule; test: (s: Subjects) => boolean }>;

  constructor(readonly rules: Rule[]) {
    this.compiled = rules.map((rule) => {
      switch (rule.kind) {
        case "read": {
          const re = pathRegex(rule.pattern);
          return { rule, test: (s) => [...(s.reads ?? []), ...(s.writes ?? [])].some((p) => re.test(slashed(p))) };
        }
        case "write": {
          const re = pathRegex(rule.pattern);
          return { rule, test: (s) => (s.writes ?? []).some((p) => re.test(slashed(p))) };
        }
        case "command":
          return { rule, test: (s) => (s.commands ?? []).some((w) => commandMatch(rule.pattern, w)) };
        case "host":
          return { rule, test: (s) => (s.hosts ?? []).some((h) => hostMatch(rule.pattern, h)) };
      }
    });
  }

  /**
   * The strongest rule that applies. Allow counts only if it covers everything
   * the action touches of that kind (every command, every written path, every host).
   */
  decide(s: Subjects): RuleDecision | null {
    let best: RuleDecision | null = null;
    for (const { rule, test } of this.compiled) {
      if (rule.effect === "allow" || !test(s)) continue;
      if (!best || STRENGTH[rule.effect] > STRENGTH[best.effect]) best = { effect: rule.effect, rule, text: ruleText(rule) };
    }
    if (best) return best;
    // Allow: every subject of the action must be covered by some allow rule, and there must be something to cover.
    const allows = this.compiled.filter((c) => c.rule.effect === "allow");
    const parts: Subjects[] = [
      ...(s.writes ?? []).map((p) => ({ writes: [p] })),
      ...(s.commands ?? []).map((c) => ({ commands: [c] })),
      ...(s.hosts ?? []).map((h) => ({ hosts: [h] })),
    ];
    if (!parts.length) return null;
    let used: Rule | null = null;
    for (const part of parts) {
      const hit = allows.find((c) => c.test(part));
      if (!hit) return null;
      used ??= hit.rule;
    }
    return used ? { effect: "allow", rule: used, text: ruleText(used) } : null;
  }

  /** Whether reading (or, with write, changing) this path is denied. */
  denied(abs: string, write: boolean): RuleDecision | null {
    const d = this.decide(write ? { writes: [abs] } : { reads: [abs] });
    return d?.effect === "deny" ? d : null;
  }

  hostAllowed(host: string): boolean {
    return this.compiled.some((c) => c.rule.kind === "host" && c.rule.effect === "allow" && hostMatch(c.rule.pattern, host)) &&
      !this.compiled.some((c) => c.rule.kind === "host" && c.rule.effect !== "allow" && hostMatch(c.rule.pattern, host));
  }
}
