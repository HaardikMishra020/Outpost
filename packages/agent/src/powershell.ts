/**
 * The shell tool's checker for Windows: the same job as shell.ts, for
 * PowerShell lines. A line is split into its commands and each one is judged by
 * fixed rules, never by the AI.
 *
 * PowerShell is a programming language, so only plain commands with literal
 * arguments are followed. Everything else (script blocks, (...), $(...),
 * [Type]::Method(), assignments, here-strings, functions) is "critical": it
 * always asks, in every mode, with the reason on the card.
 *
 * Paths are always judged by Windows' rules (path.win32), whatever this runs on.
 */
import path from "node:path";
import { FLOOR_REASON, SECRET_REASON, mentionsMetadata, windowsCritical, windowsSecret, type AccessScope } from "./access.js";
import { classifyProgram } from "./commands.js";
import { isProtectedName } from "./guard.js";
import { RISK_ORDER, maxRisk, type Risk } from "./permissions.js";
import type { ShellContext, ShellVerdict } from "./shell.js";

const win = path.win32;

// ---------- parsing ----------

export type PsWord = {
  v: string;
  /** Uses a variable whose value Outpost can't see. */
  vars: boolean;
  quoted: boolean;
  /** A { ... } that only compares or names properties. */
  block?: boolean;
};
export type PsCommand = {
  words: PsWord[];
  redirects: Array<{ target: PsWord }>;
  /** Called with &: a quoted first word is a program, not a text to print. */
  called: boolean;
  /** How it joins the next one: |, &&, ||, ; or end. */
  next: string;
};
export type ParsedPs = { ok: true; commands: PsCommand[] } | { ok: false; reason: string };

class Unparseable extends Error {}

/** Values joined by a comma (an array argument) are kept apart by this. */
const LIST = "\u0001";
const KEYWORDS = new Set(
  "if else elseif for foreach while do until switch function filter workflow param begin process end return break continue throw trap try catch finally class enum using data exit dynamicparam configuration parallel sequence inlinescript".split(" "),
);
/** Variables with one well-known meaning. */
const CONSTANTS = new Set(["null", "true", "false"]);

const LITERAL = String.raw`(?:'[^'\u2018-\u201b]*'|"[^"$\x60\u201c-\u201e]*"|\$(?:true|false|null)|-?\d+(?:\.\d+)?(?:KB|MB|GB|TB)?)`;
const PROP = String.raw`\$(?:_|PSItem)(?:\.\w+)*`;
const TERM = String.raw`(?:(?:-not\s+|!\s*)?${PROP}(?:\s+-[ci]?(?:eq|ne|gt|lt|ge|le|like|notlike|match|notmatch)\s+${LITERAL})?)`;
/** { $_.Status -eq 'Running' -and $_.Name -like 'x*' }: reads properties, runs nothing. */
const PLAIN_BLOCK = new RegExp(String.raw`^\{\s*${TERM}(?:\s+-(?:and|or)\s+${TERM})*\s*\}`, "i");

export type PsEnv = Record<string, string | undefined>;

export function parsePowerShell(line: string, env: PsEnv = {}): ParsedPs {
  try {
    return { ok: true, commands: new Parser(line, env).parse() };
  } catch (err) {
    if (err instanceof Unparseable) return { ok: false, reason: err.message };
    throw err;
  }
}

class Parser {
  private i = 0;
  private readonly env: Map<string, string>;

  constructor(
    private readonly s: string,
    env: PsEnv,
  ) {
    this.env = new Map(Object.entries(env).flatMap(([k, v]) => (v ? [[k.toLowerCase(), v] as [string, string]] : [])));
  }

  parse(): PsCommand[] {
    const s = this.s;
    const out: PsCommand[] = [];
    let cur: PsCommand = { words: [], redirects: [], called: false, next: "end" };
    const finish = (next: string) => {
      if (cur.words.length || cur.redirects.length) {
        cur.next = next;
        out.push(cur);
      } else if (cur.called) throw new Unparseable("a call (&) with nothing to run");
      else if (next === "|" || next === "&&" || next === "||") throw new Unparseable(`"${next}" with nothing before it`);
      cur = { words: [], redirects: [], called: false, next: "end" };
    };
    while (this.i < s.length) {
      const c = s[this.i]!;
      if (c === " " || c === "\t") {
        this.i++;
        continue;
      }
      if (c === "`" && /^`\r?\n/.test(s.slice(this.i, this.i + 3))) {
        this.i = s.indexOf("\n", this.i) + 1;
        continue;
      }
      if (c === "\r" || c === "\n") {
        this.i++;
        // A line ending in | goes on with the next one.
        if (!cur.words.length && !cur.called && out.length && /^(\||&&|\|\|)$/.test(out[out.length - 1]!.next)) continue;
        finish(";");
        continue;
      }
      if (c === "#") {
        while (this.i < s.length && s[this.i] !== "\n") this.i++;
        continue;
      }
      const two = s.slice(this.i, this.i + 2);
      if (two === "&&" || two === "||") {
        this.i += 2;
        finish(two);
        continue;
      }
      if (c === "|" || c === ";") {
        this.i++;
        finish(c);
        continue;
      }
      if (c === "&") {
        if (cur.words.length || cur.called) throw new Unparseable("a background job (&) or a call Outpost can't check");
        cur.called = true;
        this.i++;
        continue;
      }
      if (c === "<") throw new Unparseable("a comment block or input redirection that Outpost can't check");
      const redir = /^([1-6*]?)(>>?)(&[1-6])?/.exec(s.slice(this.i, this.i + 5));
      if (redir) {
        this.i += redir[0].length;
        if (redir[3]) continue; // 2>&1: between streams, no file
        while (s[this.i] === " " || s[this.i] === "\t") this.i++;
        const target = this.word(false);
        if (!target) throw new Unparseable("a redirection without a target");
        cur.redirects.push({ target });
        continue;
      }
      if (c === "{") {
        const m = PLAIN_BLOCK.exec(s.slice(this.i));
        if (!m || !cur.words.length) throw new Unparseable("a script block { ... } that Outpost can't check part by part");
        this.i += m[0].length;
        cur.words.push({ v: m[0], vars: false, quoted: true, block: true });
        continue;
      }
      const first = !cur.words.length;
      const word = this.word(first && !cur.called);
      if (!word) throw new Unparseable(`an unexpected "${c}"`);
      if (first && !word.quoted && KEYWORDS.has(word.v.toLowerCase())) throw new Unparseable(`PowerShell syntax (${word.v}) that Outpost can't check part by part`);
      if (word.v === "--%") throw new Unparseable("--% turns off PowerShell's parsing, so Outpost can't check the rest");
      cur.words.push(word);
      if (cur.words.length === 2 && !word.quoted && /^[-+*/%]?=$/.test(word.v)) throw new Unparseable("an assignment that Outpost can't check");
    }
    finish("end");
    if (out.length && /^(\||&&|\|\|)$/.test(out[out.length - 1]!.next)) throw new Unparseable("the line ends in the middle");
    return out;
  }

  /** One argument, with arrays (a, b) joined by LIST. */
  private word(first: boolean): PsWord | null {
    const s = this.s;
    let v = "";
    let vars = false;
    let quoted = false;
    let any = false;
    while (this.i < s.length) {
      const c = s[this.i]!;
      if (/[ \t]/.test(c)) {
        // "a , b" is still one array.
        const m = /^[ \t]+,/.exec(s.slice(this.i));
        if (!m || !any) break;
        this.i += m[0].length - 1;
        continue;
      }
      if (/[\r\n|&;<>]/.test(c)) break;
      any = true;
      if (/[\u2018-\u201e]/.test(c)) throw new Unparseable("typographic quotes, which PowerShell reads as real quotes: use ' or \"");
      if (/[\u2013-\u2015]/.test(c)) throw new Unparseable("a long dash, which PowerShell reads as -: use a plain -");
      if (/[(){}]/.test(c)) throw new Unparseable("an expression, script block or method call that Outpost can't check part by part");
      if (c === "@") {
        if (/['"({A-Za-z_]/.test(s[this.i + 1] ?? "") && !v) throw new Unparseable("a here-string, array, hashtable or splatting (@) that Outpost can't check");
        v += c;
        this.i++;
        continue;
      }
      if (c === "[" && first && !v) throw new Unparseable("a .NET type or method call, which can do anything");
      if (c === ",") {
        if (first) throw new Unparseable("an expression that Outpost can't check");
        v += LIST;
        this.i++;
        while (/[ \t\r\n]/.test(s[this.i] ?? "")) this.i++;
        if (this.i >= s.length) throw new Unparseable("a list that ends in a comma");
        continue;
      }
      if (c === "'") {
        quoted = true;
        this.i++;
        for (;;) {
          const d = s[this.i];
          if (d === undefined) throw new Unparseable("an unclosed ' quote");
          if (/[\u2018-\u201b]/.test(d)) throw new Unparseable("a typographic quote inside '...', which PowerShell reads as its end");
          this.i++;
          if (d === "'") {
            if (s[this.i] !== "'") break;
            this.i++;
          }
          v += d;
        }
        continue;
      }
      if (c === '"') {
        quoted = true;
        this.i++;
        for (;;) {
          const d = s[this.i];
          if (d === undefined) throw new Unparseable('an unclosed " quote');
          if (/[\u201c-\u201e]/.test(d)) throw new Unparseable('a typographic quote inside "...", which PowerShell reads as its end');
          if (d === '"') {
            this.i++;
            if (s[this.i] !== '"') break;
            v += '"';
            this.i++;
          } else if (d === "`") v += this.escape();
          else if (d === "$") {
            const r = this.variable();
            v += r.v;
            vars ||= r.vars;
          } else {
            v += d;
            this.i++;
          }
        }
        continue;
      }
      if (c === "`") {
        v += this.escape();
        continue;
      }
      if (c === "$") {
        const r = this.variable();
        if (first && !v) throw new Unparseable("a line that starts with a variable (an assignment or an expression) that Outpost can't check");
        v += r.v;
        vars ||= r.vars;
        continue;
      }
      v += c;
      this.i++;
    }
    return any ? { v, vars, quoted } : null;
  }

  private escape(): string {
    const n = this.s[this.i + 1];
    if (n === undefined) throw new Unparseable("a backtick at the end");
    if (/[a-zA-Z0-9]/.test(n) && !/[ntr]/.test(n)) throw new Unparseable(`a backtick escape (\`${n}) that Outpost can't check`);
    this.i += 2;
    return n === "n" ? "\n" : n === "t" ? "\t" : n === "r" ? "\r" : n;
  }

  private variable(): { v: string; vars: boolean } {
    const m = /^\$(?:\{([^}]+)\}|((?:[A-Za-z_]\w*:)?[A-Za-z_]\w*|[$?^]|\d+))/.exec(this.s.slice(this.i));
    if (!m) {
      if (/^\$[({]/.test(this.s.slice(this.i))) throw new Unparseable("$(...) that Outpost can't check");
      this.i++;
      return { v: "$", vars: false };
    }
    this.i += m[0].length;
    const name = (m[1] ?? m[2]!).toLowerCase();
    if (CONSTANTS.has(name)) return { v: `$${name}`, vars: false };
    // The usual places ($env:ProgramData, $HOME): their value is known, so the path can be checked.
    const known = name === "home" ? this.env.get("userprofile") : name.startsWith("env:") ? this.env.get(name.slice(4)) : undefined;
    if (known && !/[\r\n]/.test(known)) return { v: known, vars: false };
    return { v: m[0], vars: true };
  }
}

// ---------- names ----------

const ALIASES: Record<string, string> = Object.fromEntries(
  (
    "gci=get-childitem dir=get-childitem ls=get-childitem gc=get-content cat=get-content type=get-content gi=get-item gp=get-itemproperty gps=get-process ps=get-process gsv=get-service gm=get-member " +
    "gcm=get-command gl=get-location pwd=get-location gv=get-variable gal=get-alias gwmi=get-wmiobject gcim=get-ciminstance gmo=get-module ghy=get-history h=get-history history=get-history gjb=get-job man=get-help help=get-help " +
    "rm=remove-item del=remove-item erase=remove-item rd=remove-item rmdir=remove-item ri=remove-item cp=copy-item copy=copy-item cpi=copy-item mv=move-item move=move-item mi=move-item " +
    "ren=rename-item rni=rename-item ni=new-item md=new-item mkdir=new-item si=set-item sp=set-itemproperty rp=remove-itemproperty cli=clear-item clc=clear-content clp=clear-itemproperty sc=set-content ac=add-content " +
    "cd=set-location chdir=set-location sl=set-location pushd=push-location popd=pop-location echo=write-output write=write-output sort=sort-object select=select-object where=where-object ?=where-object " +
    "%=foreach-object group=group-object measure=measure-object compare=compare-object diff=compare-object tee=tee-object ft=format-table fl=format-list fw=format-wide fc=format-custom oh=out-host " +
    "sls=select-string rvpa=resolve-path cvpa=convert-path iwr=invoke-webrequest curl=invoke-webrequest wget=invoke-webrequest irm=invoke-restmethod iex=invoke-expression icm=invoke-command ii=invoke-item " +
    "saps=start-process start=start-process spps=stop-process kill=stop-process sasv=start-service spsv=stop-service sleep=start-sleep cls=clear-host clear=clear-host sajb=start-job ipmo=import-module " +
    "sal=set-alias nal=new-alias sv=set-variable set=set-variable nv=new-variable etsn=enter-pssession nsn=new-pssession epcsv=export-csv ipcsv=import-csv iwmi=invoke-wmimethod swmi=set-wmiinstance rwmi=remove-wmiobject"
  )
    .split(" ")
    .map((p) => {
      const at = p.indexOf("=", 1);
      return [p.slice(0, at), p.slice(at + 1)];
    }),
);

/** Reading cmdlets beyond Get-, Test-, Find-, Resolve-, ConvertTo- and ConvertFrom-. */
const SAFE_CMDLETS = new Set(
  ("select-object select-string select-xml sort-object group-object where-object measure-object compare-object format-table format-list format-wide format-custom format-hex " +
    "out-string out-null out-host out-default write-output write-host write-verbose write-warning write-information write-error write-debug write-progress join-path split-path convert-path " +
    "start-sleep clear-host import-csv import-clixml wait-process").split(" "),
);
/** Cmdlets that may be given a plain { $_.Property ... } block. */
const TAKES_BLOCK = new Set(["where-object", "foreach-object", "sort-object", "select-object", "group-object", "measure-object", "format-table", "format-list"]);

const CRITICAL_CMDLETS: Array<[RegExp, string]> = [
  [/-(localuser|localgroup|localgroupmember|ad(user|group|groupmember|account\w*|computer|object|domain\w*))$/, "changes user accounts"],
  [/-netfirewall\w*$/, "changes the firewall"],
  [/-(netadapter\w*|netipaddress|netipinterface|netroute|netconnectionprofile|dnsclient\w*|netnat\w*|vmswitch)$/, "changes networking"],
  [/^((restart|stop|rename|add|remove|checkpoint|restore)-computer|reset-computermachinepassword)$/, "restarts, stops or renames the whole machine"],
  [/-(disk|partition|partitionaccesspath|volume|physicaldisk|storagepool|virtualdisk|bitlocker\w*|diskimage)$/, "changes disks"],
  [/-mp(preference|threat)$/, "changes Windows Defender"],
  [/-(executionpolicy|psremoting|pssessionconfiguration|wsman\w*|tlscipher\w*|processmitigation)$/, "changes how this machine is protected or reached"],
  [/^(invoke-expression|invoke-command|start-job|start-threadjob|new-pssession|add-type|new-object|invoke-cimmethod|invoke-wmimethod|new-module|invoke-commandindesktoppackage)$/, "runs code Outpost can't see"],
  [/^register-(objectevent|engineevent|wmievent|cimindicationevent)$/, "runs code Outpost can't see later on"],
  [/^(set|new|import)-(alias|variable)$|^(set|clear|remove)-variable$/, "changes what later names in the line mean"],
];

const CRITICAL_SERVICES =
  /^(sshd|ssh-agent|termservice|umrdpservice|sessionenv|winrm|lanmanserver|lanmanworkstation|dhcp|dnscache|nsi|netprofm|nlasvc|netlogon|ntds|eventlog|mpssvc|bfe|windefend|rpcss|rpceptmapper|dcomlaunch|samss|lsm|schedule|gpsvc|power|plugplay|profsvc|cryptsvc|winmgmt|amazonssmagent|windowsazureguestagent|rdagent|googlecomputeengineagent|gceagent)$/i;

/** Native programs whose every use is critical. */
const CRITICAL_NATIVE: Record<string, string> = Object.fromEntries(
  [
    ["changes disks", "diskpart format manage-bde fsutil chkdsk defrag"],
    ["changes how Windows starts", "bcdedit bcdboot bootrec reagentc"],
    ["restarts or stops the whole machine", "shutdown logoff tsdiscon"],
    ["changes security policy or the directory", "secedit auditpol ntdsutil dsadd dsmod dsrm dcpromo netdom ksetup cmdkey"],
    ["runs code Outpost can't see", "cmd rundll32 regsvr32 mshta wscript cscript installutil regasm regsvcs msbuild forfiles pcalua psexec runas odbcconf"],
  ].flatMap(([what, names]) => names!.split(" ").map((n) => [n, what!])),
);
const SAFE_NATIVE = new Set("systeminfo tasklist whoami hostname where findstr find netstat nslookup ping tracert pathping getmac driverquery quser qwinsta tree more comp ver nltest klist".split(" "));
const INTERPRETERS = new Set("python python3 py node deno bun ruby perl php lua".split(" "));

const SWITCHES = "recurse force confirm whatif verbose debug passthru append wait nonewline noclobber usebasicparsing leaf container descending unique readonly raw file directory hidden system asjob nonewwindow notypeinformation quiet simplematch casesensitive allmatches list detailed full examples follow".split(" ");
const PATH_PARAMS = "path literalpath pspath lp destination destinationpath filepath outfile targetpath target".split(" ");
const OTHER_PARAMS =
  "value encoding name itemtype type filter include exclude erroraction warningaction informationaction errorvariable outvariable width depth delimiter propertytype property tail head totalcount readcount first last skip stream newname inputobject message uri method headers body contenttype timeoutsec useragent maximumredirection argumentlist verb credential id compressionlevel format computername".split(" ");

const matches = (names: string[], p: string) => names.some((n) => n.startsWith(p));

type Bound = { /** Values that may be paths (positional, path parameters, unknown parameters). */ paths: string[]; positional: string[]; params: Map<string, string[]> };

/** Split arguments into parameters (names may be shortened) and positional values. */
function bind(words: PsWord[]): Bound {
  const b: Bound = { paths: [], positional: [], params: new Map() };
  for (let i = 0; i < words.length; i++) {
    const w = words[i]!;
    const m = !w.quoted || /^-[A-Za-z]/.test(w.v) ? /^-([A-Za-z]\w*)(?::(.*))?$/s.exec(w.v) : null;
    if (!m) {
      if (w.block) continue;
      b.positional.push(...w.v.split(LIST));
      b.paths.push(...w.v.split(LIST));
      continue;
    }
    const p = m[1]!.toLowerCase();
    const isPath = matches(PATH_PARAMS, p);
    const isSwitch = !isPath && SWITCHES.some((n) => n.startsWith(p)) && !OTHER_PARAMS.includes(p);
    let value = m[2];
    if (value === "" || (value === undefined && !isSwitch)) {
      const next = words[i + 1];
      if (next && !next.block && (next.quoted || !/^-[A-Za-z]/.test(next.v))) {
        value = next.v;
        i++;
      }
    }
    const values = value === undefined ? [] : value.split(LIST);
    b.params.set(p, [...(b.params.get(p) ?? []), ...values]);
    if (values.length && !isSwitch && (isPath || !matches(OTHER_PARAMS, p))) b.paths.push(...values);
  }
  return b;
}

/** A parameter's values, by its full name (the line may shorten it). */
function param(b: Bound, name: string): string[] | null {
  for (const [p, v] of b.params) if (name.startsWith(p)) return v;
  return null;
}

/** The files a copy or move reads: -Path / -LiteralPath, or the first plain value. */
function sources(b: Bound): string[] {
  return param(b, "path") ?? param(b, "literalpath") ?? b.positional.slice(0, 1);
}

function destinations(b: Bound): string[] {
  const named = param(b, "destination");
  if (named) return named;
  const from = param(b, "path") ?? param(b, "literalpath") ? 0 : 1;
  return b.positional.slice(from, from + 1);
}

/** The cmdlet or program a word names, without aliases, folders or .exe. */
export function psName(word: string): string {
  const base = win.basename(word).toLowerCase();
  if (!/[\\/]/.test(word) && ALIASES[base]) return ALIASES[base]!;
  return base.replace(/\.(exe|com|cmd|bat)$/, "");
}

// ---------- judging ----------

type Judged = { blocked: string } | { risk: Risk; reason: string };
const higher = (a: Risk, b: Risk) => RISK_ORDER.indexOf(a) > RISK_ORDER.indexOf(b);

const inside = (root: string, child: string) => {
  const rel = win.relative(root, child);
  return rel === "" || (!rel.startsWith("..") && !win.isAbsolute(rel));
};

/** Folders whose deletion takes the system, or a person's files, with it. */
const WHOLE_FOLDERS = [/^[a-z]:\\?$/i, /^[a-z]:\\(windows|users)(\\[^\\]*)?$/i, /^[a-z]:\\(program files|program files \(x86\)|programdata)$/i];

const PROVIDER = /^(?:Microsoft\.PowerShell\.Core\\)?(hklm|hkcu|hkcr|hku|hkcc|registry|cert|env|alias|function|variable|wsman|ad|iis|sqlserver|temp)::?(.*)$/i;

class PsJudge {
  private cwd: string;
  private readonly stack: string[] = [];
  private readonly writes = new Set<string>();
  private readonly reads = new Set<string>();
  private readonly hosts = new Set<string>();
  private readonly commands: string[][] = [];
  private readonly parts: Array<{ line: string; risk: Risk; reason: string }> = [];

  constructor(
    private readonly ctx: ShellContext,
    private readonly env: PsEnv,
  ) {
    this.cwd = ctx.cwd ?? ctx.root;
  }

  run(line: string, depth = 0): ShellVerdict {
    if (line.length > 20_000) return { blocked: "the command line is longer than 20,000 characters" };
    if (/[\0\u0001]/.test(line)) return { blocked: "the command line contains a control character" };
    if (mentionsMetadata(line)) return { blocked: "it names the cloud metadata service, which hands out the server's credentials: never reachable" };
    const named = this.floorInText(line);
    if (named) return { blocked: named };
    const parsed = parsePowerShell(line, this.env);
    if (!parsed.ok) {
      this.parts.push({ line: oneLine(line), risk: "critical", reason: parsed.reason });
      return this.result();
    }
    if (!parsed.commands.length) return { blocked: "the command line is empty" };
    for (let k = 0; k < parsed.commands.length; k++) {
      const c = parsed.commands[k]!;
      const v = this.command(c, k > 0 && parsed.commands[k - 1]!.next === "|", depth);
      const text = oneLine([...c.words.map((w) => show(w)), ...c.redirects.map((r) => `> ${show(r.target)}`)].join(" "));
      if ("blocked" in v) return { blocked: `${text}: ${v.blocked}` };
      this.parts.push({ line: text, risk: v.risk, reason: v.reason });
    }
    return this.result();
  }

  private result(): ShellVerdict {
    let top = this.parts[0]!;
    for (const p of this.parts) if (higher(p.risk, top.risk)) top = p;
    return {
      risk: top.risk,
      reason: this.parts.length > 1 ? `${top.line}: ${top.reason}` : top.reason,
      parts: this.parts,
      subjects: { writes: [...this.writes], reads: [...this.reads], commands: this.commands, hosts: [...this.hosts] },
    };
  }

  /** Even in a line Outpost can't follow, its own folders may not be named. */
  private floorInText(line: string): string | null {
    const text = line.toLowerCase().replace(/[`'"]/g, "").replace(/\//g, "\\").replace(/\\+/g, "\\");
    const hit = (this.ctx.scope?.floor ?? []).some((f) => {
      const at = text.indexOf(f.toLowerCase().replace(/\\+$/, ""));
      return at >= 0 && !/[\w-]/.test(text[at + f.replace(/\\+$/, "").length] ?? "");
    });
    return hit ? FLOOR_REASON : null;
  }

  private resolve(p: string): string {
    const file = p.replace(/^(Microsoft\.PowerShell\.Core\\)?FileSystem::/i, "");
    const expanded = file === "~" ? this.ctx.home : /^~[\\/]/.test(file) ? win.join(this.ctx.home, file.slice(2)) : file;
    // Windows drops dots and spaces at the end of a name, so "x. " is "x".
    return win.resolve(this.cwd, expanded).split("\\").map((seg, i) => (i ? seg.replace(/[. ]+$/, "") || seg : seg)).join("\\");
  }

  /** Path shapes Outpost can't compare safely. */
  private odd(v: string): string | null {
    if (/^(\\\\|\/\/)/.test(v)) return "a network or device path (\\\\...)";
    if (/~\d/.test(v)) return "a short 8.3 name (like PROGRA~1), which can stand for another folder";
    if (/:/.test(v.replace(/^[A-Za-z]:/, "")) && !PROVIDER.test(v)) return "a colon inside a path (a hidden stream)";
    if (/^[A-Za-z]:(?![\\/]|$)/.test(v)) return "a drive-relative path (C:name)";
    return null;
  }

  private pathBlock(v: string): string | null {
    if (/^[a-z][a-z0-9+.-]+:\/\//i.test(v) || !/[\\/.~*?]|^[A-Za-z]:/.test(v) && !isProtectedName(v)) return null;
    const reg = PROVIDER.exec(v);
    if (reg) return /^(hklm|registry)$/i.test(reg[1]!) && /(^|\\)(sam|security)(\\|$)/i.test(reg[2]!.replace(/\//g, "\\").replace(/^\\?HKEY_LOCAL_MACHINE/i, "")) ? SECRET_REASON : null;
    const abs = this.resolve(v);
    const scope: AccessScope | null = this.ctx.scope;
    if (scope?.floor.some((f) => inside(f, abs) || globReaches(abs, f))) return FLOOR_REASON;
    if (scope?.secretsAllowed.some((a) => inside(a, abs))) return null;
    const name = v.split(/[\\/]/).find((seg) => seg && isProtectedName(seg.replace(/[. ]+$/, "")));
    if (name) return `it names a protected file or folder (${name}): ${SECRET_REASON}`;
    if (windowsSecret(abs)) return SECRET_REASON;
    const denied = this.ctx.rules?.denied(abs, false);
    return denied ? `an admin rule denies it (${denied.text})` : null;
  }

  private written(v: string): Judged {
    if (/^\$null$|^nul$/i.test(v)) return { risk: "safe", reason: "" };
    const reg = PROVIDER.exec(v);
    if (reg) return this.registry(reg[1]!, reg[2]!);
    const odd = this.odd(v);
    if (odd) return { risk: "critical", reason: `it writes to ${odd}` };
    const abs = this.resolve(v);
    this.writes.add(abs);
    const denied = this.ctx.rules?.denied(abs, true);
    if (denied) return { blocked: `an admin rule denies it (${denied.text})` };
    const what = windowsCritical(abs);
    if (what) return { risk: "critical", reason: `it changes ${what} (${abs})` };
    if (!inside(this.ctx.root, abs)) return { risk: "risky", reason: `it changes files outside the working folder (${abs})` };
    return { risk: "normal", reason: "it changes files in the working folder" };
  }

  private registry(drive: string, key: string): Judged {
    if (/^(env|alias|function|variable)$/i.test(drive)) return { risk: "critical", reason: "it changes what later names in the line mean" };
    if (/^(cert|wsman|ad)$/i.test(drive)) return { risk: "critical", reason: `it changes ${drive.toLowerCase()}: settings that decide who is trusted` };
    if (/(^|\\)(system|policies|sam|security|bcd\w*|winlogon|image file execution options|lsa)(\\|$)/i.test(key.replace(/\//g, "\\"))) return { risk: "critical", reason: "it changes Windows' own registry settings" };
    return { risk: "risky", reason: "it changes the registry" };
  }

  private command(c: PsCommand, fed: boolean, depth: number): Judged {
    let out: Judged = { risk: "safe", reason: "it only prints" };
    for (const r of c.redirects) {
      for (const t of r.target.v.split(LIST)) {
        const b = this.pathBlock(/[\\/]|^[A-Za-z]:|^\$null$/i.test(t) ? t : `.\\${t}`);
        if (b) return { blocked: b };
        out = worst(out, this.written(t));
        if ("blocked" in out) return out;
      }
      if (r.target.vars) out = worst(out, { risk: "critical", reason: "it writes to a file named by a variable Outpost can't see" });
    }
    if (!c.words.length) return out;
    const head = c.words[0]!;
    // 'text' on its own is printed, not run.
    if (head.quoted && !c.called) return c.words.length === 1 ? out : { risk: "critical", reason: "an expression that Outpost can't check" };
    if (head.vars) return { risk: "critical", reason: "the program is a variable, so Outpost can't tell what runs" };

    const rest = c.words.slice(1);
    const textValue = new Set(["value", "message", "object"]);
    for (let i = 0; i < c.words.length; i++) {
      const w = c.words[i]!;
      if (w.block) continue;
      const before = /^-([A-Za-z]+)$/.exec(c.words[i - 1]?.v ?? "")?.[1]?.toLowerCase();
      if (before && textValue.has(before)) continue;
      for (const v of w.v.replace(/^-[A-Za-z]\w*:/, "").replace(/^\/[A-Za-z]+:/, "").split(LIST)) {
        const b = this.pathBlock(v);
        if (b) return { blocked: b };
      }
    }
    const name = psName(head.v);
    const v = this.byName(name, head.v, rest, fed, depth);
    this.commands.push([name, ...rest.map((w) => w.v.split(LIST).join(","))]);
    if ("blocked" in v) return v;
    out = worst("reason" in out && out.reason === "it only prints" ? null : out, v);
    if ("blocked" in out) return out;
    if (rest.some((w) => w.block) && !TAKES_BLOCK.has(name)) return { risk: "critical", reason: "it is given a script block" };
    if (rest.some((w) => w.vars) && !higher(out.risk, "normal")) out = { risk: "risky", reason: "it uses variables, so Outpost can't see the exact values" };
    if (out.risk !== "critical") {
      const odd = rest.flatMap((w) => (w.block || w.quoted && / /.test(w.v) && !/^\\\\/.test(w.v) ? [] : w.v.split(LIST))).filter((v2) => /[\\~]/.test(v2) && !/^[a-z]+:\/\//i.test(v2)).map((v2) => this.odd(v2)).find(Boolean);
      if (odd) return { risk: "critical", reason: `it uses ${odd}` };
    }
    return out;
  }

  private byName(name: string, program: string, words: PsWord[], fed: boolean, depth: number): Judged {
    const args = words.map((w) => w.v);
    // A program or script given by its path: only Windows' own and installed programs are known by name.
    if (/[\\/]/.test(program)) {
      const abs = this.resolve(program);
      const odd = this.odd(program);
      if (odd) return { risk: "critical", reason: `the program is ${odd}` };
      if (/\.(ps1|psm1|bat|cmd|vbs|js|wsf)$/i.test(abs)) return { risk: "risky", reason: `it runs the script ${abs}, which Outpost can't check line by line` };
      if (!/^[a-z]:\\(windows|program files|program files \(x86\))\\/i.test(abs)) return { risk: "risky", reason: `it runs the program ${abs}` };
    }
    if (program === ".") return { risk: "risky", reason: `it runs the commands in ${args[0] ?? "a file"}` };
    if (/^[a-z]+-[a-z]\w*$/.test(name)) return this.cmdlet(name, bind(words), words, fed, depth);
    return this.native(name, program, args, fed, depth);
  }

  // ---------- cmdlets ----------

  private cmdlet(name: string, b: Bound, words: PsWord[], fed: boolean, depth: number): Judged {
    const [verb, noun] = name.split("-") as [string, string];
    const has = (p: string) => param(b, p) !== null;
    const unseen: Judged = { risk: "critical", reason: `${name} acts on whatever the part before it finds, which Outpost can't see` };

    if (name === "enter-pssession" || name === "read-host" || name === "get-credential" || name === "out-gridview" || name === "pause") {
      return { blocked: `${name} waits for someone at the keyboard, which can't work here` };
    }
    if (name === "set-location" || name === "push-location" || name === "pop-location") return this.location(name, b, words);
    if (name === "foreach-object") {
      // ForEach-Object Delete calls the method "Delete" on everything it gets.
      return words.length && words.every((w) => w.block) ? { risk: "safe", reason: "it only reads properties" } : { risk: "critical", reason: "it can call a method on everything it is given" };
    }
    if (has("computername") || has("cimsession") || has("session")) return { risk: "risky", reason: `${name} works on another machine` };

    if (verb !== "get" && verb !== "test") for (const [re, what] of CRITICAL_CMDLETS) if (re.test(name)) return { risk: "critical", reason: `${name} ${what}` };
    if (/^(get|test|find|resolve|convertto|convertfrom)$/.test(verb) || SAFE_CMDLETS.has(name)) {
      if (/password|secret|credential|securestring|laps/.test(noun)) return { risk: "critical", reason: `${name} can show passwords, and everything it prints goes to the AI` };
      if (name === "test-computersecurechannel" && has("repair")) return { risk: "critical", reason: "it changes the machine's domain account" };
      for (const p of b.paths) if (/[\\/]|^[A-Za-z]:/.test(p) && !PROVIDER.test(p) && !this.odd(p)) this.reads.add(this.resolve(p));
      return { risk: "safe", reason: "it only reads" };
    }

    if (noun === "service") return this.services(name, [...(param(b, "name") ?? []), ...(param(b, "displayname") ?? []), ...b.positional], fed);
    if (noun === "scheduledtask" || noun === "scheduledjob") {
      const names = [...(param(b, "taskname") ?? []), ...(param(b, "taskpath") ?? []), ...b.positional];
      if (names.some((n) => reachesOutpost(n))) return { blocked: "that is Outpost's own scheduled task, which it never stops or changes" };
      if ((!names.length && fed) || (verb !== "register" && !names.length)) return unseen;
      return { risk: "risky", reason: `${name} changes scheduled tasks` };
    }
    if (name === "stop-process") {
      const names = [...(param(b, "name") ?? []), ...(param(b, "processname") ?? [])];
      const ids = [...(param(b, "id") ?? []), ...b.positional];
      if (names.some((n) => /^node(\.exe)?$/i.test(n) || reachesOutpost(n) || (/[*?]/.test(n) && globRegex(n).test("node"))) || ids.includes(String(process.pid))) {
        return { blocked: "it would stop Outpost's own agent, which it never does" };
      }
      if (!names.length && !ids.length) return unseen;
      if (names.some((n) => /[*?]/.test(n))) return { risk: "critical", reason: "it stops every process whose name fits a pattern" };
      return { risk: "risky", reason: "it stops processes" };
    }
    if (name === "start-process") {
      const file = param(b, "filepath") ?? b.positional.slice(0, 1);
      if (!file[0]) return { risk: "critical", reason: "it starts something Outpost can't see" };
      const given = param(b, "argumentlist") ?? b.positional.slice(1);
      const inner = given.flatMap((a) => a.match(/"[^"]*"|\S+/g) ?? []).map((a) => ({ v: a.replace(/^"|"$/g, ""), vars: false, quoted: a.startsWith('"') }));
      for (const w of inner) {
        const blocked = this.pathBlock(w.v);
        if (blocked) return { blocked };
      }
      return worst({ risk: "risky", reason: `it starts ${file[0]}` }, this.byName(psName(file[0]), file[0], inner, false, depth));
    }
    if (name === "invoke-webrequest" || name === "invoke-restmethod") {
      const urls = param(b, "uri") ?? b.positional.slice(0, 1);
      const method = (param(b, "method") ?? ["get"])[0]?.toLowerCase();
      let out: Judged = this.reach(urls, name);
      if ((method !== "get" && method !== "head") || has("body") || has("infile") || has("form")) out = { risk: "risky", reason: `${name} sends data to a site` };
      for (const o of param(b, "outfile") ?? []) out = worst(out, this.written(o));
      return out;
    }

    switch (name) {
      case "remove-item":
      case "clear-item":
        return this.remove(b, fed);
      case "clear-recyclebin":
        return { risk: "risky", reason: "it empties the recycle bin" };
      case "copy-item":
        return this.writer(name, destinations(b), "normal", fed);
      case "move-item":
        return this.writer(name, [...sources(b), ...destinations(b)], "normal", fed && !sources(b).length);
      case "rename-item":
        return this.writer(name, sources(b), "normal", fed && !sources(b).length);
      case "new-item": {
        const type = (param(b, "itemtype") ?? param(b, "type") ?? [""])[0]!.toLowerCase();
        const base = param(b, "path") ?? b.positional.slice(0, 1);
        const leaf = param(b, "name")?.[0];
        const targets = leaf ? (base.length ? base : ["."]).map((p) => win.join(p, leaf)) : base;
        const j = this.writer(name, targets, "normal", false);
        return /link|junction/.test(type) ? worst({ risk: "risky", reason: "it makes a link, which can lead somewhere else" }, j) : j;
      }
      case "set-content":
      case "add-content":
      case "clear-content":
      case "set-item":
      case "set-itemproperty":
      case "new-itemproperty":
      case "remove-itemproperty":
      case "clear-itemproperty":
      case "tee-object":
      case "out-file":
      case "export-csv":
      case "export-clixml":
      case "start-transcript":
        return this.writer(name, param(b, "path") ?? param(b, "literalpath") ?? param(b, "filepath") ?? b.positional.slice(0, 1), "normal", false);
      case "set-acl":
        return this.writer(name, param(b, "path") ?? b.positional.slice(0, 1), "risky", fed);
      case "compress-archive":
        return this.writer(name, destinations(b), "normal", false);
      case "expand-archive":
        return worst({ risk: "risky", reason: `${name} can create or overwrite many files` }, this.writer(name, destinations(b), "risky", false));
      case "remove-windowscapability":
      case "uninstall-windowsfeature":
      case "remove-windowsfeature":
      case "disable-windowsoptionalfeature":
        return b.positional.concat(...b.params.values()).some((v) => /openssh|remote-desktop|rds|ad-domain|dns|powershell/i.test(v)) || (!b.positional.length && !b.params.size)
          ? { risk: "critical", reason: "it removes a part of Windows the server may need to stay reachable" }
          : { risk: "risky", reason: `${name} removes a part of Windows` };
    }
    return { risk: "risky", reason: `${name} changes the system` };
  }

  private location(name: string, b: Bound, words: PsWord[]): Judged {
    if (name === "pop-location") {
      this.cwd = this.stack.pop() ?? this.cwd;
      return { risk: "safe", reason: "it changes folder" };
    }
    const to = (param(b, "path") ?? param(b, "literalpath") ?? b.positional)[0];
    if (!to && name === "set-location") return { risk: "safe", reason: "it shows the folder" };
    if (words.some((w) => w.vars) || (to && (PROVIDER.test(to) || this.odd(to) || /^[-+]$/.test(to) || /[*?[]/.test(to)))) {
      return { risk: "critical", reason: "it changes to a folder Outpost can't follow" };
    }
    if (name === "push-location") this.stack.push(this.cwd);
    if (to) this.cwd = this.resolve(to);
    return { risk: "safe", reason: "it changes folder" };
  }

  private services(name: string, names: string[], fed: boolean): Judged {
    if (names.some((n) => reachesOutpost(n))) return { blocked: "that is Outpost's own service, which it never stops or changes" };
    if (!names.length || names.some((n) => /[*?[]/.test(n))) return { risk: "critical", reason: `${name} acts on services Outpost can't name${fed ? " (whatever the part before it finds)" : ""}` };
    if (!name.startsWith("start-") && names.some((n) => CRITICAL_SERVICES.test(n))) return { risk: "critical", reason: `${name} ${names.join(", ")} can cut off access to the server` };
    return { risk: "risky", reason: `${name} changes services` };
  }

  private writer(name: string, targets: string[], atLeast: Risk, unseen: boolean): Judged {
    if (!targets.length) {
      return unseen ? { risk: "critical", reason: `${name} acts on whatever the part before it finds, which Outpost can't see` } : { risk: "risky", reason: `${name} changes files Outpost can't name` };
    }
    let out: Judged = { risk: atLeast, reason: atLeast === "normal" ? `${name} changes files in the working folder` : `${name} changes files` };
    for (const t of targets) {
      out = worst(out, this.written(t));
      if ("blocked" in out) return out;
    }
    return out;
  }

  private remove(b: Bound, fed: boolean): Judged {
    const targets = param(b, "path") ?? param(b, "literalpath") ?? b.positional;
    if (!targets.length) return { risk: "critical", reason: fed ? "it deletes whatever the part before it finds, which Outpost can't see" : "it deletes something Outpost can't name" };
    for (const t of targets) {
      if (PROVIDER.test(t)) continue;
      // "x\*" empties x: as bad as deleting x itself.
      const abs = this.resolve(t.replace(/[\\/]\*(\.\*)?$/, "\\"));
      const fixed = abs.replace(/\\[^\\]*[*?[].*$/, "") || abs;
      if (this.ctx.scope?.floor.some((f) => inside(fixed, f))) return { blocked: `it would delete Outpost's own files too: ${FLOOR_REASON}` };
      if (WHOLE_FOLDERS.some((r) => r.test(fixed)) || fixed.toLowerCase() === this.ctx.home.toLowerCase()) {
        return { risk: "critical", reason: `it deletes a whole system or user folder (${fixed})` };
      }
    }
    const j = this.writer("remove-item", targets, "risky", false);
    if ("blocked" in j || j.risk === "critical") return j;
    return { risk: j.risk, reason: targets.some((t) => PROVIDER.test(t)) ? j.reason : `it deletes files${targets.some((t) => !inside(this.ctx.root, this.resolve(t))) ? " outside the working folder" : ""}` };
  }

  // ---------- programs ----------

  private native(name: string, program: string, args: string[], fed: boolean, depth: number): Judged {
    const low = args.map((a) => a.toLowerCase());
    const verb = low.find((a) => !/^[-/]/.test(a)) ?? "";
    const mentions = (re: RegExp) => low.some((a) => re.test(a));
    const system = (what: string): Judged => ({ risk: "critical", reason: `${name} ${what}` });

    if (/^(notepad|vim|vi|nano|edit|mmc|regedit|taskmgr|explorer|control|services\.msc)$/.test(name)) return { blocked: `${name} opens a window or an editor, which can't work here: use the file tools or a command` };
    if (CRITICAL_NATIVE[name]) return system(CRITICAL_NATIVE[name]!);

    if (name === "powershell" || name === "pwsh") {
      const at = low.findIndex((a) => /^-(c|co|com|comm|comma|comman|command)$/.test(a));
      if (at >= 0 && args[at + 1] !== undefined && depth < 2) {
        const inner = new PsJudge(this.ctx, this.env);
        inner.cwd = this.cwd;
        const v = inner.run(args.slice(at + 1).join(" "), depth + 1);
        if ("blocked" in v) return v;
        for (const w of v.subjects.writes ?? []) this.writes.add(w);
        for (const h of v.subjects.hosts ?? []) this.hosts.add(h);
        this.commands.push(...(v.subjects.commands ?? []));
        return { risk: v.risk, reason: v.reason };
      }
      const file = low.findIndex((a) => /^-f(ile?)?$/.test(a));
      if (file >= 0 && args[file + 1]) return { risk: "risky", reason: `it runs the script ${args[file + 1]}, which Outpost can't check line by line` };
      return system("runs commands Outpost can't see");
    }
    if (name === "sc" || name === "net" || name === "net1") {
      const v = low[0] ?? "";
      if (name === "sc") {
        if (/^(query|queryex|qc|qdescription|qfailure|enumdepend|getdisplayname|getkeyname|sdshow)$/.test(v)) return { risk: "safe", reason: "it only shows services" };
        return this.services(v === "start" ? "start-service" : `sc-${v}`, args.slice(1, 2), fed);
      }
      if (v === "start" || v === "stop" || v === "pause" || v === "continue") return args.length > 1 ? this.services(`${v}-service`, args.slice(1), fed) : { risk: "safe", reason: "it only lists services" };
      if (args.length === 1 || v === "view" || v === "statistics" || v === "help") return { risk: "safe", reason: "it only reports" };
      return system("changes users, groups, shares or connections");
    }
    if (name === "netsh") return mentions(/^(show|dump)$/) && !mentions(/^(set|add|delete|reset|import)$/) && !mentions(/^key=/) ? { risk: "safe", reason: "it only shows network settings" } : system("changes networking or the firewall, or shows a Wi-Fi password");
    if (name === "route" || name === "arp") return mentions(/^(print|-a)$/) || !args.length ? { risk: "safe", reason: "it only reports" } : system("changes networking");
    if (name === "ipconfig") return mentions(/^[-/](release|renew|registerdns|setclassid)/) ? system("changes networking") : { risk: mentions(/flushdns/) ? "normal" : "safe", reason: "it shows network settings" };
    if (name === "reg") {
      if (low.some((a) => /^(hklm|hkey_local_machine)\\(sam|security)(\\|$)/.test(a) || (/^(save|export)$/.test(low[0] ?? "") && /^(hklm|hkey_local_machine)(\\system)?$/.test(a)))) return { blocked: SECRET_REASON };
      if (verb === "query" || verb === "compare") return { risk: "safe", reason: "it only reads the registry" };
      if (verb === "add" || verb === "delete") return this.registry("hklm", args[1] ?? "system");
      return system(`${verb} changes whole parts of the registry`);
    }
    if (name === "schtasks") {
      if (!args.length || mentions(/^\/query$/)) return { risk: "safe", reason: "it only lists scheduled tasks" };
      const tn = args[low.indexOf("/tn") + 1] ?? "";
      if (reachesOutpost(tn)) return { blocked: "that is Outpost's own scheduled task, which it never stops or changes" };
      return tn === "*" ? system("changes every scheduled task") : { risk: "risky", reason: "it changes scheduled tasks" };
    }
    if (name === "taskkill") {
      const im = args.filter((_, i) => low[i - 1] === "/im");
      const pid = args.filter((_, i) => low[i - 1] === "/pid");
      if (im.some((n) => /^node(\.exe)?$/i.test(n) || (/[*?]/.test(n) && globRegex(n).test("node.exe"))) || pid.includes(String(process.pid))) return { blocked: "it would stop Outpost's own agent, which it never does" };
      return mentions(/^\/fi$/) || im.some((n) => n.includes("*")) ? system("stops every process that fits a pattern") : { risk: "risky", reason: "it stops processes" };
    }
    if (name === "vssadmin" || name === "wbadmin" || name === "diskshadow") return verb === "list" || verb === "get" ? { risk: "safe", reason: "it only lists backups" } : system("changes backups and shadow copies");
    if (name === "wmic") return mentions(/^(call|create|delete|set)$/) || mentions(/^\/node:/) ? system("can change anything on the machine") : { risk: "safe", reason: "it only reads" };
    if (name === "wevtutil") return /^(qe|gl|el|gp|ep|gli|query-events|get-log|enum-logs)$/.test(low[0] ?? "") ? { risk: "safe", reason: "it only reads event logs" } : { risk: "risky", reason: "it changes event logs" };
    if (name === "dism") return mentions(/^\/get-/) ? { risk: "safe", reason: "it only reports" } : { risk: "risky", reason: "it changes parts of Windows" };
    if (name === "icacls" || name === "cacls" || name === "takeown" || name === "attrib") {
      if ((name === "icacls" || name === "attrib") && args.length <= 1) return { risk: "safe", reason: "it only shows permissions" };
      const target = name === "takeown" ? args.filter((_, i) => low[i - 1] === "/f") : args.filter((a) => !/^[-/+]/.test(a)).slice(0, 1);
      if (target.some((t) => /^[a-z]:\\?$/i.test(t) || this.ctx.scope?.floor.some((f) => inside(this.resolve(t), f)))) return system("changes who may use a whole drive or Outpost's own files");
      return this.writer(name, target, "risky", false);
    }
    if (name === "robocopy" || name === "xcopy") {
      const plain = args.filter((a) => !/^[-/]/.test(a));
      return worst({ risk: "risky", reason: `${name} can create, overwrite or delete many files` }, this.writer(name, mentions(/^\/(mir|purge|mov|move)$/) ? plain.slice(0, 2) : plain.slice(1, 2), "risky", false));
    }
    if (name === "curl") {
      const outs = args.filter((_, i) => /^(-o|--output)$/.test(args[i - 1] ?? ""));
      const sends = args.some((a) => /^(-d|--data.*|-F|--form.*|-T|--upload-file|--json|-K|--config)$/.test(a)) || args.some((a, i) => /^(-X|--request)$/.test(args[i - 1] ?? "") && !/^(get|head)$/i.test(a));
      let j: Judged = sends ? { risk: "risky", reason: "curl sends data to a site" } : this.reach(args.filter((a, i) => !a.startsWith("-") && !/^(-o|--output|-H|--header|-X|--request|-A|-w|-m|--max-time|--connect-timeout|--retry)$/.test(args[i - 1] ?? "")), name);
      if (args.some((a) => /^(-O|--remote-name)$/.test(a))) outs.push(".");
      for (const o of outs) j = worst(j, this.written(o));
      return j;
    }
    if (/^(ssh|scp|sftp|ftp|telnet|nc|ncat|bitsadmin|certutil)$/.test(name)) return { risk: "risky", reason: `${name} can connect to other machines or write files` };
    if (/^(winget|choco|scoop|msiexec|wusa)$/.test(name)) return name !== "msiexec" && /^(list|search|show|info|outdated)$/.test(verb) ? { risk: "safe", reason: "it only reports" } : { risk: "risky", reason: `${name} changes installed programs` };
    if (SAFE_NATIVE.has(name)) return { risk: "safe", reason: "it only reads" };
    if (INTERPRETERS.has(name) && !mentions(/^(-v|--version|-h|--help)$/) && (!args.length || args.every((a) => a.startsWith("-") && !/^-(c|e|m|p|r)$/i.test(a)))) {
      return system(fed ? "runs the code piped into it" : "with no script reads code Outpost can't see");
    }
    const v = classifyProgram({ program: /[\\/]/.test(program) ? name : program.replace(/\.(exe|cmd|bat)$/i, ""), args });
    if (v.risk === "safe") return v;
    for (const a of args) this.addHost(a);
    const outside = args.filter((a) => /[\\/]/.test(a) && !/^[-/]/.test(a) && !/:\/\//.test(a)).map((a) => this.resolve(a)).find((p) => !inside(this.ctx.root, p));
    if (outside) {
      const what = windowsCritical(outside);
      return what ? system(`acts on ${what} (${outside})`) : { risk: maxRisk(v.risk, "risky"), reason: `${name} works outside the working folder (${outside})` };
    }
    if (!inside(this.ctx.root, this.cwd)) return { risk: maxRisk(v.risk, "risky"), reason: `${v.reason}, run outside the working folder (${this.cwd})` };
    if (/^(npm|pnpm|yarn)$/.test(name) && mentions(/^(-g|--global)$/) || /^pip3?$/.test(name)) return { risk: maxRisk(v.risk, "risky"), reason: `${name} installs for the whole system` };
    return v;
  }

  private reach(urls: string[], name: string): Judged {
    if (!urls.length) return { risk: "risky", reason: `${name} reaches a site Outpost can't name` };
    const known = urls.map((u) => this.addHost(u)).every((ok) => ok === true);
    return known ? { risk: "safe", reason: `${name} only reads from allowed sites` } : { risk: "risky", reason: `${name} reaches a site that no rule allows` };
  }

  /** Note the host an argument names; true when a rule allows it, null when it names none. */
  private addHost(a: string): boolean | null {
    const m = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/]*@)?(\[[^\]]+\]|[^/:?#]+)/i.exec(a) ?? /^((?:[\w-]+\.)+[\w-]+)(?::\d+)?(?:\/|$)/.exec(a);
    if (!m || /^file:/i.test(a)) return null;
    const host = m[1]!.toLowerCase();
    this.hosts.add(host);
    return this.ctx.rules?.hostAllowed(host) ?? false;
  }
}

/** The scheduled task and service names Outpost uses, also when a wildcard would reach them. */
function reachesOutpost(name: string): boolean {
  return /outpost/i.test(name) || (/[*?[]/.test(name) && name !== "*" && globRegex(name.replace(/^.*\\/, "")).test("Outpost Agent"));
}

function globRegex(glob: string): RegExp {
  return new RegExp(`^${glob.replace(/[.+^${}()|\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`, "i");
}

/** Whether a path with wildcards could lead into `target` ("C:\ProgramData\Out*\x" into C:\ProgramData\Outpost). */
function globReaches(abs: string, target: string): boolean {
  if (!/[*?[]/.test(abs)) return false;
  const a = abs.split("\\");
  const t = target.replace(/\\+$/, "").split("\\");
  if (a.length < t.length || (a.length === t.length && a[a.length - 1] === "*")) return false;
  try {
    return t.every((seg, i) => globRegex(a[i]!).test(seg));
  } catch {
    return true; // a pattern Outpost can't read: the careful answer
  }
}

function worst(a: Judged | null, b: Judged): Judged {
  if (!a || "blocked" in b) return b;
  if ("blocked" in a) return a;
  return higher(b.risk, a.risk) ? b : a;
}

const show = (w: PsWord) => {
  const v = w.v.split(LIST).join(", ");
  return w.quoted && !w.block && /\s/.test(v) ? `'${v}'` : v;
};

function oneLine(s: string): string {
  const t = s.replace(/\s+/g, " ").trim();
  return t.length > 160 ? `${t.slice(0, 157)}...` : t;
}

/** Judge a whole PowerShell line. `env` gives the usual places ($env:ProgramData) their values. */
export function checkPowerShell(line: string, ctx: ShellContext, env: PsEnv = {}): ShellVerdict {
  return new PsJudge(ctx, env).run(line);
}

// ---------- copies and deletions, for the shell tool ----------

const REMOVERS = new Set(["remove-item", "move-item", "clear-content", "clear-item", "robocopy"]);
const CANT_MAKE = new Set(["remove-item", "set-location", "push-location", "pop-location", "get-childitem", "get-content", "get-item", "test-path", "write-output", "write-host"]);

/** The files a line's copies and moves read, as full paths, and whether an earlier part could make them. */
export function psCopySources(line: string, cwd: string, home: string, env: PsEnv = {}): Array<{ program: string; path: string; mayBeMade: boolean }> {
  const parsed = parsePowerShell(line, env);
  if (!parsed.ok) return [];
  const out: Array<{ program: string; path: string; mayBeMade: boolean }> = [];
  let here = cwd;
  let maker = false;
  const resolve = (p: string) => win.resolve(here, /^~[\\/]/.test(p) ? win.join(home, p.slice(2)) : p);
  for (const c of parsed.commands) {
    if (!c.words.length) continue;
    const name = psName(c.words[0]!.v);
    const words = c.words.slice(1);
    const b = bind(words);
    if (words.some((w) => w.vars)) {
      maker = true;
      continue;
    }
    if (name === "set-location" && b.positional[0]) here = resolve(b.positional[0]);
    if (name === "copy-item" || name === "move-item") {
      for (const s of sources(b)) if (!/[*?[]/.test(s) && !PROVIDER.test(s)) out.push({ program: name, path: resolve(s), mayBeMade: maker });
    }
    if (!CANT_MAKE.has(name)) maker = true;
  }
  return out;
}

/** The parts of a line that delete or move things away. */
export function psRemovingParts(line: string): string[] {
  const parsed = parsePowerShell(line);
  if (!parsed.ok) return [];
  return parsed.commands.filter((c) => c.words.length && REMOVERS.has(psName(c.words[0]!.v))).map((c) => c.words.map(show).join(" ").slice(0, 200));
}
