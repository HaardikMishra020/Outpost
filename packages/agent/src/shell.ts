/**
 * The shell tool's checker: a command line is split into its simple commands
 * (through pipes, &&, ||, ;, redirections, quotes and here-documents) and
 * every one is judged by fixed rules, never by the AI. The line is as risky as
 * its riskiest part; one blocked part blocks it all.
 *
 * What Outpost can't follow part by part (command substitution $(...) and
 * backticks, process substitution, subshells, if/for/while/case, a variable as
 * the program, code piped into a shell or interpreter, eval) is "critical":
 * it always asks, in every mode, with the reason on the card.
 *
 * This checker is what stands between the AI and a root shell, together with
 * the approvals people sign. It errs towards asking.
 */
import path from "node:path";
import { FLOOR_REASON, SECRET_REASON, criticalPath, slashed, inFloor, isSecretPath, mentionsMetadata, secretAllowed, within, type AccessScope } from "./access.js";
import { NORMAL, SAFE, classifyProgram, commandLine, programName } from "./commands.js";
import { isProtectedName } from "./guard.js";
import { RISK_ORDER, maxRisk, type Risk } from "./permissions.js";
import type { RuleSet, Subjects } from "./rules.js";

// ---------- parsing ----------

export type Redirect = { op: string; target: string };
export type SimpleCommand = {
  /** NAME=value before the program. */
  assigns: string[];
  words: string[];
  redirects: Redirect[];
  /** Arguments that use $VAR or ${...}: Outpost can't see their value. */
  vars: boolean;
  /** The program itself is a variable. */
  varProgram: boolean;
  /** How it joins the next one: |, &&, ||, ;, & or end. */
  next: string;
};
export type ParsedLine = { ok: true; commands: SimpleCommand[] } | { ok: false; reason: string };

const KEYWORDS = new Set(["if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac", "function", "select", "[[", "]]", "!", "coproc"]);

class Unparseable extends Error {}

/** Split a command line into simple commands. Never runs or expands anything. */
export function parseShell(line: string): ParsedLine {
  try {
    return { ok: true, commands: new Parser(line).parse() };
  } catch (err) {
    if (err instanceof Unparseable) return { ok: false, reason: err.message };
    throw err;
  }
}

type Tok = { t: "word"; v: string; vars: boolean; quoted: boolean } | { t: "op"; v: string } | { t: "redir"; v: string };

class Parser {
  private i = 0;
  private readonly heredocs: Array<{ delim: string; quoted: boolean; strip: boolean }> = [];

  constructor(private readonly s: string) {}

  parse(): SimpleCommand[] {
    const toks = this.tokens();
    const out: SimpleCommand[] = [];
    let cur: SimpleCommand = blank();
    const finish = (next: string) => {
      if (cur.words.length || cur.assigns.length || cur.redirects.length) {
        cur.next = next;
        out.push(cur);
      } else if (next !== ";" && next !== "\n" && next !== "end") {
        throw new Unparseable(`"${next}" with nothing before it`);
      }
      cur = blank();
    };
    for (let k = 0; k < toks.length; k++) {
      const tok = toks[k]!;
      if (tok.t === "op") {
        finish(tok.v === "\n" ? ";" : tok.v);
        continue;
      }
      if (tok.t === "redir") {
        const target = toks[k + 1];
        if (!target || target.t !== "word") throw new Unparseable(`a redirection (${tok.v}) without a target`);
        k++;
        if (target.vars) cur.vars = true;
        cur.redirects.push({ op: tok.v, target: target.v });
        continue;
      }
      if (!cur.words.length && !tok.quoted && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tok.v)) {
        cur.assigns.push(tok.v);
        if (tok.vars) cur.vars = true;
        continue;
      }
      if (!cur.words.length) {
        if (!tok.quoted && KEYWORDS.has(tok.v)) throw new Unparseable(`shell syntax (${tok.v}) that Outpost can't check part by part`);
        if (tok.vars) cur.varProgram = true;
      } else if (tok.vars) cur.vars = true;
      cur.words.push(tok.v);
    }
    finish("end");
    return out;
  }

  private tokens(): Tok[] {
    const s = this.s;
    const toks: Tok[] = [];
    while (this.i < s.length) {
      const c = s[this.i]!;
      if (c === " " || c === "\t") {
        this.i++;
        continue;
      }
      if (c === "\\" && s[this.i + 1] === "\n") {
        this.i += 2;
        continue;
      }
      if (c === "\n" || c === "\r") {
        if (c === "\r" && s[this.i + 1] === "\n") this.i++;
        this.i++;
        toks.push({ t: "op", v: "\n" });
        this.readHeredocs();
        continue;
      }
      if (c === "#") {
        while (this.i < s.length && s[this.i] !== "\n") this.i++;
        continue;
      }
      if (c === "(" || c === ")") throw new Unparseable("a subshell or group ( ... ) that Outpost can't check part by part");
      if (c === "`") throw new Unparseable("command substitution (backticks) that Outpost can't check");
      const two = s.slice(this.i, this.i + 2);
      if (two === "<(" || two === ">(") throw new Unparseable("process substitution that Outpost can't check");
      if (two === "&&" || two === "||" || two === "|&" || two === ";;") {
        if (two === ";;") throw new Unparseable("a case statement that Outpost can't check");
        toks.push({ t: "op", v: two === "|&" ? "|" : two });
        this.i += 2;
        continue;
      }
      if (c === "|" || c === ";") {
        toks.push({ t: "op", v: c });
        this.i++;
        continue;
      }
      // Redirections, with an optional file descriptor number before them.
      const redir = /^(\d*)(<<<|<<-|<<|>>|>&|<&|>\||&>>|&>|>|<)/.exec(s.slice(this.i));
      if (redir && (redir[1] === "" || this.atWordStart())) {
        const op = redir[2]!;
        this.i += redir[0].length;
        if (op === "<<" || op === "<<-") {
          const word = this.word();
          if (!word) throw new Unparseable("a here-document without an end word");
          this.heredocs.push({ delim: word.v, quoted: word.quoted, strip: op === "<<-" });
          toks.push({ t: "redir", v: op }, { t: "word", v: "(here-document)", vars: false, quoted: true });
          continue;
        }
        if ((op === ">&" || op === "<&") && /^\s*(\d+|-)/.test(s.slice(this.i))) {
          // 2>&1, >&2, <&-: between file descriptors, no file.
          this.i += /^\s*(\d+|-)/.exec(s.slice(this.i))![0].length;
          continue;
        }
        toks.push({ t: "redir", v: op });
        continue;
      }
      if (c === "&") {
        toks.push({ t: "op", v: "&" });
        this.i++;
        continue;
      }
      const word = this.word();
      if (!word) throw new Unparseable(`an unexpected "${c}"`);
      toks.push({ t: "word", v: word.v, vars: word.vars, quoted: word.quoted });
    }
    this.readHeredocs(true);
    return toks;
  }

  private atWordStart(): boolean {
    const prev = this.s[this.i - 1];
    return prev === undefined || /[\s;&|]/.test(prev);
  }

  /** One word: quotes joined, escapes taken literally, $VAR noted. Null at an operator. */
  private word(): { v: string; vars: boolean; quoted: boolean } | null {
    const s = this.s;
    while (s[this.i] === " " || s[this.i] === "\t") this.i++;
    let v = "";
    let vars = false;
    let quoted = false;
    let any = false;
    while (this.i < s.length) {
      const c = s[this.i]!;
      if (/[\s|&;<>()]/.test(c)) break;
      any = true;
      if (c === "'") {
        quoted = true;
        const end = s.indexOf("'", this.i + 1);
        if (end < 0) throw new Unparseable("an unclosed ' quote");
        v += s.slice(this.i + 1, end);
        this.i = end + 1;
        continue;
      }
      if (c === '"') {
        quoted = true;
        this.i++;
        while (this.i < s.length && s[this.i] !== '"') {
          const d = s[this.i]!;
          if (d === "\\" && /["\\$`\n]/.test(s[this.i + 1] ?? "")) {
            if (s[this.i + 1] !== "\n") v += s[this.i + 1];
            this.i += 2;
            continue;
          }
          if (d === "`") throw new Unparseable("command substitution (backticks) that Outpost can't check");
          if (d === "$") {
            if (s[this.i + 1] === "(") throw new Unparseable("command substitution $(...) that Outpost can't check");
            if (/[A-Za-z_{0-9@*#?!$-]/.test(s[this.i + 1] ?? "")) vars = true;
          }
          v += d;
          this.i++;
        }
        if (s[this.i] !== '"') throw new Unparseable('an unclosed " quote');
        this.i++;
        continue;
      }
      if (c === "\\") {
        v += s[this.i + 1] ?? "";
        this.i += 2;
        continue;
      }
      if (c === "`") throw new Unparseable("command substitution (backticks) that Outpost can't check");
      if (c === "$") {
        const n = s[this.i + 1] ?? "";
        if (n === "(") throw new Unparseable("command substitution $(...) that Outpost can't check");
        if (n === "'") {
          // $'...': ANSI-C quoting; escapes Outpost would have to decode.
          throw new Unparseable("$'...' quoting that Outpost can't check");
        }
        if (/[A-Za-z_{0-9@*#?!$-]/.test(n)) vars = true;
      }
      v += c;
      this.i++;
    }
    return any ? { v, vars, quoted } : null;
  }

  /** Bodies of here-documents start on the next line. Quoted end words keep them literal. */
  private readHeredocs(atEnd = false) {
    while (this.heredocs.length) {
      const h = this.heredocs.shift()!;
      if (atEnd && this.i >= this.s.length) throw new Unparseable(`a here-document whose end (${h.delim}) is missing`);
      let found = false;
      while (this.i < this.s.length) {
        const nl = this.s.indexOf("\n", this.i);
        const raw = this.s.slice(this.i, nl < 0 ? this.s.length : nl).replace(/\r$/, "");
        this.i = nl < 0 ? this.s.length : nl + 1;
        const line = h.strip ? raw.replace(/^\t+/, "") : raw;
        if (line === h.delim) {
          found = true;
          break;
        }
        if (!h.quoted && /[`$]/.test(line)) throw new Unparseable("a here-document that expands $ or backticks (quote its end word: <<'EOF')");
      }
      if (!found) throw new Unparseable(`a here-document whose end (${h.delim}) is missing`);
    }
  }
}

function blank(): SimpleCommand {
  return { assigns: [], words: [], redirects: [], vars: false, varProgram: false, next: "end" };
}

// ---------- judging ----------

export type ShellContext = {
  /** The working folder: what counts as inside. */
  root: string;
  /** Where the line starts (default: the working folder). */
  cwd?: string;
  /** HOME for the commands (for ~). */
  home: string;
  scope: AccessScope | null;
  rules?: RuleSet | null;
};

export type ShellVerdict =
  | { blocked: string }
  | {
      risk: Risk;
      reason: string;
      /** Each part with its own verdict, for the approval card. */
      parts: Array<{ line: string; risk: Risk; reason: string }>;
      subjects: Subjects;
    };

type Judged = { blocked: string } | { risk: Risk; reason: string };

const TOP_LEVEL = new Set(["/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64", "/opt", "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/usr", "/var", "/snap", "/mnt", "/media"]);

/** Programs whose every use is critical: users, sudo, firewall, disks, booting, the kernel. */
const CRITICAL_PROGRAMS: Record<string, string> = Object.fromEntries(
  [
    ["users and sudo", "useradd adduser usermod userdel deluser groupadd groupmod groupdel addgroup delgroup gpasswd passwd chpasswd chage visudo vipw vigr newusers pwck"],
    ["the firewall", "iptables-restore ip6tables-restore iptables-legacy firewall-cmd"],
    ["power", "reboot shutdown poweroff halt init telinit kexec"],
    ["disks", "fdisk gdisk cfdisk sfdisk sgdisk parted partprobe wipefs mkswap swapoff swapon mount umount losetup cryptsetup mdadm lvremove vgremove pvremove lvreduce lvresize lvcreate vgcreate pvcreate resize2fs tune2fs e2fsck fsck xfs_repair blkdiscard"],
    ["booting", "grub-install update-grub grub-mkconfig efibootmgr update-initramfs dracut"],
    ["the kernel", "modprobe rmmod insmod kexec sysctl"],
    ["networking", "netplan nmcli ifdown ifup ifconfig route dhclient resolvectl"],
    ["macOS' users, disks, network or protection", "dscl dseditgroup sysadminctl createhomedir diskutil hdiutil nvram bless csrutil spctl pfctl networksetup systemsetup scutil kextload kextunload kmutil fdesetup profiles security tccutil softwareupdate"],
    ["another root shell", "su pkexec doas chroot nsenter unshare machinectl"],
  ].flatMap(([what, names]) => names!.split(" ").map((n) => [n, what!])),
);

/** Services that keep the server reachable: stopping them is critical. */
const CRITICAL_UNITS = /^(ssh|sshd|openssh-server|networking|systemd-networkd|NetworkManager|systemd-resolved|ufw|firewalld|nftables|netfilter-persistent|iptables|dbus|systemd-logind|getty@.*|serial-getty@.*|cloud-init|systemd-journald)(\.service|\.socket)?$/;
const OUTPOST_UNITS = /^outpost(-agent)?(\.service)?$/;
/** Packages whose removal can make the server unreachable or unbootable. */
const CRITICAL_PACKAGES = /^(openssh-server|openssh-client|ssh|sudo|systemd|systemd-sysv|udev|network-manager|netplan\.io|ifupdown|ufw|iptables|nftables|linux-image.*|linux-generic.*|grub.*|shim.*|libc6|bash|dash|coreutils|util-linux|apt|dpkg|login|passwd|cloud-init|init|base-files)(:.*)?$/;

const SYSTEMCTL_SAFE = new Set(["status", "show", "cat", "is-active", "is-enabled", "is-failed", "is-system-running", "list-units", "list-unit-files", "list-timers", "list-sockets", "list-dependencies", "list-jobs", "list-machines", "help", "get-default", "--version", "--help"]);
const SYSTEMCTL_CRITICAL = new Set(["reboot", "poweroff", "halt", "kexec", "rescue", "emergency", "isolate", "set-default", "suspend", "hibernate", "hybrid-sleep", "suspend-then-hibernate", "switch-root", "soft-reboot"]);
const SYSTEMCTL_STOPPING = new Set(["stop", "disable", "mask", "kill", "restart", "try-restart", "reload-or-restart", "try-reload-or-restart", "edit", "revert", "set-property", "freeze", "clean", "link", "preset"]);

/** Read-only system programs, beyond the project-work list. */
const SYSTEM_SAFE = new Set([
  "ps", "free", "uptime", "w", "who", "id", "hostname", "lsblk", "lsof", "ss", "netstat", "findmnt", "blkid", "lscpu", "lsmem", "lspci", "lsusb", "vmstat", "iostat", "mpstat", "nproc",
  "getent", "groups", "last", "lastlog", "less", "more", "zcat", "zgrep", "bzcat", "xzcat", "md5sum", "sha1sum", "sha256sum", "sha512sum", "cksum", "test", "[", "printf", "printenv", "env",
  "cut", "tr", "column", "nl", "tac", "rev", "fold", "fmt", "paste", "join", "comm", "expand", "seq", "yes", "sleep", "hexdump", "od", "strings", "readlink", "whereis", "type", "dig", "nslookup", "host",
  "ping", "traceroute", "tracepath", "mtr", "lsattr", "getfacl", "ldd", "jq", "yq", "xmllint", "egrep", "fgrep", "rg", "ag", "locate",
  "dmesg", "ulimit", "pgrep", "top", "htop", "iotop", "uname", "arch",
]);
const EDITORS = new Set(["vi", "vim", "nvim", "nano", "emacs", "pico", "joe", "mcedit", "ed", "ex", "vipe"]);
const WRAPPERS = new Set(["sudo", "env", "nohup", "nice", "ionice", "timeout", "time", "stdbuf", "command", "exec", "builtin", "xargs", "flock", "chrt", "taskset", "unbuffer", "setsid"]);
const SHELL_PROGRAMS = new Set(["sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh", "busybox"]);
const INTERPRETER_PROGRAMS = new Set(["python", "python3", "py", "node", "deno", "bun", "ruby", "perl", "php", "lua", "Rscript", "awk-stdin"]);
/** Programs that change files: the paths they name are written. */
const WRITERS = new Set(["cp", "mv", "rm", "rmdir", "mkdir", "touch", "tee", "ln", "install", "truncate", "chmod", "chown", "chgrp", "chattr", "setfacl", "shred", "unlink", "rsync", "tar", "unzip", "gzip", "gunzip", "zip", "patch", "dd", "sed", "perl-i", "mkfifo", "mknod", "split", "csplit", "wget", "curl"]);
const NET_CLIENTS = new Set(["curl", "wget", "ssh", "scp", "sftp", "rsync", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "git"]);

/** Option values that are names to leave out, not paths to touch. */
const NAME_OPTIONS = /^--(exclude|exclude-dir|exclude-from|ignore|include|include-dir|filter|glob|iglob|type)(=|$)/;

/** Values of an argument that may be paths: the argument, "--opt=value", "key=value" (dd of=). */
function pathValues(arg: string): string[] {
  if (NAME_OPTIONS.test(arg)) return [];
  if (/^-/.test(arg)) return arg.includes("=") ? [arg.slice(arg.indexOf("=") + 1)] : [];
  if (/^[a-z]+=/.test(arg)) return [arg.slice(arg.indexOf("=") + 1)];
  return [arg];
}

function looksLikePath(v: string): boolean {
  return v.includes("/") || v.startsWith(".") || v.startsWith("~") || isProtectedName(v);
}

class Judge {
  private cwd: string;
  private readonly writes = new Set<string>();
  private readonly reads = new Set<string>();
  private readonly hosts = new Set<string>();
  private readonly commands: string[][] = [];
  private readonly parts: Array<{ line: string; risk: Risk; reason: string }> = [];

  constructor(private readonly ctx: ShellContext) {
    this.cwd = ctx.cwd ?? ctx.root;
  }

  run(line: string, depth = 0): ShellVerdict {
    if (line.length > 20_000) return { blocked: "the command line is longer than 20,000 characters" };
    if (/[\0]/.test(line)) return { blocked: "the command line contains a null byte" };
    if (mentionsMetadata(line)) return { blocked: "it names the cloud metadata service, which hands out the server's credentials: never reachable" };
    const parsed = parseShell(line);
    if (!parsed.ok) {
      this.parts.push({ line: oneLine(line), risk: "critical", reason: parsed.reason });
      return this.result();
    }
    if (!parsed.commands.length) return { blocked: "the command line is empty" };
    const list = parsed.commands;
    for (let k = 0; k < list.length; k++) {
      const c = list[k]!;
      if (c.next === "&") return { blocked: "background jobs (&) are not allowed: use start_process, or a systemd service for programs that must keep running" };
      const fed = k > 0 && list[k - 1]!.next === "|";
      const v = this.simple(c, fed, depth);
      if ("blocked" in v) return { blocked: `${oneLine(commandText(c))}: ${v.blocked}` };
      this.parts.push({ line: oneLine(commandText(c)), risk: v.risk, reason: v.reason });
    }
    return this.result();
  }

  private result(): ShellVerdict {
    let top = this.parts[0]!;
    for (const p of this.parts) if (RISK_ORDER.indexOf(p.risk) > RISK_ORDER.indexOf(top.risk)) top = p;
    return {
      risk: top.risk,
      reason: this.parts.length > 1 ? `${top.line}: ${top.reason}` : top.reason,
      parts: this.parts,
      subjects: { writes: [...this.writes], reads: [...this.reads], commands: this.commands, hosts: [...this.hosts] },
    };
  }

  private resolve(p: string): string {
    const expanded = p === "~" ? this.ctx.home : p.startsWith("~/") ? path.join(this.ctx.home, p.slice(2)) : p;
    return path.resolve(this.cwd, expanded);
  }

  /** The floor, secrets and protected names, for any path-like value. */
  private pathBlock(v: string): string | null {
    if (!looksLikePath(v) || /^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return null;
    const abs = this.resolve(v.replace(/[*?[].*$/, "") || ".");
    if (inFloor(this.ctx.scope, abs)) return FLOOR_REASON;
    if (secretAllowed(this.ctx.scope, abs)) return null;
    if (v.split("/").some((seg) => seg && isProtectedName(seg))) return `it names a protected file or folder (${v}): ${SECRET_REASON}`;
    if (isSecretPath(abs)) return SECRET_REASON;
    const denied = this.ctx.rules?.denied(abs, false);
    if (denied) return `an admin rule denies it (${denied.text})`;
    return null;
  }

  /** A path the command changes: critical place, outside the working folder, or inside. */
  private written(v: string): Judged {
    if (/^\/dev\/(null|stdout|stderr|fd\/\d+|tty)$/.test(v)) return { risk: "safe", reason: "" };
    const abs = this.resolve(v);
    this.writes.add(abs);
    const denied = this.ctx.rules?.denied(abs, true);
    if (denied) return { blocked: `an admin rule denies it (${denied.text})` };
    const what = criticalPath(abs);
    if (what) return { risk: "critical", reason: `it changes ${what} (${abs})` };
    if (!within(this.ctx.root, abs)) return { risk: "risky", reason: `it changes files outside the working folder (${abs})` };
    return { risk: "normal", reason: "it changes files in the working folder" };
  }

  private simple(c: SimpleCommand, fed: boolean, depth: number): Judged {
    for (const a of c.assigns) {
      const b = this.pathBlock(a.slice(a.indexOf("=") + 1));
      if (b) return { blocked: b };
    }
    if (c.varProgram) return { risk: "critical", reason: "the program is a variable, so Outpost can't tell what runs" };
    let risk: Risk = "safe";
    let reason = c.assigns.length && !c.words.length ? "it only sets a shell variable" : "";
    const bump = (j: Judged): Judged | null => {
      if ("blocked" in j) return j;
      if (RISK_ORDER.indexOf(j.risk) > RISK_ORDER.indexOf(risk)) {
        risk = j.risk;
        reason = j.reason;
      }
      return null;
    };

    for (const r of c.redirects) {
      if (r.target === "(here-document)") continue;
      const b = this.pathBlock(r.target.startsWith("/") || r.target.startsWith(".") ? r.target : `./${r.target}`);
      if (b) return { blocked: b };
      if (r.op === "<" || r.op === "<<<") this.reads.add(this.resolve(r.target));
      else {
        const hit = bump(this.written(r.target));
        if (hit) return hit;
      }
    }
    if (!c.words.length) return { risk, reason: reason || "only redirections" };

    const v = this.program(c.words, fed, depth);
    if ("blocked" in v) return v;
    const hit = bump(v);
    if (hit) return hit;
    if (c.vars && RISK_ORDER.indexOf(risk) < RISK_ORDER.indexOf("risky")) {
      risk = "risky";
      reason = "it uses shell variables, so Outpost can't see the exact values";
    }
    return { risk, reason };
  }

  /** One program and its arguments, after wrappers (sudo, env, nohup...) are taken off. */
  private program(words: string[], fed: boolean, depth: number): Judged {
    for (const w of words) {
      for (const val of pathValues(w)) {
        const b = this.pathBlock(val);
        if (b) return { blocked: b };
      }
    }
    let ws = words;
    let floorRisk: Judged | null = null;
    // Take off wrappers; what they run is judged instead.
    for (let guard = 0; guard < 6; guard++) {
      const name = programName(ws[0]!);
      if (!WRAPPERS.has(name)) break;
      const inner = unwrap(name, ws);
      if ("blocked" in inner) return inner;
      if (inner.note) floorRisk = maxJudged(floorRisk, { risk: inner.note.risk, reason: inner.note.reason });
      if (!inner.rest.length) return name === "xargs" ? { risk: "risky", reason: "xargs runs a command on its input" } : name === "sudo" ? { risk: "critical", reason: "it opens a root shell" } : { risk: "safe", reason: `${name} with nothing to run` };
      ws = inner.rest;
      if (name === "xargs") floorRisk = maxJudged(floorRisk, { risk: "risky", reason: "xargs adds arguments Outpost can't see" });
    }
    const name = programName(ws[0]!);
    const args = ws.slice(1);
    this.commands.push([name, ...args]);
    const j = this.byName(name, ws[0]!, args, fed, depth);
    if ("blocked" in j) return j;
    return maxJudged(floorRisk, j)!;
  }

  private byName(name: string, program: string, args: string[], fed: boolean, depth: number): Judged {
    const verb = args.find((a) => !a.startsWith("-")) ?? "";
    const mentions = (re: RegExp) => args.some((a) => re.test(a));

    if (EDITORS.has(name)) return { blocked: `${name} is an interactive editor and can't be used here: change files with the file tools (edit_file, write_file)` };
    if (CRITICAL_PROGRAMS[name]) return { risk: "critical", reason: `${name} changes ${CRITICAL_PROGRAMS[name]}` };
    if (/^mkfs(\..*)?$/.test(name)) return { risk: "critical", reason: `${name} formats a disk` };

    // Outpost itself.
    if ((name === "kill" || name === "pkill" || name === "killall") && mentions(/outpost|^node$/i)) {
      return { blocked: "it would stop Outpost's own agent, which it never does" };
    }
    if (name === "systemctl" || name === "service") return this.systemctl(name, args);
    if (name === "launchctl") return this.launchctl(verb, args);

    // Shells and interpreters: what they run must be visible.
    if (SHELL_PROGRAMS.has(name)) {
      const c = args.indexOf("-c");
      if (c >= 0 && args[c + 1] !== undefined) {
        if (depth >= 2) return { risk: "critical", reason: "shells inside shells, deeper than Outpost follows" };
        const inner = new Judge({ ...this.ctx, root: this.ctx.root });
        inner.cwd = this.cwd;
        const v = inner.run(args[c + 1]!, depth + 1);
        if ("blocked" in v) return v;
        for (const w of v.subjects.writes ?? []) this.writes.add(w);
        for (const h of v.subjects.hosts ?? []) this.hosts.add(h);
        this.commands.push(...(v.subjects.commands ?? []));
        return { risk: v.risk, reason: v.reason };
      }
      const script = args.find((a) => !a.startsWith("-"));
      if (!script && args.length && args.every((a) => /^--?(version|help)$/.test(a))) return { risk: "safe", reason: `${name} only prints its version or help` };
      if (!script) return { risk: "critical", reason: fed ? "it pipes text into a shell, which runs it as commands" : `${name} with no command reads commands Outpost can't see` };
      return { risk: "risky", reason: `it runs the script ${script}, which Outpost can't check line by line` };
    }
    if (INTERPRETER_PROGRAMS.has(name) && !args.some((a) => /^-(V|-version|h|-help)$/.test(a))) {
      if (!args.length || args.every((a) => a === "-" || (a.startsWith("-") && !/^-(c|e|m|p|r|E)$/.test(a)))) {
        return { risk: "critical", reason: fed ? `it pipes code into ${name}, which runs it` : `${name} with no script reads code Outpost can't see` };
      }
    }
    if (name === "nginx" || name === "apachectl" || name === "apache2ctl" || name === "httpd") {
      if (mentions(/^(-t|-T|-v|-V|-S|configtest|-M)$/) && !mentions(/^-s$/)) return { risk: "safe", reason: `${name} only checks its configuration` };
    }
    if (name === "eval" || name === "source" || name === ".") {
      return name === "eval" ? { risk: "critical", reason: "eval runs text as commands" } : { risk: "risky", reason: `it runs the commands in ${args[0] ?? "a file"}` };
    }

    if (name === "rm" || name === "rmdir" || name === "shred" || name === "unlink") return this.remove(name, args);
    if (name === "chmod" || name === "chown" || name === "chgrp") {
      const recursive = mentions(/^-[a-zA-Z]*R|^--recursive$/);
      const targets = args.filter((a) => !a.startsWith("-")).slice(1);
      if (recursive && targets.some((t) => TOP_LEVEL.has(slashed(this.resolve(t))))) return { risk: "critical", reason: `${name} -R on a whole system folder` };
      return this.writer(name, targets, "risky");
    }
    if (name === "dd") {
      const of = args.find((a) => a.startsWith("of="));
      if (of && /^of=\/dev\//.test(of) && !/^of=\/dev\/null$/.test(of)) return { risk: "critical", reason: "dd writes to a device" };
      return of ? this.writer(name, [of.slice(3)], "risky") : { risk: "safe", reason: "dd only reads" };
    }
    if (name === "ip") {
      const changes = mentions(/^(add|del|delete|set|flush|change|replace|append|prepend|save|restore)$/);
      return changes ? { risk: "critical", reason: "ip changes the network setup" } : { risk: "safe", reason: "ip only shows the network setup" };
    }
    if (name === "ufw" || name === "iptables" || name === "ip6tables" || name === "nft") {
      const reads = name === "ufw" ? verb === "status" || verb === "app" : name === "nft" ? verb === "list" : mentions(/^(-L|-S|--list|--list-rules|-nL|-nvL|-vnL|-Ln)$/) && !mentions(/^-(A|D|I|R|F|X|N|P|Z)$|^--(append|delete|insert|replace|flush|policy)/);
      return reads ? { risk: "safe", reason: `${name} only shows the firewall` } : { risk: "critical", reason: `${name} changes the firewall` };
    }
    if (name === "journalctl") {
      return mentions(/^--(vacuum|rotate|flush|sync|relinquish|setup-keys)/) ? { risk: "risky", reason: "it changes the system journal" } : { risk: "safe", reason: "it only reads the system journal" };
    }
    if (name === "apt" || name === "apt-get" || name === "aptitude" || name === "apt-cache") return this.apt(name, verb, args);
    if (name === "dpkg") {
      if (mentions(/^(-l|-L|-s|-S|-p|--list|--listfiles|--status|--search|--print-avail|--print-architecture|--get-selections|--audit|-C|--compare-versions)$/)) return { risk: "safe", reason: "dpkg only reports packages" };
      if (mentions(/^(-r|-P|--remove|--purge)$/) && args.some((a) => CRITICAL_PACKAGES.test(a))) return { risk: "critical", reason: "it removes a package the server needs to stay reachable" };
      return { risk: "risky", reason: "dpkg changes installed packages" };
    }
    if (name === "snap" || name === "flatpak") return verb === "list" || verb === "info" || verb === "find" ? { risk: "safe", reason: `${name} only reports` } : { risk: "risky", reason: `${name} ${verb} changes installed software` };
    if (name === "docker" || name === "podman") return this.docker(name, verb, args);
    if (name === "crontab") return mentions(/^-l$/) ? { risk: "safe", reason: "it only lists the schedule" } : { risk: "risky", reason: "it changes scheduled jobs" };
    if (name === "hostnamectl" || name === "timedatectl" || name === "localectl" || name === "loginctl") {
      return !verb || verb === "status" || verb.startsWith("show") || verb.startsWith("list") ? { risk: "safe", reason: `${name} only reports` } : { risk: "risky", reason: `${name} ${verb} changes system settings` };
    }
    if (name === "kill" || name === "pkill" || name === "killall") {
      if (args.some((a) => a === "1" || a === "-1")) return { risk: "critical", reason: "it signals every process, or the init system" };
      return { risk: "risky", reason: "it stops processes" };
    }
    if (name === "curl" || name === "wget") return this.fetch(name, args);
    if (NET_CLIENTS.has(name) && name !== "git") {
      for (const a of args) this.addHost(a, true);
      return { risk: "risky", reason: `${name} connects to other machines` };
    }
    if (name === "git") {
      for (const a of args) if (/:\/\/|^[\w.-]+@[\w.-]+:/.test(a)) this.addHost(a, false);
      const v = classifyProgram({ program, args });
      return v.risk === "safe" ? v : this.writerWithin(name, args, v);
    }
    if (name === "sed") {
      const inPlace = mentions(/^(-i|--in-place)/) || mentions(/^-[a-zA-Z]*i/);
      if (!inPlace) return /(^|[;}\s/])[wWe]\s/.test(args.join(" ")) ? { risk: "risky", reason: "sed with w or e can write files or run commands" } : { risk: "safe", reason: "sed only prints" };
      return this.writer(name, fileArgs(args.slice(1)), "normal");
    }
    if (name === "awk" || name === "gawk" || name === "mawk") {
      return /system\s*\(|\|\s*"|>\s*"|getline/.test(args.join(" ")) ? { risk: "risky", reason: `${name} with system() or redirection can run commands or write files` } : { risk: "safe", reason: `${name} only prints` };
    }
    if (name === "find") {
      return mentions(/^-(exec|execdir|ok|okdir|delete|fprint|fprintf|fls)$/) ? { risk: "risky", reason: "find with -exec or -delete can run commands or delete" } : { risk: "safe", reason: "it only reads" };
    }
    if (name === "tee") return this.writer(name, args.filter((a) => !a.startsWith("-")), "normal");
    if (name === "cd") {
      const to = args[0] ?? this.ctx.home;
      this.cwd = this.resolve(to);
      return { risk: "safe", reason: "it changes folder" };
    }
    if (SAFE.has(name) || SYSTEM_SAFE.has(name)) {
      if (name === "env" || name === "printenv") return { risk: "safe", reason: "it shows the command's own environment (Outpost's settings are not in it)" };
      return { risk: "safe", reason: "it only reads" };
    }
    if (NORMAL.has(name) || WRITERS.has(name)) {
      const targets = name === "cp" || name === "install" || name === "ln" || name === "rsync"
        ? lastPath(args)
        : name === "mv" ? args.filter((a) => !a.startsWith("-")) : args.filter((a) => !a.startsWith("-"));
      if (name === "rsync") for (const a of args) this.addHost(a, true);
      if (name === "tar" || name === "unzip" || name === "zip" || name === "gzip" || name === "gunzip") return { risk: "risky", reason: `${name} can create or overwrite many files` };
      return this.writer(name, targets, "normal");
    }
    // Interpreters running a script, package managers for projects, test runners: the project rules.
    const v = classifyProgram({ program, args });
    if ((name === "pip" || name === "pip3") && !program.includes("/") && v.risk === "normal") return { risk: "risky", reason: "pip installs into the system's Python; use a venv in the project" };
    if ((name === "npm" || name === "pnpm" || name === "yarn") && mentions(/^(-g|--global)$/)) return { risk: "risky", reason: `${name} installs for the whole system` };
    return this.writerWithin(name, args, v);
  }

  /** A project-rule verdict, raised when the program or its paths are outside the working folder. */
  private writerWithin(name: string, args: string[], v: { risk: Risk; reason: string }): Judged {
    if (v.risk === "safe") return v;
    const outside = args.filter((a) => !a.startsWith("-") && looksLikePath(a) && !/:\/\//.test(a)).map((a) => this.resolve(a)).find((p) => !within(this.ctx.root, p));
    if (outside) {
      const what = criticalPath(outside);
      if (what) return { risk: "critical", reason: `${name} acts on ${what} (${outside})` };
      return { risk: maxRisk(v.risk, "risky"), reason: `${name} works outside the working folder (${outside})` };
    }
    if (!within(this.ctx.root, this.cwd)) return { risk: maxRisk(v.risk, "risky"), reason: `${v.reason}, run outside the working folder (${this.cwd})` };
    return v;
  }

  private writer(name: string, targets: string[], atLeast: Risk): Judged {
    let out: Judged = { risk: atLeast, reason: atLeast === "normal" ? `${name} changes files in the working folder` : `${name} changes files` };
    if (!within(this.ctx.root, this.cwd) && !targets.length) out = { risk: maxRisk(atLeast, "risky"), reason: `${name} changes files outside the working folder (${this.cwd})` };
    for (const t of targets) {
      if (/^[\w.-]+@?[\w.-]*:/.test(t) && !t.startsWith("/")) continue; // a remote rsync/scp target
      const j = this.written(t);
      if ("blocked" in j) return j;
      out = maxJudged(out, { risk: maxRisk(j.risk, atLeast), reason: j.risk === "normal" ? (out as { reason: string }).reason : j.reason })!;
    }
    return out;
  }

  private remove(name: string, args: string[]): Judged {
    const targets = args.filter((a) => !a.startsWith("-"));
    const recursive = name === "rm" && args.some((a) => /^-[a-zA-Z]*[rR]|^--recursive$/.test(a));
    for (const t of targets) {
      // "x/*" empties x: as bad as deleting x itself.
      const abs = this.resolve(t.endsWith("/*") ? t.slice(0, -2) || "/" : t);
      if (recursive && (TOP_LEVEL.has(slashed(abs)) || abs === this.ctx.home)) {
        return { risk: "critical", reason: `it deletes a whole system folder (${abs})` };
      }
    }
    const j = this.writer(name, targets, "risky");
    if ("blocked" in j) return j;
    return { risk: j.risk, reason: j.risk === "critical" ? j.reason : `it deletes files${targets.some((t) => !within(this.ctx.root, this.resolve(t))) ? " outside the working folder" : ""}` };
  }

  private systemctl(name: string, args: string[]): Judged {
    const words = args.filter((a) => !a.startsWith("-"));
    // service <unit> <verb>; systemctl <verb> <units...>
    const verb = name === "service" ? (words[1] ?? "status") : (words[0] ?? "list-units");
    const units = name === "service" ? words.slice(0, 1) : words.slice(1);
    if (name === "service" && (words[0] === "--status-all" || args.includes("--status-all"))) return { risk: "safe", reason: "it only lists services" };
    if (SYSTEMCTL_SAFE.has(verb)) return { risk: "safe", reason: `${name} ${verb} only reports` };
    if (units.some((u) => OUTPOST_UNITS.test(u))) return { blocked: "that is Outpost's own service, which it never stops or changes" };
    if (SYSTEMCTL_CRITICAL.has(verb)) return { risk: "critical", reason: `${name} ${verb} restarts or stops the whole server` };
    if (SYSTEMCTL_STOPPING.has(verb) && units.some((u) => CRITICAL_UNITS.test(u))) {
      return { risk: "critical", reason: `${verb} ${units.join(" ")} can cut off access to the server` };
    }
    return { risk: "risky", reason: `${name} ${verb} changes running services` };
  }

  /** macOS' services. */
  private launchctl(verb: string, args: string[]): Judged {
    if (["list", "print", "print-disabled", "blame", "dumpstate", "help", "version", "hostinfo"].includes(verb)) return { risk: "safe", reason: "launchctl only reports" };
    if (args.some((a) => /outpost/i.test(a))) return { blocked: "that is Outpost's own service, which it never stops or changes" };
    if (["reboot", "bootout", "config", "setenv", "unsetenv", "bsexec", "asuser", "submit"].includes(verb) || args.some((a) => /com\.apple|com\.openssh/.test(a))) return { risk: "critical", reason: `launchctl ${verb} can stop macOS' own services` };
    return { risk: "risky", reason: `launchctl ${verb} changes running services` };
  }

  private apt(name: string, verb: string, args: string[]): Judged {
    if (name === "apt-cache" || ["list", "show", "search", "policy", "depends", "rdepends", "changelog", "showsrc", "madison", "--version", "-v", "help"].includes(verb)) {
      return { risk: "safe", reason: `${name} only reports packages` };
    }
    if (verb === "update") return { risk: "normal", reason: "it refreshes the package lists from the mirrors" };
    if (["remove", "purge", "autoremove", "autopurge"].includes(verb) && args.some((a) => CRITICAL_PACKAGES.test(a))) {
      return { risk: "critical", reason: "it removes a package the server needs to stay reachable or boot" };
    }
    return { risk: "risky", reason: `${name} ${verb} changes installed packages` };
  }

  private docker(name: string, verb: string, args: string[]): Judged {
    const sub = args.filter((a) => !a.startsWith("-"));
    const readVerbs = new Set(["ps", "images", "logs", "inspect", "version", "info", "top", "port", "diff", "history", "stats", "events", "search"]);
    if (readVerbs.has(verb) || (["network", "volume", "image", "container", "compose", "system"].includes(verb) && ["ls", "list", "inspect", "ps", "logs", "config", "df", "images", "top"].includes(sub[1] ?? ""))) {
      return { risk: "safe", reason: `${name} ${verb} only reports` };
    }
    const hostRoot = args.some((a, i) => (a === "-v" || a === "--volume" || a === "--mount") && /^(\/|source=\/|src=\/)(:|,|$)/.test(args[i + 1] ?? "")) || args.some((a) => /^(-v|--volume=)\/:/.test(a));
    if (args.includes("--privileged") || hostRoot || args.some((a) => /^--(pid|ipc|userns|cgroupns)=host$/.test(a))) {
      return { risk: "critical", reason: "it gives a container the host's whole system" };
    }
    return { risk: "risky", reason: `${name} ${verb} changes containers or images` };
  }

  private fetch(name: string, args: string[]): Judged {
    const out: string[] = [];
    let unknownHost = false;
    let sends = false;
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      const takesOut = name === "curl" ? /^(-o|--output)$/.test(a) : /^(-O|--output-document|-P|--directory-prefix)$/.test(a);
      if (takesOut) {
        const t = args[i + 1];
        if (t && t !== "-") out.push(t);
        i++;
        continue;
      }
      if (/^--output(-document)?=/.test(a)) {
        out.push(a.slice(a.indexOf("=") + 1));
        continue;
      }
      if (/^(-d|--data.*|-F|--form.*|-T|--upload-file|--post-data|--post-file|--body-data|--body-file|--json)$/.test(a) || /^-X$/.test(a) && /^(POST|PUT|PATCH|DELETE)$/i.test(args[i + 1] ?? "")) sends = true;
      if (a.startsWith("-")) continue;
      if (!this.addHost(a, false)) unknownHost = true;
    }
    if (name === "curl" && args.some((a) => a === "-O" || a === "--remote-name")) out.push(".");
    if (name === "wget" && !out.length) out.push(".");
    if (sends) return { risk: "risky", reason: `${name} sends data to a site` };
    let j: Judged = unknownHost ? { risk: "risky", reason: `${name} reaches a site that no rule allows` } : { risk: "safe", reason: `${name} only reads from allowed sites` };
    for (const o of out) {
      const w = this.written(o);
      if ("blocked" in w) return w;
      j = maxJudged(j, w.risk === "normal" ? { risk: "normal", reason: `${name} downloads into the working folder` } : w)!;
    }
    return j;
  }

  /** Note the host an argument names; true when a rule allows it. */
  private addHost(a: string, sshStyle: boolean): boolean {
    let host: string | null = null;
    const url = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/]*@)?(\[[^\]]+\]|[^/:?#]+)/i.exec(a);
    if (url) host = url[1]!;
    else if (sshStyle || /^[\w.-]+@[\w.-]+:/.test(a)) {
      const m = /^(?:[\w.-]+@)?([\w.-]+\.[\w.-]+|[\w-]+):(?!\/\/)/.exec(a);
      if (m && !a.startsWith("/") && !a.startsWith(".")) host = m[1]!;
    } else if (/^[\w-]+(\.[\w-]+)+(:\d+)?(\/|$)/.test(a)) host = a.split(/[/:]/)[0]!;
    if (!host) return true;
    host = host.toLowerCase();
    this.hosts.add(host);
    return this.ctx.rules?.hostAllowed(host) ?? false;
  }
}

function unwrap(name: string, ws: string[]): { rest: string[]; note?: { risk: Risk; reason: string } } | { blocked: string } {
  const args = ws.slice(1);
  let i = 0;
  let note: { risk: Risk; reason: string } | undefined;
  switch (name) {
    case "sudo":
      while (i < args.length && args[i]!.startsWith("-")) {
        const f = args[i]!;
        if (f === "-i" || f === "-s" || f === "--login" || f === "--shell") return { rest: [], note: { risk: "critical", reason: "it opens a root shell" } };
        if (/^-[ugCDrthp]$|^--(user|group|chdir|close-from|role|type|host|prompt)$/.test(f)) {
          if (f === "-u" || f === "--user") note = { risk: "risky", reason: `it runs as another user (${args[i + 1]})` };
          i += 2;
        } else if (f === "--") {
          i++;
          break;
        } else i++;
      }
      break;
    case "env":
      while (i < args.length && (args[i]!.startsWith("-") || /^[A-Za-z_]\w*=/.test(args[i]!))) {
        if (/^(-u|--unset|-C|--chdir|-S|--split-string)$/.test(args[i]!)) {
          if (args[i] === "-S" || args[i] === "--split-string") return { blocked: "env -S splits a string into a command Outpost can't check" };
          i += 2;
        } else i++;
      }
      break;
    case "nice":
    case "ionice":
    case "chrt":
    case "taskset":
    case "stdbuf":
    case "flock":
      while (i < args.length && args[i]!.startsWith("-")) i += /^-(n|c|p|o|e|i|w)$/.test(args[i]!) ? 2 : 1;
      if (name === "chrt" || name === "taskset" || name === "flock") i++; // priority / mask / lock file
      break;
    case "timeout":
      while (i < args.length && args[i]!.startsWith("-")) i += /^-(s|k)$/.test(args[i]!) ? 2 : 1;
      i++; // the duration
      break;
    case "xargs":
      while (i < args.length && args[i]!.startsWith("-")) i += /^-(a|d|E|e|I|i|L|l|n|P|s)$/.test(args[i]!) ? 2 : 1;
      break;
    default:
      while (i < args.length && args[i]!.startsWith("-")) i++;
  }
  return { rest: args.slice(i), note };
}

function maxJudged(a: Judged | null, b: Judged): Judged | null {
  if ("blocked" in b) return b;
  if (!a) return b;
  if ("blocked" in a) return a;
  return RISK_ORDER.indexOf(b.risk) > RISK_ORDER.indexOf(a.risk) ? b : a;
}

/** The files a sed -i edits: arguments after the script. */
function fileArgs(args: string[]): string[] {
  const plain = args.filter((a) => !a.startsWith("-"));
  return args.some((a) => a === "-e" || a === "-f" || a.startsWith("--expression")) ? plain : plain.slice(1);
}

function lastPath(args: string[]): string[] {
  const plain = args.filter((a) => !a.startsWith("-"));
  const t = args.findIndex((a) => a === "-t" || a === "--target-directory");
  if (t >= 0 && args[t + 1]) return [args[t + 1]!];
  return plain.length ? [plain[plain.length - 1]!] : [];
}

function commandText(c: SimpleCommand): string {
  const words = commandLine({ program: c.words[0] ?? "", args: c.words.slice(1) });
  return [...c.assigns, c.words.length ? words : "", ...c.redirects.map((r) => `${r.op} ${r.target}`)].filter(Boolean).join(" ");
}

function oneLine(s: string): string {
  const t = s.replace(/\s+/g, " ").trim();
  return t.length > 160 ? `${t.slice(0, 157)}...` : t;
}

/** Judge a whole command line. */
export function checkShell(line: string, ctx: ShellContext): ShellVerdict {
  return new Judge(ctx).run(line);
}
