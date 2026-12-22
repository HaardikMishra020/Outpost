"use client";

import type { ChangedFile, PermissionMode, ReplyProof, Step, TaskProgress } from "@outpost/shared";
import { useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent } from "react";
import { FilesPanel } from "./FilesPanel";
import { Beacon, FileIcon, FolderIcon, MenuIcon, SearchIcon, SendIcon, UndoIcon, WandIcon } from "./icons";
import { Nav } from "./Nav";
import { Select } from "./Select";
import { api, formatTokens, modeAllowed, useOutpost, type Approval } from "./useOutpost";

const EXAMPLES = [
  { text: "What is in the folder?", icon: <FolderIcon size={22} /> },
  { text: "Create notes/todo.md with a short checklist for this week", icon: <FileIcon size={22} /> },
  { text: "Find all .md files", icon: <SearchIcon size={22} /> },
  { text: "Rename notes/todo.md to notes/week-1.md", icon: <FileIcon size={22} /> },
];

const STEP_ICON: Record<Step["kind"], string> = {
  thinking: "…",
  tool_call: "▸",
  tool_ok: "✓",
  tool_error: "✕",
  blocked: "⛔",
  invalid_reply: "↻",
  retry: "↻",
  auto: "»",
  mode: "◆",
  check: "↺",
  note: "≡",
};

const MODE_INFO: Record<PermissionMode, { label: string; hint: string }> = {
  plan: { label: "Plan only", hint: "Reads, then proposes a plan; changes nothing" },
  ask: { label: "Ask every time", hint: "Asks before every change" },
  risky: { label: "Ask for risky only", hint: "Asks for deletes and changes that can't be undone" },
  auto: { label: "Auto", hint: "Runs without asking, then switches back" },
};

/** Minutes until Auto ends, at least 1. */
const minutesLeft = (iso: string | null) => (iso ? Math.max(1, Math.ceil((Date.parse(iso) - Date.now()) / 60_000)) : 0);

export default function Home() {
  const o = useOutpost();
  const [text, setText] = useState("");
  const [menuOpen, setMenuOpen] = useState(false);
  const [filesOpen, setFilesOpen] = useState(false);
  // Refresh the file panel after every reply, so changes show up.
  const replies = o.items.filter((i) => i.type === "reply" || (i.type === "change" && i.undone)).length;
  const endRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  // The message box grows with its text up to its CSS max-height, then scrolls inside.
  useLayoutEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    el.style.height = "auto";
    const max = parseFloat(getComputedStyle(el).maxHeight) || Infinity;
    el.style.height = `${Math.min(el.scrollHeight, max)}px`;
    el.style.overflowY = el.scrollHeight > max ? "auto" : "hidden";
  }, [text]);

  // Files link from the other pages: /?files opens the panel.
  useEffect(() => {
    if (new URLSearchParams(window.location.search).has("files")) setFilesOpen(true);
  }, []);

  // Braces matter: scrollIntoView can return a Promise, which React would take as a cleanup function.
  // A command's live output box grows until its height limit (about 16 lines): follow it while it does.
  const last = o.items[o.items.length - 1];
  const growing = last?.type === "output" ? Math.min(16, last.text.split("\n").length) : 0;
  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [o.items.length, growing]);

  const canSend = o.connection === "open" && !o.busy && text.trim().length > 0;

  // Re-render every 15 s while in Auto, so the time left stays current.
  const [, tick] = useState(0);
  useEffect(() => {
    if (o.mode.mode !== "auto" || !o.mode.autoUntil) return;
    const t = setInterval(() => tick((n) => n + 1), 15_000);
    return () => clearInterval(t);
  }, [o.mode.mode, o.mode.autoUntil]);

  const max = o.workspace?.maxMode ?? "ask";
  const notAllowed = "Not allowed in this workspace (an admin sets the limit)";
  const inAuto = o.mode.mode === "auto";
  const modeValue = inAuto ? (o.current ? "auto" : `auto:${"minutes" in o.mode ? o.mode.minutes : 30}`) : o.mode.mode;
  const modeOptions = [
    ...(["plan", "ask", "risky"] as const).map((m) => ({
      value: m,
      label: MODE_INFO[m].label,
      hint: modeAllowed(m, max) ? MODE_INFO[m].hint : notAllowed,
      disabled: !modeAllowed(m, max),
    })),
    // While Auto runs in a conversation, it shows with its time left; picking a duration starts it again.
    ...(inAuto && o.current ? [{ value: "auto", label: `Auto · ${minutesLeft(o.mode.autoUntil)} min left`, hint: MODE_INFO.auto.hint }] : []),
    ...[15, 30, 60].map((n) => ({
      value: `auto:${n}`,
      label: `Auto for ${n === 60 ? "1 hour" : `${n} minutes`}`,
      hint: modeAllowed("auto", max) ? MODE_INFO.auto.hint : notAllowed,
      disabled: !modeAllowed("auto", max),
    })),
  ];
  const submit = () => {
    if (!canSend) return;
    if (o.instruct(text.trim())) setText("");
  };
  const onKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      submit();
    }
  };
  const [notice, setNotice] = useState<string | null>(null);
  const act = async (fn: () => Promise<unknown>) => {
    setNotice(null);
    try {
      await fn();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : String(err));
    }
  };
  const rename = () => {
    if (!o.current) return;
    const title = window.prompt("Name this conversation:", o.current.title)?.trim();
    if (title) void act(() => api("PATCH", `/api/conversations/${o.current!.id}`, { title }));
  };
  const remove = () => {
    if (!o.current) return;
    const ok = window.confirm(`Delete "${o.current.title}" for good? This cannot be undone.`);
    if (ok) void act(() => api("DELETE", `/api/conversations/${o.current!.id}`));
  };
  const openConversation = (id: string) => {
    o.open(id);
    setMenuOpen(false);
  };
  const startNew = () => {
    o.newConversation();
    setMenuOpen(false);
    inputRef.current?.focus();
  };

  const gatewayState = !o.gateway ? "wait" : o.gateway.usable ? "ok" : "bad";

  const files = filesOpen && !!o.workspace;
  const toggleFiles = () => {
    setFilesOpen((v) => !v);
    setMenuOpen(false);
  };

  return (
    <div className={`shell ${menuOpen ? "menu-open" : ""} ${files ? "files-open" : ""}`}>
      <Nav
        active={files ? "files" : "chat"}
        user={o.hello?.user}
        role={o.hello?.role}
        onNew={startNew}
        newDisabled={o.connection !== "open"}
        onFiles={o.workspace ? toggleFiles : undefined}
        onClose={() => setMenuOpen(false)}
      >
        <nav className="conversations" aria-label="Conversations">
          {o.list.length === 0 && <p className="muted small keep">Saved conversations appear here.</p>}
          {groupByDay(o.list).map(([day, convs]) => (
            <div key={day} style={{ display: "contents" }}>
              <div className="conv-group">{day}</div>
              {convs.map((c) => (
                <button
                  key={c.id}
                  className={`conv ${c.id === o.currentId ? "active" : ""}`}
                  onClick={() => openConversation(c.id)}
                  aria-current={c.id === o.currentId ? "true" : undefined}
                >
                  <span className="title">
                    {c.busy && <span className="pulse" title="Working" />}
                    {c.title}
                  </span>
                  <span className="sub">
                    {timeAgo(c.updatedAt)} ·{" "}
                    {o.workspaces.length > 1 && `${o.workspaces.find((w) => w.id === c.workspaceId)?.name ?? "?"} · `}
                    {c.model} · {formatTokens(c.tokens.input + c.tokens.output)} tokens
                  </span>
                </button>
              ))}
            </div>
          ))}
        </nav>
        {o.hello && (
          <p className="small keep">
            Kept on this server until deleted, or after {o.hello.role === "admin" ? "the" : "the admin's"} retention period of no use.
          </p>
        )}
      </Nav>

      <div className="app glow">
        <header className="top">
          <button className="icon-button menu" onClick={() => setMenuOpen((v) => !v)} aria-label="Show menu">
            <MenuIcon />
          </button>
          {o.hello && (
            <>
              <span className="label">Workspace</span>
              <span
                title={
                  o.current
                    ? "This conversation's workspace. Picking another starts a new conversation."
                    : "The folder the new conversation works in"
                }
              >
                <Select
                  label="Workspace"
                  className="chip"
                  icon={<FolderIcon size={16} />}
                  value={o.workspace ? String(o.workspace.id) : ""}
                  onChange={(v) => o.setWorkspace(Number(v))}
                  disabled={o.connection !== "open" || o.busy}
                  options={[
                    ...(o.workspace ? [] : [{ value: "", label: "none", disabled: true }]),
                    ...o.workspaces
                      .filter((w) => w.available || w.id === o.workspace?.id)
                      .map((w) => ({
                        value: String(w.id),
                        label: w.name,
                        hint: !w.available ? "Unavailable" : w.mode === "read" ? "Read only" : "Can change files",
                        disabled: !w.available,
                      })),
                  ]}
                />
              </span>
            </>
          )}
          {o.workspace && (
            <span className={`badge ${o.workspace.mode === "read" ? "read" : "ok"}`}>
              {o.workspace.mode === "read" ? "Read only" : "Can change files"}
            </span>
          )}
          {o.current && o.workspace?.mode === "write" && o.mode.mode === "auto" && (
            <span className="badge warn" title="Changes run without asking until then; blocked actions still never run">
              Auto · {minutesLeft(o.mode.autoUntil)} min left
            </span>
          )}
          <span className="spacer" />
          <span className="status" title={o.gateway?.reason ?? undefined}>
            <span className={`dot ${gatewayState}`} />
            AI {gatewayState === "ok" ? "ready" : gatewayState === "bad" ? "unavailable" : "checking"}
          </span>
          {o.workspace && (
            <button className={files ? "on" : ""} onClick={toggleFiles} aria-pressed={files}>
              <FileIcon size={16} /> {files ? "Hide files" : "Browse files"}
            </button>
          )}
        </header>

        {o.current && (
          <div className="conv-bar">
            <h1 title={o.current.title}>{o.current.title}</h1>
            <span
              className="tokens"
              title={`${o.current.tokens.input} in (${o.current.tokens.cached} of them cached), ${o.current.tokens.output} out`}
            >
              {formatTokens(o.current.tokens.input + o.current.tokens.output)} tokens
              {o.current.tokens.cached > 0 && <span> · {formatTokens(o.current.tokens.cached)} cached</span>}
            </span>
            <button onClick={rename}>Rename</button>
            <a className="button" href={`/api/conversations/${o.current.id}/export`} download>
              Export
            </a>
            <button className="danger" onClick={remove}>
              Delete
            </button>
          </div>
        )}

        <div>
          {o.connection !== "open" && (
            <div className="banner warn" role="status">
              {o.connection === "connecting" ? "Connecting…" : "Connection lost. Reconnecting…"}
            </div>
          )}
          {o.gateway && !o.gateway.usable && (
            <div className="banner bad" role="status">
              The AI is unavailable{o.gateway.reason ? `: ${o.gateway.reason}` : ""}. Instructions will fail until it is back.
            </div>
          )}
          {o.hello && o.current && o.workspace && !o.workspace.available && (
            <div className="banner warn" role="status">
              This conversation&rsquo;s workspace, {o.workspace.name}, {o.workspace.archived ? "was archived" : "can't be used now"}. You can still read and
              export it; pick a workspace to start a new conversation.
            </div>
          )}
          {o.hello && !o.current && !o.workspace && (
            <div className="banner warn" role="status">
              There is no workspace to work in yet.{" "}
              {o.hello.role === "admin" ? (
                <>
                  Add one on the <a href="/admin/">admin page</a>.
                </>
              ) : (
                "Ask an admin to add one."
              )}
            </div>
          )}
          {notice && (
            <div className="banner bad" role="alert">
              {notice}
            </div>
          )}
        </div>

        <main className="timeline" aria-live="polite">
          <div className="timeline-inner">
            {o.items.length === 0 && !o.currentId && (
              <div className="empty">
                <span className="logo big" style={{ width: 72, height: 72, borderRadius: 22 }}>
                  <Beacon size={36} />
                </span>
                <p className="ready">
                  {o.workspace ? (
                    <>
                      Outpost starts in <strong>{o.workspace.name}</strong>
                      {o.workspace.mode === "read"
                        ? ", which is read only: it can look, not change."
                        : o.mode.mode === "ask"
                          ? " and asks before changing anything."
                          : o.mode.mode === "plan"
                            ? ". In Plan only it reads and proposes; it changes nothing."
                            : o.mode.mode === "auto"
                              ? ". In Auto it works without asking, except for critical changes (SSH, users, the firewall...)."
                              : ". It asks before deleting, before anything that can't be undone, and before changes outside it."}
                    </>
                  ) : (
                    "Outpost starts in its workspace."
                  )}
                </p>
                <h2>What do you need done on the server?</h2>
                <div className="examples">
                  {EXAMPLES.map((ex) => (
                    <button
                      key={ex.text}
                      onClick={() => {
                        setText(ex.text);
                        inputRef.current?.focus();
                      }}
                    >
                      {ex.text}
                      {ex.icon}
                    </button>
                  ))}
                </div>
              </div>
            )}
            {o.items.map((it) => {
              switch (it.type) {
                case "user":
                  return (
                    <div key={it.key} className="msg user">
                      {it.text}
                    </div>
                  );
                case "change":
                  return (
                    <ChangeCard
                      key={it.key}
                      files={it.change.files}
                      dirs={it.change.createdDirs}
                      deletedDirs={it.change.deletedDirs ?? []}
                      area={it.change.area}
                      undone={it.undone}
                      disabled={o.busy || o.connection !== "open"}
                      onUndo={() => {
                        if (window.confirm("Undo this change? These files go back to how they were just before it.")) o.undo(it.change.id);
                      }}
                    />
                  );
                case "reply":
                  return (
                    <div key={it.key} className={`msg reply ${it.status}`}>
                      <span className="logo" style={{ width: 30, height: 30, borderRadius: 9 }}>
                        <Beacon size={16} />
                      </span>
                      <div>
                        <div className="text">{it.text.replace(/\\n/g, "\n")}</div>
                        {it.proof && <ProofBox proof={it.proof} />}
                        <span className="who">
                          Outpost{it.status === "stopped" ? " · stopped" : ""}
                          {it.usage && it.usage.input + it.usage.output > 0 && (
                            <span className="usage"> · {formatTokens(it.usage.input + it.usage.output)} tokens</span>
                          )}
                        </span>
                      </div>
                    </div>
                  );
                case "step":
                  return <StepLine key={it.key} step={it.step} />;
                case "output":
                  return <LiveOutput key={it.key} text={it.text} />;
                case "approval":
                  return <ApprovalCard key={it.key} a={it.approval} answer={o.answer} />;
                case "notice":
                  return (
                    <div key={it.key} className="banner warn" style={{ margin: 0 }}>
                      {it.text}
                    </div>
                  );
              }
            })}
            <div ref={endRef} />
          </div>
        </main>

        <footer className="composer">
          {o.busy && (
            <div className="working">
              <span className="pulse" /> Working…
              {o.progress && <ProgressLine p={o.progress} />}
              <button className="danger" onClick={o.stop}>
                Stop
              </button>
            </div>
          )}
          <div className="composer-box">
            <div className="row">
              <WandIcon />
              <textarea
                ref={inputRef}
                value={text}
                onChange={(e) => setText(e.target.value)}
                onKeyDown={onKey}
                placeholder={o.currentId ? "Next instruction…" : "Ask a question or describe a task, e.g. install nginx and serve a page"}
                rows={2}
                maxLength={4000}
                aria-label="Instruction"
                disabled={o.connection !== "open"}
              />
            </div>
            <div className="bar">
              <span className="hint">Enter to send, Shift+Enter for a new line. What you send is kept on the AI gateway for 30 days.</span>
              <div className="controls">
                {o.workspace?.mode === "write" && (
                  <span
                    title={
                      o.current
                        ? "When this conversation asks before changing files. Applies from the next step."
                        : "When the new conversation asks before changing files"
                    }
                  >
                    <Select
                      label="Permission mode"
                      className="model mode-pick"
                      value={modeValue}
                      onChange={(v) => {
                        const [mode, minutes] = v.split(":");
                        void o.setMode(mode as PermissionMode, minutes ? Number(minutes) : undefined);
                      }}
                      disabled={o.connection !== "open"}
                      options={modeOptions}
                    />
                  </span>
                )}
                {o.models && o.model && (
                  <span title={o.current ? "Model for this conversation, from the next instruction on" : "Model for the new conversation"}>
                    <Select
                      label="Model"
                      className="model"
                      icon={<span className="swatch" aria-hidden="true" />}
                      value={o.model}
                      onChange={(v) => o.setModel(v)}
                      disabled={o.connection !== "open"}
                      options={[...new Set([...o.models.allowed, o.model])].map((m) => ({
                        value: m,
                        label: m,
                        disabled: !o.models!.allowed.includes(m),
                      }))}
                    />
                  </span>
                )}
                <button className="send" onClick={submit} disabled={!canSend} aria-label="Send instruction" title="Send">
                  <SendIcon />
                </button>
              </div>
            </div>
          </div>
        </footer>
      </div>
      {files && o.workspace && <FilesPanel workspace={o.workspace} onClose={() => setFilesOpen(false)} refreshKey={replies} />}
    </div>
  );
}

/** Today, Yesterday, then by date, keeping the list's order (newest first). */
function groupByDay<T extends { updatedAt: string }>(list: T[]): [string, T[]][] {
  const groups = new Map<string, T[]>();
  const today = new Date().toDateString();
  const yesterday = new Date(Date.now() - 86_400_000).toDateString();
  for (const c of list) {
    const d = new Date(c.updatedAt);
    const key = d.toDateString() === today ? "Today" : d.toDateString() === yesterday ? "Yesterday" : "Earlier";
    groups.set(key, [...(groups.get(key) ?? []), c]);
  }
  return [...groups];
}

function timeAgo(iso: string) {
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(iso).toLocaleDateString();
}

/** The agent's own record of the last command run: what backs up the reply, or why it doesn't. */
function ProofBox({ proof }: { proof: ReplyProof }) {
  return (
    <div className={`proof ${proof.verified ? "ok" : "warn"}`}>
      <div className="proof-head">
        <span className={`badge ${proof.verified ? "ok" : "warn"}`}>{proof.verified ? "Checked by Outpost" : "Not verified"}</span>
        <code>{proof.http !== undefined ? proof.command : `$ ${proof.command}`}</code>
        <span className="muted">{proof.http !== undefined ? (proof.http ? `HTTP ${proof.http}` : "no answer") : `exit code ${proof.exitCode ?? "none"}`}</span>
      </div>
      {!proof.verified && proof.note && <div className="proof-note">{proof.note[0]!.toUpperCase() + proof.note.slice(1)}.</div>}
      {proof.tail.trim() && <pre>{proof.tail.trimEnd().split("\n").slice(-12).join("\n")}</pre>}
    </div>
  );
}

/** "Step 4 of 25 · 38k of 400k tokens · 1:12 of 20 min", with a ticking clock. */
function ProgressLine({ p }: { p: TaskProgress & { at: number } }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  const secs = Math.floor((p.elapsedMs + Math.max(0, now - p.at)) / 1000);
  const clock = `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`;
  const near = p.step / p.maxSteps > 0.8 || p.tokens / p.maxTokens > 0.8 || secs / 60 / p.maxMinutes > 0.8;
  return (
    <span className={`progress ${near ? "near" : ""}`} title="This task's use of the workspace's limits">
      Step {p.step} of {p.maxSteps} · {formatTokens(p.tokens)} of {formatTokens(p.maxTokens)} tokens · {clock} of {p.maxMinutes} min
    </span>
  );
}

/** A running command's output, kept scrolled to the newest line. */
function LiveOutput({ text }: { text: string }) {
  const ref = useRef<HTMLPreElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [text]);
  return (
    <div className="live-output" aria-live="off">
      <span className="live-dot" aria-hidden /> Running…
      <pre ref={ref}>{text}</pre>
    </div>
  );
}

/** "$ python3 app.py" for a run_command call, from its arguments. */
function commandText(json: string): string | null {
  try {
    const a = JSON.parse(json) as { program?: unknown; args?: unknown; cwd?: unknown };
    if (typeof a.program !== "string") return null;
    const args = Array.isArray(a.args) ? a.args.map(String) : [];
    const q = (s: string) => (/^[\w./:=@%+,-]+$/.test(s) ? s : JSON.stringify(s));
    return `$ ${[a.program, ...args].map(q).join(" ")}${typeof a.cwd === "string" && a.cwd !== "." && a.cwd ? `   (in ${a.cwd})` : ""}`;
  } catch {
    return null;
  }
}

/** "$ systemctl status nginx" for a shell call, from its arguments. */
function shellText(json: string): string | null {
  try {
    const a = JSON.parse(json) as { command?: unknown; cwd?: unknown };
    if (typeof a.command !== "string") return null;
    return `$ ${a.command}${typeof a.cwd === "string" && a.cwd !== "." && a.cwd ? `   (in ${a.cwd})` : ""}`;
  } catch {
    return null;
  }
}

/** One line for a call to a program tool: what it does, from its arguments. */
function processCallText(tool: string, json: string): string | null {
  if (tool === "start_process") {
    const c = commandText(json);
    return c && `Start and keep running: ${c}`;
  }
  try {
    const a = JSON.parse(json) as { process?: unknown; port?: unknown; path?: unknown; expect?: unknown };
    const which = typeof a.process === "number" ? `process ${a.process}` : "the program";
    if (tool === "read_process_output") return `Read the output of ${which}`;
    if (tool === "stop_process") return `Stop ${which}`;
    if (tool === "http_check" && typeof a.port === "number") {
      return `GET http://127.0.0.1:${a.port}${typeof a.path === "string" ? a.path : "/"}${typeof a.expect === "string" ? `   (expects "${a.expect}")` : ""}`;
    }
  } catch {
    // shown as plain arguments
  }
  return null;
}

const PROCESS_TOOLS = new Set(["start_process", "read_process_output", "stop_process", "http_check"]);

function StepLine({ step }: { step: Step }) {
  const command =
    step.kind === "tool_call" && step.tool === "run_command"
      ? commandText(step.text)
      : step.kind === "tool_call" && step.tool === "shell"
        ? shellText(step.text)
        : step.kind === "tool_call" && step.tool && PROCESS_TOOLS.has(step.tool)
        ? processCallText(step.tool, step.text)
        : null;
  if (command) {
    return (
      <div className="step tool_call command">
        <span className="icon" aria-hidden>
          {STEP_ICON.tool_call}
        </span>
        <code>{command}</code>
      </div>
    );
  }
  // A command's result: "Exit code: 0 (3.0 s)", with the output below (its first line repeats the command).
  if ((step.kind === "tool_ok" || step.kind === "tool_error") && (step.tool === "run_command" || step.tool === "shell") && step.text.startsWith("$ ")) {
    const [, ...rest] = step.text.split("\n");
    const head = rest.findIndex((l) => l.startsWith("Exit code:"));
    return (
      <div className={`step ${step.kind}`}>
        <span className="icon" aria-hidden>
          {STEP_ICON[step.kind]}
        </span>
        <span>
          {rest.slice(0, head + 1).join(" · ") || step.text.split("\n")[0]}
          {rest.length > head + 1 && <pre>{rest.slice(head + 1).join("\n")}</pre>}
        </span>
      </div>
    );
  }
  // A program tool's result: its first line, then the output.
  if ((step.kind === "tool_ok" || step.kind === "tool_error") && step.tool && PROCESS_TOOLS.has(step.tool)) {
    const [first, ...rest] = step.text.split("\n");
    return (
      <div className={`step ${step.kind}`}>
        <span className="icon" aria-hidden>
          {STEP_ICON[step.kind]}
        </span>
        <span>
          {first}
          {rest.length > 0 && <pre>{rest.join("\n")}</pre>}
        </span>
      </div>
    );
  }
  const label =
    step.kind === "thinking"
      ? step.text
      : step.kind === "tool_call"
        ? `${step.tool}`
        : step.kind === "blocked"
          ? `Refused ${step.tool ?? ""}: ${step.text}`
          : step.text.split("\n")[0];
  const detail =
    step.kind === "tool_call" ? step.text : (step.kind === "tool_ok" || step.kind === "tool_error") && step.text.includes("\n") ? step.text : null;
  return (
    <div className={`step ${step.kind}`}>
      <span className="icon" aria-hidden>
        {STEP_ICON[step.kind]}
      </span>
      <span>
        {label}
        {detail && <pre>{detail}</pre>}
      </span>
    </div>
  );
}

function ApprovalCard({ a, answer }: { a: Approval; answer: (a: Approval, ok: boolean) => Promise<string | null> }) {
  const [left, setLeft] = useState(() => secondsLeft(a.expiresAt));
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const noPasskey = !!a.signing && a.signing.credentials.length === 0;
  const reply = async (ok: boolean) => {
    setBusy(true);
    setProblem(null);
    const p = await answer(a, ok);
    setBusy(false);
    if (p) setProblem(p);
  };
  useEffect(() => {
    if (a.outcome) return;
    const t = setInterval(() => setLeft(secondsLeft(a.expiresAt)), 1000);
    return () => clearInterval(t);
  }, [a.expiresAt, a.outcome]);

  const open = !a.outcome && left > 0;
  const title = (
    <>
      <h3>{a.preview?.action ?? a.tool}</h3>
      {a.preview ? <p className="target">{a.preview.target}</p> : <pre className="target">{JSON.stringify(a.args, null, 2)}</pre>}
    </>
  );
  if (!open) {
    return (
      <section className={`approval closed ${a.tool === "delete_path" ? "delete" : ""}`} aria-label="Approval">
        <div className="head">
          <div>{title}</div>
          <span className={`badge ${a.outcome === "approved" ? "ok" : a.outcome === "rejected" ? "bad" : "read"}`}>
            {a.outcome === "approved" ? "Approved" : a.outcome === "rejected" ? "Rejected" : a.outcome === "stopped" ? "Stopped" : "Expired"}
          </span>
        </div>
        {a.why && <div className="why">AI’s reason (not verified): {a.why}</div>}
      </section>
    );
  }
  return (
    <section className={`approval ${a.tool === "delete_path" ? "delete" : ""}`} aria-label="Approval needed">
      <div className="waiting">WAITING FOR YOUR APPROVAL</div>
      {title}
      {a.why && <div className="why">AI’s reason (not verified): {a.why}</div>}
      {a.preview?.warning && <div className="warning">{a.preview.warning}</div>}
      {a.preview?.detail && <Detail text={a.preview.detail} />}
      <div className="actions">
        <span className="outcome">
          {a.undo ? (a.undo.available ? "You can undo this afterwards. " : `This can't be undone afterwards: ${a.undo.reason}. `) : ""}
          Expires in {formatLeft(left)}.
        </span>
        <button onClick={() => void reply(false)} disabled={busy}>
          Reject
        </button>
        <button className="primary" onClick={() => void reply(true)} disabled={busy || noPasskey} title={a.signing ? "Confirm with your passkey" : undefined}>
          {busy ? "Waiting for your passkey…" : a.signing ? "Approve with passkey" : "Approve"}
        </button>
      </div>
      {noPasskey && (
        <div className="warning">
          This server only accepts approvals signed with your passkey, and you have none there yet. Add one on the <a href="/account/">Account</a> page.
        </div>
      )}
      {problem && (
        <div className="warning" role="alert">
          {problem}
        </div>
      )}
    </section>
  );
}

const STATUS_WORD: Record<ChangedFile["status"], string> = { added: "New", modified: "Changed", deleted: "Removed" };

/** What an approved change did, with Undo. */
function ChangeCard({
  files,
  dirs,
  deletedDirs,
  area,
  undone,
  disabled,
  onUndo,
}: {
  files: ChangedFile[];
  dirs: string[];
  deletedDirs: string[];
  /** A system folder (like /etc) the files are in, outside the working folder. */
  area?: string;
  undone: boolean;
  disabled: boolean;
  onUndo: () => void;
}) {
  const shown = files.slice(0, 8);
  // Only the top deleted folders; what was inside them is listed as files.
  const topDeleted = deletedDirs.filter((d) => !deletedDirs.some((o) => o !== d && d.startsWith(`${o}/`)));
  const at = (p: string) => (area ? `${area.replace(/[\\/]+$/, "")}/${p}` : p);
  return (
    <div className={`change ${undone ? "undone" : ""}`}>
      <ul>
        {area && <li className="muted small">Outside the working folder, in {area}</li>}
        {dirs.map((d) => (
          <li key={`d:${d}`}>
            <span className="tag added">New folder</span> <code>{at(d)}/</code>
          </li>
        ))}
        {topDeleted.map((d) => (
          <li key={`x:${d}`}>
            <span className="tag deleted">Folder removed</span> <code>{at(d)}/</code>
          </li>
        ))}
        {shown.map((f) => (
          <li key={f.path}>
            <span className={`tag ${f.status}`}>{STATUS_WORD[f.status]}</span> <code>{at(f.path)}</code>
          </li>
        ))}
        {files.length > shown.length && <li className="muted small">and {files.length - shown.length} more</li>}
      </ul>
      {undone ? (
        <span className="muted small">Undone</span>
      ) : (
        <button onClick={onUndo} disabled={disabled}>
          <UndoIcon /> Undo
        </button>
      )}
    </div>
  );
}

/** A diff (lines coloured by +/-) or plain content to be written. */
function Detail({ text }: { text: string }) {
  const body = text.replace(/^```diff\n?/, "").replace(/\n?```\s*$/, "");
  const isDiff = /^(---|\+\+\+|@@|Index:)/m.test(body);
  if (!isDiff) return <pre className="detail">{body}</pre>;
  const lines = body.split("\n").filter((l) => !/^(Index:|={10,}|---|\+\+\+)/.test(l));
  return (
    <pre className="detail diff">
      {lines.map((l, i) => (
        <span key={i} className={l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : l.startsWith("@@") ? "hunk" : undefined}>
          {l}
          {"\n"}
        </span>
      ))}
    </pre>
  );
}

function secondsLeft(iso: string) {
  return Math.max(0, Math.round((new Date(iso).getTime() - Date.now()) / 1000));
}
function formatLeft(s: number) {
  return s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`;
}
