"use client";

import { useEffect, useMemo, useState } from "react";
import { CheckIcon, EyeIcon, FolderIcon, GitIcon, PencilIcon, SearchIcon, TrashIcon, WrenchIcon } from "../../icons";
import { PageShell } from "../../Nav";
import { Select } from "../../Select";
import { api, toTwoFactorSetup } from "../../useOutpost";

type Kind = "read" | "change" | "delete";
type Tool = {
  name: string;
  title: string;
  summary: string;
  source: string;
  kind: Kind;
  risk: "safe" | "normal" | "risky";
  undo: boolean;
  told: string | null;
  size: number | null;
  offeredIn: number[];
};
type Source = { id: string; label: string; description: string; installed: boolean; readOnly: boolean };
type Ws = { id: number; name: string; mode: "read" | "write"; available: boolean; problem: string | null; undo: boolean };
type Catalog = { sources: Source[]; workspaces: Ws[]; tools: Tool[] };
type Filter = "all" | "read" | "change";

const KIND = {
  read: { label: "Reads", icon: <EyeIcon /> },
  change: { label: "Changes files", icon: <PencilIcon /> },
  delete: { label: "Deletes", icon: <TrashIcon /> },
} as const;

/** About 4 characters to a token: close enough to compare tools. */
const tokens = (chars: number) => Math.max(1, Math.round(chars / 4));

/** Admins: every tool the AI can be given, what it does, and where it is offered. */
export default function ToolsPage() {
  const [me, setMe] = useState<{ user: string; role: string } | null>(null);
  const [cat, setCat] = useState<Catalog | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [wsId, setWsId] = useState("all");

  useEffect(() => {
    fetch("/api/me", { credentials: "same-origin" })
      .then(async (r) => {
        if (r.status === 401) return window.location.replace("/login/");
        const m = (await r.json()) as { user: string; role: string; twoFactorRequired?: boolean };
        if (m.twoFactorRequired) return toTwoFactorSetup();
        setMe(m);
        if (m.role !== "admin") return;
        const c = (await api("GET", "/api/admin/tools")) as Catalog;
        setCat(c);
        // With one workspace there is nothing to compare: show it, with its per-call size.
        if (c.workspaces.length === 1) setWsId(String(c.workspaces[0]!.id));
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)));
  }, []);

  const ws = cat?.workspaces.find((w) => String(w.id) === wsId) ?? null;
  const shown = useMemo(() => {
    if (!cat) return [];
    const q = query.trim().toLowerCase();
    return cat.tools.filter(
      (t) =>
        (filter === "all" || (filter === "read" ? t.kind === "read" : t.kind !== "read")) &&
        (!q || `${t.title} ${t.name} ${t.summary}`.toLowerCase().includes(q)),
    );
  }, [cat, query, filter]);

  if (!me || (me.role === "admin" && !cat && !error))
    return (
      <PageShell active="tools" user={me?.user} role={me?.role}>
        <p className="muted">Loading the tools… (idle workspaces start their tools for this.)</p>
      </PageShell>
    );
  if (me.role !== "admin" || !cat)
    return (
      <PageShell active="tools" user={me.user} role={me.role}>
        <header className="page-head">
          <h1>Tools</h1>
          <p>{error ?? "Only an admin can open this page."}</p>
        </header>
      </PageShell>
    );

  const offeredHere = (t: Tool) => (ws ? t.offeredIn.includes(ws.id) : t.offeredIn.length > 0);
  const live = cat.tools.filter(offeredHere);
  const perCall = live.reduce((n, t) => n + (t.size ?? 0), 0);
  const sourceOn = (s: Source) => cat.workspaces.filter((w) => cat.tools.some((t) => t.source === s.id && t.offeredIn.includes(w.id))).length;

  return (
    <PageShell active="tools" user={me.user} role={me.role}>
      <header className="page-head">
        <h1>Tools</h1>
        <p>
          Everything the AI can be given. In a conversation it sees only the tools of that conversation&rsquo;s workspace. Whether a change waits
          for approval depends on its risk and the conversation&rsquo;s mode: risky changes ask unless the conversation is in Auto, other changes
          ask only in &ldquo;Ask every time&rdquo;, and anything that can&rsquo;t be undone counts as risky.
        </p>
      </header>

      <div className="stats">
        <div className="stat">
          <span className="stat-label">{ws ? `Offered in ${ws.name}` : "Offered somewhere"}</span>
          <span className="stat-value">
            {live.length}
            <span> of {cat.tools.length}</span>
          </span>
        </div>
        <div className="stat">
          <span className="stat-label">Only read</span>
          <span className="stat-value">{live.filter((t) => t.kind === "read").length}</span>
        </div>
        <div className="stat">
          <span className="stat-label">Change files</span>
          <span className="stat-value">{live.filter((t) => t.kind !== "read").length}</span>
        </div>
        <div className="stat" title="The tool list is sent with every call to the AI gateway, so each tool costs this on every step.">
          <span className="stat-label">{ws ? "Tool list, every call" : "Pick a workspace for its size"}</span>
          <span className="stat-value">{ws ? <>≈{tokens(perCall).toLocaleString()}<span> tokens</span></> : "—"}</span>
        </div>
      </div>

      <div className="tool-filters">
        <label className="search">
          <SearchIcon />
          <input type="search" placeholder="Search tools" value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Search tools" />
        </label>
        <div className="segmented" role="group" aria-label="Show">
          {(["all", "read", "change"] as const).map((f) => (
            <button key={f} className={filter === f ? "on" : ""} aria-pressed={filter === f} onClick={() => setFilter(f)}>
              {f === "all" ? "All" : f === "read" ? "Read" : "Change"}
            </button>
          ))}
        </div>
        <Select
          label="Workspace"
          icon={<FolderIcon size={16} />}
          value={wsId}
          onChange={setWsId}
          options={[
            { value: "all", label: "All workspaces" },
            ...cat.workspaces.map((w) => ({
              value: String(w.id),
              label: w.name,
              hint: !w.available ? "Unavailable" : w.mode === "read" ? "Read only" : w.undo ? "Read and write, with undo" : "Read and write, no undo",
            })),
          ]}
        />
      </div>

      {cat.sources.map((s) => {
        const tools = shown.filter((t) => t.source === s.id);
        if (tools.length === 0) return null;
        const on = sourceOn(s);
        return (
          <section key={s.id} className="tool-source" aria-labelledby={`src-${s.id}`}>
            <div className="source-head">
              <span className="source-icon" aria-hidden="true">
                {s.id === "files" ? <FolderIcon size={22} /> : s.id === "git" ? <GitIcon size={22} /> : <WrenchIcon size={22} />}
              </span>
              <div className="source-text">
                <h2 id={`src-${s.id}`}>
                  {s.label}
                  <span className="badge read">{s.id === "files" ? "Built in" : "From mcp.json"}</span>
                  {s.readOnly && <span className="badge accent">Read only</span>}
                  {!s.installed && <span className="badge bad">Not installed</span>}
                </h2>
                <p>{s.description}</p>
              </div>
              <span className="source-count">
                On in <strong>{on}</strong> of {cat.workspaces.length} workspace{cat.workspaces.length === 1 ? "" : "s"}
                {s.id !== "files" && (
                  <>
                    <br />
                    <a href="/admin/#workspaces">Turn on per workspace</a>
                  </>
                )}
              </span>
            </div>

            <div className="tool-grid">
              {tools.map((t) => {
                const here = ws ? t.offeredIn.includes(ws.id) : true;
                return (
                  <article key={t.name} className={`tool-card kind-${t.kind} ${here ? "" : "off"}`}>
                    <div className="tool-top">
                      <span className={`kind-icon kind-${t.kind}`} aria-hidden="true">
                        {KIND[t.kind].icon}
                      </span>
                      <div className="tool-name">
                        <h3>{t.title}</h3>
                        <code>{t.name}</code>
                      </div>
                    </div>
                    <p className="tool-summary">{t.summary}</p>
                    <div className="tool-badges">
                      <span className={`badge ${t.kind === "read" ? "read" : t.kind === "delete" ? "bad" : "accent"}`}>{KIND[t.kind].label}</span>
                      {t.risk === "risky" && (
                        <span className="badge warn" title="Asks for approval unless the conversation is in Auto">
                          Risky: asks unless Auto
                        </span>
                      )}
                      {t.risk === "normal" && (
                        <span className="badge read" title="Asks only in Ask every time; runs straight away in Ask for risky only and Auto">
                          Asks in &ldquo;Ask every time&rdquo;
                        </span>
                      )}
                      {t.undo && <span className="badge ok">Can be undone</span>}
                      {t.size !== null && (
                        <span className="badge read" title={`${t.size} characters in the tool list sent with every call`}>
                          ≈{tokens(t.size)} tokens a call
                        </span>
                      )}
                    </div>
                    {ws && !here && <p className="tool-why">{whyNot(t, ws, s)}</p>}
                    <ul className="tool-ws" aria-label="Offered in">
                      {cat.workspaces.map((w) => {
                        const yes = t.offeredIn.includes(w.id);
                        return (
                          <li key={w.id} className={yes ? "yes" : ""} title={yes ? `Offered in ${w.name}` : `Not offered in ${w.name}: ${whyNot(t, w, s)}`}>
                            {yes && <CheckIcon size={12} />}
                            {w.name}
                          </li>
                        );
                      })}
                    </ul>
                    <details className="tool-told">
                      <summary>What the AI is told</summary>
                      {t.told ? <pre>{t.told}</pre> : <p className="muted small">No workspace offers it now, so its exact text isn&rsquo;t loaded.</p>}
                    </details>
                  </article>
                );
              })}
            </div>
          </section>
        );
      })}
      {shown.length === 0 && <p className="muted">No tools match.</p>}
    </PageShell>
  );
}

function whyNot(t: Tool, w: Ws, s: Source): string {
  if (!w.available) return w.problem ? `the workspace can't be used (${w.problem})` : "the workspace can't be used now";
  if (s.id !== "files") return s.installed ? `${s.label} is off for this workspace` : `${s.label} isn't installed on the server`;
  if (t.kind !== "read" && w.mode === "read") return "the workspace is read only";
  if (t.kind === "delete" && !w.undo) return "undo isn't available there, and deleting needs it";
  return "not offered there";
}
