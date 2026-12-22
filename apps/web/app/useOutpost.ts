"use client";

import {
  WS_PATH,
  type ApprovalPreview,
  type ChangeInfo,
  type ConversationSummary,
  type GatewayStatus,
  type MaxMode,
  type PermissionMode,
  type ModelChoice,
  type PasskeyChallenge,
  type ReplyProof,
  type ServerMessage,
  type TaskProgress,
  type Step,
  type TokenUsage,
  type WorkspaceInfo,
} from "@outpost/shared";
import { useCallback, useEffect, useRef, useState } from "react";
import { signChallenge } from "./passkey";

export type Connection = "connecting" | "open" | "reconnecting";

export type Approval = {
  id: string;
  tool: string;
  args: unknown;
  why: string;
  preview?: ApprovalPreview;
  expiresAt: string;
  undo?: { available: boolean; reason?: string };
  /** Approving needs the person's passkey. */
  signing?: PasskeyChallenge;
  outcome?: "approved" | "rejected" | "expired" | "stopped";
};

export type Item =
  | { key: string; type: "user"; text: string }
  | { key: string; type: "reply"; status: "finished" | "stopped"; text: string; usage?: TokenUsage; proof?: ReplyProof }
  | { key: string; type: "step"; step: Step }
  /** A command's output while it runs; replaced by its result line when it ends. */
  | { key: string; type: "output"; step: number; tool: string; text: string }
  | { key: string; type: "approval"; approval: Approval }
  | { key: string; type: "notice"; text: string }
  | { key: string; type: "change"; change: ChangeInfo; undone: boolean };

type Hello = Extract<ServerMessage, { type: "hello" }>;

/** Characters of live command output kept on the page. */
const OUTPUT_KEEP = 64 * 1024;

let counter = 0;
const key = () => `i${++counter}`;

/** The open conversation is kept in the address (#id), so a reload or a link reopens it. */
const idFromHash = () => {
  const h = window.location.hash.slice(1);
  return /^[0-9a-f-]{36}$/i.test(h) ? h : null;
};
const setHash = (id: string | null) => {
  const url = id ? `#${id}` : window.location.pathname;
  if ((id ?? "") !== window.location.hash.slice(1)) history.replaceState(null, "", url);
};

/** The page's live connection to the Outpost server. */
export function useOutpost() {
  const [connection, setConnection] = useState<Connection>("connecting");
  const [hello, setHello] = useState<Hello | null>(null);
  const [gateway, setGateway] = useState<GatewayStatus | null>(null);
  const [models, setModels] = useState<ModelChoice | null>(null);
  const [list, setList] = useState<ConversationSummary[]>([]);
  const [currentId, setCurrentId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  /** The running task's use of its limits, and when that was sent (for the clock). */
  const [progress, setProgress] = useState<(TaskProgress & { at: number }) | null>(null);
  const [items, setItems] = useState<Item[]>([]);
  /** The model for the next new conversation. */
  const [draftModel, setDraftModel] = useState<string | null>(null);
  const [workspaces, setWorkspaces] = useState<WorkspaceInfo[]>([]);
  /** The workspace for the next new conversation. */
  const [draftWorkspace, setDraftWorkspace] = useState<number | null>(null);
  /** The permission mode for the next new conversation (minutes for Auto). */
  const [draftMode, setDraftMode] = useState<{ mode: PermissionMode; minutes?: number } | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  const push = (item: Item) => setItems((l) => [...l, item]);

  useEffect(() => {
    let stopped = false;
    let retry = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const toLogin = () => window.location.replace("/login/");

    const connect = () => {
      const url = `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}${WS_PATH}`;
      const ws = new WebSocket(url);
      wsRef.current = ws;
      let opened = false;

      ws.onopen = () => {
        opened = true;
        retry = 0;
        setConnection("open");
      };
      ws.onmessage = (ev) => {
        let msg: ServerMessage;
        try {
          msg = JSON.parse(String(ev.data)) as ServerMessage;
        } catch {
          return;
        }
        switch (msg.type) {
          case "hello": {
            setHello(msg);
            setGateway(msg.gateway);
            setModels(msg.models);
            setDraftModel((d) => (d && msg.models.allowed.includes(d) ? d : msg.models.default));
            setWorkspaces(msg.workspaces);
            // Reopen what this tab showed before (reload or reconnect).
            const id = idFromHash();
            if (id) ws.send(JSON.stringify({ type: "open", id }));
            else {
              setCurrentId(null);
              setItems([]);
              setBusy(false);
            }
            break;
          }
          case "workspaces":
            setWorkspaces(msg.items);
            break;
          case "conversation_list":
            setList(msg.items);
            break;
          case "conversation":
            // A conversation is shown (its timeline follows), or none.
            setItems([]);
            setCurrentId(msg.conversation?.id ?? null);
            setHash(msg.conversation?.id ?? null);
            if (msg.conversation) setList((l) => (l.some((c) => c.id === msg.conversation!.id) ? l : [msg.conversation!, ...l]));
            break;
          case "gateway":
            setGateway(msg.status);
            break;
          case "busy":
            setBusy(msg.busy);
            if (!msg.busy) setProgress(null);
            break;
          case "progress":
            setProgress({ ...msg.progress, at: Date.now() });
            break;
          case "user_message":
            push({ key: key(), type: "user", text: msg.text });
            break;
          case "step": {
            const s = msg.step;
            // The result line keeps the start and end of the output: the live box goes.
            const ended = s.kind === "tool_ok" || s.kind === "tool_error" || s.kind === "blocked";
            setItems((l) => [
              ...(ended ? l.filter((it) => !(it.type === "output" && it.step === s.step && it.tool === s.tool)) : l),
              { key: key(), type: "step", step: s },
            ]);
            break;
          }
          case "output":
            setItems((l) => {
              const last = l[l.length - 1];
              if (last?.type === "output" && last.step === msg.step && last.tool === msg.tool) {
                // Keep the newest part only: a long build can print a lot.
                return [...l.slice(0, -1), { ...last, text: (last.text + msg.text).slice(-OUTPUT_KEEP) }];
              }
              return [...l, { key: key(), type: "output", step: msg.step, tool: msg.tool, text: msg.text.slice(-OUTPUT_KEEP) }];
            });
            break;
          case "approval_request":
            push({ key: key(), type: "approval", approval: { ...msg } });
            break;
          case "approval_closed":
            setItems((l) =>
              l.map((it) =>
                it.type === "approval" && it.approval.id === msg.id ? { ...it, approval: { ...it.approval, outcome: msg.outcome } } : it,
              ),
            );
            break;
          case "reply":
            push({ key: key(), type: "reply", status: msg.status, text: msg.text, usage: msg.usage, proof: msg.proof });
            setProgress(null);
            break;
          case "error":
            push({ key: key(), type: "notice", text: msg.message });
            break;
          case "change":
            push({ key: key(), type: "change", change: msg.change, undone: false });
            break;
          case "change_undone":
            setItems((l) => l.map((it) => (it.type === "change" && it.change.id === msg.id ? { ...it, undone: true } : it)));
            break;
        }
      };
      ws.onclose = async (ev) => {
        wsRef.current = null;
        if (stopped) return;
        if (ev.code === 4401) return toLogin();
        // A refused upgrade looks like a plain failed connection: ask whether we are still logged in.
        if (!opened) {
          const me = await fetch("/api/me", { credentials: "same-origin" }).catch(() => null);
          if (me?.status === 401) return toLogin();
        }
        setConnection("reconnecting");
        const wait = Math.min(10_000, 1_000 * 2 ** retry++);
        timer = setTimeout(connect, wait);
      };
    };

    fetch("/api/me", { credentials: "same-origin" })
      .then(async (r) => {
        if (r.status === 401) return toLogin();
        if (((await r.json().catch(() => null)) as { twoFactorRequired?: boolean } | null)?.twoFactorRequired) return toTwoFactorSetup();
        connect();
      })
      .catch(() => {
        setConnection("reconnecting");
        timer = setTimeout(connect, 2_000);
      });

    return () => {
      stopped = true;
      clearTimeout(timer);
      wsRef.current?.close();
    };
  }, []);

  const send = useCallback((msg: unknown) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return false;
    ws.send(JSON.stringify(msg));
    return true;
  }, []);

  const current = list.find((c) => c.id === currentId) ?? null;
  const usable = workspaces.filter((w) => w.available);
  // The picked one while it can be used, else the first usable one.
  const newWorkspace = usable.find((w) => w.id === draftWorkspace) ?? usable[0] ?? null;
  const workspace = current ? (workspaces.find((w) => w.id === current.workspaceId) ?? null) : newWorkspace;

  return {
    connection,
    hello,
    gateway,
    models,
    list,
    current,
    currentId,
    busy,
    progress,
    items,
    /** The model the next instruction uses: the open conversation's, or the one picked for a new one. */
    model: current?.model ?? draftModel,
    workspaces,
    /** The open conversation's workspace, or the one a new conversation will use. */
    workspace,
    /** Picking another workspace always starts a new conversation: one conversation, one workspace. */
    setWorkspace: (id: number) => {
      setDraftWorkspace(id);
      if (currentId && current?.workspaceId !== id) send({ type: "new" });
    },
    instruct: (text: string) =>
      send({
        type: "instruction",
        text,
        ...(currentId
          ? {}
          : {
              model: draftModel ?? undefined,
              workspace: newWorkspace?.id,
              ...(draftMode && newWorkspace && modeAllowed(draftMode.mode, newWorkspace.maxMode) ? draftMode : {}),
            }),
      }),
    /** Approving signs with a passkey when the server asks for one. Resolves with an error message, or null. */
    answer: async (a: Approval, approved: boolean): Promise<string | null> => {
      if (!approved || !a.signing) return send({ type: "approval", id: a.id, approved }) ? null : "Not connected.";
      try {
        const assertion = await signChallenge(a.signing);
        return send({ type: "approval", id: a.id, approved: true, assertion }) ? null : "Not connected.";
      } catch (err) {
        return err instanceof Error ? err.message : String(err);
      }
    },
    stop: () => send({ type: "stop" }),
    undo: (id: string) => send({ type: "undo", id }),
    open: (id: string) => send({ type: "open", id }),
    newConversation: () => send({ type: "new" }),
    setModel: (model: string) => {
      if (currentId) send({ type: "set_model", model });
      else setDraftModel(model);
    },
    /**
     * The permission mode in use: the open conversation's, or the one picked for a
     * new one (by default "Ask for risky only", lowered to the workspace's limit).
     */
    mode: current
      ? { mode: current.mode, autoUntil: current.autoUntil }
      : {
          mode: draftMode && workspace && modeAllowed(draftMode.mode, workspace.maxMode) ? draftMode.mode : workspace ? capMode("risky", workspace.maxMode) : "risky",
          autoUntil: null,
          minutes: draftMode?.minutes,
        },
    /** Auto first needs the person's passkey, when the server asks for one; a refusal is shown as a notice. */
    setMode: async (mode: PermissionMode, minutes?: number) => {
      const ws = current ? current.workspaceId : workspace?.id;
      if (mode === "auto" && ws) {
        try {
          await grantAuto(ws, (minutes ?? 30) as 15 | 30 | 60);
        } catch (err) {
          push({ key: key(), type: "notice", text: `Auto was not turned on: ${err instanceof Error ? err.message : String(err)}` });
          return;
        }
      }
      if (currentId) send({ type: "set_mode", mode, ...(minutes ? { minutes: minutes as 15 | 30 | 60 } : {}) });
      else setDraftMode({ mode, minutes });
    },
  };
}

/** Let Auto run in a workspace: signed with a passkey if the server's agent asks for that. */
async function grantAuto(workspace: number, minutes: 15 | 30 | 60) {
  const c = (await api("POST", "/api/auto/challenge", { workspace, minutes })) as { required: boolean } & Partial<PasskeyChallenge>;
  if (!c.required) return;
  const assertion = await signChallenge({ challenge: c.challenge!, credentials: c.credentials ?? [] });
  await api("POST", "/api/auto/grant", { workspace, minutes, challenge: c.challenge, assertion });
}

/** 2FA is required on this server and this account hasn't set it up: only the Account page works. */
export function toTwoFactorSetup() {
  if (!window.location.pathname.startsWith("/account")) window.location.replace("/account/");
}

export async function api(method: string, url: string, body?: unknown) {
  const res = await fetch(url, {
    method,
    credentials: "same-origin",
    headers: body ? { "content-type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => null);
  if (res.status === 403 && (data as { twoFactorRequired?: boolean } | null)?.twoFactorRequired) toTwoFactorSetup();
  if (!res.ok) throw new Error((data as { message?: string } | null)?.message ?? `Request failed (${res.status}).`);
  return data;
}

export function formatTokens(n: number) {
  const short = (v: number) => v.toFixed(1).replace(/\.0$/, "");
  return n >= 1_000_000 ? `${short(n / 1_000_000)}M` : n >= 1_000 ? `${short(n / 1_000)}k` : String(n);
}

const MODE_ORDER: PermissionMode[] = ["plan", "ask", "risky", "auto"];
export const modeAllowed = (mode: PermissionMode, max: MaxMode) => MODE_ORDER.indexOf(mode) <= MODE_ORDER.indexOf(max);
export const capMode = (mode: PermissionMode, max: MaxMode): PermissionMode => (modeAllowed(mode, max) ? mode : max);
