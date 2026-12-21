"use client";

import { WS_PATH, type ApprovalPreview, type GatewayStatus, type ServerMessage, type Step } from "@outpost/shared";
import { useCallback, useEffect, useRef, useState } from "react";

export type Connection = "connecting" | "open" | "reconnecting";

export type Approval = {
  id: string;
  tool: string;
  args: unknown;
  why: string;
  preview?: ApprovalPreview;
  expiresAt: string;
  outcome?: "approved" | "rejected" | "expired" | "stopped";
};

export type Item =
  | { key: string; type: "user"; text: string }
  | { key: string; type: "reply"; status: "finished" | "stopped"; text: string }
  | { key: string; type: "step"; step: Step }
  | { key: string; type: "approval"; approval: Approval }
  | { key: string; type: "notice"; text: string };

type Hello = Extract<ServerMessage, { type: "hello" }>;

let counter = 0;
const key = () => `i${++counter}`;

/** The page's live connection to the Outpost server. */
export function useOutpost() {
  const [connection, setConnection] = useState<Connection>("connecting");
  const [hello, setHello] = useState<Hello | null>(null);
  const [gateway, setGateway] = useState<GatewayStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [items, setItems] = useState<Item[]>([]);
  const wsRef = useRef<WebSocket | null>(null);

  const push = (item: Item) => setItems((list) => [...list, item]);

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
          case "hello":
            // The server replays the conversation right after hello: start from a clean slate.
            setItems([]);
            setHello(msg);
            setGateway(msg.gateway);
            break;
          case "gateway":
            setGateway(msg.status);
            break;
          case "busy":
            setBusy(msg.busy);
            break;
          case "user_message":
            push({ key: key(), type: "user", text: msg.text });
            break;
          case "step":
            push({ key: key(), type: "step", step: msg.step });
            break;
          case "approval_request":
            push({ key: key(), type: "approval", approval: { ...msg } });
            break;
          case "approval_closed":
            setItems((list) =>
              list.map((it) =>
                it.type === "approval" && it.approval.id === msg.id
                  ? { ...it, approval: { ...it.approval, outcome: msg.outcome } }
                  : it,
              ),
            );
            break;
          case "reply":
            push({ key: key(), type: "reply", status: msg.status, text: msg.text });
            break;
          case "reset_done":
            setItems([]);
            break;
          case "error":
            push({ key: key(), type: "notice", text: msg.message });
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
      .then((r) => (r.status === 401 ? toLogin() : connect()))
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

  return {
    connection,
    hello,
    gateway,
    busy,
    items,
    instruct: (text: string) => send({ type: "instruction", text }),
    answer: (id: string, approved: boolean) => send({ type: "approval", id, approved }),
    stop: () => send({ type: "stop" }),
    reset: () => send({ type: "reset" }),
  };
}
