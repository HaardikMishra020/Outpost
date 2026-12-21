"use client";

import type { FileEntry, WorkspaceInfo } from "@outpost/shared";
import { useCallback, useEffect, useState } from "react";
import { BackIcon, CloseIcon, FileIcon, FolderIcon, RefreshIcon } from "./icons";
import { api } from "./useOutpost";

type Listing = { path: string; entries: FileEntry[]; truncated: boolean; hidden: number };
type FileView =
  | { path: string; size: number; kind: "text"; text: string; redacted: number }
  | { path: string; size: number; kind: "binary" | "too_large" };

/**
 * Read-only view of a workspace's files. Straight from the server: no AI call,
 * nothing sent to the gateway. Same path rules as the agent's tools.
 */
export function FilesPanel({ workspace, onClose, refreshKey }: { workspace: WorkspaceInfo; onClose: () => void; refreshKey: number }) {
  const [dir, setDir] = useState("");
  const [listing, setListing] = useState<Listing | null>(null);
  const [file, setFile] = useState<FileView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(
    async (path: string) => {
      setLoading(true);
      setError(null);
      try {
        setListing((await api("GET", `/api/workspaces/${workspace.id}/files?path=${encodeURIComponent(path)}`)) as Listing);
        setDir(path);
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setLoading(false);
      }
    },
    [workspace.id],
  );

  // Another workspace: start at its top.
  useEffect(() => {
    setFile(null);
    void load("");
  }, [load]);

  // After each reply, show what changed.
  useEffect(() => {
    if (refreshKey > 0) void load(dir);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshKey]);

  const openFile = async (path: string) => {
    setError(null);
    try {
      setFile((await api("GET", `/api/workspaces/${workspace.id}/file?path=${encodeURIComponent(path)}`)) as FileView);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const parts = dir ? dir.split("/") : [];
  const join = (name: string) => (dir ? `${dir}/${name}` : name);

  return (
    <aside className="files" aria-label={`Files in ${workspace.name}`}>
      <header>
        <h2>Files</h2>
                <span className="spacer" />
        <button className="icon-button" onClick={() => void load(dir)} disabled={loading} aria-label="Refresh" title="Refresh">
          <RefreshIcon />
        </button>
        <button className="icon-button" onClick={onClose} aria-label="Close files">
          <CloseIcon />
        </button>
      </header>

      <nav className="crumbs" aria-label="Folder">
        <button onClick={() => (setFile(null), void load(""))}>{workspace.name}</button>
        {parts.map((p, i) => (
          <span key={i}>
            <span className="muted"> / </span>
            <button onClick={() => (setFile(null), void load(parts.slice(0, i + 1).join("/")))}>{p}</button>
          </span>
        ))}
      </nav>

      {error && (
        <div className="error small" role="alert">
          {error}
        </div>
      )}

      {file ? (
        <div className="viewer">
          <div className="viewer-top">
            <button className="icon-button" onClick={() => setFile(null)} aria-label="Back to the folder">
              <BackIcon />
            </button>
            <code title={file.path}>{file.path.split("/").at(-1)}</code>
            <span className="muted small">{formatSize(file.size)}</span>
          </div>
          {file.kind === "text" ? (
            <>
              {file.redacted > 0 && <p className="muted small">Text that looked like a secret is hidden ({file.redacted}).</p>}
              <pre>{file.text}</pre>
            </>
          ) : (
            <p className="muted">{file.kind === "binary" ? "Not a text file, so it can't be shown here." : "Too large to show here."}</p>
          )}
        </div>
      ) : (
        <ul className="entries">
          {listing?.entries.length === 0 && <li className="muted small">This folder is empty.</li>}
          {listing?.entries.map((e) => (
            <li key={e.name}>
              <button onClick={() => (e.type === "dir" ? void load(join(e.name)) : void openFile(join(e.name)))}>
                <span className={`icon ${e.type === "dir" ? "dir" : ""}`}>{e.type === "dir" ? <FolderIcon /> : <FileIcon />}</span>
                <span className="name">{e.name}</span>
                <span className="muted small">{e.type === "file" ? formatSize(e.size ?? 0) : ""}</span>
              </button>
            </li>
          ))}
          {listing?.truncated && <li className="muted small">Only the first 1000 entries are shown.</li>}
          {!!listing?.hidden && <li className="muted small">{listing.hidden} protected or linked item(s) not shown.</li>}
        </ul>
      )}
      <p className="muted small foot">Read only. Looking at files here does not use the AI.</p>
    </aside>
  );
}

function formatSize(n: number) {
  return n >= 1_048_576 ? `${(n / 1_048_576).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`;
}
