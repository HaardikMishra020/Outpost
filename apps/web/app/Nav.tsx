"use client";

import { useState } from "react";
import { ChatIcon, CloseIcon, FolderIcon, Logo, MenuIcon, PlusIcon, ShieldIcon, SignOutIcon, SlidersIcon, WrenchIcon } from "./icons";

export type NavPage = "chat" | "files" | "account" | "admin" | "tools";

/** The left column on every signed-in page: new instruction, the pages, page-specific content (conversations), and who is signed in. */
export function Nav({
  active,
  user,
  role,
  onNew,
  onFiles,
  newDisabled,
  onClose,
  children,
}: {
  active: NavPage;
  user?: string;
  role?: string;
  /** On the chat page: start a new conversation here. Elsewhere the button goes to the chat page. */
  onNew?: () => void;
  /** On the chat page: toggle the files panel. Elsewhere Files opens the chat page with it shown. */
  onFiles?: () => void;
  newDisabled?: boolean;
  /** On small screens the column slides over the page; this closes it. */
  onClose?: () => void;
  children?: React.ReactNode;
}) {
  const item = (page: NavPage) => `nav-item ${active === page ? "active" : ""}`;
  const current = (page: NavPage) => (active === page ? ("page" as const) : undefined);
  return (
    <aside className="sidebar" aria-label="Outpost">
      <div className="sidebar-top">
        <a className="brand" href="/">
          <Logo />
          Outpost
        </a>
        {onClose && (
          <button className="icon-button close-menu" onClick={onClose} aria-label="Hide menu">
            <CloseIcon />
          </button>
        )}
      </div>

      {onNew ? (
        <button className="new" onClick={onNew} disabled={newDisabled}>
          <PlusIcon /> New instruction
        </button>
      ) : (
        <a className="new" href="/">
          <PlusIcon /> New instruction
        </a>
      )}

      <nav className="nav" aria-label="Pages">
        <a className={item("chat")} href="/" aria-current={current("chat")}>
          <ChatIcon /> Chat
        </a>
        {onFiles ? (
          <button className={item("files")} onClick={onFiles} aria-pressed={active === "files"}>
            <FolderIcon /> Files
          </button>
        ) : (
          <a className={item("files")} href="/?files">
            <FolderIcon /> Files
          </a>
        )}
        <a className={item("account")} href="/account/" aria-current={current("account")}>
          <ShieldIcon /> Account
        </a>
        {role === "admin" && (
          <a className={item("admin")} href="/admin/" aria-current={current("admin")}>
            <SlidersIcon /> Admin
          </a>
        )}
        {role === "admin" && (
          <a className={item("tools")} href="/admin/tools/" aria-current={current("tools")}>
            <WrenchIcon /> Tools
          </a>
        )}
      </nav>

      <div className="sidebar-rule" />
      <div className="sidebar-body">{children}</div>

      {user && (
        <div className="who-card">
          <span className="avatar" aria-hidden="true">
            {user.slice(0, 1).toUpperCase()}
          </span>
          <div className="who-text">
            <div className="who-name">{user}</div>
            <div className="who-role">{role === "admin" ? "Admin" : "User"}</div>
          </div>
          <button className="icon-button" onClick={() => void signOut()} aria-label="Sign out" title="Sign out">
            <SignOutIcon />
          </button>
        </div>
      )}
    </aside>
  );
}

export async function signOut() {
  await fetch("/api/logout", { method: "POST", credentials: "same-origin" }).catch(() => null);
  window.location.replace("/login/");
}

/** Account and admin pages: the sidebar beside a scrolling page. */
export function PageShell({ active, user, role, children }: { active: NavPage; user?: string; role?: string; children: React.ReactNode }) {
  const [menuOpen, setMenuOpen] = useState(false);
  return (
    <div className={`shell ${menuOpen ? "menu-open" : ""}`}>
      <Nav active={active} user={user} role={role} onClose={() => setMenuOpen(false)} />
      <main className="page glow">
        <button className="icon-button page-menu" onClick={() => setMenuOpen(true)} aria-label="Show menu">
          <MenuIcon />
        </button>
        <div className="page-inner">{children}</div>
      </main>
    </div>
  );
}
