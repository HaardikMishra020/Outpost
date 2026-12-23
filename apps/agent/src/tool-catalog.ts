/**
 * The tools the AI can use, for the admin's Tools page: what each does in plain
 * words, whether it changes anything, and which workspaces offer it right now.
 *
 * Which tools a workspace offers is read from the workspace itself (its running
 * tools, as an instruction would get them), so the page never says something the
 * agent would not do. Plain-language text is ours; the text the AI is told comes
 * from the tool (for MCP servers, their own description).
 */
import { buildInstructions, OFFERED_TOOLS, riskOf, type AgentTool, type Risk } from "@outpost/agent";

export type ToolKind = "read" | "change" | "delete";

type Info = { title: string; summary: string };

/** Plain words for the tools we know. Anything else falls back to its own description. */
const INFO: Record<string, Info> = {
  // Files (Filesystem MCP server)
  read_text_file: { title: "Read a file", summary: "Reads a text file, or just its first or last lines." },
  read_multiple_files: { title: "Read several files", summary: "Reads a few text files in one go." },
  list_directory: { title: "List a folder", summary: "Lists what is inside one folder." },
  list_directory_with_sizes: { title: "List a folder with sizes", summary: "Lists a folder with file sizes, sorted by name or size." },
  directory_tree: { title: "Folder tree", summary: "Shows a folder and everything below it as a tree." },
  search_files: { title: "Find files", summary: "Finds files and folders whose names match a pattern." },
  get_file_info: { title: "File details", summary: "Size, dates and type of one file or folder." },
  create_directory: { title: "Create a folder", summary: "Creates a folder, and any missing folders above it." },
  write_file: { title: "Write a file", summary: "Creates a file, or replaces all of an existing one." },
  append_file: { title: "Add to a file", summary: "Adds text to the end of a file." },
  edit_file: { title: "Edit a file", summary: "Changes lines inside a file. The approval shows the exact difference." },
  move_file: { title: "Move or rename", summary: "Moves or renames a file or folder." },
  copy_file: { title: "Copy a file", summary: "Copies a file to a new place." },
  delete_path: { title: "Delete", summary: "Deletes one file or one folder. Offered only where the delete can be undone." },
  // Built in (when the Filesystem MCP server is off)
  create_folder: { title: "Create a folder", summary: "Creates a folder, and any missing folders above it." },
  list_folder: { title: "List a folder", summary: "Lists what is inside one folder." },
  // Commands (where a workspace allows them)
  check_environment: { title: "Check the environment", summary: "What the server offers for running code: system, language versions, free disk, network rules." },
  run_command: {
    title: "Run a command",
    summary: "Runs one program with its arguments in the server's sandbox, without a shell. Fixed rules judge each command safe, normal or risky; some never run.",
  },
  start_process: {
    title: "Start a program",
    summary: "Starts a program that keeps running, such as a web app, in the same sandbox. Always risky. At most 3 per task; all stop when the task ends.",
  },
  shell: {
    title: "Run on the server",
    summary:
      "Runs a command line with bash (Windows PowerShell on Windows) on the server itself, not in the sandbox: packages, services, configuration, logs. Each part is checked before it runs; changes to SSH, sudo, users, the firewall, networking, disks or rebooting always ask; Outpost's own files and secrets are refused.",
  },
  read_process_output: { title: "Read a program's output", summary: "The new output of a program started in this task, and whether it still runs." },
  stop_process: { title: "Stop a program", summary: "Stops a program started in this task." },
  http_check: {
    title: "Check a web app",
    summary: "Asks a program started in this task for a page on its own 127.0.0.1, to see that it answers. Never another address.",
  },
  // Git (read only)
  git_status: { title: "Status", summary: "Which files in a repository are changed, staged or new." },
  git_diff_unstaged: { title: "Unstaged changes", summary: "The changes not yet staged for a commit." },
  git_diff_staged: { title: "Staged changes", summary: "The changes staged for the next commit." },
  git_diff: { title: "Compare", summary: "The difference between the files and a branch or commit." },
  git_log: { title: "History", summary: "Recent commits, at most 50 at a time." },
  git_show: { title: "Show a commit", summary: "What one commit changed." },
  git_branch: { title: "Branches", summary: "The repository's branches." },
};

export type CatalogTool = {
  name: string;
  title: string;
  summary: string;
  /** "files" for Outpost's own file tools, else the mcp.json server id. */
  source: string;
  kind: ToolKind;
  /** Its risk where undo works: safe never asks; normal asks only in "Ask every time"; risky asks unless in Auto. */
  risk: Risk;
  undo: boolean;
  /** What the AI is told about it, when a workspace offers it. */
  told: string | null;
  /** Characters it adds to the instructions sent with every gateway call. */
  size: number | null;
  /** Workspace ids that offer it now. */
  offeredIn: number[];
};

export type CatalogSource = { id: string; label: string; description: string; installed: boolean; readOnly: boolean };
export type CatalogWorkspace = { id: number; name: string; mode: "read" | "write"; available: boolean; problem: string | null; undo: boolean };

const EMPTY = buildInstructions([]).length;

/** Build the catalog from what each workspace offers, plus the tools nobody offers now. */
export function buildCatalog(input: {
  sources: CatalogSource[];
  serverTools: Record<string, string[]>;
  workspaces: (CatalogWorkspace & { tools: AgentTool[] })[];
}): { sources: CatalogSource[]; workspaces: CatalogWorkspace[]; tools: CatalogTool[] } {
  const byName = new Map<string, CatalogTool>();
  const sourceOf = (name: string) =>
    COMMAND_TOOLS.has(name) ? "commands" : (Object.entries(input.serverTools).find(([, names]) => names.includes(name))?.[0] ?? "files");
  const add = (name: string, tool?: AgentTool) => {
    let t = byName.get(name);
    if (!t) {
      const info = INFO[name];
      const kind = kindOf(name, tool);
      t = {
        name,
        title: info?.title ?? name,
        summary: info?.summary ?? firstSentence(tool?.description ?? ""),
        source: sourceOf(name),
        kind,
        risk: riskFor(name, kind),
        undo: kind !== "read",
        told: null,
        size: null,
        offeredIn: [],
      };
      byName.set(name, t);
    }
    if (tool && t.told === null) {
      t.told = tool.description;
      t.kind = kindOf(name, tool);
      t.undo = t.kind !== "read";
      t.risk = riskFor(name, t.kind);
      t.size = buildInstructions([tool]).length - EMPTY;
    }
    return t;
  };

  for (const w of input.workspaces) for (const tool of w.tools) add(tool.name, tool).offeredIn.push(w.id);
  // Known tools no workspace offers now still show, so the admin sees what could be turned on.
  for (const name of [...OFFERED_TOOLS, "delete_path", ...COMMAND_TOOLS]) add(name);
  for (const names of Object.values(input.serverTools)) for (const name of names) add(name);

  return {
    sources: input.sources,
    workspaces: input.workspaces.map(({ tools: _tools, ...w }) => w),
    tools: [...byName.values()],
  };
}

/** Tools that change files, for when no workspace offers one and so it can't tell us itself. */
const WRITES = new Set(["create_directory", "create_folder", "write_file", "append_file", "edit_file", "move_file", "copy_file", "run_command", "start_process", "shell"]);
const COMMAND_TOOLS = new Set(["check_environment", "run_command", "shell", "start_process", "read_process_output", "stop_process", "http_check"]);

/** A command's risk depends on the command: shown as normal, the level of ordinary work such as running a script. */
function riskFor(name: string, kind: ToolKind): Risk {
  if (name === "start_process" || name === "shell") return "risky";
  return name === "run_command" ? "normal" : riskOf({ name, writes: kind !== "read" }, { undo: true });
}

function kindOf(name: string, tool?: AgentTool): ToolKind {
  if (name === "delete_path") return "delete";
  if (tool) return tool.writes ? "change" : "read";
  return WRITES.has(name) ? "change" : "read";
}

function firstSentence(text: string) {
  const s = text.split(/(?<=\.)\s/)[0] ?? text;
  return s.length > 160 ? `${s.slice(0, 157)}…` : s;
}
