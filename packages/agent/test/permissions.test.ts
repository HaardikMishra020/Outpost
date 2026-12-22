import { describe, expect, it } from "vitest";
import { capMode, modeAllowed, needsApproval, PERMISSION_MODES, riskOf } from "../src/permissions.js";

describe("risk levels", () => {
  it("reading is safe; known file changes are normal only while undo works", () => {
    expect(riskOf({ name: "read_text_file", writes: false }, { undo: false })).toBe("safe");
    expect(riskOf({ name: "write_file", writes: true }, { undo: true })).toBe("normal");
    expect(riskOf({ name: "create_directory", writes: true }, { undo: true })).toBe("normal");
    expect(riskOf({ name: "write_file", writes: true }, { undo: false })).toBe("risky");
  });
  it("deleting, and any tool that changes something but isn't listed, is risky", () => {
    expect(riskOf({ name: "delete_path", writes: true }, { undo: true })).toBe("risky");
    expect(riskOf({ name: "some_new_mcp_write", writes: true }, { undo: true })).toBe("risky");
  });
});

describe("modes", () => {
  it("decide what asks", () => {
    const table = PERMISSION_MODES.map((m) => [m, needsApproval(m, "safe"), needsApproval(m, "normal"), needsApproval(m, "risky")]);
    expect(table).toEqual([
      ["plan", false, true, true],
      ["ask", false, true, true],
      ["risky", false, false, true],
      ["auto", false, false, false],
    ]);
  });
  it("are lowered to the workspace's limit, and plan is always allowed", () => {
    expect(capMode("auto", "ask")).toBe("ask");
    expect(capMode("risky", "auto")).toBe("risky");
    expect(capMode("plan", "ask")).toBe("plan");
    expect(modeAllowed("plan", "ask")).toBe(true);
    expect(modeAllowed("auto", "risky")).toBe(false);
  });
});
