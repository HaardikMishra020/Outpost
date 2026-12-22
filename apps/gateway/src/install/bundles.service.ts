/**
 * The one-line agent install: install-agent.sh (with this gateway's address and
 * each bundle's SHA-256 filled in) and the prebuilt bundles themselves. Public,
 * like any download page: they hold no secret. What makes a server trusted is
 * the one-time enrolment code, which only an admin can make (Server card).
 */
import fs from "node:fs";
import path from "node:path";
import { Inject, Injectable, Logger } from "@nestjs/common";
import { z } from "zod";
import { CONFIG, type ServerConfig } from "../config.js";

const Bundle = z.object({ file: z.string().regex(/^outpost-agent-[0-9A-Za-z.+-]+-linux-(x64|arm64)\.tar\.gz$/), sha256: z.string().regex(/^[0-9a-f]{64}$/), size: z.number().int().positive() });
const Manifest = z.object({
  version: z.string().regex(/^[0-9A-Za-z.+-]{1,40}$/),
  node: z.string().max(40),
  bundles: z.object({ x64: Bundle.optional(), arm64: Bundle.optional() }),
});
export type BundleManifest = z.infer<typeof Manifest>;

@Injectable()
export class BundlesService {
  private readonly logger = new Logger("Install");

  constructor(@Inject(CONFIG) private readonly cfg: ServerConfig) {}

  /** The bundles on offer, or null when none were built (the admin page says how). */
  manifest(): BundleManifest | null {
    const file = path.join(this.cfg.bundleDir, "manifest.json");
    if (!fs.existsSync(file)) return null;
    try {
      return Manifest.parse(JSON.parse(fs.readFileSync(file, "utf8")));
    } catch (err) {
      this.logger.warn(`Ignoring ${file}: ${(err as Error).message}`);
      return null;
    }
  }

  /** install-agent.sh, with this gateway's address and each bundle's SHA-256 written in. */
  script(): string | null {
    const m = this.manifest();
    if (!m || !fs.existsSync(this.cfg.installScript)) return null;
    const values: Record<string, string> = {
      GATEWAY: this.cfg.publicOrigin.replace(/\/$/, ""),
      VERSION: m.version,
      FILE_X64: m.bundles.x64?.file ?? "",
      SHA_X64: m.bundles.x64?.sha256 ?? "",
      FILE_ARM64: m.bundles.arm64?.file ?? "",
      SHA_ARM64: m.bundles.arm64?.sha256 ?? "",
    };
    // Only plain URL and hash characters go in: nothing that could break out of the script's quotes.
    if (!/^https?:\/\/[A-Za-z0-9.:[\]-]+$/.test(values.GATEWAY!)) throw new Error(`OUTPOST_PUBLIC_ORIGINS gives an address the installer can't use: ${values.GATEWAY}`);
    return fs.readFileSync(this.cfg.installScript, "utf8").replace(/@([A-Z0-9_]+)@/g, (all, k: string) => values[k] ?? all);
  }

  /** The one-line command the admin page shows with a new code. */
  command(code: string): string {
    // Not "curl | sudo bash": sudo would get the script on stdin and, where it uses its own terminal (Ubuntu 26.04),
    // could stop it at a prompt. Here the whole script is fetched first and sudo keeps the keyboard.
    // Approvals are a click by default; adding --passkey-user <you> makes that server require a passkey.
    return `sudo bash -c "$(curl -fsSL ${this.cfg.publicOrigin.replace(/\/$/, "")}/install-agent.sh)" install-agent --code ${code}`;
  }
}
