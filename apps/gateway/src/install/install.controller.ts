/**
 * The one-line agent install: install-agent.sh for Linux and macOS, install-agent.ps1 for Windows (with this gateway's address and
 * each bundle's SHA-256 filled in) and the prebuilt bundles themselves. Public,
 * like any download page: they hold no secret. What makes a server trusted is
 * the one-time enrolment code, which only an admin can make (Server card).
 */
import fs from "node:fs";
import path from "node:path";
import { Controller, Get, HttpException, Inject, Param, Res } from "@nestjs/common";
import type { FastifyReply } from "fastify";
import { CONFIG, type ServerConfig } from "../config.js";
import { BundlesService } from "./bundles.service.js";

@Controller()
export class InstallController {
  constructor(
    @Inject(CONFIG) private readonly cfg: ServerConfig,
    private readonly bundles: BundlesService,
  ) {}

  @Get("install-agent.sh")
  installScript(@Res() res: FastifyReply) {
    const text = this.bundles.script();
    if (!text) throw new HttpException("No agent bundles on this gateway yet. An admin builds them with deploy/build-agent-bundles.sh.", 404);
    return res.header("content-type", "text/x-shellscript; charset=utf-8").header("cache-control", "no-store").send(text);
  }

  @Get("install-agent.ps1")
  installScriptWindows(@Res() res: FastifyReply) {
    const text = this.bundles.script("windows");
    if (!text) throw new HttpException("No agent bundles on this gateway yet. An admin builds them with deploy/build-agent-bundles.sh.", 404);
    return res.header("content-type", "text/plain; charset=utf-8").header("cache-control", "no-store").send(text);
  }

  @Get("agent-bundles/:file")
  bundle(@Param("file") file: string, @Res() res: FastifyReply) {
    const m = this.bundles.manifest();
    // Only the files the manifest lists: no other path can be asked for.
    const entry = m && Object.values(m.bundles).find((b) => b?.file === file);
    if (!entry) throw new HttpException("No such bundle.", 404);
    const full = path.join(this.cfg.bundleDir, entry.file);
    if (!fs.existsSync(full)) throw new HttpException("No such bundle.", 404);
    return res
      .header("content-type", entry.file.endsWith(".zip") ? "application/zip" : "application/gzip")
      .header("content-length", String(fs.statSync(full).size))
      .header("cache-control", "no-store")
      .send(fs.createReadStream(full));
  }
}
