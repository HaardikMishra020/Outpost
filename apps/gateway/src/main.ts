import "reflect-metadata";
import fs from "node:fs";
import fastifyCookie from "@fastify/cookie";
import fastifyStatic from "@fastify/static";
import { Logger } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { FastifyAdapter, type NestFastifyApplication } from "@nestjs/platform-fastify";
import { AppModule } from "./app.module.js";
import { loadConfig } from "./config.js";

// Next.js static export needs inline scripts; everything else is same-origin only.
const SECURITY_HEADERS: Record<string, string> = {
  "content-security-policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cross-origin-opener-policy": "same-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
};

async function bootstrap() {
  const cfg = loadConfig();
  // The AI key stays in the settings object only, not in the environment of anything this process starts.
  delete process.env.AI_GATEWAY_KEY;
  const logger = new Logger("Outpost");

  const app = await NestFactory.create<NestFastifyApplication>(
    AppModule.forConfig(cfg),
    // Forwarded addresses are believed only from a proxy on this machine, or OUTPOST_TRUSTED_PROXIES (OUTPOST_TRUST_PROXY).
    new FastifyAdapter({ bodyLimit: 64 * 1024, trustProxy: cfg.trustProxy ? cfg.trustedProxies : false }),
    { logger: ["log", "warn", "error"] },
  );
  await app.register(fastifyCookie);

  const fastify = app.getHttpAdapter().getInstance();
  // Every state-changing API request must come from our own page (on top of SameSite=Strict cookies).
  fastify.addHook("onRequest", async (req, reply) => {
    if (!req.url.startsWith("/api/") || req.method === "GET" || req.method === "HEAD") return;
    const origin = req.headers.origin;
    if (!origin || !cfg.allowedOrigins.has(origin)) {
      return reply.code(403).send({ statusCode: 403, message: "Origin not allowed." });
    }
  });
  fastify.addHook("onSend", async (_req, reply, payload) => {
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) reply.header(k, v);
    if (cfg.cookieSecure) reply.header("strict-transport-security", "max-age=31536000");
    return payload;
  });

  if (fs.existsSync(cfg.webDir)) {
    await app.register(fastifyStatic, { root: cfg.webDir, prefix: "/", wildcard: true, index: ["index.html"] });
  } else {
    logger.warn(`No browser page at ${cfg.webDir}. Build it with: pnpm --filter @outpost/web build`);
  }

  app.enableShutdownHooks();
  await app.listen(cfg.port, cfg.host);
  logger.log(`Open http://${cfg.host === "127.0.0.1" ? "localhost" : cfg.host}:${cfg.port}`);
  const proxied = [...cfg.allowedOrigins].some((o) => o.startsWith("https://"));
  if (proxied && !cfg.trustProxy) {
    logger.warn("OUTPOST_PUBLIC_ORIGINS has an https address but OUTPOST_TRUST_PROXY is off: behind a tunnel every login comes from 127.0.0.1 and shares one attempt limit.");
  }
  if (proxied && !cfg.cookieSecure) logger.warn("OUTPOST_COOKIE_SECURE is off although the page is reached over https.");
  if (cfg.host !== "127.0.0.1" && cfg.host !== "localhost") {
    logger.warn(`Listening on ${cfg.host}: make sure only the tunnel or VPN can reach this port.`);
  }
}

bootstrap().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
