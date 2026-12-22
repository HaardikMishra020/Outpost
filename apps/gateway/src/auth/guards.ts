import { HttpException } from "@nestjs/common";
import type { FastifyRequest } from "fastify";
import { SESSION_COOKIE, type AuthService, type Session } from "./auth.service.js";

/** The signed-in session, or 401. */
export function requireSession(auth: AuthService, req: FastifyRequest): Session {
  const session = auth.validate(req.cookies[SESSION_COOKIE]);
  if (!session) throw new HttpException("Not logged in.", 401);
  return session;
}

/** An admin session, or 401/403. Checked on the server for every admin route, never only in the page. */
export function requireAdmin(auth: AuthService, req: FastifyRequest): Session {
  const session = requireSession(auth, req);
  if (session.role !== "admin") throw new HttpException("Only an admin can do this.", 403);
  return session;
}
