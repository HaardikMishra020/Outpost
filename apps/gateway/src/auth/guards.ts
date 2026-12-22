import { HttpException } from "@nestjs/common";
import type { FastifyRequest } from "fastify";
import { SESSION_COOKIE, type AuthService, type Session } from "./auth.service.js";

/** The signed-in session, or 401. */
export function requireSession(auth: AuthService, req: FastifyRequest, allowSetup = false): Session {
  const session = auth.validate(req.cookies[SESSION_COOKIE], true);
  if (!session) throw new HttpException("Not logged in.", 401);
  // 2FA required on this server and not set up yet: only the setup itself (and /api/me, logout).
  if (!allowSetup && auth.mustSetUpTwoFactor(session)) {
    throw new HttpException({ statusCode: 403, message: TWO_FACTOR_REQUIRED, twoFactorRequired: true }, 403);
  }
  return session;
}

export const TWO_FACTOR_REQUIRED = "This server requires two-factor sign-in. Set it up on the Account page first.";

/** An admin session, or 401/403. Checked on the server for every admin route, never only in the page. */
export function requireAdmin(auth: AuthService, req: FastifyRequest): Session {
  const session = requireSession(auth, req);
  if (session.role !== "admin") throw new HttpException("Only an admin can do this.", 403);
  return session;
}
