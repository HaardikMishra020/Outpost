import type { NextConfig } from "next";

// Built as plain static files and served by the NestJS server: no Next.js server
// runs in production, so all login and access checks live in one place.
const config: NextConfig = {
  output: "export",
  trailingSlash: true,
  images: { unoptimized: true },
  poweredByHeader: false,
  reactStrictMode: true,
  // Type checking runs separately with `pnpm typecheck` (TypeScript 7 has no JS API for Next to call).
  typescript: { ignoreBuildErrors: true },
};

export default config;
