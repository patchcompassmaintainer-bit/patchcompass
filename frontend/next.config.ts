import type { NextConfig } from "next";
import pkg from "./package.json" with { type: "json" };

const config: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  env: { APP_VERSION: pkg.version }, // Shown in the footer, so a bug report can say which version it is about
  experimental: { serverActions: { bodySizeLimit: "3mb" } },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Frame-Options", value: "DENY" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          // same-origin: nothing is sent to other sites, and our own form posts carry an Origin that the CSRF check can compare
          { key: "Referrer-Policy", value: "same-origin" },
          // The baseline for every response. Pages get a stricter policy with a per-request nonce from proxy.ts
          { key: "Content-Security-Policy", value: "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'" },
        ],
      },
    ];
  },
};
export default config;
