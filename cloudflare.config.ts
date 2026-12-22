import { defineConfig } from "cf/config";
import * as entrypoint from "./src/worker/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "p256-ca-cert-checker",
    compatibilityDate: "2026-12-22",
    compatibilityFlags: ["nodejs_compat"],
    entrypoint,
  },
});
