import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "browserleash",
    entrypoint: "./worker.js",
    compatibilityDate: "2026-12-01",
    assets: { runWorkerFirst: true },
    env: { ASSETS: bindings.assets() },
  },
});
