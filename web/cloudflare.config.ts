import { bindings, defineConfig } from "cf/config";

export default defineConfig({
  worker: {
    name: "browserleash",
    domains: ["browserleash.taicaile.com"],
    workersDev: false,
    previewUrls: false,
    entrypoint: "./worker.js",
    compatibilityDate: "2026-12-01",
    assets: { runWorkerFirst: true },
    env: { ASSETS: bindings.assets() },
  },
});
