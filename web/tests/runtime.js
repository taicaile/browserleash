import { readFileSync } from "node:fs";
import { Miniflare } from "miniflare";

const output = ".cloudflare/output/v1/workers/default";
export const assets = `${output}/assets`;
export const config = JSON.parse(readFileSync(`${output}/worker.config.json`, "utf8"));

export function runtime() {
  const { mainModule } = config.manifest;
  const contents = readFileSync(`${output}/bundle/${mainModule}`);
  return new Miniflare({
    workers: [
      {
        config: {
          ...config,
          manifest: { mainModule, modules: { [mainModule]: { type: "esm", contents } } },
          assets: { ...config.assets, directory: assets, hasUserWorker: true },
        },
      },
    ],
  });
}
