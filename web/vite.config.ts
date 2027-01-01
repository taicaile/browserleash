import { readFileSync } from "node:fs";
import { cloudflare } from "@cloudflare/vite-plugin";
import { defineConfig } from "vite";
import registry from "../registry/tools.json" with { type: "json" };

const categories = { cli: "CLI", ide: "IDE", desktop: "Desktop", harness: "Harness" };

function toolNames(category: string, strategy: string) {
  return (
    registry.tools
      .filter((tool) => tool.category === category && tool.strategy === strategy)
      .map(({ name }) => name.replaceAll("&", "&amp;").replaceAll("<", "&lt;"))
      .join(", ") || "—"
  );
}

// Render the same registry as the desktop app without shipping detection paths.
const rows = Object.entries(categories).map(
  ([category, label]) =>
    `<tr><th scope="row">${label}</th><td>${toolNames(category, "auto_file")}</td><td>${toolNames(category, "guided_harness")}</td></tr>`,
);

export default defineConfig({
  plugins: [
    cloudflare(),
    {
      name: "tool-matrix",
      transformIndexHtml(html) {
        return html
          .replace("<!-- diagram -->", readFileSync("diagram.svg", "utf8"))
          .replace("<!-- tools -->", rows.join("\n"));
      },
    },
  ],
});
