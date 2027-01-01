import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import test from "node:test";
import worker from "../worker.js";
import { assets, config, runtime } from "./runtime.js";

const homepage = "https://browserleash.taicaile.com/";
const meta = '<meta name="robots" content="index, follow">';
const files = readdirSync(assets, { recursive: true, withFileTypes: true })
  .filter((entry) => entry.isFile())
  .map((entry) => `${entry.parentPath}/${entry.name}`.slice(assets.length));

/** @param {Response} response */
function checkHeaders(response) {
  assert.equal(response.headers.has("x-robots-tag"), false, response.url);
  assert.equal(response.headers.get("referrer-policy"), "no-referrer");
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  const csp = response.headers.get("content-security-policy") ?? "";
  for (const directive of ["default-src 'none'", "script-src 'self'", "frame-ancestors 'none'"]) {
    assert.ok(csp.includes(directive), directive);
  }
  assert.doesNotMatch(csp, /unsafe-|https?:|data:/);
}

test("immutable, conditional and failed asset responses retain security headers without blocking indexing", async () => {
  for (const method of ["GET", "HEAD"]) {
    const request = new Request("https://example.test/", { method });
    for (const status of [301, 304, 404, 503]) {
      const response = await worker.fetch(request, {
        ASSETS: {
          async fetch() {
            if (status === 503) throw new Error("offline");
            if (status === 301) return Response.redirect(request.url, 301);
            return new Response(null, { status, headers: { "X-Robots-Tag": "noindex" } });
          },
        },
      });
      assert.equal(response.status, status);
      checkHeaders(response);
      if (method === "HEAD") assert.equal(await response.text(), "");
    }
  }
});

/** @param {string} path */
function checkPublicText(path) {
  const source = readFileSync(path, "utf8");
  assert.doesNotMatch(source, /[^\p{ASCII}]/u, path);
  for (const address of source.match(/[\w.%+-]+@[\w.-]+\.[a-z]{2,}\b/gi) ?? []) {
    assert.equal(address, "hello@taicaile.com", path);
  }
  return source;
}

test("website sources contain only ASCII and the public contact address", () => {
  const paths = execFileSync(
    "git",
    ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "."],
    {
      encoding: "utf8",
    },
  )
    .split("\0")
    .filter(Boolean);
  assert.ok(paths.includes("index.html"));
  for (const path of paths) checkPublicText(path);
});

test("production domain, binding and indexing metadata in the build", () => {
  assert.equal(config.name, "browserleash");
  assert.deepEqual(config.domains, [new URL(homepage).hostname]);
  assert.equal(config.workersDev, false);
  assert.equal(config.previewUrls, false);
  assert.deepEqual(config.env, { ASSETS: { type: "assets" } });
  assert.equal(config.assets.runWorkerFirst, true);
  assert.ok(files.includes("/index.html"));
  for (const path of files) {
    if (path.endsWith(".woff2")) continue;
    const source = checkPublicText(assets + path);
    assert.doesNotMatch(source, /\b(?:instant(?:ly)?|best)\b|indexnow/i, path);
    if (path.endsWith(".html")) {
      const head = source.slice(0, source.indexOf("</head>"));
      assert.doesNotMatch(head, /noindex|nofollow/i, path);
      assert.ok(head.includes(meta), path);
      assert.ok(head.includes(`<link rel="canonical" href="${homepage}">`), path);
      assert.ok(head.includes(`<meta property="og:url" content="${homepage}">`), path);
      assert.ok(source.includes("Website v2027.01.2"), path);
      assert.equal(head.match(/name="robots"/g)?.length, 1);
    }
  }
});

test("workerd protects GET and HEAD on every asset, dynamic route, redirect and miss", async (t) => {
  const mf = runtime();
  t.after(() => mf.dispose());
  const base = await mf.ready;
  const routes = new Map([
    ...files.map(
      (path) => /** @type {[string, number]} */ ([path, path === "/index.html" ? 307 : 200]),
    ),
    ["/", 200],
    ["/?ref=release", 200],
    ["/robots.txt", 200],
    ["/version.json", 200],
    ["/missing", 404],
    ["/nested/missing.html", 404],
    ["/assets/missing.js", 404],
    ["/sitemap.xml", 200],
  ]);
  for (const [path, status] of routes) {
    for (const method of ["GET", "HEAD"]) {
      const response = await fetch(new URL(path, base), { method, redirect: "manual" });
      checkHeaders(response);
      assert.equal(response.status, status, `${method} ${path}`);
      if (path === "/index.html") assert.equal(response.headers.get("location"), "/");
      const type = response.headers.get("content-type");
      if (path === "/robots.txt") assert.equal(type, "text/plain; charset=utf-8");
      if (path === "/sitemap.xml") assert.equal(type, "application/xml; charset=utf-8");
      if (path === "/version.json") assert.equal(type, "application/json");
      const body = await response.text();
      if (method === "HEAD") assert.equal(body, "", path);
      else if (path === "/robots.txt") {
        assert.equal(body, `User-agent: *\nAllow: /\nSitemap: ${homepage}sitemap.xml\n`);
      } else if (path === "/sitemap.xml") {
        assert.equal(
          body.trim(),
          `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>${homepage}</loc></url>
</urlset>`,
        );
      } else if (path === "/version.json") {
        assert.deepEqual(JSON.parse(body), { version: "v2027.01.2", app: "browserleash" });
      } else if (type?.startsWith("text/html")) assert.ok(body.includes(meta), path);
    }
  }
  const rejected = await fetch(base, { method: "POST" });
  assert.equal(rejected.status, 405);
  checkHeaders(rejected);
  t.diagnostic(`${routes.size} paths x GET and HEAD plus POST`);
});
