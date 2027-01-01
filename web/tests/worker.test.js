import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import test from "node:test";
import worker from "../worker.js";
import { assets, config, runtime } from "./runtime.js";

const robots = "noindex, nofollow";
const meta = '<meta name="robots" content="noindex, nofollow">';
const files = readdirSync(assets, { recursive: true, withFileTypes: true })
  .filter((entry) => entry.isFile())
  .map((entry) => `${entry.parentPath}/${entry.name}`.slice(assets.length));

/** @param {Response} response */
function checkHeaders(response) {
  assert.equal(response.headers.get("x-robots-tag"), robots, response.url);
  const csp = response.headers.get("content-security-policy") ?? "";
  for (const directive of ["default-src 'none'", "script-src 'self'", "frame-ancestors 'none'"]) {
    assert.ok(csp.includes(directive), directive);
  }
  assert.doesNotMatch(csp, /unsafe-|https?:|data:/);
}

test("immutable, conditional and failed asset responses retain preview headers", async () => {
  for (const method of ["GET", "HEAD"]) {
    const request = new Request("https://example.test/", { method });
    for (const status of [301, 304, 404, 503]) {
      const response = await worker.fetch(request, {
        ASSETS: {
          async fetch() {
            if (status === 503) throw new Error("offline");
            if (status === 301) return Response.redirect(request.url, 301);
            return new Response(null, { status });
          },
        },
      });
      assert.equal(response.status, status);
      checkHeaders(response);
      if (method === "HEAD") assert.equal(await response.text(), "");
    }
  }
});

test("preview metadata and copy in all built assets", () => {
  assert.equal(config.name, "browserleash");
  assert.deepEqual(config.env, { ASSETS: { type: "assets" } });
  assert.equal(config.assets.runWorkerFirst, true);
  assert.ok(files.includes("/index.html"));
  for (const path of files) {
    if (path.endsWith(".woff2")) continue;
    const source = readFileSync(assets + path, "utf8");
    assert.doesNotMatch(
      source,
      /\b(?:[Ii]nstant(?:ly)?|[Bb]est)\b|@(?:g|google)mail\.com|indexnow|sitemap|\.dmg\b/i,
      path,
    );
    if (path.endsWith(".html")) {
      const head = source.slice(0, source.indexOf("</head>"));
      assert.ok(head.includes(meta), path);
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
    ["/?ref=preview", 200],
    ["/robots.txt", 200],
    ["/version.json", 200],
    ["/missing", 404],
    ["/nested/missing.html", 404],
    ["/assets/missing.js", 404],
    ["/sitemap.xml", 404],
  ]);
  for (const [path, status] of routes) {
    for (const method of ["GET", "HEAD"]) {
      const response = await fetch(new URL(path, base), { method, redirect: "manual" });
      checkHeaders(response);
      assert.equal(response.status, status, `${method} ${path}`);
      if (path === "/index.html") assert.equal(response.headers.get("location"), "/");
      const type = response.headers.get("content-type");
      if (path === "/robots.txt") assert.equal(type, "text/plain");
      if (path === "/version.json") assert.equal(type, "application/json");
      const body = await response.text();
      if (method === "HEAD") assert.equal(body, "", path);
      else if (path === "/robots.txt") assert.equal(body, "User-agent: *\nDisallow: /\n");
      else if (path === "/version.json") {
        assert.deepEqual(JSON.parse(body), { version: "v2027.01.1", app: "browserleash" });
      } else if (type?.startsWith("text/html")) assert.ok(body.includes(meta), path);
    }
  }
  const rejected = await fetch(base, { method: "POST" });
  assert.equal(rejected.status, 405);
  checkHeaders(rejected);
  t.diagnostic(`${routes.size} paths × GET and HEAD plus POST`);
});
