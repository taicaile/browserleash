import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { chromium } from "playwright";
import registry from "../../registry/tools.json" with { type: "json" };
import { runtime } from "./runtime.js";

const output = process.env.SCREENSHOT_DIR || "test-results";
const homepage = "https://browserleash.taicaile.com/";
const cliInstall = "brew install taicaile/tap/browserleash";
const desktopInstall = "brew install --cask taicaile/tap/browserleash";
const repository = "https://github.com/taicaile/browserleash";
const release = `${repository}/releases/tag/v0.1.3`;
const download = `${repository}/releases/download/v0.1.3/BrowserLeash-0.1.3-arm64.dmg`;
const template = "add-ai-tool.yml";
const browser = await chromium.launch();
const mf = process.argv.includes("--live") ? null : runtime();

/**
 * @param {import('playwright').Page} page
 * @param {string} label
 * @param {string} expected
 * @param {import('playwright').Page | import('playwright').Locator} [scope]
 */
async function copy(page, label, expected, scope = page) {
  const button = scope.getByRole("button", { name: label, exact: true });
  assert.equal(await button.locator("code").innerText(), expected);
  assert.ok(
    await button.evaluate((element) => {
      const { left, right } = element.getBoundingClientRect();
      return left >= 0 && right <= innerWidth && element.scrollWidth <= element.clientWidth;
    }),
    `${label} exceeds the available width`,
  );
  if (await page.evaluate(() => navigator.maxTouchPoints > 0)) await button.tap();
  else await button.click();
  await button.getByText("Copied", { exact: true }).waitFor({ timeout: 3000 });
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), expected);
  return button;
}

/** @param {import('playwright').Page} page */
async function verifyIndexing(page) {
  assert.equal(await page.locator('link[rel="canonical"]').getAttribute("href"), homepage);
  assert.equal(await page.locator('meta[property="og:url"]').getAttribute("content"), homepage);
  assert.equal(await page.locator('meta[name="robots"]').getAttribute("content"), "index, follow");
  assert.equal(await page.locator('meta[content*="noindex" i]').count(), 0);

  const robots = await page.request.get(new URL("/robots.txt", page.url()).href);
  assert.equal(robots.status(), 200);
  assert.equal(robots.headers()["x-robots-tag"], undefined);
  assert.equal(await robots.text(), `User-agent: *\nAllow: /\nSitemap: ${homepage}sitemap.xml\n`);

  const sitemap = await page.request.get(new URL("/sitemap.xml", page.url()).href);
  assert.equal(sitemap.status(), 200);
  assert.equal(sitemap.headers()["x-robots-tag"], undefined);
  assert.equal(sitemap.headers()["content-type"], "application/xml; charset=utf-8");
  const parsed = await page.evaluate(
    (source) => {
      const xml = new DOMParser().parseFromString(source, "application/xml");
      return {
        error: xml.querySelector("parsererror")?.textContent,
        root: xml.documentElement.localName,
        namespace: xml.documentElement.namespaceURI,
        locations: [...xml.querySelectorAll("urlset > url > loc")].map((loc) => loc.textContent),
      };
    },
    await sitemap.text(),
  );
  assert.equal(parsed.error, undefined);
  assert.equal(parsed.root, "urlset");
  assert.equal(parsed.namespace, "http://www.sitemaps.org/schemas/sitemap/0.9");
  assert.deepEqual(parsed.locations, [homepage]);
}

/** @param {import('playwright').Page} page */
async function verifyLinks(page) {
  const links = await page.locator("a").evaluateAll((anchors) =>
    anchors.map((anchor) => {
      const href = anchor.getAttribute("href") ?? "";
      if (href.startsWith("#") && !document.getElementById(href.slice(1))) {
        throw new Error(`Missing target ${href}`);
      }
      return href;
    }),
  );
  assert.ok(existsSync(`../.github/ISSUE_TEMPLATE/${template}`));
  assert.deepEqual(
    links.sort(),
    [
      "/",
      "#how",
      "#setup",
      "#tools",
      repository,
      release,
      download,
      `${repository}/issues`,
      `${repository}/issues/new?template=${template}`,
      "mailto:hello@taicaile.com",
    ].sort(),
  );
  assert.equal(await page.locator(".repo").getAttribute("href"), repository);
  assert.equal(await page.locator(".primary").getAttribute("href"), download);
  assert.equal(await page.locator(".actions small a").getAttribute("href"), release);
  assert.equal(
    await page.evaluate(() =>
      [...document.images].every((img) => img.complete && img.naturalWidth > 0),
    ),
    true,
  );
  assert.equal(
    await page.locator("use").evaluateAll((uses) =>
      uses.every((use) => {
        const ref = use.getAttribute("href") ?? "";
        return ref.startsWith("#") && document.getElementById(ref.slice(1));
      }),
    ),
    true,
  );
  const rows = page.locator("tbody tr");
  const categories = new Set(registry.tools.map((tool) => tool.category));
  assert.equal(await rows.count(), categories.size);
  for (const category of categories) {
    const row = rows.filter({ hasText: new RegExp(`^${category}`, "i") });
    const tools = registry.tools.filter((tool) => tool.category === category);
    assert.deepEqual(await row.locator("td").allTextContents(), [
      String(tools.filter((tool) => tool.strategy === "auto_file").length),
      String(tools.filter((tool) => tool.strategy === "guided_harness").length),
    ]);
  }
  const html = await page.content();
  for (const tool of registry.tools) assert.ok(!html.includes(tool.name), tool.name);
}

/** @param {number} width @param {number} height */
async function run(width, height) {
  const mobile = width === 390;
  const device = mobile ? "mobile" : "desktop";
  const page = await browser.newPage({
    viewport: { width, height },
    isMobile: mobile,
    hasTouch: mobile,
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const errors = /** @type {string[]} */ ([]);
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (["error", "warning"].includes(message.type())) errors.push(message.text());
  });
  page.on("requestfailed", (request) => errors.push(request.url()));
  page.on("response", (response) => {
    if (!response.ok() || response.headers()["x-robots-tag"] !== undefined) {
      errors.push(`${response.status()} ${response.url()}`);
    }
  });
  await page.addInitScript(() => {
    const metrics = { rawCLS: 0, csp: 0, overflow: 0 };
    Object.assign(window, { metrics });
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) {
        // Count every shift, even if it followed recent input.
        metrics.rawCLS += Reflect.get(entry, "value");
      }
    }).observe({ type: "layout-shift", buffered: true });
    document.addEventListener("securitypolicyviolation", () => metrics.csp++);
    window.addEventListener("DOMContentLoaded", () => {
      new ResizeObserver(() => {
        metrics.overflow = Math.max(
          metrics.overflow,
          document.documentElement.scrollWidth - innerWidth,
        );
      }).observe(document.body);
    });
  });
  const response = await page.goto(mf ? (await mf.ready).href : homepage);
  assert.equal(response?.status(), 200);
  await page.evaluate(() => document.fonts.ready);
  await verifyIndexing(page);
  await verifyLinks(page);
  assert.equal(
    await page.locator("h1").textContent(),
    "Keep AI agents inside your own browser, safely leashed.",
  );
  const hero = page.locator(".hero .copy");
  assert.equal(await hero.getAttribute("aria-label"), "Copy Homebrew CLI install command");
  assert.ok(await hero.evaluate((button) => button.getBoundingClientRect().bottom <= innerHeight));
  assert.doesNotMatch(await page.locator(".hero").innerText(), /go install|repository root/);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
  const setup = page.locator("#setup");
  const installs = setup.locator(".install > div");
  const desktop = installs.filter({ has: page.getByRole("heading", { name: "Desktop app" }) });
  const cli = installs.filter({ has: page.getByRole("heading", { name: "Command line (CLI)" }) });
  assert.equal(await cli.getByRole("button").count(), 1);
  const source = setup.locator(".install + .note");
  assert.match(await source.innerText(), /Go 1\.26 or later/);
  assert.deepEqual(await source.locator("code").allTextContents(), [
    "go install github.com/taicaile/browserleash/cmd/browserleash@latest",
    "go build -o browserleash ./cmd/browserleash",
  ]);
  await page.screenshot({ path: `${output}/${device}-hero.png` });
  // Capture both install locations without resizing the measured viewport.
  await setup.evaluate((section) => section.scrollIntoView());
  await page.screenshot({ path: `${output}/${device}-setup.png` });
  await page.evaluate(() => window.scrollTo(0, 0));
  await copy(page, "Copy Homebrew CLI install command", cliInstall, page.locator(".hero"));
  for (const [name, result] of [
    ["Ask first", "Ask you"],
    ["Read only", "Blocked"],
    ["Auto (safe)", "Allowed"],
  ]) {
    await page.getByRole("tab", { name }).click();
    assert.equal(
      await page.locator('.policy [role="tabpanel"]:visible .result').innerText(),
      result,
    );
  }
  const cask = await copy(page, "Copy desktop app cask install command", desktopInstall, desktop);
  const command = await copy(page, "Copy CLI install command", cliInstall, cli);
  // Tab from the desktop installer and confirm Enter copies a fresh value.
  await cask.focus();
  await page.keyboard.press("Tab");
  assert.ok(await command.evaluate((button) => document.activeElement === button));
  await page.evaluate(() => navigator.clipboard.writeText(""));
  await page.keyboard.press("Enter");
  await page.waitForFunction(
    async (value) => (await navigator.clipboard.readText()) === value,
    cliInstall,
  );
  const address = await copy(page, "Copy browser address", "chrome://inspect/#remote-debugging");
  await page.getByRole("tab", { name: "CLI", exact: true }).click();
  await copy(page, "Copy startup command", "browserleash up");
  await copy(page, "Copy configuration command", "browserleash mcp-config");
  await page.getByRole("tab", { name: "CLI", exact: true }).press("ArrowLeft");
  assert.ok(await page.locator("#desktop").isVisible());
  // Also exercise the manual fallback when the browser denies clipboard access.
  await page.evaluate(() => {
    navigator.clipboard.writeText = async () => {
      throw new Error("Clipboard unavailable");
    };
  });
  await command.press("Space");
  await command.getByText("Select and copy the text", { exact: true }).waitFor();
  assert.equal(await page.evaluate(() => window.getSelection()?.toString()), cliInstall);
  await address.click();
  await address.getByText("Select and copy the text", { exact: true }).waitFor();
  assert.equal(
    await page.evaluate(() => navigator.clipboard.readText()),
    "browserleash mcp-config",
  );
  await page.waitForTimeout(300);
  const metrics = await page.evaluate(() => Reflect.get(window, "metrics"));
  assert.deepEqual(errors, []);
  assert.deepEqual(metrics, { rawCLS: 0, csp: 0, overflow: 0 });
  console.log(
    `${width}x${height} passed, raw CLS ${metrics.rawCLS.toFixed(3)}, 0 overflow, 0 console/page/CSP errors`,
  );
  await page.close();
}

try {
  await run(1440, 900);
  await run(390, 844);
} finally {
  await browser.close();
  await mf?.dispose();
}
