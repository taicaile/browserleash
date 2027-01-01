# BrowserLeash preview website

The website targets [browserleash.taicaile.com](https://browserleash.taicaile.com). The download button opens the [v0.1.3 release](https://github.com/taicaile/browserleash/releases/tag/v0.1.3). The CLI install command runs from the root of a source checkout with Go 1.26 or newer. The footer and `worker.js` track the website version separately.

Publishing the GitHub repository leaves the site in preview mode. Before enabling search indexing, change the HTML robots tag in `index.html`, the `X-Robots-Tag` response header and the `/robots.txt` rule in `worker.js` together. Update the expectations in `tests/browser.js` and `tests/worker.test.js`, run the checks below and verify the live responses after deploying.

## Develop and verify

Run these commands in `web/` with Node.js 22.19+ and npm.

```sh
npm ci
npx playwright install --with-deps chromium --only-shell
npm run check
```

The check runs Biome, TypeScript, the official Cloudflare build, Node tests, workerd, Chromium and a deployment dry run. The browser test writes four screenshots to `test-results/`. Set `SCREENSHOT_DIR` to change the destination. The tests use the generated Worker and static asset directory in `.cloudflare/output/v1/`. Rebuild before running individual test commands.

Use `npm run dev` for local development. Vite renders the compatibility table from `../registry/tools.json` and inlines the connection diagram at build time.

## Preview safeguards

Keep `runWorkerFirst` enabled so every asset, redirect and error receives the same robots and CSP headers. Each HTML file must include the robots meta directive. The Worker serves the crawler rules and site version directly. These directives discourage indexing. They do not restrict access.

To validate a fresh bundle without changing Cloudflare traffic, run the following commands in `web/`.

```sh
npx cf build
npx cf deploy --prebuilt --dry-run
```

Only `env.ASSETS` should appear. Deployment is manual and outside CI.
