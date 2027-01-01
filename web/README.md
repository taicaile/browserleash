# BrowserLeash website

The production homepage is [browserleash.taicaile.com](https://browserleash.taicaile.com/). Its canonical and Open Graph URLs use this address. The footer and `/version.json` report the website version separately from the app release.

The download button links directly to the [notarized arm64 disk image](https://github.com/taicaile/browserleash/releases/download/v0.1.3/BrowserLeash-0.1.3-arm64.dmg). The [v0.1.3 release notes](https://github.com/taicaile/browserleash/releases/tag/v0.1.3) include installation instructions and checksums. The SHA-256 digest of the disk image is `47f25c39d36561be56fddcb0176d5eefd5e969d396f7e419599cd4a9f3981a75`.

The hero installs the CLI with `brew install taicaile/tap/browserleash`. Setup offers the desktop cask, `brew install --cask taicaile/tap/browserleash`, and the CLI source commands from the [project README](../README.md#install).

## Production configuration

The `browserleash` Worker serves only the production domain. Keep `runWorkerFirst` enabled so assets, redirects and errors receive the same security headers. The only binding is `env.ASSETS`.

The homepage allows indexing and link following. Responses omit `X-Robots-Tag`. The Worker serves `/robots.txt` with crawling allowed and a link to `/sitemap.xml`. The sitemap lists only the homepage. After a manual deployment, check both endpoints and the homepage headers on the production domain.

## Develop and verify

In a source checkout, run `node --version` and confirm version 22.19 or newer. Then run these commands in `web/`.

```sh
npm ci
npx playwright install --with-deps chromium --only-shell
npm run check
```

The check runs linting, type checking, a production build, source and asset checks, runtime and browser tests, and a deployment dry run. The browser test writes four screenshots to `test-results/`. Set `SCREENSHOT_DIR` to change the destination. The tests use the generated Worker and static asset directory in `.cloudflare/output/v1/`. Rebuild before running individual test commands.

After deployment, run `npm run test:browser -- --live` from the same build to check the published homepage, crawler endpoints, layout and clipboard. Use a separate `SCREENSHOT_DIR` to keep the local screenshots.

Use `npm run dev` for local development. The build inlines the connection diagram and counts tools by category and setup method from `../registry/tools.json`.

To validate a fresh bundle without changing production traffic, run these commands in `web/`.

```sh
npx cf build
npx cf deploy --prebuilt --dry-run
```

Confirm that the dry run lists only `env.ASSETS`. Deployment is manual and outside CI.
