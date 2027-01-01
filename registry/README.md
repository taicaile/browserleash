# Add an AI tool

[Request a tool on GitHub](https://github.com/taicaile/browserleash/issues/new?template=add-ai-tool.yml) with public docs, install locations and the steps to connect. Remove private paths and tokens.

For a PR, append an object to the `tools` array in [tools.json](tools.json). The desktop build embeds this file. For example, a host that accepts an MCP command needs only this entry:

```json
{
  "id": "example", "name": "Example", "category": "harness",
  "strategy": "guided_harness",
  "detect": {
    "bin": ["example"], "home": [".example"],
    "darwin": ["Example.app"], "linux": [".config/example"],
    "windows": ["Programs/Example/Example.exe"]
  },
  "guide": {
    "snippet": "command",
    "where": "Settings → MCP → Add local server. Paste the command and save."
  }
}
```

- Pick a stable, unique ID and a category (`cli`, `ide`, `harness`, `desktop`). Keep IDs and file paths stable across versions so managed configs can be restored.
- Detection checks any listed signal. Binaries are looked up without execution. Paths are relative to home (`home`, `linux`), /Applications or ~/Applications (`darwin`), or %LOCALAPPDATA% (`windows`). A final `*` in a home path matches versioned extension directories. Prefer a unique signal over a shared parent directory.
- List the installed `.app` name in `detect.darwin` for macOS desktop tools. BrowserLeash reads the icon from the local bundle through NSWorkspace and caches it in memory. Keep third-party artwork out of the repository and app bundle. CLI tools use a monochrome terminal badge.
- For `guided_harness`, use `command`, `json` (mcpServers), `opencode` or `zed`. Give the exact destination in `where` and optional agent-only steps in `instructions`. BrowserLeash fills in the live endpoint. The app never writes guided configs.
- For `auto_file`, replace `guide` with `"config": {"format":"json","path":".example/mcp.json","restart":"Reload Example."}`. Use only the supported mcpServers JSON or mcp_servers TOML formats. The default path is home-relative, as is an optional `darwin` override. A `windows` override is relative to %APPDATA%. Connect backs up existing files. Disconnect and the default quit behavior restore managed entries.

Run `cd desktop/frontend && npm ci && npm test && npm run build` and, from `desktop`, `go test -count=1 ./internal/controller`. With Chromium installed for Playwright or `CHROME_BIN` set, run `npm run test:playwright` from `desktop/frontend` after the build. Include the source docs and platforms tested in your PR. Check the [schema](tools.schema.json), then verify the detected row and either the copied snippet or a connect/restore round trip with a disposable config.
