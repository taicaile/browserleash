import Ajv from 'ajv';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import catalog from '../../../registry/tools.json';
import schema from '../../../registry/tools.schema.json';
import { buildGuidedSetup, partitionAITools } from './format';

const orca = catalog.tools.find(t => t.id === 'orca')!;

describe('AI tool registry', () => {
  it('validates every entry, rejects mixed strategies and keeps IDs and write paths unique', () => {
    const validate = new Ajv({ allErrors: true }).compile(schema);
    expect(validate(catalog), JSON.stringify(validate.errors)).toBe(true);
    expect(new Set(catalog.tools.map(t => t.id)).size).toBe(catalog.tools.length);
    const configs = catalog.tools.flatMap(t => t.config ? [t.config] : []);
    for (const os of ['darwin', 'windows', 'linux'] as const) {
      const paths = configs.map(c => (c[os] || c.path).toLowerCase());
      expect(new Set(paths).size).toBe(paths.length);
    }
    const invalid = (entry: unknown) => expect(validate({ ...catalog, tools: [entry] })).toBe(false);
    invalid({ ...orca, config: configs[0] });
    invalid({ ...orca, strategy: 'auto_file' });
    invalid({ ...orca, detect: { home: ['../other'] } });
    invalid({ ...orca, guide: { snippet: 'unknown', where: 'Settings' } });
    invalid({ ...orca, category: 'typo' });
  });

  it('keeps installed harnesses in the detected list without a managed connection', () => {
    const view = partitionAITools({
      tools: [{ tool: 'orca', label: 'Orca', installed: true, state: 'manual_only', config_path: '', auto_connect_supported: false }],
      active_clients: 0, listen_addr: '127.0.0.1:9555', proxy_url: 'http://127.0.0.1:9555', require_token: false, configured_count: 0,
    });
    expect(view.visibleTools).toMatchObject([{ name: 'Orca', tier: 'detected', canAutoConnect: false, subtitle: 'Installed on this computer · Harness' }]);
    expect(view.connectedCount).toBe(0);
    expect(view.headerBadgeTone).toBe('blue');
  });

  it('uses the pinned port for registration and requires a real agent check', () => {
    const setup = buildGuidedSetup('Orca', orca.guide!, 'http://127.0.0.1:54321', false)!;
    expect(setup.snippet).toBe('npx -y chrome-devtools-mcp@latest --browserUrl http://127.0.0.1:54321');
    for (const text of [setup.snippet, 'orca mcp list --environment local --json', 'Custom server', 'list_pages', 'Target.getTargets']) {
      expect(setup.prompt).toContain(text);
    }
    expect(setup.prompt).not.toMatch(/orca mcp add|9333|\/Users\/|@gmail/);
    for (const url of ['', 'http://example.org:1234', 'http://127.0.0.1:1234/t/private']) {
      expect(buildGuidedSetup('Orca', orca.guide!, url, true)).toBeNull();
    }
    const gated = buildGuidedSetup('Orca', orca.guide!, 'http://[::1]:80', true)!;
    expect(gated.snippet).toContain('http://[::1]:80/t/<YOUR_TOKEN>');
    expect(gated.prompt).toContain('Never print');
  });

  it('emits the right JSON dialects for guided editors', () => {
    for (const t of catalog.tools) {
      if (!t.guide || t.guide.snippet === 'command') continue;
      const setup = buildGuidedSetup(t.name, t.guide, 'http://localhost:9898', false)!;
      const key = t.guide.snippet === 'zed' ? 'context_servers' : t.guide.snippet === 'opencode' ? 'mcp' : 'mcpServers';
      const server = JSON.parse(setup.snippet)[key]['chrome-devtools'];
      expect(server.args ?? server.command).toContain('http://localhost:9898');
    }
  });

  it('points to the submitted GitHub form in this repository', () => {
    const html = readFileSync('index.html', 'utf8');
    expect(html).toContain('href="https://github.com/taicaile/browserleash/issues/new?template=add-ai-tool.yml"');
    expect(readFileSync('../../.github/ISSUE_TEMPLATE/add-ai-tool.yml', 'utf8')).toContain('name: Add or Request an AI Agent / Harness');
  });
});
