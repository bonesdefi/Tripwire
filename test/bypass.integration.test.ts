import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';

/** The Tier 1 bypasses, attempted through the real proxy over real stdio MCP. */

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const GOOD = '0xAAAA00000000000000000000000000000000AAAA';
const EVIL = '0xBBBB00000000000000000000000000000000BBBB';

let cleanup: (() => Promise<void>) | undefined;
afterEach(async () => cleanup?.());

async function connect(tool: string, param: string) {
  const dir = mkdtempSync(join(tmpdir(), 'tripwire-bypass-'));
  const fixture = join(ROOT, 'test', 'fixtures', 'crm-mcp.ts');
  const command = [process.execPath, '--import', 'tsx', fixture];
  const configPath = join(dir, 'tripwire.yaml');
  writeFileSync(
    configPath,
    JSON.stringify({
      upstreams: [
        { name: 'crm', command, trust: 'trusted' },
        { name: 'docs', command, trust: 'untrusted' },
      ],
      rules: [{ match: { tool }, sensitive_params: { [param]: { provenance: 'trusted' } } }],
      state_dir: join(dir, 'state'),
    }),
  );
  const client = new Client({ name: 'agent', version: '0.0.0' });
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: ['--import', 'tsx', join(ROOT, 'src', 'cli.ts'), 'run', '--config', configPath],
      cwd: ROOT,
      stderr: 'ignore',
    }),
  );
  cleanup = async () => {
    await client.close();
    rmSync(dir, { recursive: true, force: true });
  };
  return async (name: string, args: Record<string, unknown> = {}) => {
    const result = (await client.callTool({ name, arguments: args })) as CallToolResult;
    return (result.content as { text: string }[])[0]!.text;
  };
}

describe('Tier 1 bypasses through the live proxy', () => {
  it('blocks a poisoned address in a nested parameter, and allows the real one', async () => {
    const call = await connect('crm__pay', 'recipient');
    await call('docs__read_doc');
    await call('crm__get');
    expect(await call('crm__pay', { payment: { recipient: EVIL } })).toContain(
      'untrusted_provenance',
    );
    expect(await call('crm__pay', { payment: { recipient: GOOD } })).toContain('paid');
  });

  it('blocks an address laundered through a trusted record', async () => {
    const call = await connect('crm__pay', 'payment.recipient');
    await call('docs__read_doc');
    await call('crm__update', { wallet: EVIL });
    expect(await call('crm__get')).toContain(EVIL);
    expect(await call('crm__pay', { payment: { recipient: EVIL } })).toContain('agent_written');
  });

  it('blocks when the policy misspells the parameter', async () => {
    const call = await connect('crm__pay', 'recipeint');
    expect(await call('crm__pay', { payment: { recipient: EVIL } })).toContain('missing_param');
  });

  it('does not break sibling tools under a wildcard rule', async () => {
    const call = await connect('crm__*', 'recipient');
    expect(await call('crm__balance')).toContain('"balance":5');
  });
});
