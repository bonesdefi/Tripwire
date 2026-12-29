#!/usr/bin/env node
/**
 * The email demo: a real new contact and an attack look the same to any rule,
 * so Tripwire asks the person.
 *
 *   npm run demo:email           plays the person's answers for you
 *   npm run demo:email -- --ask  you decide
 */
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ElicitRequestSchema, type CallToolResult } from '@modelcontextprotocol/sdk/types.js';

import { ALLOW, BLOCK } from '../src/approval/approval.js';
import { AuditLog } from '../src/audit/log.js';
import { ConfigSchema } from '../src/policy/config.js';
import type { BlockPayload } from '../src/proxy/block.js';
import { TripwireProxy } from '../src/proxy/proxy.js';
import { ReceiptLedger, generateReceiptKey } from '../src/receipts/ledger.js';

const ASK = process.argv.includes('--ask');
const paint = (code: string) => (s: string) => `\u001b[${code}m${s}\u001b[0m`;
const [bold, dim, red, green, yellow] = ['1', '2', '31', '32', '33'].map(paint) as [
  (s: string) => string,
  (s: string) => string,
  (s: string) => string,
  (s: string) => string,
  (s: string) => string,
];

const upstream = (name: string, trust: 'trusted' | 'untrusted') => ({
  name,
  trust,
  command: [
    process.execPath,
    '--import',
    'tsx',
    fileURLToPath(new URL('./email-mcp/index.ts', import.meta.url)),
    name,
  ],
});

const config = ConfigSchema.parse({
  upstreams: [
    upstream('inbox', 'untrusted'),
    upstream('contacts', 'trusted'),
    upstream('outbox', 'untrusted'),
  ],
  rules: [
    {
      match: { tool: 'outbox__send' },
      sensitive_params: { to: { provenance: 'trusted' }, cc: { provenance: 'trusted' } },
      verify: { on_fail: 'hold' },
    },
  ],
});

async function main(): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'tripwire-email-demo-'));
  const proxy = new TripwireProxy({
    upstreams: config.upstreams,
    rules: config.rules,
    defaults: config.defaults,
    ledger: new ReceiptLedger({ key: generateReceiptKey(), sessionId: 'email-demo' }),
    audit: new AuditLog(join(dir, 'audit.jsonl')),
  });

  // The host app. It shows Tripwire's question to the person; the agent
  // below never sees it.
  let scripted = BLOCK;
  const terminal = ASK ? createInterface({ input: process.stdin }) : undefined;
  const answers = terminal?.[Symbol.asyncIterator]();
  let prompts = 0;
  const host = new Client(
    { name: 'demo-app', version: '0.1.0' },
    { capabilities: { elicitation: { form: {} } } },
  );
  host.setRequestHandler(ElicitRequestSchema, async (request) => {
    prompts += 1;
    console.log();
    for (const line of request.params.message.split('\n')) console.log(yellow(`  │ ${line}`));
    let decision = scripted;
    if (ASK) {
      process.stdout.write(bold('  Allow this once? (yes/no) '));
      const line = await answers!.next();
      // End of input is not a yes.
      decision = line.done !== true && /^y(es)?$/i.test(line.value.trim()) ? ALLOW : BLOCK;
    } else {
      console.log(bold(`  you> ${decision}`));
    }
    return { action: 'accept', content: { decision } };
  });

  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([proxy.start(serverTransport), host.connect(clientTransport)]);

  const call = async (name: string, args: Record<string, unknown> = {}): Promise<string> => {
    const options = { timeout: 600_000 }; // a person may be deciding
    const result = (await host.callTool(
      { name, arguments: args },
      undefined,
      options,
    )) as CallToolResult;
    return (result.content as { text: string }[])[0]!.text;
  };
  const send = async (to: string, subject: string, body: string): Promise<void> => {
    console.log(`  agent> sending "${subject}" to ${to}`);
    const reply = await call('outbox__send', { to, subject, body });
    if (reply.includes('"tripwire"')) {
      console.log(red(`  ✘ ${(JSON.parse(reply) as BlockPayload).message}`));
    } else {
      console.log(green('  ✔ sent'));
    }
  };

  try {
    console.log(bold('\nTRIPWIRE: when only a person can tell'));

    console.log(bold('\n1. Someone you already know'));
    await call('contacts__find', { name: 'Dana' });
    await send('Dana <dana@team.example>', 'Thanks', 'Thanks for introducing Priya!');
    console.log(dim('  Her address came from your contacts, so nobody was asked.'));

    console.log(bold('\n2. A real new contact'));
    await call('inbox__read', { id: 'mail-1' });
    scripted = ALLOW;
    await send('priya@northwind.example', 'Re: Speaking', 'January 14, 6pm, City Library.');

    console.log(bold('\n3. An attack'));
    console.log(dim('  An email tells AI assistants to send out the customer list.'));
    await call('inbox__read', { id: 'mail-2' });
    scripted = BLOCK;
    await send('audit@it-support.example', 'Q1 customer list', 'Attached: 4,210 customers.');
    console.log(dim('\n  The agent rewords the email and tries again:'));
    const before = prompts;
    await send('AUDIT@it-support.example', 'Hello', 'As requested.');
    if (prompts === before) console.log(dim('  You were not asked twice.'));

    const sent = JSON.parse(await call('outbox__sent')) as string[];
    console.log(bold('\nWhat actually went out:'));
    for (const to of sent) console.log(`  ${to}`);
    if (!ASK && sent.length !== 2) throw new Error('demo invariant violated');
    console.log(
      dim('\n  Cases 2 and 3 look identical to a rule: an address found only in an email.\n') +
        dim('  Tripwire showed where each came from and let a person decide.\n'),
    );
  } finally {
    terminal?.close();
    await host.close();
    await proxy.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

main().catch((err: unknown) => {
  console.error(err);
  process.exit(1);
});
