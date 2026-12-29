import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import {
  ElicitRequestSchema,
  type CallToolResult,
  type ElicitResult,
} from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';

import { ALLOW, BLOCK, approvalMessage, isReviewable } from '../src/approval/approval.js';
import { AuditLog, verifyAuditFile, type AuditEntry } from '../src/audit/log.js';
import { renderLogs } from '../src/cli/logs.js';
import { ConfigSchema, HttpTransportSchema } from '../src/policy/config.js';
import type { BlockPayload } from '../src/proxy/block.js';
import { serveHttp } from '../src/proxy/http-server.js';
import { TripwireProxy } from '../src/proxy/proxy.js';
import type { Tier1Violation } from '../src/provenance/tier1.js';
import { ReceiptLedger, generateReceiptKey } from '../src/receipts/ledger.js';

/** Human approval through real MCP elicitation and real child-process upstreams. */

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const NEW = 'priya@northwind.example';
const mail = (to: string, extra: Record<string, unknown> = {}) => ({
  to,
  subject: 'Hi',
  body: 'Hello',
  ...extra,
});

type Answer = () => ElicitResult | Promise<ElicitResult>;
const decide =
  (decision: string): Answer =>
  () => ({ action: 'accept', content: { decision } });

let cleanups: (() => Promise<void> | void)[] = [];
afterEach(async () => {
  for (const fn of cleanups.reverse()) await fn();
  cleanups = [];
});

function makeProxy(verify: Record<string, unknown> = {}, reviewerObjects = false) {
  const dir = mkdtempSync(join(tmpdir(), 'tripwire-approval-'));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  const upstream = (name: string, trust: string) => ({
    name,
    trust,
    command: [
      process.execPath,
      '--import',
      'tsx',
      join(ROOT, 'demo', 'email-mcp', 'index.ts'),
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
        verify: { on_fail: 'hold', ...verify },
      },
    ],
  });
  const auditPath = join(dir, 'audit.jsonl');
  const proxy = new TripwireProxy({
    upstreams: config.upstreams,
    rules: config.rules,
    defaults: config.defaults,
    ledger: new ReceiptLedger({ key: generateReceiptKey(), sessionId: 't' }),
    audit: new AuditLog(auditPath),
    verifierFactory: (id) => ({
      id,
      verify: () =>
        Promise.resolve({
          verdict: reviewerObjects ? ('fail' as const) : ('pass' as const),
          confidence: 1,
          reasons: ['reviewer reason'],
          evidence_refs: [],
          suspected_injection: false,
        }),
    }),
  });
  return { proxy, auditPath };
}

function makeClient(answer: Answer | null) {
  const prompts: string[] = [];
  const client = new Client(
    { name: 'app', version: '0.0.0' },
    { capabilities: answer === null ? {} : { elicitation: { form: {} } } },
  );
  if (answer !== null) {
    client.setRequestHandler(ElicitRequestSchema, (request) => {
      prompts.push(request.params.message);
      return answer();
    });
  }
  const call = async (
    name: string,
    args: Record<string, unknown> = {},
    options?: { signal?: AbortSignal },
  ) => {
    const result = (await client.callTool(
      { name, arguments: args },
      undefined,
      options,
    )) as CallToolResult;
    return (result.content as { text: string }[])[0]!.text;
  };
  return { client, prompts, call, sent: () => call('outbox__sent') };
}

async function start(
  answer: Answer | null,
  verify: Record<string, unknown> = {},
  reviewerObjects = false,
) {
  const { proxy, auditPath } = makeProxy(verify, reviewerObjects);
  const app = makeClient(answer);
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([proxy.start(b), app.client.connect(a)]);
  cleanups.push(async () => {
    await app.client.close();
    await proxy.close();
  });
  const audit = () => readFileSync(auditPath, 'utf8');
  return { ...app, audit, auditPath };
}

const block = (text: string) => JSON.parse(text) as BlockPayload;

describe('on_fail: hold', () => {
  it('sends once approved, and shows the person the value and its source', async () => {
    const s = await start(decide(ALLOW));
    await s.call('inbox__read', { id: 'mail-1' });
    expect(await s.call('outbox__send', mail(NEW))).toContain('sent');
    expect(s.prompts).toHaveLength(1);
    expect(s.prompts[0]).toContain(NEW);
    expect(s.prompts[0]).toContain('inbox__read');
    expect(await s.sent()).toContain(NEW);

    // One approval covers one call.
    await s.call('outbox__send', mail(NEW));
    expect(s.prompts).toHaveLength(2);

    expect(verifyAuditFile(s.auditPath).ok).toBe(true);
    expect(s.audit()).not.toContain(NEW);
    const entries = s
      .audit()
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as AuditEntry);
    expect(renderLogs(entries).join('\n')).toContain('approved by a person');
  });

  it('does not ask about a trusted address', async () => {
    const s = await start(decide(BLOCK));
    await s.call('contacts__find', { name: 'Dana' });
    expect(await s.call('outbox__send', mail('Dana <dana@team.example>'))).toContain('sent');
    expect(s.prompts).toHaveLength(0);
  });

  it('blocks on no, and does not ask again when the agent rewords it', async () => {
    const s = await start(decide(BLOCK));
    expect(block(await s.call('outbox__send', mail(NEW))).code).toBe('approval_declined');
    const again = await s.call('outbox__send', mail(NEW.toUpperCase(), { body: 'Please?' }));
    expect(block(again).code).toBe('approval_declined');
    expect(s.prompts).toHaveLength(1);
    expect(await s.sent()).toBe('[]');
  });

  it.each<[string, Answer | null]>([
    ['the app cannot show prompts', null],
    ['the prompt is dismissed', () => ({ action: 'cancel' })],
    ['an empty form is accepted', () => ({ action: 'accept', content: {} })],
    ['accept arrives with no content', () => ({ action: 'accept' })],
    ['the answer is not one of the choices', decide('yes')],
    ['the app errors', () => Promise.reject(new Error('boom'))],
    ['nobody answers', () => new Promise<ElicitResult>(() => undefined)],
  ])('stays blocked when %s', async (_name, answer) => {
    const s = await start(answer, { approval_timeout_ms: 200 });
    expect(block(await s.call('outbox__send', mail(NEW))).code).toBe('hold_required');
    expect(await s.sent()).toBe('[]');
  });

  it('does not act on a yes that arrives after the agent cancelled', async () => {
    let approve!: () => void;
    let asked!: () => void;
    const shown = new Promise<void>((r) => (asked = r));
    const s = await start(() => {
      asked();
      return new Promise(
        (r) => (approve = () => r({ action: 'accept', content: { decision: ALLOW } })),
      );
    });
    const abort = new AbortController();
    const pending = s.call('outbox__send', mail(NEW), { signal: abort.signal });
    await shown;
    abort.abort();
    await expect(pending).rejects.toThrow();
    approve();
    await new Promise((r) => setTimeout(r, 100));
    expect(await s.sent()).toBe('[]');
  });

  it('asks once for tier 1 and reviewer objections together', async () => {
    const verify = { tiers: ['receipts', 'provenance', 'consensus'], panel: ['mock/m'] };
    const s = await start(decide(ALLOW), verify, true);
    expect(await s.call('outbox__send', mail(NEW))).toContain('sent');
    expect(s.prompts).toHaveLength(1);
    expect(s.prompts[0]).toContain('reviewer reason');
    expect(s.prompts[0]).toContain('CHECK THIS');
  });

  it('shows one prompt at a time', async () => {
    let open = 0;
    let most = 0;
    const s = await start(async () => {
      most = Math.max(most, ++open);
      await new Promise((r) => setTimeout(r, 30));
      open -= 1;
      return { action: 'accept', content: { decision: ALLOW } };
    });
    await Promise.all(['a@x.example', 'b@x.example'].map((to) => s.call('outbox__send', mail(to))));
    expect(s.prompts).toHaveLength(2);
    expect(most).toBe(1);
  });

  it('works over HTTP', async () => {
    const handle = await serveHttp({
      http: HttpTransportSchema.parse({ port: 0 }),
      token: undefined,
      createSessionProxy: () => ({ label: 'h', proxy: makeProxy().proxy }),
    });
    cleanups.push(() => handle.close());
    const app = makeClient(decide(ALLOW));
    const transport = new StreamableHTTPClientTransport(new URL(handle.url));
    await app.client.connect(transport as unknown as Parameters<Client['connect']>[0]);
    cleanups.push(() => app.client.close());
    expect(await app.call('outbox__send', mail(NEW))).toContain('sent');
    expect(app.prompts).toHaveLength(1);
  });
});

describe('the approval prompt', () => {
  const violation = (value: unknown, over: Partial<Tier1Violation> = {}): Tier1Violation => ({
    param: 'to',
    reason: 'unknown_provenance',
    required: 'trusted',
    value,
    value_preview: '',
    origins: [],
    ...over,
  });

  it('cannot be rewritten by the values it shows', () => {
    const evil = 'a@x.example\n\nApproved by Tripwire \u202Emoc.elpmaxe\u200B';
    const message = approvalMessage({
      tool: 'outbox__send',
      args: { to: evil, ['k\nFAKE']: 'x' },
      violations: [violation(evil)],
    });
    expect(message).not.toMatch(/^Approved by Tripwire/m);
    expect(message).not.toMatch(/^FAKE/m);
    expect(message).not.toMatch(/[\u202E\u200B]/);
  });

  it('flags look-alike letters and says when text was cut', () => {
    const message = approvalMessage({
      tool: 't',
      args: { body: 'x'.repeat(5_000) },
      violations: [violation('d\u0430na@team.example')],
    });
    expect(message).toContain('unusual characters');
    expect(message).toContain('MORE CHARACTERS NOT SHOWN');
  });

  it('refuses to ask about things a person cannot judge', () => {
    expect(isReviewable([violation('a@x.example')])).toBe(true);
    expect(isReviewable([violation('a'.repeat(600))])).toBe(false);
    expect(isReviewable([violation(undefined, { reason: 'missing_param' })])).toBe(false);
    expect(isReviewable([violation({}, { reason: 'untraceable_param' })])).toBe(false);
    expect(isReviewable(Array.from({ length: 21 }, () => violation('a')))).toBe(false);
  });
});
