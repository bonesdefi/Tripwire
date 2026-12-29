import type { Server } from '@modelcontextprotocol/sdk/server/index.js';

import type { ConsensusResult } from '../consensus/types.js';
import { lookupForm } from '../provenance/extract.js';
import type { Tier1Violation } from '../provenance/tier1.js';
import { canonicalHash } from '../receipts/canonical.js';

/**
 * Human approval for `on_fail: hold`.
 *
 * Some calls cannot be settled by rules: replying to a genuine new contact
 * and being tricked into emailing an attacker look identical. For those,
 * Tripwire asks the person, using MCP elicitation. The question goes from
 * Tripwire to the host application; the model never sees it and has no tool
 * that can answer it.
 *
 * Everything else fails closed: a host without elicitation, silence, a
 * dismissed prompt, a malformed answer, or a cancelled call all block.
 */

export const DEFAULT_APPROVAL_TIMEOUT_MS = 300_000;

export const ALLOW = 'Allow once';
export const BLOCK = 'Block';

/** Guarded values must be shown whole. Past these limits nobody can review them. */
const MAX_GUARDED_CHARS = 500;
const MAX_GUARDED_VALUES = 20;
const MAX_ARG_CHARS = 1_500;
const MAX_ARGS_SHOWN = 30;
const MAX_REASON_CHARS = 300;

export type ApprovalOutcome =
  | 'approved'
  | 'declined' // the person said no
  | 'declined_earlier' // the person already said no to this; not asked again
  | 'unavailable' // the host cannot show approval prompts
  | 'no_answer'; // timed out, dismissed, malformed, or the call was cancelled

export interface ApprovalRequest {
  tool: string;
  args: Record<string, unknown>;
  violations: Tier1Violation[];
  consensus?: ConsensusResult | undefined;
}

/**
 * Can a person make a meaningful decision about these violations? A missing
 * or unreadable parameter is a policy problem, not a judgement call, and an
 * oversized value could hide something past the end of the prompt.
 */
export function isReviewable(violations: Tier1Violation[]): boolean {
  return (
    violations.length <= MAX_GUARDED_VALUES &&
    violations.every(
      (v) =>
        (v.reason === 'untrusted_provenance' || v.reason === 'unknown_provenance') &&
        visible(v.value).length <= MAX_GUARDED_CHARS,
    )
  );
}

/**
 * Render a value so it cannot disguise itself: quoted, on one line, with
 * control, zero-width and text-direction characters spelled out.
 */
export function visible(value: unknown): string {
  return escapeHidden(JSON.stringify(value) ?? String(value));
}

function escapeHidden(text: string): string {
  return text.replace(
    /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]/gu,
    (ch) => `\\u{${ch.codePointAt(0)!.toString(16)}}`,
  );
}

function clip(text: string, max: number): string {
  if (text.length <= max) return text;
  return `${text.slice(0, max)} [+${text.length - max} MORE CHARACTERS NOT SHOWN]`;
}

function describeSource(v: Tier1Violation): string {
  if (v.origins.length === 0) {
    return (
      'Not found in anything the agent looked up. It may be something you ' +
      'told the agent, or the agent may have made it up.'
    );
  }
  const where = [...new Set(v.origins.map((o) => `${o.tool} (result #${o.receipt_seq})`))]
    .slice(0, 5)
    .join(', ');
  return v.origins.every((o) => o.agent_written === true)
    ? `Only repeated back after the agent wrote it itself: ${where}.`
    : `Found only in untrusted content: ${where}. An outsider could have put it there.`;
}

export function approvalMessage(request: ApprovalRequest): string {
  const lines = [`Tripwire paused an action: ${escapeHidden(request.tool)}`, ''];

  if (request.violations.length > 0) lines.push('CHECK THIS:');
  for (const v of request.violations) {
    const shown = visible(v.value);
    lines.push(`- ${escapeHidden(v.param)}: ${shown}`, `  ${describeSource(v)}`);
    if (/[^\x20-\x7e]/.test(shown)) {
      lines.push('  Contains unusual characters that may imitate ordinary letters.');
    }
  }

  const failed = request.consensus?.checks.filter((c) => !c.passed) ?? [];
  if (failed.length > 0) {
    lines.push('AI REVIEWERS OBJECTED:');
    for (const check of failed) {
      for (const o of check.outcomes) {
        if (o.verdict?.verdict === 'pass') continue;
        const why = o.verdict?.reasons.join('; ') ?? 'could not complete the review';
        lines.push(`- ${check.check}: ${clip(visible(why), MAX_REASON_CHARS)}`);
      }
    }
  }

  lines.push('', 'THE FULL ACTION:');
  const entries = Object.entries(request.args);
  for (const [key, value] of entries.slice(0, MAX_ARGS_SHOWN)) {
    lines.push(`- ${escapeHidden(key)}: ${clip(visible(value), MAX_ARG_CHARS)}`);
  }
  if (entries.length > MAX_ARGS_SHOWN) {
    lines.push(`[+${entries.length - MAX_ARGS_SHOWN} MORE INPUTS NOT SHOWN]`);
  }
  return lines.join('\n');
}

/** Same tool, same questionable values: re-wording the rest is not a new request. */
function requestKey(request: ApprovalRequest): string {
  return canonicalHash({
    tool: request.tool,
    about:
      request.violations.length > 0
        ? request.violations
            .map((v) =>
              typeof v.value === 'string' || typeof v.value === 'number'
                ? (lookupForm(v.value) ?? '')
                : visible(v.value),
            )
            .sort()
        : request.args,
  });
}

/** Asks one question at a time and remembers refusals for the session. */
export class ApprovalGate {
  private readonly declined = new Set<string>();
  private queue: Promise<unknown> = Promise.resolve();

  constructor(private readonly server: Server) {}

  request(
    request: ApprovalRequest,
    options: { timeoutMs?: number | undefined; signal: AbortSignal },
  ): Promise<ApprovalOutcome> {
    const turn = this.queue.then(() => this.ask(request, options));
    this.queue = turn.catch(() => undefined);
    return turn;
  }

  private async ask(
    request: ApprovalRequest,
    options: { timeoutMs?: number | undefined; signal: AbortSignal },
  ): Promise<ApprovalOutcome> {
    const key = requestKey(request);
    if (this.declined.has(key)) return 'declined_earlier';
    if (options.signal.aborted) return 'no_answer';
    if (this.server.getClientCapabilities()?.elicitation?.form === undefined) {
      return 'unavailable';
    }
    try {
      const answer = await this.server.elicitInput(
        {
          mode: 'form',
          message: approvalMessage(request),
          requestedSchema: {
            type: 'object',
            // No default: a host that submits an untouched form must not approve.
            properties: {
              decision: {
                type: 'string',
                title: 'Decision',
                description: 'Applies to this one action only.',
                enum: [BLOCK, ALLOW],
              },
            },
            required: ['decision'],
          },
        },
        { timeout: options.timeoutMs ?? DEFAULT_APPROVAL_TIMEOUT_MS, signal: options.signal },
      );
      // The agent may have given up while the prompt was open. Acting now
      // would run something nobody is waiting for.
      if (options.signal.aborted) return 'no_answer';
      if (answer.action === 'accept' && answer.content?.['decision'] === ALLOW) {
        return 'approved';
      }
      if (
        answer.action === 'decline' ||
        (answer.action === 'accept' && answer.content?.['decision'] === BLOCK)
      ) {
        this.declined.add(key);
        return 'declined';
      }
      return 'no_answer';
    } catch {
      return 'no_answer';
    }
  }
}
