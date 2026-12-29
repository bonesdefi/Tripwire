import { MAX_FORMS_PER_RESULT, extractArgForms, extractForms, lookupForm } from './extract.js';

/**
 * Tier 1 — the session value-provenance index.
 *
 * Records where every distinct value observed in tool results first
 * appeared (which upstream, which tool, which receipt, which trust label),
 * and answers the structural question for guarded parameters: *where did
 * this value come from?*
 */

export type TrustLabel = 'trusted' | 'untrusted';

export interface Origin {
  upstream: string;
  trust: TrustLabel;
  tool: string;
  receipt_seq: number;
  /**
   * Set when a trusted tool returned a value the agent had itself passed to a
   * state-changing call earlier. The tool is only repeating what it was told,
   * so `trust` is downgraded to `untrusted`.
   */
  agent_written?: true;
}

export class ProvenanceIndex {
  private readonly byForm = new Map<string, Origin[]>();
  /** Values the agent wrote somewhere before any trusted tool vouched for them. */
  private readonly agentWritten = new Set<string>();

  /**
   * Record the arguments of a call that may change state, BEFORE it runs.
   *
   * Without this an agent could launder an attacker address in two steps:
   * write it into a trusted record, then read the record back. Values a
   * trusted tool had already returned are unaffected.
   */
  noteWrite(args: unknown): void {
    for (const form of extractArgForms(args)) {
      const vouched = this.byForm.get(form)?.some((o) => o.trust === 'trusted') ?? false;
      if (!vouched) this.agentWritten.add(form);
    }
  }

  /**
   * Index every value in a receipted tool result.
   *
   * `excludeForms` carries the forms present in the call's *arguments*: a
   * tool echoing an input back (search results, error messages, ...) must
   * not confer its own trust label on a value the agent supplied. Without
   * this, an agent could launder an attacker address into `trusted` by
   * querying a trusted tool with it.
   */
  indexResult(origin: Origin, result: unknown, excludeForms?: ReadonlySet<string>): void {
    const forms = extractForms(result);
    let budget = MAX_FORMS_PER_RESULT;
    for (const form of forms) {
      if (budget <= 0) break;
      budget -= 1;
      if (excludeForms?.has(form)) continue;
      const recorded: Origin =
        origin.trust === 'trusted' && this.agentWritten.has(form)
          ? { ...origin, trust: 'untrusted', agent_written: true }
          : origin;
      const origins = this.byForm.get(form);
      if (origins === undefined) {
        this.byForm.set(form, [recorded]);
      } else if (
        !origins.some((o) => o.receipt_seq === origin.receipt_seq && o.tool === origin.tool)
      ) {
        origins.push(recorded);
      }
    }
  }

  /**
   * Trace a parameter value: every origin in which the value has been
   * observed, in first-seen order. Empty array means the value appeared
   * nowhere in session history.
   */
  trace(value: string | number): Origin[] {
    const form = lookupForm(value);
    const origins = form === undefined ? [] : (this.byForm.get(form) ?? []);
    return [...origins].sort((a, b) => a.receipt_seq - b.receipt_seq);
  }

  /** Number of distinct indexed forms (diagnostics). */
  get size(): number {
    return this.byForm.size;
  }
}

/**
 * Index one tool execution with Tripwire's standard safety rules:
 * failed executions are not evidence, and echoed inputs never gain the
 * tool's trust label. Used by the proxy and the benchmark harness so the
 * two cannot drift.
 */
export function indexExecution(
  index: ProvenanceIndex,
  origin: Origin,
  args: unknown,
  result: unknown,
): void {
  if (
    typeof result === 'object' &&
    result !== null &&
    (result as { isError?: unknown }).isError === true
  ) {
    return;
  }
  index.indexResult(origin, result, extractArgForms(args));
}
