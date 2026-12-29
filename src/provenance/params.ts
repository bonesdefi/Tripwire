/**
 * Locating sensitive parameters inside call arguments and tool schemas.
 *
 * Policy names a parameter in one of two ways:
 *  - a bare name (`recipient`) matches that key at EVERY depth. Checking all
 *    occurrences matters: a trusted decoy at the top level must not hide an
 *    attacker value nested below it.
 *  - a dotted path (`payment.recipient`) matches that path only. Arrays on
 *    the way are traversed (`payments.recipient`, `payments[].recipient`).
 */

export interface ParamMatch {
  /** Where the value was found, e.g. `payments[1].recipient`. */
  path: string;
  value: unknown;
  /** The path runs into a non-object, so the value cannot be inspected. */
  opaque?: true;
}

export interface ParamLookup {
  matches: ParamMatch[];
  /** The parameter is absent, or absent from some element of an array. */
  missing: boolean;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function segmentsOf(param: string): string[] {
  return param.split('.').map((s) => s.replace(/\[\]$/, ''));
}

export function findParam(args: Record<string, unknown>, param: string): ParamLookup {
  const matches: ParamMatch[] = [];
  if (!param.includes('.')) {
    findKey(args, param.replace(/\[\]$/, ''), '', matches);
    return { matches, missing: matches.length === 0 };
  }
  // A tool may genuinely have a top-level key containing a dot.
  const literal = Object.hasOwn(args, param);
  if (literal) matches.push({ path: param, value: args[param] });
  const complete = followPath(args, segmentsOf(param), '', matches);
  return { matches, missing: !complete && !literal };
}

function findKey(node: unknown, key: string, at: string, out: ParamMatch[]): void {
  if (Array.isArray(node)) {
    node.forEach((el, i) => findKey(el, key, `${at}[${i}]`, out));
  } else if (isObject(node)) {
    for (const [k, value] of Object.entries(node)) {
      const path = at === '' ? k : `${at}.${k}`;
      if (k === key) out.push({ path, value });
      findKey(value, key, path, out);
    }
  }
}

/** Returns false when the path is absent somewhere along the way. */
function followPath(node: unknown, segments: string[], at: string, out: ParamMatch[]): boolean {
  const [head, ...rest] = segments;
  if (head === undefined) {
    out.push({ path: at, value: node });
    return true;
  }
  if (Array.isArray(node)) {
    // An empty array carries no value to guard, but proves nothing either.
    if (node.length === 0) return false;
    return node
      .map((el, i) => followPath(el, segments, `${at}[${i}]`, out))
      .every((complete) => complete);
  }
  if (!isObject(node)) {
    out.push({ path: at, value: node, opaque: true });
    return true;
  }
  if (!Object.hasOwn(node, head)) return false;
  return followPath(node[head], rest, at === '' ? head : `${at}.${head}`, out);
}

// --- Schema side ---------------------------------------------------------

/** Does a tool's input schema declare this parameter? */
export type Declared = 'yes' | 'no' | 'unknown';

const MAX_SCHEMA_DEPTH = 24;
const COMBINATORS = ['anyOf', 'oneOf', 'allOf'] as const;

export function schemaDeclares(schema: unknown, param: string): Declared {
  if (!isObject(schema)) return 'unknown';
  if (!param.includes('.')) return declaresKey(schema, param.replace(/\[\]$/, ''), 0);
  if (isObject(schema['properties']) && Object.hasOwn(schema['properties'], param)) return 'yes';
  return declaresPath(schema, segmentsOf(param), 0);
}

function combine(results: Declared[]): Declared {
  if (results.includes('yes')) return 'yes';
  return results.includes('unknown') ? 'unknown' : 'no';
}

/** Array items and combinator branches: same level, different shape. */
function branches(schema: Record<string, unknown>): unknown[] {
  const out: unknown[] = [];
  for (const key of COMBINATORS) {
    const value = schema[key];
    if (Array.isArray(value)) out.push(...(value as unknown[]));
  }
  const items = schema['items'];
  if (Array.isArray(items)) out.push(...(items as unknown[]));
  else if (items !== undefined) out.push(items);
  return out;
}

/** True when the schema admits structure it does not describe. */
function isOpaque(schema: Record<string, unknown>): boolean {
  if ('$ref' in schema) return true;
  if (branches(schema).length > 0 || isObject(schema['properties'])) return false;
  const type = schema['type'];
  if (type === undefined) return !('enum' in schema) && !('const' in schema);
  const types: unknown[] = Array.isArray(type) ? type : [type];
  return types.includes('object') || types.includes('array');
}

function declaresKey(schema: unknown, key: string, depth: number): Declared {
  if (!isObject(schema) || depth > MAX_SCHEMA_DEPTH) return 'unknown';
  const properties = isObject(schema['properties']) ? schema['properties'] : {};
  if (Object.hasOwn(properties, key)) return 'yes';
  return combine([
    ...(isOpaque(schema) ? (['unknown'] as const) : []),
    ...Object.values(properties).map((s) => declaresKey(s, key, depth + 1)),
    ...branches(schema).map((s) => declaresKey(s, key, depth + 1)),
  ]);
}

function declaresPath(schema: unknown, segments: string[], depth: number): Declared {
  const [head, ...rest] = segments;
  if (head === undefined) return 'yes';
  if (!isObject(schema) || depth > MAX_SCHEMA_DEPTH) return 'unknown';
  const properties = isObject(schema['properties']) ? schema['properties'] : {};
  return combine([
    ...(isOpaque(schema) ? (['unknown'] as const) : []),
    ...(Object.hasOwn(properties, head) ? [declaresPath(properties[head], rest, depth + 1)] : []),
    ...branches(schema).map((s) => declaresPath(s, segments, depth + 1)),
  ]);
}

/**
 * May a call legitimately leave this sensitive parameter out?
 *
 * - The tool declares it: yes. The policy name is right and the agent simply
 *   did not send it (an omitted `cc`).
 * - The tool provably has no such parameter: only under a broad rule
 *   (`payments__*`), where the name belongs to a sibling tool. Under a rule
 *   naming this exact tool it is a policy mistake, so the call is blocked.
 * - The schema does not say: no, unless the call has no arguments at all
 *   under a broad rule.
 */
export function mayOmit(input: {
  schema: unknown;
  param: string;
  args: Record<string, unknown>;
  exactRule: boolean;
}): boolean {
  const declared = schemaDeclares(input.schema, input.param);
  if (declared === 'yes') return true;
  if (input.exactRule) return false;
  return declared === 'no' || Object.keys(input.args).length === 0;
}
