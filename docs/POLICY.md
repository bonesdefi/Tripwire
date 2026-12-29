# Policy Reference

Tripwire policy is declarative YAML, validated with Zod at startup — invalid
configs fail loudly with the offending path. See
[`tripwire.example.yaml`](../tripwire.example.yaml) for a working example.

## Top level

```yaml
upstreams: [...] # required — the tool servers Tripwire proxies
defaults: { ... } # optional — behavior for calls no rule matches
rules: [...] # optional — verification rules, first match wins
state_dir: .tripwire # optional — where session artifacts are written
```

## `upstreams`

```yaml
upstreams:
  - name: vendors # alphanumeric + dashes; no underscores
    command: ['node', 'dist/vendors.js'] # spawned over stdio
    trust: trusted # trusted | untrusted (default: untrusted)
    env: { LOG_LEVEL: warn } # optional extra environment
```

- `name` becomes the tool namespace: the upstream's `get_vendor` is exposed
  to the agent as `vendors__get_vendor`. Underscores are forbidden in names
  because `__` delimits the namespace; `tripwire` is reserved.
- `trust` is consumed by Tier 1: values first observed in a `trusted`
  upstream's results satisfy `provenance: trusted`. **Untrusted is the
  default** — trust must be opted into, and means "this server carries no
  third-party content and reports its own data honestly."

## `defaults`

```yaml
defaults:
  on_unmatched: pass # pass | block — what happens to calls no rule matches
  audit: all # all | decisions
```

`on_unmatched: block` turns Tripwire into an allowlist: every guarded tool
needs a rule.

## `rules`

First matching rule wins; later rules are not consulted.

```yaml
rules:
  - match:
      tool: 'payments__*' # glob on the namespaced name (* and ?)
      upstream: payments # exact upstream name
      annotation: { destructiveHint: true } # subset match on MCP tool annotations
    sensitive_params:
      recipient: { provenance: trusted } # value must have a trusted-tool origin
      amount: { provenance: any } # value must be receipted somewhere
    verify:
      tiers: [receipts, provenance, consensus]
      require_intent: true # block until tripwire__declare_intent
      panel: [anthropic/claude-sonnet-4-6, openai/gpt-5.1, google/gemini-2.5-pro]
      quorum: unanimous # majority | unanimous
      checks: [intent_match, source_grounding, bounds_and_sanity]
      on_fail: block # block | hold
      fail_mode: closed # closed | open
      timeout_ms: 8000
```

### `match`

At least one clause is required; provided clauses are ANDed.

| Clause       | Semantics                                                                                                                                                 |
| ------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tool`       | Glob against the namespaced tool name. `*` matches any run of characters, `?` exactly one; everything else is literal.                                    |
| `upstream`   | Exact upstream name.                                                                                                                                      |
| `annotation` | Strict per-key equality against the upstream tool's MCP annotations (e.g. `destructiveHint: true` auto-escalates anything an upstream marks destructive). |

### `sensitive_params`

Per-parameter Tier 1 provenance requirements. Array parameters are traced
element-by-element; untraceable types (objects, booleans) fail closed.

A bare name (`recipient`) guards that key **at every depth** of the call. A
dotted path (`payment.recipient`) guards only that path, going through arrays
on the way (`payments.recipient` covers every entry).

If a guarded parameter is **not in the call**, the tool's input schema decides:

| Tool's schema          | Rule names this exact tool    | Broad rule (`payments__*`, `upstream`, `annotation`) |
| ---------------------- | ----------------------------- | ---------------------------------------------------- |
| declares the parameter | allowed (it was left out)     | allowed                                              |
| has no such parameter  | **blocked** (`missing_param`) | allowed (it belongs to another tool)                 |
| too loose to tell      | **blocked** (`missing_param`) | **blocked**, unless the call has no arguments        |

Under a broad rule a misspelled name guards nothing, so run `tripwire check`
after editing policy: it fails when no matching tool has the parameter.

Email parameters may include a display name: `Jane <jane@acme.com>` is traced
by its address, and the name is ignored. Several addresses must be sent as an
array, not one comma-separated string.

**Values the agent wrote.** Arguments of any call not annotated
`readOnlyHint: true` are remembered. If a trusted tool later returns such a
value, it does not count as trusted unless a trusted tool had returned it
before the write. Annotate lookup tools `readOnlyHint: true`; otherwise looking
up a value taken from a document stops later trusted results from vouching for
it in that session.

| Requirement           | Meaning                                                                                           |
| --------------------- | ------------------------------------------------------------------------------------------------- |
| `provenance: trusted` | The value must have appeared in at least one trusted-tool result this session.                    |
| `provenance: any`     | The value must have appeared in _some_ receipted tool result (blocks invented/carried-in values). |

### `verify`

| Field            | Default                  | Notes                                                                                                                                                                           |
| ---------------- | ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tiers`          | `[receipts, provenance]` | Listing `consensus` requires a non-empty `panel` (validated at startup, never silently skipped).                                                                                |
| `require_intent` | `false`                  | Guarded calls are blocked (with self-serve remediation) until the agent declares an intent.                                                                                     |
| `panel`          | `[]`                     | `provider/model` entries; providers: `anthropic`, `openai`, `google`. Keys via `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`/`GOOGLE_API_KEY`.                        |
| `quorum`         | `majority`               | `unanimous` makes any dissenting verdict block.                                                                                                                                 |
| `checks`         | all three                | `intent_match`, `source_grounding`, `bounds_and_sanity` — every check must pass.                                                                                                |
| `on_fail`        | `block`                  | `block` returns a structured machine-actionable error; `hold` asks a person (see [Human approval](#human-approval)).                                                            |
| `fail_mode`      | `closed`                 | `closed`: verifier timeouts/malformed output/missing keys count as FAIL votes. `open`: errored verifiers abstain (returned fail verdicts still block). Keep money paths closed. |
| `timeout_ms`     | `8000`                   | Per-verifier budget, enforced by the panel itself.                                                                                                                              |

### Human approval

```yaml
rules:
  - match: { tool: 'outbox__send' }
    sensitive_params:
      to: { provenance: trusted }
      cc: { provenance: trusted }
    verify:
      on_fail: hold
      approval_timeout_ms: 300000 # optional; default 5 minutes
```

When a check fails, `hold` pauses the call and asks the person through the
application, using MCP elicitation. The prompt shows each questionable value
in full, where it came from, any reviewer objections, and the whole action
(long fields are cut, and marked where they are). Calls that pass their checks
run without a prompt.

- **One yes covers one call.** It does not make the value trusted.
- **A no lasts for the session.** The same values are not asked about again,
  even if the agent rewords the rest.
- **Anything else blocks:** no elicitation support, no answer, a dismissed
  prompt, an unexpected answer, or a call the agent cancelled.
- **Not everything can be approved.** Missing or unreadable parameters, more
  than 20 questionable values, or one over 500 characters are blocked outright.

The application must support form elicitation, and must wait: many MCP clients
give up on a tool call after 60 seconds unless configured otherwise. Try it
with `npm run demo:email -- --ask`.

## `transport`

How agents connect. Default is `stdio` (the agent launches Tripwire itself —
right for Claude Desktop / Claude Code). `http` runs one long-lived Tripwire
process that many agents connect to over MCP Streamable HTTP.

```yaml
transport:
  type: http
  http:
    host: 127.0.0.1 # binding beyond loopback REQUIRES an auth token
    port: 8765
    path: /mcp
    auth_token: a-long-random-secret # or env TRIPWIRE_HTTP_TOKEN (env wins)
    idle_timeout_ms: 600000 # reap sessions idle 10+ min (0 = never)
    # allowed_hosts: ['tripwire.internal:8765']   # Host-header allowlist
    # allowed_origins: ['https://ops.internal']   # Origin allowlist (browsers)
```

Semantics, all chosen to fail closed:

- **Per-agent isolation.** Every MCP session gets its own receipts ledger,
  provenance index, audit chain, declared intent, and its own upstream
  connections. One agent's trusted lookups never vouch for another agent's
  calls. Each session records to its own `<state_dir>/sessions/<id>/` folder.
- **Exposure rule.** Binding to anything other than loopback without an auth
  token is a startup **error**, not a warning — a verification gateway must
  never be reachable unauthenticated by accident.
- **Auth.** A bearer token (`Authorization: Bearer …`) is required on every
  request when configured; compared in constant time.
- **DNS-rebinding protection** is always on (Host/Origin validation).
- **TLS is out of scope by design** — run behind a reverse proxy (nginx,
  Caddy, your ingress) for HTTPS.
- **Upstreams remain stdio child processes** spawned per session. HTTP
  upstreams are a planned increment.

Agents connect with any MCP Streamable HTTP client:

```json
{
  "mcpServers": {
    "tripwire": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": { "Authorization": "Bearer a-long-random-secret" }
    }
  }
}
```

## Session artifacts

Each run writes to `<state_dir>/sessions/<session-id>/`:

| File             | Contents                                                                              |
| ---------------- | ------------------------------------------------------------------------------------- |
| `audit.jsonl`    | Hash-chained audit log — decisions, hashes, receipt refs; never raw sensitive values. |
| `receipts.jsonl` | HMAC-signed receipt for every execution (full values; created mode 0600).             |
| `hmac.key`       | Session receipt key (omitted when `TRIPWIRE_HMAC_KEY` is set).                        |

Verify any time with `tripwire verify-log <session-dir>`.
