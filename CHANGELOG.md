# Changelog

## Unreleased

- **Human approval.** `on_fail: hold` now pauses the call and asks the person
  through the application (MCP elicitation), then runs it only on a yes.
  Before, it always blocked. See
  [docs/POLICY.md](docs/POLICY.md#human-approval).
- New `approval_timeout_ms` setting, and `npm run demo:email`.

## 0.4.0

Closes ways around the Tier 1 provenance check. **Upgrade if you run 0.3.x.**

### Security

- **Nested parameters.** A guarded value inside a nested object was not
  checked. Bare names in `sensitive_params` now match at every depth, and
  dotted paths such as `payment.recipient` are supported.
- **Write-then-read laundering.** An agent could store an attacker's value in
  a trusted record, read it back, and have it count as trusted. Such values
  are now untrusted and marked `agent_written`.
- **Re-spelled echoes.** A value sent without its `0x` could be echoed back
  with it and look new. All spellings now resolve to one form.
- **Misspelled policy.** A guarded parameter that could not be found was
  skipped silently. See "Upgrading" for the new behavior.

### Fixed

- `Jane <jane@acme.com>` is traced by its address instead of being blocked.
- `tripwire check` fails when no matching tool has a guarded parameter.

### Upgrading

1. Run `tripwire check`. Fix any `sensitive_params` name it reports. Under a
   rule naming one exact tool, calls are blocked until the name is right.
   Under a broad rule (`payments__*`) a wrong name protects nothing.
2. Annotate lookup tools `readOnlyHint: true`. Tools without it are treated as
   possible writes, so a value passed to one cannot be vouched for later in
   the same session.

Write tracking covers one session. Laundering across sessions is not caught;
see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
