# Changelog

## Unreleased

- Fixed: a callback no longer fails when the coordinator stamps
  CallbackCustody.ObservedAt on database time and the configured clock trails
  it. ObservedAt may lead the clock by at most identity.MaximumStampLead, and
  ValidUntil is judged at the later of the two.

- Add trusted configured authorization prompt and login hint through the
  released Golib OAuth renderer. Validate and snapshot options at construction,
  preserving zero-option redirect bytes, configured scopes, original callback,
  state, nonce, S256 and query mode without request-level overrides.

- Resolve registration metadata for one explicitly approved issuer and
  discovery URL using the bounded, direct Golib HTTP client.

- Add the static RP-initiated logout wire profile for a configured client ID
  and preregistered callback. Render the original one-use state and classify
  its bounded return without storing state or revoking sessions.

- Borrow an already parsed OIDC query under the exact selected profile and
  preserve original verified identity and configured policy-only claims for
  the coordinator, without changing mapped attributes or exchange custody.

- Add standalone static enterprise OIDC code sign-in with original SSO
  transaction binding, verified signed identity and timestamps, and
  coordinator-owned token handoff.
- Add typed RP-initiated logout result variants. These values do not perform
  local or provider logout.
