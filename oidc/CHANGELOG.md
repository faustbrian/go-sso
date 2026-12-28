# Changelog

## Unreleased

- `CallbackEvidence` now redacts Format and LogValue output and refuses
  JSON and text encodings, like the login transaction it carries.

- Add opt-in single-pair discovery metadata caching with bounded TTL, shared
  synchronous refresh and no stale or failed-result fallback. Existing fetcher
  transport policy and native registration/retry authority remain unchanged.

- Add explicitly configured same-subject JSON UserInfo for absent mapped
  scalars, preserving signed observations, original token custody and deadlines.
  Unknown fields, conflicts and unavailable responses fail before handoff.

- Add opt-in correlated RP logout provider-error categories without retaining
  provider-controlled text or changing aggregate logout outcomes. Native state
  admission, consumption and local revocation remain with the coordinator.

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
