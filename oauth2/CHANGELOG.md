# Changelog

## Unreleased

- `CallbackEvidence` now redacts Format and LogValue output and refuses
  JSON and text encodings, like the login transaction it carries.

- Refuse at construction, in `New` and `NewWithRoleSnapshot`, a profile that
  the wire provider would rebuild differently, such as a clock skew other than
  the provider's own, or an HTTP transport the provider refuses. Such a
  configuration was accepted before, but every completion then failed after
  borrowing the client secret.

- Project explicitly selected bounded role-boolean observations through the
  existing snapshot owner. Preserve unverified representable nonboolean
  observations for native policy without granting role authority.

- Add explicit `NewWithRoleSnapshot` consumption of root-selected policy and
  owner-issued generic OAuth2 identity snapshot evidence, preserving original
  resource/callback deadlines and the existing custody/handoff owner. Legacy
  `New` remains unselected; no role mapping or native synchronization is added.

- Prove explicitly selected client-secret Basic exchange through the standalone
  adapter without form credential duplication or changing Post behavior.

- Add the standalone enterprise OAuth 2.0 sign-in adapter. Render the original
  code/S256 redirect without credentials, require the exact issuer and state,
  use the configured identity endpoint, and return bounded claims and a
  synchronous token handoff to the reserving SSO coordinator.
