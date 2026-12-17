# Changelog

## Unreleased

- Fixed: a callback no longer fails when the coordinator stamps
  CallbackCustody.ObservedAt on database time and the configured clock trails
  it. ObservedAt may lead the clock by at most identity.MaximumStampLead, and
  ValidUntil is judged at the later of the two.

- Add the standalone enterprise OAuth 2.0 sign-in adapter. Render the original
  code/S256 redirect without credentials, require the exact issuer and state,
  use the configured identity endpoint, and return bounded claims and a
  synchronous token handoff to the reserving SSO coordinator.
