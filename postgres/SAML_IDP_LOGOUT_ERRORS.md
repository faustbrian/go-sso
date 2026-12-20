# Inbound signed IdP logout local outcomes

The installed-provider signature, exact issuer, tenant/provider, signed NameID
and optional SessionIndex select sessions only through the existing immutable
prepared-target owner. `HandleRequest` and its optional opaque-relay variant
retain the original ordered `LocalRevocations` result on every selected failure,
and return `saml.IDPLogoutError` with a separate snapshot of that same set.
No response field supplies a subject, session identifier or target version.

Each entry preserves the original session identifier, predecessor-plus-one
revocation version and authoritative local committed/reconciliation flags.
Interrupted authorization after immutable target restoration remains unknown,
including a denied retry of a possibly already committed command. Lost commit
acknowledgement never claims local success; only exact original-command recovery
can settle the original set. Response signing failure cannot erase an already
committed local receipt. Errors.Is/As still reach the original classification
and UnknownCommitError. Error formatting/logging and implicit encoding redact
sessions and causes.

Invalid input rejected before original target restoration returns the public
shared `saml.InvalidLogoutRequestError` without targets. Authentication/availability
failures before selection keep their existing causes without inventing a set.
No SQL, schema, selection, transport, mutation, replay or retry owner changed.
