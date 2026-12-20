# Selected SP logout error contract

`ProviderSAMLLogoutService.Start`, its selected provider-redirect wrapper, and
`ProviderSAMLLogoutRedirectService.SettleResponse` (including the selected relay
variant) retain the original local outcome in both their result and a
`saml.LogoutError` whenever a post-selection operation fails. Use
`errors.AsType[saml.LogoutError](err)` for explicit projection. Existing
`errors.Is` classifications and nested `identity.UnknownCommitError` recovery
continue to work. No caller-supplied SAML field selects session authority.

A local denial is authoritatively uncommitted; both booleans are false. A lost
local acknowledgement remains uncommitted with reconciliation required even
when storage may have committed; only the original command's recovery may
settle it. A provider reservation/settlement outage cannot undo or erase a
known committed local revocation. A remote receipt's unknown outcome does not
make an already-committed local revocation unknown. Error formatting, logging
and implicit serialization do not disclose the selected session or cause.

Malformed/unsupported input before original-session selection returns
`saml.InvalidLogoutRequestError`, matching both leaf and native invalid-input
identities and carrying no session/version. Pre-selection authentication or
availability failures preserve their existing cause without fabricating a
local projection. Historical recovery selects the original request's outcome
only through the existing retained request/command owner, never from a revoked
cookie alone.

This changes no SQL, replay, local revocation, provider trust, transport wire,
cookie or retry authority. IdP-initiated request plural-revocation errors are a
separate profile and are not changed here.
