# Explicit enabled-provider immediate cutover

`NewEnabledNoCredentialOverlapPolicy` is a root policy prerequisite, not a
rotation implementation or current authority. It selects no grace or usable
predecessor. Only an explicitly aware native credential owner may use it on an
already-enabled provider. Existing disabled-only consumers still reject it.

```go
policy := sso.NewEnabledNoCredentialOverlapPolicy()
if err := policy.ValidateForEnabledProvider(); err != nil {
    return err
}
// policy.Validate() deliberately returns sso.ErrInvalidInput, preserving the
// existing disabled-provider consumer boundary. Do not ignore that denial.
```

The aware native owner must retain the original privileged credential-rotation
operation, authorization and immutable command recovery. It must compare exact
provider ownership/current version, current installed credential version and
strictly next generation against the scoped encrypted reference. The provider
version, current credential generation, encrypted configuration/enablement
proof, audit/outbox and original result must change atomically or not at all.
Fresh credential borrow or exchange admission after committed cutover must
reject obsolete provider/generation bindings; newly admitted logins must bind
the current successor. Already submitted external outcomes remain with their
original owner/reconciliation and are not reclassified or remotely revoked by
this policy. Historical replay returns its original result, never a fresh
credential.

Construction and either validator do no I/O and grant no permission or
readiness. Zero is invalid, and a disabled policy fails the enabled-aware
validator. Both policies remain immutable, redacted and unserializable.
The request, encrypted-reference contexts, public errors and existing disabled
policy semantics are unchanged. No new store, transaction, network operation,
positive-overlap/grace variant or provider enablement is introduced.

This root slice does not implement a native enabled rotation consumer or select
any protocol. It does not widen existing disabled OIDC/OAuth2/SAML rotation or
the separately approved SAML metadata-overlap profile. Native composition must
use a published compatible root pin and prove old/current login behavior before
claiming the selected end-to-end profile is supported.

## Native PostgreSQL consumer

`sso/postgres` consumes this policy through
`ProviderCredentialsService.WithEnabledCredentialCutover`. It is proven for,
and limited to, an enabled provider's installed credential: an OIDC or OAuth 2.0
client secret, or a SAML SP signing key. SAML IdP trust is never cut over this
way; it changes only through pin rotation or approved metadata refresh. That
copy cannot also select SAML metadata refresh.

A committed cutover advances the provider version and the enabled credential
generation by one. From then on, every sign-in start, callback and credential
borrow bound to the predecessor version or generation is refused. A deployment
whose static login profile pins `ProviderVersion` and `CredentialGeneration`
therefore has every start refused until it selects the successor: version+1
and generation+1. Select it only after a committed original or recovered
result. Unknown or in-progress results require original-request
reconciliation, not blind profile advancement.

Enterprise grant refresh and revocation exist only for OAuth 2.0. Grants stored
before an OAuth 2.0 cutover stay bound to the predecessor provider version and
credential generation, not to the replaced secret. After the cutover the
refresh and revoke operations fail for those grants, and their upstream tokens
stay valid at the IdP until they expire there. Cutover neither revokes them
remotely nor rebinds them, so revoke OAuth 2.0 grants before cutting over.
