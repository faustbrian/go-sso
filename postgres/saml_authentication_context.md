# Select an exact signed SAML authentication context

Set `StaticSAMLLoginProfile.RequiredAuthenticationContext` to one exact absolute
class URI, at most 2048 bytes with no whitespace or controls. Empty keeps the
existing unselected default. This is trusted deployment configuration, never a
callback form or response-supplied policy.

The SP start retains this selection in its existing encrypted original intent
and capability payload. Recovery and callbacks deny a changed or removed
selection; changing policy requires a new start. Unsolicited admission uses the
same installed selection, retaining it and the exact signed observation through
the existing browser-confirmation custody. A pending arrival cannot silently
change or drop its original policy.

Compose a verifier that uses only the supplied installed trust, original request,
clock and `RequiredAuthenticationContext`. When nonempty, select the existing
wire profile's `WithAuthenticationContext` before validating. Return its complete
`POSTResponseEvidence` as `SAMLVerifiedResponse`, including the signed
`AuthenticationContextClassRef`. The native owner rechecks equality before
replay, provisioning or session effects. Missing observations deny. The same
policy applies to verifiers retaining signed logout subjects and native role
synchronization; none creates another trust, replay or session owner.

The class is an authenticated observation under SAML Core §2.7.2.2, not local
MFA, freshness or ordered authentication strength. Original tenant/provider,
issuer, request, NameID, browser, audience, destination and one-use fences remain
required. No HTTP routes or encryption support are enabled by this selection.
