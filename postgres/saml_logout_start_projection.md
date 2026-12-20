# Selected SAML logout-start failures

`ProviderSAMLLogoutService.Start` preserves `LocalRevocation` alongside a policy
denial, mismatched policy revision or unavailable authority after it has selected
the original live SAML session, CSRF proof and linked provider. The projection
names that session and its proposed revocation version. Both `Committed` and
`ReconciliationRequired` remain false: no logout command has been admitted.
It does not authorize clearing a cookie or navigating to the provider.

Malformed or foreign browser/provider input rejected before that selection
returns no projection. Recovery through an already revoked cookie still uses
the retained exact request-key path; a current policy refusal does not disclose
that historical projection.

This implements the post-selection result requirement for
`identity.sso.saml-logout-start` in the SAML product catalog. It changes no
signature, provider trust, session admission, storage or replay authority.
