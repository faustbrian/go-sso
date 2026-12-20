# Optional shared OAuth2 Basic grant lifecycle

An explicitly registered/enabled enterprise OAuth2 provider may retain its
original `ClientSecretBasic` selection through the existing optional native
refresh and revocation services. No additional endpoint, route, identity engine
or credential generation is selected by this profile. Ordinary Post remains the
default. The configured transport method must exactly match encrypted installed
metadata before the native owner borrows credentials.

Select the restorable OAuth2 vault before the original callback deposit, apply
the existing grant fence/refresh/receipt/erasure histories, and explicitly select
`NewProviderGrantRefreshService` or `NewProviderGrantRevocationService` for that
installed provider. Refresh uses its original token endpoint. Revocation must
also match its exact registered same-origin HTTPS endpoint. Current cookie,
CSRF, member, factor and provider authorities remain required.

The wire owner uses `NewSharedOAuth2RefreshToken` for temporary copies of the
authenticated stored grant. Basic credentials are form-escaped into the
Authorization header, never the form/query and never replaced with Post after
a refusal. Refresh/revoke serialize through the same original version/digest
fence. Retained/rotated results, provider refusals and unknown outcomes retain
their existing semantics; only an acknowledged native success exposes a
successor reference, never provider token bytes.

Retry the same request key to recover its original local receipt, not to submit
another provider operation. Refresh alone supplies no stable identity or session
proof. Revocation acknowledgement, local ciphertext erasure, access-token
invalidation and session revocation remain distinct outcomes.

Reference currently exposes no grant-lifecycle option or native handle and the
v1 operation surface defines no new HTTP grant route. This slice adds neither;
the executable composition is through the existing public native owner.
