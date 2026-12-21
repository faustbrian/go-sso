# Selected native enterprise OAuth2 first-login provisioning

`ProviderOAuth2LoginCompletionService.WithJIT` returns a selected copy of an
existing native OAuth2 completion service. The original service is unchanged;
without selection, a callback still requires an existing linked member.
Selection works with both the built-in authenticated identity-resource
transport and an explicitly configured standalone OAuth2 protocol adapter.
It adds no route, provider driver, role synchronization or email-linking flow.

## Explicit profile

Provide `ProviderOAuth2LoginJITConfig` with the tenant's existing email parser
and native `SSOOAuth2JITDomainConfig`, plus `StaticOAuth2JITPolicy` entries for
the exact selected organization/provider and installed mapping version.
JIT and membership policy versions must be positive. Capacities must match the
organization owner's admission configuration. Change the policy version when
changing any policy setting; construction copies the policy selection and
the directory owner copies retained identifier keys without I/O.

The provider's native installed `IdentityProofPolicy` must explicitly select
`OAuthEmailBooleanClaim`. Its mapping must select the exact stable identity
subject, email and distinct boolean verification claims. The subject need not
be named `sub`; it must match the configured OAuth2 identity-resource profile.
Only the selected email accompanied by boolean `true` can admit first login.
OIDC claims, an ID token, string `"true"`, an unmapped fallback email or a
mailbox from another domain cannot substitute. The canonical mailbox domain
must equal the original verified routed domain, not a suffix or subdomain.

Existing linked subjects retain the ordinary linked-member checks and do not
get a new identity, membership or roles when JIT is selected. An absent usable
link is not sufficient provisioning permission: the identity owner must find
the exact subject absent from both live and retired account history. A mailbox
collision never links an existing user or reactivates a retired identity.

## Native owners and required history

The selected callback uses the original registered native command, one-use
reservation, encrypted preparation and transaction. Its short-lived encrypted
JIT wire carries the prospective verified mailbox, original organization
observation and policy digest. Digest-only native identity and membership
fields bind that intent in the original command. The existing output AAD and
terminal/vault custody are unchanged; no alternate journal or token handle is
introduced.

Install the existing account/credential and identifier normalization/retirement
history, including the protocol-neutral retired-subject index supplied by
`SSOOIDCSubjectAvailabilityMigrationSource`, before activation. Reuse its
selected installed version/checksum; the index is not another OIDC route.
The existing MFA authority must include all shared
`SSOOIDCJITFactorMigrationSource` provenance steps followed by all explicit
`SSOOAuth2JITFactorMigrationSource` steps. Keep the chosen online/offline
history identities fixed. The caller owns migration namespace/version
allocation, installation, bounded runner and any required offline window.
This slice introduces no new SSO migration and does not rewrite installed
kernel, organization, session or MFA migration bytes.

The original Work composes these published owners:

| Owner | Selected responsibility |
| --- | --- |
| Identity kernel | `SSOOAuth2JITDomain.Apply` rechecks original consumption/intent/deadline and live/retired subject/mailbox occupancy, then creates the exact initial identity. |
| MFA and authorization | `InitializeSSOOAuth2JIT` consumes the actual same-Work creation receipt; native authorization initializes only the initial user's required policy authority. |
| Organization | `ApplyOAuth2ProviderJITMembership` consumes that receipt and bound original owner/capacity intent to create only an ordinary member. |
| Session | `SSOOAuth2SigninEffect.ApplyWithOrganizationUpdate` invokes the membership participant before organization/session fences, preserving the original OAuth2 issuer and browser authority. |

Final checks retain the original OAuth2 creation receipt, provider disposition,
factor, account, organization and original evidence lifetime. User, verified
email, account/reference, initial factor state, ordinary membership, authority,
session, encrypted provider tokens, audit and lifecycle effects commit together.
Denial or a later write failure aborts all provisional effects. No owner/admin
promotion or organization credential-epoch reset is performed.

Only an acknowledged original commit may disclose its session cookie/CSRF.
Replay and recovery retain the existing tokenless behavior: do not resubmit
the authorization code, repeat provider exchange or creation, renew the
original evidence deadline, or disclose credentials after an unknown commit.
Occupied mailbox/subject and admission conflicts remain generic refusals.

## Focused acceptance boundary

The dedicated integration tests reuse the existing native OAuth2 registration,
start and callback fixture, task-owned loopback PostgreSQL and a pinned local
HTTPS token/identity issuer. The native and public standalone adapter cases
exercise actual original Work, ordinary creation, session authentication and
local logout; they do not supply an OIDC ID token. Additional cases cover
unselected-copy behavior, invalid verified/domain/occupied subject or mailbox
admission, capacity denial, existing linked login, late outbox rollback and
lost COMMIT acknowledgement without repeated exchange or disclosure.

No real provider, account, credentials or external service is involved. This
is the native consumer slice; selected Reference wiring remains separate.
