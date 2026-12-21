# Selected SP-initiated SAML first-login JIT

Build the ordinary `ProviderSAMLLoginCompletionService`, then select a copy
with `WithJIT(ProviderSAMLLoginJITConfig{...})`. The original service and providers
outside the explicit profile list remain linked-only. This enables no IdP
confirmation provisioning, implicit linking by email or repeat-role mutation.
`WithJIT` and `WithRoleSync` cannot be combined. Existing linked subjects retain
ordinary member/session admission; this profile does not renew or reset them.

`Address` and `Directory` must use the tenant's actual normalization, comparison
and retained identifier-key policy. Each `StaticSAMLJITPolicy` binds exact
organization, provider, mapping, JIT/membership versions and ordinary membership
capacities. Changed policy settings require a new version. `ClockSkew` selects
the existing wire parser's bound, never a new browser/provider/Work lease.
Construction is pure and copies policy; it grants no provider authority.

## Signed identity and original custody

The installed registration mapping must select `name_id`, distinct explicit
email and verification attributes. Selected callbacks use the existing SAML
POST parser and `WithAssertionMapping` against original pinned metadata, ACS,
AuthnRequest, NameID policy and authentication context. There is one parse, not
caller-supplied claim evidence. Signing alone infers no mailbox verification:
only the separate mapped signed boolean `true` permits first login, and the
canonical mailbox must match the original approved routed domain exactly.
Absent/null/false/wrong-type verification and foreign/stale scope deny. Unknown
attributes cannot select privileges. No email, display-name or NameID alias is
used to merge existing identities.

The original admission checks browser/start/provider/domain/one-use evidence
and existing subject occupancy. Retired subjects cannot be recreated. The
Kernel creator retains its live/retired mailbox collision and exact-subject
checks in the original Work; a collision is not linking authority. New users
start active/version one with the verified mapped email, exact provider link
and ordinary membership only; no mapped custom/static role or MFA credential
is created.

Ineligible signed claims or a retained subject return public `sso.ErrForbidden`
before command admission. A mailbox collision found by the Kernel inside the
original Work retains public `sso.ErrConflict` with a known not-committed result;
it creates no partial graph and never links the existing mailbox owner.

Admission retains signed mailbox and original owner observations, not random
prospective IDs. IDs are generated only inside existing encrypted preparation.
Its distinct SAML JIT schema retains exact identity/email/member intent and
the original owner observation. Original recovery restores those IDs and cannot
renew issuance, expiry or policy scope from a later read. The policy digest is
bound to the original callback command; ordinary SAML output schemas/AAD remain
unchanged, and JIT output cannot alias repeat-role output.

## Existing owners, schema first

Install the existing public Kernel SAML creator/subject and session/preparation
histories, organization credential/membership authorities, and complete MFA
OIDC/OAuth2 provenance prefix plus SAML expansion, separate validation and index
before activation. Preserve installed versions/checksums and online/offline
choices; this service installs no schema. Required public owners are Kernel
`4846cdb02c78`, MFA PostgreSQL `76d20973f87e` and organization PostgreSQL
`360844801220`, or compatible successors that retain these exact contracts.

The existing coordinator owns the sole transaction. Its actual SAML creation
receipt initializes known-empty MFA through `InitializeSSOSAMLJIT`; the existing
session effect invokes `ApplySAMLProviderJITMembership` before organization
fences and session issuance. The final Work checks the exact creation receipt,
current provider, original owner freshness and session authorities. Replay IDs,
one-use capability, browser consumption, identity/member/MFA/session and normal
audit/outbox effects commit or roll back together. No new SQL, transaction,
journal, recovery owner or JIT engine is introduced.

Only acknowledged fresh commitment exposes the original bearer and CSRF.
Terminal/repeated/denied/ambiguous results disclose neither. Unknown remains
unknown, never rollback or permission to admit a replacement identity; original
coordinator recovery and terminal callback semantics are unchanged.

## Bounded verification

Dedicated pure tests cover exact signed mapping/claim/domain/purpose selection,
distinct wire schemas and original-ID/owner-deadline restoration. The selected
integration fixture registers and activates a real mapped provider, creates an
original browser/start, reuses the established independent local XML signer and
passes genuine signed POST input through the actual wire owner. It checks the
atomic initial graph, current native SAML bearer access and original replay,
ineligible/default refusals, collision/capacity refusal, and rollback after the
complete provisional graph reaches the real outbox boundary. These tests are
local synthetic protocol/primary-store proof, not third-party interoperability
or Reference end-to-end evidence. The separate Reference consumer follows only
after the native contract is public.
