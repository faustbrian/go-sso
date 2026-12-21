# Selected generic OAuth2 linked-member role snapshots

This profile synchronizes fixed custom roles for an already-linked, active
organization member. It does not create or link users, assign built-in
membership roles, select JIT, or implement a named provider driver.

Install the existing organization dynamic-role, provider-role-grant and source
projection histories, the native SSO source projection, and both forward-only
`organization/postgres.ProviderRoleSnapshotMigrationSource` steps. Commit its
expansion before validation. Keep every installed version/checksum unchanged;
allocate new versions in the application's own catalog. Existing issuer-only
rows remain issuer-only; this profile does not reinterpret or backfill them.

Create the complete trusted `sso.IdentityProofPolicy` with its explicit
`OAuthRoleSnapshotPolicy` (endpoint contract ID, canonical numeric timestamp
claim and maximum age). Register that exact proof/mapping with
`ProviderRegisterOauthWithRoleSnapshot`; this is still the existing disabled
provider registration operation. The ordinary registration API rejects it.
Install credentials, verify the routed domain and enable the provider through
the existing owners, unchanged.

Compose the existing OAuth2 login/completion services and select a copy with
`WithRoleSnapshot([]StaticOAuth2RoleSnapshotMapping{...})`. Supply the exact
installed proof and identity mapping, organization/provider IDs and fixed
`StaticOAuth2RoleRule` entries. Changed rules require a new mapping version.
The original completion remains unselected, performs no snapshot grant, and
rejects selected stored metadata before a provider operation. The same profile
cannot also select JIT; unrelated profiles may retain their existing behavior.

The selected callback uses the published standalone `oauth2.NewWithRoleSnapshot`
through the existing native adapter/custody port. Original state, PKCE, client,
endpoint, account namespace, browser, capability and token-vault ownership remain
unchanged. Only complete true/false observations under genuine bounded endpoint
evidence grant/withdraw this provider's role set. Missing, null and string values
are known denials, never implicit withdrawal; unsupported malformed wire remains
fail-closed. Endpoint snapshot time is stored as distinct snapshot evidence,
never as an issuer assertion or ID token.

Preparation and restoration bind the original member/source generations,
mapping, flow start, selected contract and bounded evidence into the existing
encrypted callback output. The original registered Kernel Work applies the
organization-owned typed snapshot update through the existing native OAuth2
session participant, followed by its original vault/audit/outbox transaction.
Current authority and source guards remain mandatory. A changed role set advances
organization authorization; an unchanged set preserves its authority revision.
Independent application bindings and other providers' role sets are not replaced.
Original command replay does not repeat exchange or disclose browser custody.

Focused integration cases use the existing task-owned local PostgreSQL and
pinned loopback TLS synthetic issuer fixture. They exercise linked-member grant,
unchanged/withdrawn roles, exact source/member evidence, original custody/replay,
known incomplete-observation denials, default-off/malformed refusal and late
outbox rollback. These tests are functional proof, not query-performance claims.
