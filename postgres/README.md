# Native SSO PostgreSQL adapter

Experimental optional adapter for DNS/opt-in HTTPS domain proof and disabled static-OIDC
provider metadata registration.
`Store` persists only immutable challenge binding, envelope-encrypted capability
and original safe organization recovery scope. It has no proof/result table,
transaction coordinator or alternative ownership truth. The separate provider
service persists disabled metadata; a separate opt-in credential service stores
only configured-envelope client-secret custody. Separate opt-ins enable or
disable a static OIDC provider. Trusted routing, anonymous discovery, static
OIDC sign-in start and completion are separate opt-ins. Completion defaults
to existing linked members. First-login provisioning requires a further
selection; it never links an existing local account by email.

### Optional directory generation administration

Install `DirectorySyncGenerationMigrationSource` at an unused version after
the provider registry and enablement history. It adds an initially empty
generation table and indexes; leave them in place on code rollback.
Select a connection on an organization-bound `ProviderService` using
`DirectorySync` with the deployment's `DirectorySyncAuthorization` owner.
This does not validate SCIM source authority or enable a background process.

`Start` uses the current enabled provider and exact provider and mapping
versions, a fresh authorized session, and the original idempotency key.
It creates at most one active generation for that provider and connection.
An exact retry returns the original creation projection; `Status` reads the
current safe projection with `org:sso-read` permission for that connection.
The stored checkpoint is a commitment; the zero request value selects a
source-scoped initial commitment. Neither call applies external membership
changes, cancels work, advances a source cursor, or enables an HTTP route.

For a native SCIM-backed source, select `WithSCIMSource(groups)` on the
directory service copy. New starts must match the exact configured tenant,
organization, provider and connection. Pending deletion, revocation or stale
source authority denies the new generation in its original Work. Retry an
existing command with its original key: committed replay requires current
administrator authorization but does not re-admit the closing source.
The selected and unselected Start profiles cannot share one key.

`WithSCIMSourcePassGroupWithdrawal` additionally withdraws retained Group
contributions after the positive inventories: an ordinary Group's absent edge
to an active User, and any Group edge, listed or absent, to a User the source
deactivated or deleted. The latter also removes the team role of a
role-bearing Group. Install `DirectorySyncSourcePassGroupWithdrawalMigrationSource`
and, for connections with role-bearing Group mappings, go-organization's
`DirectoryTeamRoleSuccessorMigrationSource` before selecting it; a role
withdrawal without that history stalls the pass. Local and other-source
grants are preserved.

`Cancel` requires a fresh authorized organization administrator, the exact
generation and its expected version, and a retained idempotency key. An idle
generation stops without changing its cursor, counts or applied grants. If a
batch is still held, the generation becomes `canceling`. Reconcile the exact
original batch under current source authority; cancellation admits no new
grant writes. A fully resolved batch can settle. If only a committed prefix
was executed and the suffix is confirmed unstarted, cancellation closes at
the original predecessor without changing the settled counts. Uncertain
children or unavailable authority keep the hold. Retry cancellation with the
same key and version to recover its original completion. The accompanying
status can include subsequent settlement.

For a trusted browser transport, select `NewDirectorySyncBrowserService`
with the original cookie and retained CSRF key ring. Supply the CSRF token
on Start and Cancel only after enforcing exact Origin and rejecting mixed
credential sources. The native owner checks the primary cookie record and
fences its exact state inside Work; the normal bearer service is unchanged.
Use `CancelExact` for a keyless retry of the same generation and expected
version. That retry has a separate native key namespace and still requires
current authorization. Neither selection publishes any HTTP routes.

For a direct Group-to-User worker, call `NewDirectoryGroupSyncService` with
the primary pool, exact configured tenant, organization and SCIM connection,
and the bounded command policy. It takes no human session and performs no
startup I/O. `WithGroupEdges` selects the same executor from existing native
administration and remains supported.
Bind an explicit, versioned SCIM organization mapper, a configured native
SCIM Group source, and the service account's synchronization authorization
and retained epoch. Supply the synchronization policy's earliest absolute
expiry; it remains bounded by the original source observation, including
at final commit and cursor settlement. Install the actual SCIM source/Group, organization
team/source-grant, identity Work, audit and outbox schemas first.
`ApplyGeneration` accepts Start's opaque ID, provider and mapping version,
the predecessor checkpoint and the original ordered children. The native
owner resolves the stored sequence number; no external reader must guess it.
`Apply` remains available for callers that already hold the complete batch
with its sequence number. Both verify each Group/User projection
and writes only the corresponding team source grant. It stops on an
unresolved child and can return confirmed prefix receipts without a new
checkpoint. Retry the same input to recover; do not allocate a new child ID.
Only complete terminal receipts can advance the cursor and settled counts.
Directory withdrawal does not remove local or other-source grants. Dry-run
execution, nested groups, role sync and HTTP/Reference composition are not
selected by this adapter.

When a consumer needs the root `sso.DirectorySyncContributor` port, call
`worker.ForGeneration(generation.ID)` and pass the retained complete batch to
`ApplyDirectoryDelta`. Binding the opaque ID performs no admission or I/O;
execution still delegates to the same native `Apply`, including service-account
authority, original registered child Work and checkpoint settlement. Keep the
same generation, batch, predecessor and child IDs after an unknown outcome.
The caller retains the service and source lifetimes; no route or worker starts.

For a pending standalone managed SCIM deletion, call
`DirectorySyncService.ObserveSCIMDeletionDirectoryWork` on the exact
`WithManagedSCIMSource` selection with its original
`scimpostgres.ConnectionDeletionBulkScope`. A fresh human administrator needs
current `org:sso-write` authorization before and after the read. The trusted
SCIM owner also checks the same current pending deletion before and after it;
no provisioning bearer is required. Missing or changed source admission,
unavailable storage and inconsistent open work fail closed.

The detached result reports only `Present`, the original open generation's
`GenerationID`, existing `State`, and `BatchHeld`. It searches every generation
and mapping version of that exact tenant, organization, provider and connection,
including running work that retains a batch. The existing partial unique
open-source index bounds the lookup; no migration or new index is needed.
`Present=false` is an explicit zero result meaning no open work in that snapshot.
It is not stable exhaustion, settled child evidence, a consumer acknowledgement,
signing authority or cascade closure. The operation takes no row locks, writes
no state or journal, and discloses no grant, child input, cursor or commitment.
Later mutations must independently re-admit and fence their own authority.

After standalone deletion of a managed SCIM connection, call
`DirectorySyncService.ReconcileSCIMDeletionGroup` on the same
`WithManagedSCIMSource` scope. Retain the original singleton Group batch,
versioned mapper, deletion admission, expected generation version and request
key. A fresh SSO administrator can cancel the held generation and record its
original successor without a provisioning bearer or another grant write.
The held commitment stays in place if the original receipt is missing,
unresolved or belongs to a different batch. Exact keyed replay recovers the
administrator result. This does not settle mixed work or acknowledge the
whole deletion cascade. The selected risk owner must support the privileged
`identity.sso.directory-sync-scim-deletion` command independently of ordinary
directory-sync cancellation.

Once no work remains open, install `DirectorySyncSourceRetirementMigrationSource`
after the generation migration and opt in with `WithSCIMDeletionAcknowledgements`.
Pass the original scope and an idempotency key to
`AcknowledgeSCIMDeletionDirectorySource`. This separately privileged command
locks the native pending deletion and exact provider before checking all
versions for open work. It permanently fences new generations of just that
source, including older writers, and stores one signed `sso` acknowledgement
with the native audit and lifecycle event. Keep the original signing key for
exact replay and keep the migration installed across code rollback. If open
work causes a definitive conflict, settle that work before making a new
attempt. This command neither closes the SCIM cascade nor runs other consumers.

Call `ObserveDrift` with a single mapped Group child and the exact Status
checkpoint of a running Apply or dry-run generation. Authorize
`identity.sso.directory-sync-inspect-drift` independently from Apply. The
observation compares the current SCIM edge with only its attributed local
grant; an independent local grant is reported separately. Inactive Users,
unproven identity links and unavailable local targets are conflicts, not
instructions to remove anything. The same original deadline bounds both
reads, and changed authority or checkpoint yields no report. There is no
repair, journal entry, cursor advance, or HTTP operation.

Call `ObserveBatchDrift` to preview up to 128 mapped Group edges at the same
predecessor. It returns one classification per input child, in input order, or
no report on an error. Both passes use the same source authorization and
deadline. If Apply later runs, it still obtains and checks its own authority;
the preview is not a command receipt and cannot authorize an Apply.

`ObserveInventoryDrift` on the Group service discovers positive direct User
references without caller-supplied Group/member IDs or deltas. It requires the
distinct `identity.sso.directory-sync-inspect-group-inventory-drift` decision
through `ApplyAuthorization` at the exact running Apply or dry-run generation,
mapping version and current checkpoint. Target-known inspection does not permit
enumeration. Supply separate positive Group and User `scim.SnapshotBudget`s
within their configured SCIM limits, plus `MaximumEdges` in 1..128. That candidate
bound counts every direct User reference before mapping or local reads.

Both complete retained inventories use the same original scoped source and
deadline. Only the User owner's actual persisted local link can enter the
immutable `SelectDirectoryGroupTarget` observation. An exact match selects a
team and the existing native edge/local drift reads; the result preserves
native Group/User revisions and independent local grants. Missing or unproven
Users are explicit `UnprovenUser` conflicts. Valid but unmapped source IDs,
scope/version or changed local links are `MappingMismatch` conflicts. Neither
case reads an organization attribution or fabricates a local identity.

Two exact edge/local passes and repeated complete source inventories precede
the existing final provider, generation and actor-epoch checks. Any source or
candidate budget excess returns `Complete=false` with no Memberships, and
changed observations return no report. Formatting is redacted and JSON fails
closed. Nested Group references are never expanded; deleted Groups and absent
references are omitted, not removal evidence. `Complete` covers only this
positive preview, not reverse/omission, role or whole-directory reconciliation.
No repair, grant, withdrawal, acceptance, cursor, journal, route or scheduler is
created, and these observations do not claim a cross-owner transaction.

For bounded native Group pages, call `ObserveInventoryDriftPage` and continue
its opaque `Next` through the same service's `ContinueInventoryDriftPage`.
The legacy service requires a complete User inventory within `UserBudget` on
every page. To read only the Users directly referenced by each page, derive a
separate owner explicitly:

```go
preview, err := groups.WithTargetedGroupPreview()
if err != nil {
    return err
}
page, err := preview.ObserveInventoryDriftPage(ctx, request)
```

The derived owner borrows the existing validated source, immutable mapping and
policy owners. Construction performs no I/O or permission observation. Both
profiles require the same independent inventory-inspection permission; neither
changes `Apply` or `ObserveInventoryDrift`. The targeted profile counts every
direct User edge against `MaximumEdges`, including repeated User IDs, before
reading the distinct canonical IDs under the native page's exact original
epoch and deadline. It does not read or flatten nested Groups. Missing Users
remain unproven; retained tombstones preserve their explicit native state and
do not grant removal authority. Overflow exposes no prefix or successor. An
empty direct User selection still requires a real page epoch and all current
source, generation, provider and permission rechecks.

`NewDirectoryGroupInventoryDriftPageCustody` can seal either profile's cursor
for server-internal continuation in a fresh process. Reconstruct the same
profile, scope, source, mapping, policies and retained envelope keys. Targeted
custody restores only SCIM's closed read-only lens, never mutation admission.
Its authenticated purpose is distinct: legacy and targeted retained cursors
cannot reopen under the other profile. Existing legacy custody bytes and cursor
format remain unchanged; ordinary cursors belong only to their issuing owner.

### Optional directory User membership

Use `NewDirectoryUserSyncService` for a direct source worker, or
`WithUserMembership` on the native administration service. Install the
same generation, SCIM, identity Work, audit and outbox histories as above,
and the organization PostgreSQL `DirectoryMembershipMigrationSource`.
Configure the exact source account and its authorization, a User mapper
with admission and withdrawal selected independently, and the new-member
limits. No HTTP route or background job is installed.

`ApplyGeneration` accepts one typed User delta and the opaque generation ID
from Start. An exact active SCIM revision can grant ordinary membership;
an exact inactive revision or retained delete tombstone can withdraw only
its own contribution. This does not disable the global identity or remove
independent membership. Mixed, multi-User and role batches are not selected.
If a write's outcome is unknown, retry the same request: the original
receipt is recovered before preparing a new update, including when the
withdrawal already removed the last membership. Until the outcome is
proved, the generation retains the predecessor checkpoint. After
cancellation settles that exact successor, retry remains read-only; a
canceled generation does not admit a new User command.

Call `ObserveDrift` on the User worker to compare one mapped, versioned User
with its exact organization contribution at the current running checkpoint.
The source account needs `identity.sso.directory-sync-inspect-user-drift`
separately from Apply. An unproven source is a conflict, not a deletion; a
changed revision or contradictory action returns no report. The read preserves
independent local and other-source membership. It never repairs drift, changes
access, creates a receipt or advances the cursor.

Call `ObserveInventoryDrift` on the User worker to inspect all retained Users
without proposed deltas or known resource IDs. Supply the actual running Apply
or dry-run generation, provider, mapping version, current checkpoint and a
positive `scim.SnapshotBudget`. The source account must separately receive
`identity.sso.directory-sync-inspect-user-inventory-drift` through the existing
`ApplyAuthorization` owner; target-known User inspection does not authorize
this connection-wide read. The target mapper and child-write permissions are
not used for inventory inspection.

The resource budget is capped at 128 and also at the source's configured limit;
its byte budget counts retained Resource JSON before decoding, including
tombstones. Two complete SCIM inventories bracket two exact organization
attribution passes within the original source and policy deadlines. Resource
IDs, persisted local user IDs, explicit state and all native resource revisions
must remain identical. Unproven activity reports conflict without reading local
attribution. A count or byte excess returns `Complete=false` with no Users only
after fresh source and final provider, generation and authorization checks.

The result preserves exact native identity and revision metadata beside the
existing drift classification, including independent local and other-source
origins. It is Go-only: default formatting is redacted and JSON serialization
of the request, entry and result fails closed. It does not repair or accept
reconciliation, infer deletion from absence, create a collection revision,
finish a generation or add an HTTP route, scheduler or cursor authority.

### Optional directory team roles

Use `WithGroupRoles` on native generation administration or
`NewDirectoryGroupRoleSyncService` for a direct worker. In addition to the
Group histories above, install the organization PostgreSQL dynamic-role,
team-role binding and directory team-role migrations. Supply an explicit
SCIM `DirectoryRoleMapper` for existing custom roles and teams. No source
label or group name creates or selects a role by itself.

Authorize the configured SCIM service account for
`identity.sso.directory-sync-apply-role` on the exact generation. Child-command
admission and receipt recovery still require their own authorization. Apply
one mapped edge with `DirectoryGroupRoleApplyRequest`; retry with the same
generation, predecessor and original child command. Ordinary Group receipts
cannot advance a role batch, and recovering a committed role change does not
readmit it or recreate a missing binding. Mixed and multi-edge role batches
are not selected. This adds no HTTP route.

Call `ObserveDrift` on the same role worker to preview that exact mapping at
the current running checkpoint. Grant the configured service account
`identity.sso.directory-sync-inspect-role-drift` separately from Apply. The
report distinguishes a missing contribution from an unexpected or stale
retained row. Independent local team membership is not a source role. An
unproven source or unavailable target is a conflict, not a deletion signal.
Changed observations, authorization or checkpoint return no report. Inspection
does not execute the proposed action, change access or advance the cursor.

Use `ObserveRetainedInventoryDrift` to find retained role-backed parents
and compare their exact historical Group and User resources without supplying
target IDs. Install the organization provider-role source projection and its
deletion fence and keep the configured source's projection current. Grant
`identity.sso.directory-sync-inspect-retained-role-inventory-drift` separately
from both Apply and target-known inspection. Supply the active generation,
provider, mapping, checkpoint, and a 1–128 parent limit. Incomplete results
contain no roles. A proved direct withdrawal or source tombstone can identify
an unexpected retained role; an unproven resource or mapping mismatch cannot.
This preview does not inspect membership-only parents, change grants, or
authorize repairs.

Opt the organization repository into permission reads with
`WithDirectoryTeamRoles(roles.CurrentRoleSources)`. This checks the retained
exact mapping, current provider and live direct SCIM membership against the
primary inside the read's original deadline. Unavailable or ambiguous
evidence denies these reads. Withdrawal affects only the selected directory
contribution; local and independent sources remain managed by their owners.

### Adopt a missing source for an enabled provider

After installing the organization role-source projection and deletion
histories and the SSO provider role-source and provider deletion histories,
bind `ProviderService` to the owning organization and select
`NewProviderRoleSourceAdoptionService` with fresh `org:sso-write` authority.
Call `Adopt` with the exact provider ID, current metadata and effective
mapping versions, and an idempotency key. Only an enabled, current provider
with an absent source can be adopted. The source receipt, required audit,
and source-adopted notification commit together; the provider's metadata,
credentials, enforcement and availability do not change.

Retry the exact original key to recover its receipt after an unknown result.
A new key conflicts with an existing source, and historical recovery does
not restore a retired source or prove its current eligibility. This native
operation neither backfills other providers nor mounts an HTTP route.

### Optional membership source provenance

After installing the organization adapter's Directory Team Member Source
migration, call `WithMemberSourceProvenance` on the Group or mixed executor.
New ordinary membership children retain the exact authenticated SCIM member
resource, the canonical local user, and the original source epochs alongside
the organization grant in the same transaction. Mixed role and User children
keep their existing contracts. This records the latest authenticated writer
for the grant version; it does not assert exclusive ownership by that resource.
Without selection, existing behavior is unchanged. Retrying an older command
does not infer or add provenance, and missing selected history rolls back the
protected write instead of leaving a grant without its selected provenance.

`ObserveRetainedMemberInventoryDrift` previews role-free retained parents at
the exact running provider, mapping and checkpoint without caller-supplied
Group or member IDs. Grant `identity.sso.directory-sync-inspect-retained-member-inventory-drift`
separately from ordinary Apply and role-backed inspection. It compares retained
last-writer provenance with the current exact SCIM edge. Unattributed legacy
parents and changed mapping remain unproven, and an exceeded inventory budget
returns no partial list. The preview does not change grants or authorize
removal, and does not change the separate retained-role observation.

On a retained mixed executor, use
`ApplyPagedDiscoveredGroupWithdrawal(ctx, providerID, pageLimit, maximumPages)`
to look beyond the first page for one exact ordinary Group contribution.
Each bound is 1–128. Select the same mixed Apply and retained-member inventory
permissions. Only an explicitly active SCIM User with an explicitly absent
direct Group edge can withdraw its attributed grant; sibling contributions,
local membership and role grants remain untouched. The sealed original can
resume before a new read, even with a smaller valid page budget.
The pages do not form one snapshot, and an exhausted budget does not establish
that the directory is reconciled.

### Optional mixed directory execution

Use `NewDirectoryMixedSyncService` or `WithMixedChildren` with the same
configured SCIM source and an explicit `DirectoryMixedMapper`. Install the
selected native User, Group, and role histories plus the organization
`DirectoryMembershipSuccessorMigrationSource` before enabling it. Install
`DirectoryTeamRoleSuccessorMigrationSource` when a role can precede another
child; terminal roles retain the previous schema requirements. Authorize
`identity.sso.directory-sync-apply-mixed` on the exact generation, separately
from child admission and original receipt recovery.

Pass `DirectoryMixedApplyRequest` to `ApplyGeneration` with the original
typed order, mapping version, predecessor and child command IDs. The native
commitment binds selected local User, team, and role targets, so a different
selection cannot resume the same hold. After each new committed User or role child,
the next Work uses only the exact owner version successor and retains the
original deadline. An exact restart recovers the committed prefix first and
verifies its User and role transitions against the already-observed source
before admitting any new suffix. An unrelated change or an older pending
role without recorded successor evidence leaves reconciliation pending.
Cancellation can settle receipts but starts no new child. This adds no HTTP routes,
automatic provisioning, a scheduler, or a second replay store.

For restart without caller-retained input, install
`DirectorySyncMixedCustodyMigrationSource` after the generation migration in
the same history, then opt in with `WithRetainedMixedChildren`. Start the batch
with `ApplyGeneration`; while it is pending, a freshly composed worker with
the same provider-envelope and current service authority can call
`ResumeGeneration(ctx, generationID)`. The original encrypted input is erased
when the batch settles or cancellation finishes its committed prefix. After
settlement, inspect status or use an explicit `ApplyGeneration` retry with
the original input; `ResumeGeneration` does not expose a settled replay.

When only the provider is known, the same retained executor can call
`ResumePendingGeneration(ctx, providerID)`. It selects the one open retained
original for the configured tenant, organization and connection, then applies
the same current-authority and reconciliation checks. It lists no providers
or generation IDs and accepts no replacement input.
Keep the additive migration on code rollback.

### Discover one explicitly withdrawn role-backed Group

On a retained mixed executor, call
`ApplyDiscoveredRoleWithdrawal(ctx, providerID, parentLimit)` without supplying
a User, role, delta, child command or generation ID. `parentLimit` is 1–128
and counts all retained team parents, not only role candidates. Install the
existing retained-role inventory prerequisites and mixed custody first.
Authorize both `identity.sso.directory-sync-apply-mixed` and
`identity.sso.directory-sync-inspect-retained-role-inventory-drift`, separately
from exact child admission and receipt recovery.

Use `ApplyPagedDiscoveredRoleWithdrawal(ctx, providerID, pageLimit, maximumPages)`
to traverse a larger retained inventory under the same authorization and
effect profile. Each bound is 1–128. It withdraws at most one exact role-backed
contribution, not an ordinary Group grant. Pending original commands recover
before reads, even with a smaller valid budget. Exhaustion establishes neither
absence nor whole-source convergence; the pages are not one snapshot.

Fresh selection requires a current active attributable role-backed parent,
the exact provider/mapping/connection incarnation and immutable role mapping,
an explicitly active canonical SCIM User, and an explicitly absent direct
Group edge. Unknown activity, stale attribution, mismatched mapping and an
incomplete inventory authorize no effect. The original source and earliest
authorization deadline bound the operation. SCIM's existing locked role Apply
and final Work fences enforce the selected active-User requirement as well as
the exact absent edge; ordinary role removals keep their previous semantics.

The existing sealed original and batch commitment durably retain this stricter
profile before effects. Retry with the provider to recover pending original
work before discovery, even at a smaller limit; `ResumeGeneration` also restores
the authenticated profile, inventory permission and first admission deadline.
A returned edge cannot replace an unstarted original, and cancellation starts
no new role effect. The selected role-backed Group contribution is withdrawn,
not sibling Group/role sources, local membership, organization membership or
the global User. This does not finish a generation, establish connection-wide
convergence, withdraw inactive/deleted Users, or add an HTTP route.

Call `ObserveBatchDrift` on that worker to inspect 1–128 mapped children at
the current running checkpoint. Authorize
`identity.sso.directory-sync-inspect-mixed-drift` separately from Apply. It
reports typed User, Group and role observations in request order. Each
describes current state: a preceding User candidate cannot make a later
Group or role eligible until the User is actually admitted. The original
source observation and deadline cover the batch. Changes detected between
read passes return no report, and inspection never writes or advances the
checkpoint.

### Optional SAML replay schema

For IdP-initiated confirmation, apply `SAMLIDPConfirmationMigrationSource`
after provider and identity-command history. It creates an empty table with
no SP-start reference; short foreign-key locks are bounded by five seconds.
Its one-way completion keeps original provenance but clears the encrypted
pending binding and both browser/form commitments. Keep it on code rollback.
To retire an unstarted confirmation after provider deletion, apply both
versions of `SAMLIDPConfirmationRetirementMigrationSource` before enabling
that operation. The first step adds nullable fields and widens the check
without scanning the table under an exclusive lock; the second validates the
check separately. No backfill or reset is needed. Existing arrival and
completion writers are compatible with the expansion. Keep it on rollback:
erased browser custody cannot be recovered.

Select `WithConfirmationRetirement` on the native arrival service with the
current linked-user command-admission policy for its service account. An
authorized deletion owner then calls `RetireUnstartedSAMLIDPConfirmation`
with the exact provider, pending cascade and original arrival command. It
keeps the arrival history, clears the encrypted binding and commitments,
and records a distinct local terminal state. A retry of the same retired
arrival has no additional effect. Claimed, completed, held or uncertain
custody is not retired, and no provider call or deletion acknowledgement
is made.

Apply `SAMLIDPReplayMigrationSource` after `SAMLReplayMigrationSource`.
The first step widens only the existing purpose check, without scanning or
rewriting data under the exclusive lock. The separate validation holds a
weaker lock. Both sign-in profiles keep the same replay uniqueness and exact
command-purpose reference. Install all steps before enabling any future
IdP-initiated writer; these migrations do not enable sign-in.

Before enabling SAML provider writes, apply both versions of
`ProviderSAMLProtocolMigrationSource` after the existing provider protocol
history. The first version expands the check atomically without scanning
existing rows; the second validates in a separate transaction. Both bound
lock acquisition. These migrations leave OIDC/OAuth2 rows unchanged and
do not enable any writer. Keep the expansion on rollback. Upgrade registry
readers, mutators and routers to understand protocol discriminators before
writing any SAML provider; legacy OIDC-only readers assume OIDC metadata.

After migration, select `ProviderService.WithSAMLRegistration` with the
deployment's exact external HTTPS origin and the SAML module's
`ValidateRegistration` function. Call `ProviderRegisterSaml` with an
explicit `sso.SAMLConfiguration` and the original command and idempotency
key. This native bearer operation checks current `org:sso-write` authority,
validates the pinned IdP certificate material through the local port without
fetching URLs or depending on a wire module, and
persists one disabled SAML provider with pending domain verification. It
returns safe metadata; it does not install an SP key, activate a route,
publish SP metadata, or grant sign-in. Keep the original origin and request
inputs for keyed retries. The aggregate encoded configuration has the native
registry's 48 KiB storage limit in addition to wire-profile limits. Ordinary
OAuth2 writes remain separately selected.

To install a SAML SP signing credential, opt the organization-bound provider
service into `WithSAMLSigningCredentialValidator` with the optional SAML
module's `ValidateSPSigningCredential`. Apply `ProviderCredentialsMigrationSource`
using an unused migration version. The trusted caller passes signer material
through `saml.EncodeSPSigningCredential`, then seals that transient bundle in
the configured secret envelope with protocol `saml`, purpose `sp-signing-key`
and the exact credential successor binding. Clear the plaintext after sealing.
Submit the authenticated envelope to `ProviderCredentialsRotate` using the
original command, provider version and explicit no-overlap policy.

The selected profile installs or replaces one credential while the provider
is disabled. The fresh credentials authority and the original certificate
expiry bound the write. Original retries recover only the historical result;
successful installation does not enable the provider or publish SP metadata.

To replace a disabled SAML provider's IdP trust, use the same credentials
service with `WithSAMLRegistration` and a separate envelope whose purpose is
`sso.SAMLIDPSigningCertificatesPurpose`. Encode the full DER pin set with
`sso.EncodeSAMLIDPSigningCertificates`; use the exact current provider
version and its successor as the generation. This does not use the SP key
generation. Only the IdP signing certificates change; entity ID, Redirect
endpoint, domains, mapping, and the installed SP signer are preserved.
The no-overlap policy keeps no automatic predecessor set. Include both
certificates explicitly in the replacement if a trust transition needs both.
Re-enable through `ProviderEnable` with current proof and signer checkpoints.
No new migration or new HTTP surface is needed for this native operation.

For native SAML activation, also install `ProviderEnableMigrationSource` and
the login-transaction disposition history described below. Select both
enablement and disablement authorization on the organization-bound service.
Obtain the original current `organization.DomainProof` for the provider's
single configured domain and call `ObserveSAMLProviderCredentialCheckpoint`.
Pass both exact checkpoints and the original idempotency key to
`ProviderEnable`. Activation rechecks the stored origin and signer outside
Work, and fences the original certificate deadline alongside the provider
version, generation, and proof in the protected write. It does not add SAML
routing, an ACS, or a browser session.

To close native admission, call `ProviderDisableSAML` with the exact enabled
version and selected drain or revoke disposition. Disabling keeps the
installed key and does not depend on a still-valid signer or a reachable IdP.
Treat any original enable/disable receipt as historical, never current routing
authority.

For an exact native SAML lookup, select `WithProtocolRegistry` and then
`WithSAMLRouteValidation`, using the deployment's local SP signer validator.

Pass both the provider ID and verified domain to `RouteSAML`. The provider
must still be enabled, the original domain proof must still be current, and
the encrypted signer generation must authenticate. The route's original
expiry is no later than the matched certificate's expiry. A missing or
ineligible provider does not fall back to an OIDC/OAuth provider or a default.
This lookup emits neither browser state nor a redirect.

For IdP-initiated protocol admission, select `NewProviderSAMLIDPAdmissionService`
with an explicit tenant and installed provider allowlist. Connect its verifier
to the SAML module's `NewIDPInitiatedPOSTResponseProfile`; use only the supplied
installed IdP keys, authoritative time and configured destination. This path
does not consult an SP start or RelayState. It reads the primary and checks the
provider and domain again after verification. Returned evidence is bounded by
the original route and wire deadlines. It does not confirm the browser,
reserve replay IDs, enable an HTTP endpoint or grant a session.

Before installing a native SAML start writer, append both versions of
`LoginTransactionSAMLProtocolMigrationSource` after the OAuth/OIDC login
transaction protocol history and the SAML provider registry expansion. The
shared transaction table still owns the original opaque state lookup and
provider disposition. SAML rows cannot store PKCE material and have an
original lifetime of at most five minutes. Existing OIDC/OAuth2 rows retain
their original verifier rules and indexes. Keep the expansion on rollback.

Install the kernel's `CanonicalSAMLStartRequestMigrationSource` and
`SSOSAMLStartPreparationErasureMigrationSource`. Create a distinct canonical
request namespace and select `NewProviderLoginServiceWithSAML` with exact
enabled provider, organization, verified domain, origin and generation pins.
The signing port should call the optional SAML module's
`AuthnRedirectProfile.RedirectWithSPSigningCredential` with the supplied
borrowed bundle, original request ID, issue time and opaque RelayState.
No OAuth client, scopes, or PKCE keys belong in this composition.

Issue the original browser flow with `session.NewSAMLFrontchannelIssuer`
for the exact provider ACS, then call `SigninStartSAML` with that browser
custody and allowlisted application callbacks. Disclose the redirect only
after success. A retry of the original browser flow retains the exact
signed URL; an optional client key aliases it and cannot allocate another
start. The native start does not handle a signed response or issue a session.

Install `SAMLReplayMigrationSource` after the native identity command and
SSO provider migrations. Choose the next unused version in that migration
history. Installation creates an empty table, bounds the foreign-key lock
wait to five seconds, and requires no backfill. Keep the table on code
rollback so a previously recorded ID cannot be reused.

The schema records the exact authenticated Response and consumed Assertion
as a pair under the installed tenant, organization, provider, and issuer.
An ID is unique within that scope regardless of its role. Applying the
migration does not enable a SAML callback, issue sessions, or delete records.

For the opt-in existing-linked-member ACS, also install the kernel's
`SSOSAMLCallbackPreparationErasureMigrationSource` and the session adapter's
`SSOSAMLSigninMigrationSource` after their documented predecessors. Compose
`NewProviderSAMLLoginCompletionService` over the same native SAML start and
primary session schema. Bind its trusted verifier to the optional SAML
`POSTResponseProfile` using only the installed entity IDs, ACS, signing
certificates, and original request facts supplied by the native owner.

Pass the exact configured ACS URL from trusted routing, the original
frontchannel browser custody, and the two bounded form values to
`SigninCallback`. The current linked SAML subject and membership are required;
NameID does not assert a verified email or provision a member. Replay digests,
the browser/capability consumption, and the session commit together. A fresh
acknowledged commit returns the normal session and its CSRF synchronizer;
terminal replay and an unknown commit return neither credential. This native
selection alone installs no route and does not select unsolicited login or SLO.

For selected SP providers, call `WithRoleSync` on the completion service after
installing the [provider role histories below](#optional-repeat-login-role-synchronization).
Bind each mapping to the exact organization, provider, and installed mapping
version. Each selected claim must be present as a signed XML Schema boolean:
`true` grants its mapped role and `false` withdraws that provider's grant.
Missing, null, or non-boolean values fail closed. The signed assertion issue
time must be representable at PostgreSQL microsecond precision. The callback
replaces only that provider's grants in the same transaction as session issuance
and replay reservation; application-owned roles and membership are unchanged.
Advance the installed mapping version before changing the rules. Unselected
providers use the original verifier and role behavior.

For the distinct, opt-in IdP-initiated linked-member profile, compose
`NewProviderSAMLIDPAdmissionService` with the installed SAML verifier, select
linked-recipient policy, and use `NewProviderSAMLIDPArrivalService` and
`NewProviderSAMLIDPConfirmationService` on that same primary. In addition to
the session/CSRF and replay prerequisites above, install
`SAMLIDPConfirmationMigrationSource`, `SAMLIDPReplayMigrationSource`, the
kernel `SSOSAMLIDPConfirmationPreparationErasureMigrationSource`, and the
session adapter `SSOSAMLIDPSigninMigrationSource` after their predecessors.
Use the documented Capability PostgreSQL identity history for one-use grants.

At the exact installed IdP-initiated destination, call `Prepare` and deliver
the one-shot independent values to the original browser only, using a scoped
Secure, HttpOnly cookie for the browser value and the other value in explicit
confirmation. Call `Confirm` with the trusted route, validated same-origin
request and both values. It consumes the pending record, original grant and
both replay IDs with the normal session. Only a freshly acknowledged commit
returns session and CSRF credentials. `RecoverConfirmation` can recover the
authorized receipt, never the credentials. This native composition does not
expose an HTTP endpoint, create a pre-auth flow or support SLO.

### Native SAML logout start

Install the session adapter's `SSOSAMLLogoutStartMigrationSource` after its
single-session revocation history. Compose `NewProviderSAMLLogoutService`
with the exact trusted origin, linked SAML session admission, retained CSRF
keys and allowed final targets. Call `Start` using the original cookie and CSRF
proof and retain the original idempotency key for recovery. Local revocation
does not require a live provider.

For a signed provider redirect, first install `SAMLLogoutSubjectMigrationSource`
and `SAMLLogoutRequestMigrationSource` on the same primary. The latter adds only
an empty, indexed table; no existing provider or command rows are rewritten.
Apply the migrations before selecting outbound support. Select the same
subject custody on sign-in and pass it and each exact approved HTTPS IdP
Redirect endpoint to `WithProviderRedirect`. Existing local-only deployments
do not access the request table, and removing outbound selection leaves
existing custody intact.

Inspect `LocalRevocation` even when `Start` returns a provider or storage error.
Only an acknowledged local revocation and a current, durably reserved signed
request produce `ProviderRedirect()`. Exact retries retain the original signed
bytes and expiry. Sessions without an original signed SessionIndex stay
local. This profile does not send RelayState or install an HTTP route; the
stored request ID is the correlation key for later signed `InResponseTo`.

For cleanup after exact provider deletion, apply both versions of
`SAMLLogoutSubjectRetirementMigrationSource` before selecting retirement.
The expansion adds nullable fields and a constraint without scanning under the
metadata lock; the second step validates separately. It does not rewrite or
backfill original subjects. Existing sign-in writers can still insert new
custody. Keep the expansion on code rollback; cleared custody cannot be
recreated.

An authorized provider deletion owner calls `RetireSAMLLogoutSubject` with the
exact pending provider cascade, original SAML issuance and matching committed
local logout command. It clears the encrypted
subject and match data, retains the original issuance and terminal correlation,
and has no new effect on an authorized exact repeat while deletion is pending.
Current or recorded legal holds prevent retirement. The call neither sends
logout to the provider nor modifies outbound requests, RelayState, or deletion
acknowledgements.

### Native SAML logout response settlement

After deploying the native request and response tables, apply both steps of
`SAMLLogoutRequestRetirementMigrationSource` before enabling request retirement.
The first step expands the existing request table without rewriting it; the
second validates the new constraint separately. Existing writers still insert
live requests, and cleared ciphertext is not recoverable on code rollback.
A current deletion administrator can call `RetireSettledSAMLLogoutRequest`
for the exact original logout start during its provider's pending deletion.
It erases only a request without RelayState that has a durable signed response.
The original request key and response receipt survive, including signed failure;
this does not attest that a remote session ended. Both legal holds deny cleanup.

Apply `SAMLLogoutResponseMigrationSource` after the outbound request migration,
before calling `SettleResponse` on the selected `WithProviderRedirect` service.
The migration creates an empty receipt table and two unique indexes, with a
bounded lock on the request table. It does not rewrite or backfill any retained
requests. Older outbound and local-only callers do not read the receipt table;
removing response access leaves existing receipts readable on re-enablement.

Pass the decoded response form values and the trusted route's provider ID in
`ProviderSAMLLogoutResponseRequest`. Leave duplicate handling to the verifier
by preserving all values. This is the response-only no-RelayState profile, not
an HTTP handler or an inbound LogoutRequest implementation. Verification uses
the selected installed certificates and exact `/saml2/{provider_id}/slo`.
Signed response age is bounded to five minutes, future skew to thirty seconds,
and both remain subordinate to the original request and trust cutoffs.

Read `LocalRevocation` even on a provider or database error. Only an original
authenticated `InResponseTo` returns that projection; it always describes the
session already revoked by logout start. One new acknowledged complete-success
response can disclose `FinalRedirect`. Partial and other signed provider
failures settle without redirect. Exact re-entry within the original window
can recover a lost provider acknowledgement as `Replayed`, without another
write or another redirect. A different response cannot replace the receipt.

For SP-generated one-use RelayState, append the kernel's
`SSOSAMLLogoutRelayIssuePreparationErasureMigrationSource` after its SAML IdP
confirmation erasure history, with the existing request preparation and
capability-issuance migrations installed. Select `WithRelayState` with a
stable request-key namespace distinct from local logout and sign-in. Permit the
original user to issue the remote request after local logout and the configured
service actor to settle the matching signed response. This does not install an
HTTP route or enable another provider.

Pass every decoded form value for RelayState to `SettleResponseWithRelayState`.
The original signed `InResponseTo` chooses the retained request. The handle
must match that request and cannot substitute for a signed response or grant.
The ordinary `SettleResponse` method still serves original no-state requests
and rejects requests that selected RelayState. An exact replay returns the
original status without issuing a new continuation.

### Native SAML IdP-initiated logout request

Select `NewProviderSAMLIDPLogoutService` with the same SAML sign-in subject
custody, an installed provider, its exact issuer, and the approved HTTPS IdP
POST response endpoint. Install `SAMLLogoutSubjectMigrationSource`, the
kernel prepared request-key history, and the session adapter's
`SSOSAMLIDPLogoutMigrationSource` before enabling this service. Permit the
configured service actor to resolve `identity.sso.saml-slo` request admission
and to act on and recover the selected user through current policies.

Pass all decoded SAMLRequest form values and the trusted provider route ID to
`HandleRequest`. Only the installed provider's signature and exact registered
SP destination can select the retained NameID and optional SessionIndex. With
no index, every matching current local session is considered; an incomplete,
changed or oversized set is rejected, not truncated. This selected profile
requires at least one matching session and does not select RelayState or
register an HTTP endpoint.

Read `LocalRevocations` even when response signing fails. Only a fresh known
local commit can return signed response fields from `Response()`. If user
authorization denies or is interrupted after target selection, the native
result retains the selected targets with reconciliation required, preserves
the authorization error and returns no observed command receipt. Selection
alone cannot establish whether an earlier attempt committed. After restoring
authorization, retry the same signed request within its original validity
window; a committed reply is recovered without mutating again or signing
another response. Changed bytes under the same signed ID cannot replace that
result. Neither request XML nor plaintext NameID is retained. Keep the local
projection internal; it is not part of the IdP response.
Pass the response to the exact provider service only after transport admission;
HTTP origin/form policy and callback rate admission are consumer-owned.

### Static OIDC login custody schema

`LoginTransactionMigrationSource` is an additive schema prerequisite. Install
it after `ProviderEnableMigrationSource`, before configuring a login or
disable writer that requires it. It creates two empty tables and indexes
without rewriting provider, credential, or command rows. Foreign-key lock
acquisition on existing tables is bounded to five seconds. There is no
backfill or destructive down migration. Rolling back the code leaves the new
custody and disposition records intact; existing provider reads and writes
do not depend on these tables.

Login rows separate keyed lookup and replay commitments from encrypted
binding and verifier custody. The verifier column must be absent once a row is
terminal. The second table retains the selected drain or revoke disposition
and its original bounded active count for one exact provider version. Applying
this migration does not enable sign-in, execute disablement, or start cleanup.

### Native static OIDC sign-in start

Before constructing `NewProviderLoginService`, install the existing native
provider and login custody migrations, the session pre-auth and issuer
migrations, the risk counter and audit/outbox histories, and
`identity/postgres.SSOOIDCPreparationErasureMigrationSource` after the prior
OAuth provider refresh erasure. The last migration is required to finalize a
successful start and erase the temporary coordinator copy. It does not erase
the separate native login transaction or its callback verifier.

Configure one tenant, its trusted service actor and browser origin, exact
allowed HTTPS return URLs, and the installed provider/mapping/credential
versions with client ID, provider callback URL and `openid` scopes. The risk
evaluator must count and durably audit `identity.sso.signin-start`; supply
retained flow, preparation, state, replay and PKCE keys for their original
lifetimes. The provider holds current credentials, but start does not retrieve
or use a client secret to contact the provider.

First issue an original pre-auth flow through the existing session owner for
`identity.sso.oidc-callback`, the exact successful return URL and resolved
remember policy. Pass that flow and its opaque browser cookie to `SigninStart`
with a network address and device identity from the trusted transport. Keep
the full request and idempotency key for retries. The request command ID is
correlation input; the coordinator chooses the durable command ID returned as
`TransactionID`. An acknowledged, still-admitted retry returns the original
code/S256 authorization redirect and never renews state or the pre-auth flow.
An unknown commit or stale current authority returns no redirect. Start
installs no HTTP route, exchanges no code and creates no user or session.

### Native static OAuth 2.0 sign-in start

Install the start prerequisites above and both versions of
`LoginTransactionProtocolMigrationSource`. Pass a router selected with
`WithProtocolRegistry` and exact `StaticOAuth2LoginProfile` values to
`NewProviderLoginServiceWithOAuth2`; no OIDC profiles are required. The trusted
configuration selects the current provider, organization, domain, credential
and mapping versions, HTTPS protocol redirect, client ID and scopes excluding
`openid`.

Issue the original pre-auth flow for `identity.sso.oauth-callback` and its exact
successful return URL. Call `SigninStartOAuth2` with the exact provider and
domain, original browser evidence, request and idempotency key. The method
returns a code/S256 redirect without OIDC nonce only after durable state,
separate encrypted PKCE verifier and one OAuth callback grant commit. An
admitted retry returns the original redirect without renewing its expiry.
This entry point installs no HTTP route, exchanges no code and creates no user
or session. OIDC start and callback do not accept OAuth custody.

Before enabling a native OAuth callback writer, install both versions of
`ProviderLoginTokenVaultProtocolMigrationSource` after the original token
vault history. The first version atomically replaces only the origin check
under a five-second lock wait, with no row rewrite. The second validates the
expanded check without that exclusive lock. Existing encrypted grants,
command/account foreign keys and indexes stay intact. Leave the expansion
installed on code rollback; applying it alone enables no callback or API.

### Native static OAuth 2.0 callback for an existing linked member

For client-secret Basic, register with
`ProviderRegisterOauthRequest.ClientAuthentication: sso.OAuthClientSecretBasic`
and select `oauth.ClientSecretBasic` in the exact completion profile. The native
start and exchange compare the method with encrypted installed configuration.
Omitted registration selection keeps Post, including existing stored records;
generic provider updates preserve the registered method. Basic sends neither
credential in the form or URL and never falls back to Post after a refusal.

Install the selected OAuth start and token-vault histories above. Append the
kernel's OAuth callback preparation erasure migration after its OIDC erasure
history, and apply the session adapter's OAuth issuance expansion and
validation after its OIDC issuance history. Install the retained MFA, CSRF,
audit, and lifecycle owners before selecting the callback.

Select `NewProviderOAuth2LoginCompletionService` with trusted static profiles
and cookie issuer keys. Each profile selects the exact installed provider
version, client, HTTPS endpoints, trusted identity subject field and encoding,
and original scope set. The logical OAuth profile ID is the value from
`SSOOAuth2AccountProviderNamespace` with dots replaced by hyphens. Arm the
same exact `sso-oauth2` authority profile when composing native cookie reads
and strict local logout through the session adapter.

Pass the untouched query, trusted local redirect URI and original browser to
`SigninCallbackOAuth2`. The original state selects the profile; the provider's
`iss` proves exact agreement, never a new selection. After acknowledged
reservation the adapter sends the code and PKCE verifier once, then reads the
configured authenticated identity endpoint. It accepts no ID token or
unverified access token as identity. This profile looks up an already linked
member under the OAuth2-specific account namespace. It does not create a
user, link, member, or role. This native service does not expose an HTTP route.
An invalid issuer terminalizes only a uniquely selected state whose original
browser and trusted local redirect authenticate; foreign or unidentified
browser custody cannot cancel another callback.

The original transaction writes the session, encrypted token deposit,
successful audit and lifecycle event and erases the executable preparation.
Only an acknowledged new commit returns the cookie credential and CSRF token.
Definitive refusal terminalizes original custody; an ambiguous exchange retains
the original lease and cannot resubmit the code. No provider token is returned.

To make new OAuth2 grants restorable from the committed encrypted vault after
callback cleanup, set `ProviderLoginConfig.RestorableOAuth2Vault`. Upgrade
every worker that may resume a callback before enabling it; old binaries
cannot read the new preparation format. Turning the setting off affects only
new deposits. It does not change OIDC or convert earlier OAuth2 deposits,
which cannot be opened independently after callback cleanup. This setting
does not expose tokens or enable upstream refresh or revocation.

### Native enterprise OAuth 2.0 grant revocation

Install `ProviderGrantFenceMigrationSource` after both OAuth2 vault protocol
migrations and the identity command history. Then install
`ProviderGrantRevocationReceiptMigrationSource` on the same primary. Both
add empty tables without changing existing grants. Leave both installed on
code rollback. Installing them enables no provider call or HTTP route.

Register the provider's revocation endpoint in its installed configuration
and select the same HTTPS URL in `NewProviderGrantRevocationService`. Use the
native OAuth2 completion service for that provider and configure the uncached
session reader for the same audience. `Revoke` takes an exact restorable grant
version, an idempotency key, and the current linked member's cookie, trusted
origin and session-bound CSRF token. Legacy OAuth2 and OIDC vault entries are
not eligible.

Provider acknowledgement and local commit are separate. An acknowledged result
removes the exact encrypted grant only when the local transaction commits.
Refused or unknown provider outcomes retain the encrypted grant, but the fence
prevents another attempt against that version. Retry the original authorized
request with the same key to recover its local result, not to send again.
An unknown commit does not establish either local erasure or provider refusal.
Retain the existing versioned login state keys for pending revocation
preparations. Revocation derives separate local outcome keys so opening the
redacted disposition does not call the vault's key provider during settlement.

### Native enterprise OAuth 2.0 grant refresh

Install `ProviderGrantRefreshMigrationSource` after the vault protocol history
and `ProviderGrantFenceMigrationSource`. Install the identity PostgreSQL
`SSOEnterpriseGrantRefreshPreparationErasureMigrationSource` after the OAuth2
callback erasure history on the same primary. Apply the schema before enabling
the refresh writer. Neither migration contacts a provider or adds a route.

Use `NewProviderGrantRefreshService` with the native OAuth2 completion owner,
the same audience, and an explicit set of installed provider IDs. Its token
endpoint and client credential come from the installed generation. Pass
`sso.NewRefreshEnterpriseToken` the exact restorable grant version and a retry
key, then submit it to `Refresh` with the linked member's current cookie,
trusted origin, and session-bound CSRF token. Legacy OAuth2 and OIDC deposits
are not eligible. Refresh does not issue, replace, or revoke a session.

A successful refresh replaces the original encrypted grant with exactly the
next version and returns that grant reference, never the token bytes. If the
provider omits a replacement refresh token, the successor retains the original
refresh credential. Each refresh explicitly requests the current stored scope;
it cannot widen to the provider credential's original scope. Rejection, refusal, an
unknown provider result, or a known no-send after the fence does not write a
successor. Such a fenced predecessor is retained encrypted for reconciliation
but cannot be used by a second refresh or revocation attempt.

Only the final transaction writes the successor and outcome together and clears
the temporary encrypted preparation. A successful PostgreSQL commit can still
lose its reply. Retry with the exact original key to recover its committed
result without contacting the provider, even if a later operation has already
advanced or revoked the successor. A successor reference from history does not
establish that the successor is still current.

### Native static OIDC callback for an existing linked member

Before opting in, install the native callback account, capability, MFA,
session and audit/outbox schemas. Apply `ProviderLoginTokenVaultMigrationSource`
after `LoginTransactionMigrationSource` and the identity account schema on the
same primary. Append the identity PostgreSQL
`SSOOIDCCallbackPreparationErasureMigrationSource` after the enterprise start
erasure migration. The callback and session adapters share the same primary.

Construct `NewProviderLoginCompletionService` from the selected start service.
Supply the same provider's pinned HTTPS metadata, client authentication,
permitted algorithms and signing keys, and the consumer's session audience,
authorization namespace, cookie policy, and CSRF key. Existing accounts must
have an active `sso`-owned provider credential in the namespace given by
`SSOOIDCAccountProviderNamespace`, a current membership, and known factor
authority. This profile cannot satisfy a required second factor.

Call `SigninCallback` with the exact configured provider callback URL, the
original browser flow cookie/context, and the parsed authorization-code query.
For transport-owned callback quotas, first call `SigninCallbackRateSource`
with the trusted tenant and the same request. It authenticates the original
pending state and cookie, deriving the flow when a provider GET has no flow
selector. Its callback command and immutable stored lifetime provide quota
correlation only; it neither reserves the callback nor opens provider secrets.
Pass its `FlowID` with the same original cookie to `SigninCallback`, which
repeats every protected gate after quota admission.

For a shared sign-in/member-link callback route, use `SharedCallbackRateSource`
with that same trusted request and the local member-session cookie. Its single
authenticated pending lookup selects the stored mode, not whichever cookies
are present. Anonymous mode authenticates the original flow cookie and returns
its `FlowID`; member-link mode requires the exact original fresh password
cookie and returns `MemberLink=true` with an empty `FlowID`. Neither missing
nor invalid custody falls back to the other mode. Both return the original
callback command and immutable lifetime without reservation, writes or provider
I/O; `SigninCallback` or `LinkCallback` must still repeat protected admission.
The existing `SigninCallbackRateSource` remains anonymous-only.

Only an acknowledged first commit discloses the session cookie, CSRF token and
configured return URL. Configure the session PostgreSQL service's explicit
enterprise OIDC cookie profile for authenticated session reads and strict
logout. Provider tokens are never returned; the encrypted vault is the only
durable owner after a successful callback. A definitive refusal or a verified
response without an eligible link or member closes original verifier custody.
An uncertain provider response remains unresolved and must not be exchanged
again. None of these failures creates a session.

This API installs no public HTTP route. Explicit linking of an existing local
account is an opt-in workflow, separate from anonymous sign-in and non-OIDC
federation.

For transport-owned callback parsing, `SigninProtocolProfile` selects the exact
configured organization/provider pair and returns detached, secret-free public
metadata with the effective protocol parser limits. Native IDs remain
case-sensitive; the returned protocol ID is the existing scoped lowercase
alias, not the stored provider ID. This construction-time snapshot performs no
I/O and supplies no freshness or admission authority. `SigninCallback` retains
all current provider, browser, linked-member and session checks.

#### Optional explicit account linking

Construct `NewProviderLoginServiceWithLink` with the real native password
session service, local credential admission profile and its retained cookie
and CSRF keys. Install the identity account and retired-subject index history
even if JIT is disabled. The callback uses the same installed static profile,
capability, token-vault and audit/lifecycle histories as native sign-in.

Call `LinkStart` only for an authenticated same-origin POST with the original
fresh local password cookie and its CSRF proof, using the browser-session
intent. This profile requires active membership of the provider's organization
and known-empty factors. Return only the provider redirect from the committed
start. Handle the provider query with `LinkCallback` and the same original
cookie; the trusted transport supplies the configured return URI and browser
context. The anonymous callback cannot complete this member transaction.

The verified OIDC subject identifies a new credential, never a target user.
No role, user, membership or session is created. The link advances the
member's credential epoch; do not assume the original password cookie remains
usable. A subsequent normal enterprise sign-in can resolve the new account to
the same member, subject to the usual current provider and user policy.

#### Optional repeat-login role synchronization

Install the organization PostgreSQL `ProviderRoleGrantMigrationSource` and
`ProviderRoleSourceProjectionMigrationSource` before this module's
`ProviderRoleSourceMigrationSource`. The latter attaches to the existing
provider lifecycle after its enablement history. It does not seed existing
provider rows. Select a provider for role sync only after its enabled generation
has been projected by its native lifecycle; unselected providers are unchanged.

Use `NewProviderLoginCompletionServiceWithRoleSync` with explicit
`StaticOIDCRoleMapping` rules scoped to the installed provider, organization and
mapping version. Project each named claim from the signed ID token. An explicit
`true` grants its mapped custom role and `false` withdraws it. Missing, null or
nonboolean values deny the selected sign-in. The newer original start must
replace older grants atomically with session issuance. This neither changes
application-assigned or team roles nor admits an unlinked identity. For
permission evaluation use the organization PostgreSQL
`NewRepositoryWithProviderRoleGrants` reader.
Role changes invalidate earlier organization-bound sessions; the newly issued
session binds the successor organization revision. Disabling a provider with
retained grants invalidates the old revision when the disable commits. Under
contention the native disable remains subject to its ordinary outcome recovery
and confirmed-failure retry rules.

#### Optional first-login provisioning

Use `NewProviderLoginCompletionServiceWithJIT` with a `StaticOIDCJITPolicy`
for each eligible exact organization/provider/mapping version. Select both
installed mailbox and verification claims in `StaticOIDCCompletionProfile`;
the installed subject mapping must be `sub`. The signed ID token must carry
the mailbox as a string and its verification as boolean `true`. Use the
tenant's existing email parser and identifier-retirement keys. The canonical
mailbox domain must equal the originally routed and still verified domain.

Install the identity account, credential, identifier normalization and
retirement histories, `SSOOIDCSubjectAvailabilityMigrationSource`, the MFA
`SSOOIDCJITFactorMigrationSource`, and the organization membership and
credential-authority histories. Set the JIT membership limits to the
organization's existing admission limits. JIT creates a new ordinary member,
never an owner, administrator or existing user. Existing or retired mailbox
ownership and previously occupied provider subjects refuse the attempt. A
disabled provider cannot provision even while earlier linked sign-ins drain.

The original callback commit owns all new identity, membership, authorization,
factor, token-vault, session, audit and outbox effects. Replay cannot issue a
second credential; an unknown outcome returns no session. Optional `RoleSync`
applies on subsequent linked sign-ins, not on first-login admission.

### Static OIDC provider enablement

Install `ProviderEnableMigrationSource` after the metadata and credential
migrations and before selecting enablement. It keeps existing disabled rows
unchanged: a bounded metadata-only `ALTER TABLE` replaces the disabled-only
constraint and adds nullable fields, with no rewrite or historical scan. The
new receipt table retains only the original mapping version alongside existing
command effect custody. Both DDL steps have a five-second lock timeout; retry
failed installation through the migration runner. There is no destructive
down migration. Older writers continue to fail closed for enabled providers;
older readers report disabled rather than establishing positive authority.

Bind `ProviderService` to an organization, then call
`WithProviderEnableAuthorization(owner)` with a policy owner for this exact
enablement use. Obtain an organization-issued proof for the provider's single
configured domain and call `ObserveProviderCredentialCheckpoint` for the
expected provider version. Pass both checkpoints and an explicit idempotency
key to `ProviderEnable`. It supports fresh password bearer sessions with
current `org:sso-write` permission and the exact privileged risk action. It
does not install HTTP or cookie handling, enable enforcement, contact an IdP,
or permit authentication through the provider.

The adapter authenticates the current configured credential, then fences the
original session, organization authority version, proof expiry, provider
version and exact credential generation in native Work. It stores an
encrypted reference to the organization-owned proof, not a second source of
domain authority. Change, required audit, and lifecycle outbox commit together.
Keep the exact original key and request for recovery; a committed historical
result is neither refreshed proof nor permission to start login. Get/List
expose the persisted `Enabled` flag as administrative configuration only.

`NewProviderEnableOAuth2BrowserService` selects the equivalent static
OAuth2 operation for an original password cookie and CSRF proof. Install
the existing protocol registry migration and supply both dedicated enable
and disable authorization owners. The browser does not supply readiness
checkpoints or select the protocol. Native preparation retains the original
OAuth2 credential and organization proof for exact keyed recovery. The OIDC
browser constructor and existing keys are unchanged.

### Native static OIDC provider disablement

Install `LoginTransactionMigrationSource` and identity PostgreSQL request-key
preparation before enabling this operation. Bind `ProviderService` to the
organization and select `WithProviderDisableAuthorization(owner)` with the
disable-specific policy callback. The native path requires a fresh password
bearer session, current `org:sso-write` authority, and the exact privileged risk
counter policy for `identity.sso.provider.disable`. It adds no HTTP or cookie
handling.

Use `sso.NewActiveTransactionDisposition` to select `ActiveTransactionDrain`
or `ActiveTransactionRevoke` for the exact enabled provider version. Pass that
selection and a nonblank reason to `ProviderDisable`. The operation advances the
provider version, clears activation evidence, and stops new sign-in starts.
The organization's domain proof and the installed client credential are not
changed. The original count includes only nonterminal, unexpired transactions
at that provider version and is capped at one million. The explicit mode and
count commit with provider state, required audit and lifecycle outbox. Recording
a mode is not execution of a callback or proof of cleanup.

Keep the same request-key configuration and retry the exact request after an
unknown outcome. No client idempotency key is accepted. A matching authorized
retry returns the original receipt, not a new count; changing the reason or
mode for the original request conflicts. Keep the reason out of logs. It binds
the request intent but is not emitted in the audit or outbox.

If the original returns confirmed `NotCommitted`, correct the failure and call
`RetryProviderDisable` with the same request and the failed result's command ID.
The adapter checks the original intent and rollback on the primary before
admitting one fresh attempt. Repeating that failed ID recovers only its single
successor attempt. Never use a pending, unknown, or committed result as a retry
anchor; use the original method and request to reconcile an unknown outcome.

### Native provider deletion admission

`RetireProviderOIDCCredential` erases the first installed credential of a
static OIDC provider that followed disabled registration version 1, its
initial credential rotation version 2, and permanent deletion version 3.
Pass the committed native rotation command ID. This operation rejects an
active provider, different history, and either a current or frozen legal hold.
It preserves the rotation receipt and all consumer states. Retry an uncertain
commit with the same arguments to recover the original retirement result.

To settle SSO's own consumer for that profile, first complete both phases of
`ProviderDeletionSSOConsumerMigrationSource` after the SCIM organization
consumer migration. Select `WithProviderDeletionSSOOIDCAcknowledgement` with
the SSO signing key and retained verification keys. The operator who retired
the credential passes both original native command IDs to
`ApplyProviderDeletionSSOOIDCAcknowledgement`. Keep the original request-key
and envelope verification material until recovery is no longer required.
The never-enabled history proves that SSO login, logout and its encrypted
preparation, runtime directory synchronization and provider token custody did
not begin. That does not settle SCIM or any other independent owner. An
uncertain commit returns no proof; repeat the same input to recover the
original signed acknowledgement. The provider remains deletion-pending.

For `authorization/valkey`, configure the same scoped role-projection
repository for native permission reads and SSO `Organizations`. Install
both `ProviderDeletionAuthorizationCacheConsumerMigrationSource` phases
after the SSO acknowledgement schema. Select the native authorization proof
verifier and `WithProviderDeletionAuthorizationCacheApplication`. After the
native `authorization` proof is applied, call
`ApplyProviderDeletionAuthorizationCacheAcknowledgement`. The operation
confirms the repository's own Valkey advance using the current PostgreSQL
organization version, then checks that exact observation in the original
transaction before signing only the cache consumer. It preserves held
history and does not finalize the provider. A lost cache reply leaves the
consumer pending; exact retry after an unknown database COMMIT recovers the
same signed result, but a different projection cannot reuse that result.

For a never-enabled static OIDC provider with its initial installed
credential retired, install both `ProviderDeletionSettlementMigrationSource`
phases after the nine consumer histories. Select
`WithProviderDeletionSettlement` on the service that owns those consumers.
Call `SettleProviderDeletion` with the original provider, cascade,
generation, and pending aggregate version. The transaction checks all nine
retained acknowledgements, current authorization, both legal holds, and the
original deadline. It stores the terminal result with the owner audit and
`enterprise_provider.deleted.v1` event, without changing the original
`ProviderDelete` response or re-enabling local authority.

An unknown COMMIT withholds terminal status and the event ID. Repeat the
same call under current authorization to recover its exact committed result.
Pass a failed command ID only after that exact attempt is confirmed not
committed. This path does not waive consumer proofs, contact the external
provider, or mount a route.

Install the existing provider protocol and enablement histories and the
organization and SSO provider-role source projections. Apply
`organization/postgres.ProviderRoleSourceDeletionMigrationSource`,
`ProviderDeletionMigrationSource`, `ProviderDeletionAdmissionMigrationSource`,
and `ProviderDeletionRoleProjectionMigrationSource` in that order. Keep
each expansion and its validation in separate transactions. Older writers
cannot enable a tombstoned provider or advance its metadata revision.

Bind `ProviderService` to the owning organization and call
`WithProviderDeletion` with the native `org:sso-write` policy, the pinned
nine consumer contracts, and a deadline duration of one hour to 30 days.
Call `ProviderDelete` with the exact provider ID and current version. OIDC,
OAuth 2.0, and SAML provider rows share this operation. It stops local routing
and commits the provider tombstone, organization version change, legal-hold
snapshot, required audit, and pending cascade event together. It does not
contact the provider or mount an HTTP route.

Retry an unknown outcome with the same provider and expected version under
current authorization. The matching result returns the existing cascade and
generation. If that call confirms `identity.NotCommittedError`, pass its
command ID and the unchanged request to `RetryProviderDelete` after correcting
the cause. Repeat that same retry to reconcile an uncertain successor; an
unknown, in-progress, or committed command cannot anchor another attempt.
`CascadeDeletionPending` means that admission committed, not that
any consumer finished cleanup. This operation does not emit a terminal event
or erase credentials.

To durably revoke one session issued by that provider, install both phases of
`identity/session/postgres.SSOProviderDeletionSessionRevocationMigrationSource`
on the configured session store. Call `ApplyProviderDeletionSession` with the
provider ID, exact cascade ID and generation, and original issuance command ID.
The original provider account determines scope; the caller cannot select a
user or a session ID. The same currently authorized operator can repeat an
uncertain call with the same arguments to recover its original receipt.
When the original instead returns `identity.NotCommittedError`, correct the
failure and pass that exact failed command ID and unchanged arguments to
`RetryProviderDeletionSession`. Repeating the same retry only recovers its
one successor. An unknown or committed command cannot anchor a new attempt.
The operation revokes authority even under legal hold, retains the original
record and journal, and does not revoke the family, alter other providers'
sessions, or acknowledge the session consumer.

Before selecting `ListProviderDeletionSessionCandidates`, install the relevant
index from `ProviderDeletionSessionInventoryMigrationSource` through the
caller's migration runner. A missing or invalid index denies discovery rather
than starting a broad scan. Page the SP stream for OIDC, OAuth2, and SAML; page
the IdP stream separately when IdP-initiated SAML is configured. Start with
empty `After`, then pass each returned `NextAfter` unchanged. The cursor is a
source position, not a receipt or authorization token.

Only a candidate with a matching durable issuance receipt supplies an issuance
command to revoke. A pending or terminal-looking source without that evidence
remains unresolved. Keep paging even when no row in a page is issued. Do not
acknowledge the session consumer merely because the source streams end.

For an unresolved source, `ObserveProviderDeletionSessionNonIssuance` can
prove that the exact retired source did not issue a session. For SP, supply
the composed original login owner with retained binding keys and admission
policy; the original callback must be unclaimed or canonically reconciled
as noncommitted SAML. For IdP, use the already installed confirmation
retirement schema. A false result leaves the source unproven; it is never
authority to acknowledge cleanup. This lookup does not retire a source or
write a session record.

Install `ProviderDeletionSessionSourceManifestMigrationSource` after deletion
admission history, and select `WithProviderDeletionSessionSourceManifest`
before admitting a deletion. The tombstone transaction freezes SP for OIDC
and OAuth2, and both SP and IdP for SAML. A missing adapter, a disabled route,
or process restart cannot narrow that set. The manifest migration itself
requires neither source table. `ObserveProviderDeletionSessionSourceManifest`
reads the exact pending generation under current deletion authority. Legacy
deletions are not backfilled; keep their original replay configuration. This
operation records applicability, not settlement or acknowledgement.

For resumable work, apply `ProviderDeletionSessionSettlementMigrationSource`
after deletion admission and login transaction storage. Select its optional
IdP migration when using IdP-initiated SAML. Apply the selected inventory
indexes before opting in with `WithProviderDeletionSessionSettlement`.
`SettleProviderDeletionSessionBatch` starts at expected revision zero, then
returns the durable revision and source position. The service chooses the
next 1–64 sources; callers cannot set a position. A stale revision returns
the current progress with a conflict and does not settle another source.
Recreating the service does not reset the cursor. Each call stops at its
first unproved source and can advance only the proven prefix before it.

The selected profile retains source keys and links each new exact session
revocation to the native command in the same transaction. A revoked flag
without exact lineage is not enough. The exact link and issuance receipt
remain usable after normal expiry removes the live payload. No historical
link is synthesized. An older revocation needs the original command's
supported recovery or stays pending. The settlement event
`sso.provider_session_settlement.progressed.v1` reports a local checkpoint,
not consumer acknowledgement or aggregate terminalization. Preserve an
unknown native result; select a failed revocation only after authoritative
noncommit. A failed checkpoint can be retried only against the same proven
prefix and original operator, without creating another session revocation.
The profile makes no provider calls, performs no hard deletion,
and does not acknowledge the `identity/session` consumer.

To record the session owner's terminal acknowledgement, also apply the session
adapter's `SSOProviderDeletionAcknowledgementMigrationSource`. Opt in with
`WithProviderDeletionSessionAcknowledgement`, supplying the current evidence
key version and all still-retained verification keys. Call
`AcknowledgeProviderDeletionSession` for the exact provider, cascade and
generation. The service requires all frozen streams to be exhausted and
rechecks their durable checkpoints under the native write transaction. An
unsettled required stream returns a conflict without reserving a command.
Unknown results expose no provisional signature: retry with the original
arguments. A proved noncommit may be selected explicitly by the same operator
to create a successor. A committed result includes the signed session receipt
and the covered source revisions. The provider and its owner-managed consumer
rows remain pending; applying that receipt and finalizing the provider are
separate operations. No provider request or new HTTP route is required.

To apply the session receipt to the provider's frozen consumer ledger, install
both phases of `ProviderDeletionSessionConsumerMigrationSource` and select
`WithProviderDeletionSessionConsumerApplication`. Call
`ApplyProviderDeletionSessionAcknowledgement` for the exact provider and
generation. The service loads the session owner's receipt inside protected
Work; operators do not supply evidence bytes. A missing receipt returns a
conflict without reserving a command, and an unknown commit returns no
provisional application time or receipt reference. Retry with the original
arguments. A committed result records `identity/session` as applied and can
be read back on exact replay, without closing the provider or changing the
other consumers. The original session acknowledgement remains replayable.

After applying the signed session receipt, use
`ListProviderDeletionSessionCacheTargets` to read at most 64 exact targets
for the still-pending `identity/session/valkey` consumer. Its optional
exclusive cursor is a retained issuance command in that same generation.
Each returned issuance and revocation command is linked to the original
opaque session ID even after ordinary expiry removes its live payload.
Missing journal evidence fails the whole page. This read does not call
Valkey, persist cache progress, or acknowledge the cache consumer.

Install `ProviderDeletionSessionCacheProgressMigrationSource` and call
`WithProviderDeletionSessionCacheInvalidation` with the application’s exact
session positive cache. `SettleProviderDeletionSessionCacheBatch` accepts
an expected revision and a bounded limit, never a caller-chosen cursor.
It invalidates exact session IDs outside PostgreSQL, then writes only the
confirmed prefix in the native audited command. An unknown reply leaves its
target unresolved; a reconstructed caller resumes from the saved cursor and
may safely repeat that invalidation. If the native checkpoint outcome is
uncertain, pass its command ID as `RecoverCheckpoint` with the original
expected revision. For a proved noncommit, pass that ID as `FailedCheckpoint`
to save the original confirmed prefix. Neither operation calls the cache.
The applied session receipt and cache
projection identity remain fixed; a stale revision or different projection
cannot advance. Exhaustion proves progress for this projection, not consumer
acknowledgement or provider deletion.

To close only the cache consumer, install both phases of
`ProviderDeletionSessionCacheConsumerMigrationSource` and select
`WithProviderDeletionSessionCacheConsumerApplication` on the same configured
projection. `ApplyProviderDeletionSessionCacheAcknowledgement` requires its
exhausted checkpoint and the exact applied session receipt. It signs and
records the cache acknowledgement in one native command without calling
Valkey. An uncertain commit does not return provisional evidence; repeat
the same request to recover the original receipt. Keep the original signing
key available for its retention period. This does not finalize the provider
or update any other consumer.

To settle the audit consumer independently of sessions and Valkey, install
the audit adapter's retained receipt history and select
`WithProviderDeletionAuditAcknowledgement` with audit's separate retained
keyring. `AcknowledgeProviderDeletionAudit` reads the exact original deletion
binding from the admitted provider generation and verifies its retained audit
effect even when payload retention has removed the record body. A reconstructed
operator recovers the original signed receipt after an uncertain reply.
Install both owner-ledger phases of `ProviderDeletionAuditConsumerMigrationSource`
after the earlier consumer proof migrations. With
`WithProviderDeletionAuditConsumerApplication`, use
`ApplyProviderDeletionAuditAcknowledgement` to apply only the verified audit
receipt. The provider and other consumers remain unchanged; no cache,
provider request, or hard deletion is involved.

To retire an admitted provider's organization role links, install the
organization retirement and per-command receipt migrations before selecting
`WithProviderDeletionOrganizationRetirement`. Start
`RetireProviderOrganizationRoleLinks` at expected revision zero and use the
verified batch revision for the next call. Each call retires at most 64 links;
an exactly full page may need another call to prove exhaustion. Repeat the
same arguments after an uncertain commit to recover the original batch, even
if another batch has since committed. `ObserveProviderOrganizationRoleRetirement`
reads the latest revision and exhaustion, not a previous command receipt.
Retirement preserves held history, local roles, memberships, domain claims
and other providers' grants. It does not acknowledge either consumer or
finalize the provider.

To close only the organization consumer, install both phases of
`ProviderDeletionOrganizationConsumerMigrationSource` after the audit
consumer migration. Select `WithProviderDeletionOrganizationConsumerApplication`
with a dedicated signing key and its retained verification keys, then call
`ApplyProviderDeletionOrganizationAcknowledgement` for the admitted provider
and generation. A latest cursor alone is not enough: the organization store
must have retained the exact exhausted batch. SSO verifies that batch in the
applying transaction and records the signed acknowledgement, audit, and
lifecycle event together. After an uncertain reply, repeat the same arguments
as the same authorized operator to recover the original proof. No session
or cache service is required, and the provider and all sibling consumers
retain their state. This does not erase records or lift a legal hold.

To close only the native authorization consumer, install both phases of
`ProviderDeletionAuthorizationConsumerMigrationSource` after the organization
consumer migration. Keep the retained verification keys for the organization
proof and select `WithProviderDeletionAuthorizationConsumerApplication` with
an authorization signing key. Call
`ApplyProviderDeletionAuthorizationAcknowledgement` after the exact organization
receipt has been applied. The operation checks that signed receipt and its
terminal batch against the original admitted deletion, then records the
authorization acknowledgement, audit and lifecycle event together. Repeat
the same authorized request after an uncertain reply. The native permission
path already excludes inactive provider role sources; this does not revoke
unrelated grants, advance subject epochs, or acknowledge authorization/valkey.

To retire an exact managed SCIM connection, install the native SCIM base and
managed connection histories on the SSO primary, then select
`WithProviderDeletionSCIMRetirement`. This creates a native SCIM adapter on the
same primary; no issuance configuration or bearer material is needed. Call
`RetireProviderSCIMConnection` with the admitted provider, cascade and
generation and the exact connection ID and expected version. Retrying those
arguments as the same authorized operator recovers the original native
result. Audit and lifecycle records identify the connection while the command
still binds the original deletion. Existing data and legal holds are
preserved. This retires one connection, not the SCIM consumer.

With the same selection and the native organization directory membership
history installed, call `RemoveProviderSCIMMembership` for the ordinary
member's last active managed SCIM contribution. Supply the exact revoked
connection version, retained User generation, member incarnation and grant
version. The original SSO command rechecks the retained `RemoveMembership`
policy while retiring the grant and withdrawing only that organization's
membership and permissions. Other active contributions block the operation.
The global user, SCIM resources, legal holds and consumer states are
unchanged. Repeat the same authorized arguments after an uncertain commit.

Use `RetireProviderSCIMDirectoryTeamGrant` for an exact directory team source
that belongs to the deleted provider. Supply its connection, group, team,
user and expected grant version. The organization adapter makes only that
grant and its dependent role ineligible, without changing local team
membership or erasing held records. The original command owns replay.
This operation does not settle the directory consumer.

After installing the organization directory inventory migrations, use
`ObserveProviderSCIMDirectoryWork` to list the next active directory grants.
`PrepareProviderSCIMMembershipTarget` reads the exact revoked connection and
retained User versions for `RemoveProviderSCIMMembership`. To retire only the
source and preserve membership, use `RetireProviderSCIMMembershipGrant` using
the exact grant incarnation. For an ordinary current member, bind the exact
surviving contribution from a distinct active provider; another connection of
the deleted provider does not qualify. Both actions use the original native
journal for replay. An empty observation is never a settlement receipt.

If two managed connections of the same deleted provider contributed to an
ordinary member, call `RetireProviderSCIMMembershipSource` on a prepared
target while another current grant remains. The selected connection must
retain its remove-membership policy. This retires only the selected source;
then use `RemoveProviderSCIMMembership` on the last source to revoke scoped
membership access. Each operation has distinct original-command recovery.

To acknowledge the directory consumer, install both phases of
`ProviderDeletionSCIMOrganizationConsumerMigrationSource` after validating the
SCIM core consumer migration. Install the organization inventory guards and
indexes and select `WithProviderDeletionSCIMOrganizationConsumerApplication`
with the directory signing and retained verification keys. Call
`ApplyProviderDeletionSCIMOrganizationAcknowledgement` after draining both
grant types. The original transaction locks organization writers and checks
both active tails again before committing the signed `scim/organization`
proof. Active grants, unavailable guards or changed authority keep it pending.
Repeat identical arguments after an uncertain commit; use the returned
proved noncommit identity to select a successor after a refused attempt.
This does not acknowledge SCIM core or finalize the provider.

To settle SCIM core, install the SCIM admission fence and settlement
history, then both phases of `ProviderDeletionSCIMConsumerMigrationSource`
after the existing authorization application migration. Select
`WithProviderDeletionSCIMConsumerApplication` on the same retirement
service with the current and retained verification keys.
`SettleProviderDeletionSCIMBatch` advances at most 64 connections from the
stored revision. An active configured connection blocks at its exact position;
later connections and other consumers are not skipped or changed. An exhausted
prefix and the signed SCIM receipt commit together, without finalizing the
provider or changing directory resources.

For checkpoint uncertainty, pass `RecoverCheckpoint` with the original
command ID, expected revision, page limit, and failed predecessor if used.
Recovery does not admit a new command or redo retirements. An uncertain
individual managed retirement instead uses the returned blocked connection and
version with `RetireProviderSCIMConnection`. A proved failed checkpoint can be
retried with `FailedCheckpoint`; that retry never retires new connections.

For an original OIDC, OAuth2, or SP-initiated SAML sign-in whose callback never
claimed its command ID, use
`RetireUnstartedProviderLogin(ctx, login, providerID, result.Cascade.CascadeID,
startID)` on the same organization-bound deletion service. Select the original
tenant's `ProviderLoginService` on the same primary with retained binding keys
and its native command-admission policy. The method removes the executable
binding and the PKCE verifier for OIDC and OAuth2. SAML retirement leaves PKCE
absent. The method records one local retirement and preserves terminal
correlation for repeats. A legal hold or any existing callback claim prevents
retirement. A nil result does not erase other custody or acknowledge the cascade.

For an SP-initiated SAML callback already recorded as a terminal dependency
failure after local rollback, call `RetireReconciledProviderLogin` with the
same arguments. It checks the exact original callback's canonical receipt and
preserves the unused terminal grant. It does not reconcile live or unknown
work or accept an OIDC/OAuth2 provider-exchange failure as SAML rollback proof.

For one completed static OIDC token deposit from the first credential rotation,
enablement, drain and deletion-pending lineage, install both
`ProviderOIDCLocalDispositionMigrationSource` phases after the native token
vault and provider-deletion histories, in separate transactions. Then select
`NewProviderOIDCLocalDispositionService(provider, login)` using the existing
organization-bound deletion service and the original tenant's login owner on
the same primary. Call `Erase` with the exact provider, cascade, generation and
original rotation, enable, disable and callback command identities. A currently
authorized replacement administrator may perform the erasure; historical actors
remain bound to their own native originals.

The command clears only that deposit's local token ciphertext and retains its
original row and a native custody tombstone. Current session and organization
authority, the exact hold version and original deadline are checked again
inside Work. Repeat identical arguments after an unknown COMMIT; use `Failed`
only for an exactly proved noncommit. This does not contact the provider, assert
remote revocation, erase the provider credential, acknowledge SSO or settle the
provider. The never-enabled credential-retirement profile remains unchanged.

### Verified-domain provider routing

`NewProviderRouter` opts trusted native composition into routing. Pass a
`DomainRouteRequest` for the service's tenant and exact domain, optionally with
an explicit provider. The router resolves the current organization-owned proof
on the same primary as the provider data, checks the encrypted proof reference
and authenticates the selected credential generation without returning it.

Configure per-tenant, organization and domain defaults only when the selected
provider must win. Missing explicit or configured defaults do not fall back.
Without a preferred provider, automatic selection needs a single matching route
inside the complete bounded provider window. Scope overflow or ambiguity
denies; explicit and default selections still use an exact primary-key read.
No extra route table, backfill, or copy of organization authority is needed.

The returned native binding is bounded by the original route read and proof
expiry. Reusing it cannot renew those deadlines or bypass a future login
transaction's current provider and organization admission. This adapter does
not install a public discovery or login endpoint.

### Anonymous discovery for advertised static OIDC providers

Build an audited evaluator with `risk.NewSSODiscoveryPolicy`, the same policy
in the durable counter coordinator, and the existing required audit owner.
Install the selected counter storage migration before serving requests.
Construct `NewProviderDiscovery` with the native router, evaluator, and a
startup allowlist of exact tenant/organization/domain/provider choices.
From trusted transport, call `ForTenantBrowser` with the resolved tenant, peer
IP and verified browser-device ID, then call `Service.Discover` with the
untrusted email or domain. An empty or foreign tenant returns `sso.ErrForbidden`
without creating a service or starting I/O; it never falls back to the configured
tenant. Direct single-tenant callers may continue to use `ForBrowser`. Never use
a query field or unchecked cookie as browser-device proof.

The adapter counts and audits before lookup and rechecks the original decision
before disclosure. A verified, enabled, ready provider is visible only if the
exact selected route is advertised. Unproved, ambiguous, revoked or otherwise
unadvertised choices return the same no-match response. Neither that response
nor a match reveals whether an account exists, and neither grants login.
This adapter does not install an HTTP endpoint or browser-device issuance.

### Disabled provider metadata updates

Apply the unchanged `ProviderMigrationSource`, then the independently versioned
`ProviderUpdateMigrationSource`, before starting update-aware provider service
code (including its Get/List projection). The extension adds a constant-default
numeric metadata version and nullable successor envelope/mapping columns. It
does not backfill or rewrite historical provider rows. The single bounded
`ALTER TABLE` uses a five-second lock timeout and an unvalidated check that
enforces every subsequent write without scanning the populated table. It needs
a brief exclusive metadata lock; retry the migration through the migration
runner if that bounded acquisition fails. There is no data-changing backfill
or destructive rollback. Reverting code retains successor state.

The original version/configuration/mapping columns remain a consistent disabled
v1 projection for old readers and old registration writers. New registrations
still produce v1 receipts. An original registration retry still returns its v1
receipt after an update; ordinary scoped Get/List observe the current successor.
An old binary does not observe successors and must not administer update-aware
state. This is read/write schema compatibility, not a downgrade of successors.

The canonical native risk owner must explicitly select
`identity.sso.provider.update` as privileged before callers enable updates;
an unselected pinned catalog fails closed, never borrowing registration's
operation or bypassing counters. All existing session, organization, risk,
request-key, preparation, audit and outbox owners remain required.

Select `service.WithProviderUpdateAuthorization(owner)`, then bind the native
service using `service.ForOrganization(organizationID)` before calling
`ProviderUpdate(ctx, request)`. The update-only policy owner must return an Allow
decision for the exact detached context, native actor authorization epoch and
an absolute `ValidUntil`: the earliest activation/condition boundary that could
change that decision. Invalidating changes before this deadline must advance
the existing native actor authorization epoch. A generic authorization service
returning only a decision/revision is insufficient; there is no inferred TTL.
Missing, denied, expired or mismatched evidence fails closed.

The owner evaluates once outside Work at the original primary database admission
time. Its deadline caps that admission's existing minimum validity horizon.
Preparation/final commit use authoritative database time and the existing
unchanged actor/organization authority checks; they never call arbitrary policy
code while locks are held or renew the original deadline. Successful response
and original-key recovery disclosure may separately reauthorize current access.
An expired mutation cannot become committed by that later disclosure check.
Registration and ordinary Get/List retain their existing authorization contract.

A disabled SAML provider accepts the `sso.NewStaticSAMLProviderConfiguration`
profile only on a service composed with `WithSAMLRegistration` for the same SP
origin; otherwise the update returns `ErrForbidden`. It replaces only the IdP
HTTP-Redirect endpoint and the mapping (same subject claim, next mapping
version). Entity ID, pinned IdP certificates, the installed SP signing
credential, origin and domains are retained, and the successor is checked by
the composition's `samlValidator` before sealing. That validator is the place
for a deployment to enforce an endpoint host policy, such as keeping the IdP on
its registered host. Enabled providers stay refused, as for OIDC and OAuth2.

Trusted composition or transport supplies
that separate organization selector because the catalog request contains none.
The selector is not an ownership assertion: current authenticated tenant/actor,
native organization owner/admin authority and `org:sso-write` are checked on
every call and rechecked in coordinator Work. An unbound service rejects updates;
the adapter never globally resolves the provider ID or accepts caller-vouched
ownership. Every provider read and compare-and-set uses tenant, organization
and provider together.

The selected profile replaces explicit static-OIDC endpoints and a complete
flat attribute mapping only while disabled. Issuer, stable subject claim and
pending domains remain unchanged; provider and mapping versions advance without
wraparound. Configuration is envelope-encrypted with exact tenant, organization,
provider, protocol, purpose and successor version. The same native transaction
commits the successor, command effect, required audit and lifecycle outbox event.
Original-key retries recover the original receipt without another update;
changed input conflicts, and unknown completion exposes no provider result.
Credential, enablement, discovery-network and routing profiles remain excluded.

The complete successor JSON, including retained pending domains and JSON escaping,
is limited to 48KiB before any keyed custody is retained. The same bound controls
stored-configuration decoding. Update preparation allows 96KiB JSON to hold the
base64-encoded encrypted configuration (itself capped at 64KiB) and scalar frame;
the matching encrypted outer-wire limit is 96KiB plus 4096 bytes of envelope
overhead. Original registration's 64KiB preparation profile stays unchanged.

### Disabled OIDC and OAuth 2.0 client-secret initialization and replacement

Install `ProviderCredentialsMigrationSource` at a later unique version after
the provider/update migrations and **before opting into credential service code**.
It creates only current-ciphertext and atomic-effect tables. Existing providers
are not rewritten, backfilled or enrolled; new primary/check constraints apply
before traffic. A five-second lock timeout bounds foreign-key acquisition on the
existing provider table. Code rollback retains encrypted custody and evidence;
there is no destructive down migration. Original registration readers/writers
continue to use unchanged legacy v1 columns on the expanded schema.

Bind `ProviderService.ForOrganization`, then construct the separate
`NewProviderCredentialsService(base, ProviderCredentialsConfig{...})`. Supply a
credentials-only `ProviderCredentialsAuthorization`, the deployment-configured
`IngressKeyID` and explicit `MaximumReferenceLifetime`. The configured native
envelope service and clock come from the existing base service, never the
request or reference factory. The actual canonical risk owner must select
`identity.sso.provider.credentials-rotate` as privileged; unsupported pins deny.
Generic metadata authorization cannot substitute for fresh `org:sso-credentials`.

For a native browser request, select `NewProviderCredentialsBrowserService`
with the exact tenant, organization, original cookie, CSRF token and trusted
network. The browser request supplies one original idempotency key and does
not allocate a command ID. Preserve the same request and key on uncertain
outcomes; both execution and recovery require current browser custody and
fresh credentials authorization. This separate selection handles only disabled
static OIDC providers and does not mount HTTP or enable an organization provider.
`WithEnabledCredentialCutover` derives a copy that also accepts the enabled
OIDC immediate cutover. A cutover key whose outcome is unknown is reconciled
only through that same aware copy: keep it composed until every such original
request has been retried, because the ordinary browser service refuses the
enabled policy before it can recover the original result.

Trusted ingress encrypts one client secret under the exact root-owned
`CredentialReferenceContext.EncryptionContext()`. The public reference factory
authenticates bounded ciphertext but conveys no native trust. The credential
service reauthenticates with its own configured service/key and requires exact
tenant, organization, provider, protocol, client-secret purpose, operation
audience, current provider version, next credential generation and original
lifetime. Expired/future ingress, a different factory key or a renewed original
request cannot authorize a write. No raw secret is accepted or returned by this
service; temporary decrypt output is cleared by the root reference factory.

For OAuth 2.0, use the protocol-aware base from `WithOAuthRegistration` after
the provider protocol migrations, and set `CredentialReferenceContext.Protocol`
to `oauth2` before sealing. The stored configuration independently authenticates
the same protocol; an OIDC envelope for the same provider cannot substitute.
Installing an OAuth secret leaves the provider disabled and does not opt it into
OIDC enablement or routing.

The separate policy owner observes the exact primary-time action/resource,
policy revision, current actor authorization epoch and earliest absolute decision
deadline. Original native session freshness, policy/organization authority and
ingress expiry cap the admitted deadline. Work rechecks these same facts after
waits and immediately before commit, without policy callbacks under locks or
renewing authentication. A failed postcommit disclosure check preserves the
known native completion but returns no active credential result.

`ProviderCredentialsRotate` accepts only the explicit no-overlap policy. Both
initialization and replacement lock the exact provider, advance its shared
optimistic version, re-envelope identical non-secret metadata under that version,
and replace only the current encrypted client-secret generation. Mapping, issuer,
pending domains, legacy v1 projection, disabled state and routing are unchanged.
Competing metadata updates at the same provider version cannot both commit.
The same native transaction commits credential custody, effect evidence, required
audit and `sso.provider_credentials_rotated.v1` outbox; any failure rolls them back.

There is no external idempotency key. The existing native key/preparation owner
correlates the original command within authenticated tenant/actor/operation scope
and binds its complete immutable intent. Changed input conflicts. Original
retries recover only the exact native historical receipt, including after later
generations; they never decrypt/reveal a current secret or repeat effects.
`Active` describes the originally configured credential successor, not current
provider enablement or present-day credential authority. Unknown exposes no
active result and requires original reconciliation; missing preparation cannot
become a fresh mutation. Native preparation retains only re-enveloped non-secret
metadata, not predecessor client-secret ciphertext. No active-use overlap,
drain, provider calls, login, HTTP or app is selected by this client-secret
profile. The separate SAML ingress purposes are described above.

The executable boundary is in
[provider_credentials_integration_test.go](provider_credentials_integration_test.go)
and its credentials-policy and query-scale companions.

## Setup and ownership

Apply the existing identity/kernel/session/risk/authorization/audit/outbox and
organization migrations, including organization's domain claim/evidence
extensions. Apply `DomainChallengeMigrationSource` at a unique migration version
**before enabling the SSO DNS profile**. It creates a new `sso` schema and table;
it never alters, locks or backfills existing organization/identity tables.
New-table primary/unique/check constraints are installed before traffic exists.
There is no destructive down migration: disabling/reverting code retains
challenge and safe recovery custody. Retention/deletion automation is not selected.

Construct `NewStore` with a borrowed primary `go-postgres.Pool`, positive bounded
duration, existing `secret-envelope/v2.Service` and retained encryption key
reference. Capability ciphertext uses authenticated tenant, org, claim/version,
domain, actor, command, purpose, digest and UTC original time context. Keep
decrypting keys available while supported recovery remains possible. The store
starts no goroutines and never closes the caller's pool or key provider.

Create the real DNS engine and root `sso.NewDomainObserver` with this Store.
Install that observer with `organizationpg.NewDomainEvidenceSource` on the
existing native organization contributor, then compose the existing native
organization service. `NewDomainEvidenceFactory` wraps that service's private
authentication-bound `DomainEvidence` facade. It never accepts/retains a Work,
transaction, coordinator, replacement observer or result journal.

The complete reproducible graph is in
[domain_integration_test.go](domain_integration_test.go) and its native fixture.
It uses actual public organization/kernel/session/risk/audit/outbox adapters and
an independent task-owned authoritative DNS wire server, not fake domain stores.

### Additive HTTPS method custody

The original `DomainChallengeMigrationSource` SQL is immutable.
`DomainChallengeMethodMigrationSource` is a separate forward-only extension
adding `method smallint NOT NULL DEFAULT 1` to the **same** challenge row.
Its constraint allows only historical DNS (1) or HTTPS (2). The constant default
is a metadata-only PostgreSQL expansion, not a row rewrite/backfill; the new
check is NOT VALID to avoid scanning historical rows and applies to new writes.
The migration has a one-second lock timeout and fails rather than waiting behind
long-held locks. Apply/replay this schema extension first, then explicitly enable
`NewHTTPSStore` in a later composition rollout. No serving code requires the
column unless that constructor is selected. No production rollout is performed
by this library or its tests.

`NewStore` remains DNS-only and works before or after the extension. Its inserts
receive the database DNS default. `NewHTTPSStore` reads both methods, including
unchanged historical DNS ciphertext. Method is authenticated in capability
caveats and envelope AAD; old DNS readers fail closed on HTTPS ciphertext, and
tampering with the SQL method cannot reinterpret a challenge. The existing
tenant/org/claim primary key and global command uniqueness preserve exactly one
original challenge/recovery binding across both methods. A method-changing
retry conflicts, never creates another original or overwrites recovery custody.

Use `sso.NewHTTPSDomainObserver` with `domainverification.NewHTTPSEngine` and the
same native organization evidence source/factory, then `sso.NewHTTPSService`.
Schema/code rollback retains the additive column, ciphertext and original
recovery data; do not drop them or rotate away decrypting keys during rollback.
The populated/mixed-reader tests and 100k-row typed native-query plans in
[domain_method_integration_test.go](domain_method_integration_test.go) cover
the extension without changing provider storage or organization proof ownership.

## Disabled static OIDC provider administration

`NewProviderService(pool, config, authentication, canonicalClientIP)` composes
the existing native session, organization, directory, authorization, risk,
coordinator, audit and transactional-outbox owners. Authentication is an actual
ordinary password-bearer human session, not a caller-provided administrator
boolean. Current active owner/administrator membership and revision-matched
`org:sso-write` or `org:sso-read` policy are required on each call. Cookie,
selected-organization-session and other authentication profiles are not selected.
No fresh action proof is synthesized or accepted by this profile.

Install the real selected owners' migrations first, including the kernel's
`PreparationMigrationSource`, `AdmissionPreparationMigrationSource`,
`CounterPreparationMigrationSource`, `RequestKeyMigrationSource` and
`RequestKeyPreparationMigrationSource`, native protected counters, organization
credential authority, audit and outbox. Apply `ProviderMigrationSource` at an
unused later version before enabling this API. It creates only the new
`sso_providers` namespace and has no backfill or destructive down migration;
old code and DNS challenge storage are unaffected, and code rollback retains
encrypted configuration and original recovery bindings. Provider-only
installation does not require the DNS challenge migration or change its order.

The complete native composition and calls are in
[provider_integration_test.go](provider_integration_test.go). Call
`ProviderRegisterOidc` with the root-owned request. It accepts only complete
explicit static metadata with an exact matching issuer, 1 through 128 distinct
canonical pending domains and a positive flat mapping version. It fetches no
metadata or keys, stores no provider credentials, and never enables a provider,
creates a domain proof, routes a login or applies mapped claims. Configuration
is envelope-encrypted with tenant, organization, provider, protocol, purpose and
version context. Retain decrypting keys while original operations are supported.

Provider IDs are allocated once by the native owner. Issuer identity is exact
byte identity, uniquely indexed by tenant and organization; endpoints and issuer
URLs are not normalized. A conflicting owner/issuer registration cannot take
over the existing provider. Provider mutations, required audit and outbox commit
atomically in the existing kernel Work. Original session, credential, directory,
user-policy and organization authority are locked and checked again after waits
and immediately before commit, without renewing the original admission window.

Retain the exact command, key and request across retries. The existing encrypted
request-key mapping restores only the original binding. A matching retry recovers
that command and stable provider ID, not another registration or counter charge;
changed keyed input conflicts. An acknowledged mapping with no command journal
remains `Unknown`, never permission to execute afresh. Unknown returns no provider
metadata. Current organization disclosure authority is required for recovery.

`NewProviderRegistrationBrowserService` selects the original password cookie
and CSRF for this static profile. It uses a dedicated current organization
registration authorization owner. The request supplies the operation key and
static metadata, not an organization or command override. The coordinator
allocates the original command, and replay observes that command without
rerunning registration or extending an active pending lease.

`NewProviderRegistrationDiscoveredBrowserService` explicitly selects the
discovered profile with a deployment-approved metadata resolver, such as
the OIDC module's `NewRegistrationMetadataFetcher`. Bind the exact issuer
and discovery URL to trusted deployment configuration. The request keeps
the original key, issuer, URL, domains and mapping. The first accepted
preparation captures the resolved configuration in the existing encrypted
request-key mapping. Once that mapping is retained, an exact retry uses it
without another fetch. Concurrent requests for a not-yet-prepared key may
each make a bounded fetch before one mapping wins. Registration still
creates only a disabled provider; it grants no verified-domain or login
authority. Static registrations keep their existing profile and bytes.

`ProviderGet` and `ProviderList` expose detached nonsecret metadata only; they
never open the encrypted configuration. Lists use the scoped primary index,
opaque ID cursor and limits of 1 through 100. Current authority is checked before
querying and again before disclosure; a cursor grants no authority. Requested
domains remain pending, `Enabled` is false and `VerifiedDomains` is empty.

### Organization enforcement revision in provider reads

Apply `ProviderEnforcementMigrationSource` after the provider schema, with an
unused version in the existing migration ledger. The new table starts empty
and does not modify existing providers. Code rollback can retain it.

Use `WithEnforcementPolicyMetadata` to select the new profile. The first
authorized provider registration initializes its organization's explicit
disabled policy at version 1 in the same transaction as the provider, audit
and outbox. Subsequent registrations and retries do not reset policy. A replay
of a legacy registration does not initialize it. Existing organizations with
no row are ready after their first new opt-in registration; no synthetic
revision is reported for older providers while policy is absent.

Selected `ProviderGet` and `ProviderList` report the real independent
`EnforcementVersion` from the same tenant and organization. A missing or
invalid policy with a matching provider withholds metadata. The legacy profile,
registration receipts, sign-in, credentials and routing do not change. This
baseline cannot require SSO or change recovery access.

## Disabled static OAuth2 provider registration

After the provider and provider-metadata migrations, apply both steps of
`ProviderProtocolMigrationSource` before selecting
`ProviderService.WithOAuthRegistration`. The expansion uses a constant OIDC
default for historical rows and legacy inserts. The later step validates the
closed protocol constraint under a weaker lock. Neither step rewrites the
encrypted provider settings or creates a route.

Select protocol-aware administration on every registry consumer sharing that
primary before the first OAuth registration. Legacy OIDC-only readers assume
that no OAuth rows exist. On rollback, keep the schema and use protocol-aware
reads if any OAuth provider has already been registered.

`ProviderRegisterOauth` accepts only the validated root-owned static intent.
It resolves the same current organization administration, protected risk, audit
and outbox owners as OIDC, with a separate action and encrypted protocol binding.
Exact retries recover the original disabled result. Pending domains do not
become verified, and registration does not install credentials, enable the
provider, make a provider request or issue a session.

### OAuth provider activation and safe OIDC coexistence

Before enabling any OAuth provider, apply the protocol, credential, enablement
and login-transaction histories and select `WithProtocolRegistry` on every
OIDC `ProviderRouter` sharing that database. This immutable copy uses the
registry discriminator to ignore OAuth candidates before reading an OIDC
proof. It still counts all rows against the automatic selection limit and
will not fall back from an explicit or configured OAuth selection. The
original router remains supported for a registry without OAuth activations.

Use the protocol-aware organization-bound `ProviderService` with both explicit
enable and disable authorization owners. After installing the exact OAuth
client secret, obtain `ObserveOAuth2ProviderCredentialCheckpoint` and pass it
with the current verified organization domain proof to `ProviderEnable`. The
checkpoint selects the protocol and does not extend the original observation.
Only a provider with a single configured verified domain can be enabled. Keep
the original inputs and key to recover an ambiguous result. A later disabled
provider does not erase or rewrite the historical result of that request.

Use `ProviderDisableOAuth2` with the exact enabled version and a disposition
selector. A lost acknowledgement is reconciled through the original request;
use `RetryProviderDisableOAuth2` only for a confirmed not-committed command.
The older OIDC methods cannot consume OAuth credentials, proofs or recovery
anchors. These are native administrative operations; activation alone does
not register an OAuth start/callback, reach the provider or issue a session.

`RouteOAuth2` is available only on the protocol registry copy. Pass the exact
tenant, verified domain and provider ID. The bounded native read authenticates
the current proof and installed credential under the OAuth protocol; it does
not fall back to OIDC or select an automatic/default OAuth provider. A route
is not a login transaction, and copying it does not renew the proof or expiry.

Install both `LoginTransactionProtocolMigrationSource` versions after the
existing login-transaction and provider-registry migrations, before any OAuth
start writer. The expansion atomically replaces the OIDC-only check with a
closed OIDC/OAuth check without scanning the populated table under its short
exclusive lock. The second version validates the new check under a weaker lock.
Neither rewrites ciphertext, PKCE custody or indexes. Leave the expanded schema
in place during code rollback; an OIDC-only constraint cannot be restored while
OAuth rows exist.

## Emergency recovery grant issuance

Select `NewBreakGlassIssueService` explicitly after installing the native
organization enforcement, command, audit, and capability issuance schemas.
Give it a dedicated `identity.sso.break-glass` capability issuer, an envelope
key, and an authorization owner for `org:sso-break-glass`. Pass the original
owner's fresh password/TOTP cookie and CSRF synchronizer only after checking
the trusted browser origin. Supply the expected enforcement revision, named
active recipient and reason.

Keep the original command ID. The first acknowledged commit can reveal its
15-minute credential through one synchronous callback; a matching retry or
receipt recovery cannot reveal it again. The issue service does not consume
the credential, create a session, change policy, or mount HTTP routes.

### Keyed issuance and original-outcome recovery

Select `NewBreakGlassIssueKeyedService` with that existing issue service and
`BreakGlassIssueKeyedConfig.RequestKeys`. Construct the keys through
`identity/postgres.NewRequestKeyConfig`, using a stable deployment namespace
and lookup key. Its request-admission policy and the issue service's current
receipt-query policy must use the same authorization revision. They must
authorize the exact original tenant, owner, operation and recipient scope;
possession of a request key is not authorization.

Before enabling this selection, install the existing
`identity/postgres.RequestKeyMigrationSource`,
`RequestKeyPreparationMigrationSource` and `RequestKeyExpiryMigrationSource`
in that order, after their required native command history. Allocate each
version after every step in its supplied base. Preserve installed histories
and checksums; this selection neither backfills old mappings nor creates a
second journal. Retain the request lookup, command fingerprint, reason
commitment and envelope keys while original recovery remains supported.

Call `Issue` with one `BreakGlassIssueKeyedRequest`. Preserve its `Key`,
organization, enforcement `PolicyVersion`, named active `Recipient` and exact
`Reason` across retries. The current cookie and its stored CSRF synchronizer
must still prove the real organization's owner, fresh password/TOTP and the
separate `org:sso-break-glass` permission. Trusted browser origin validation
remains the caller's responsibility. The same original admission is fenced
again inside Work and before commit; a mapping cannot renew its deadline.

Only a fresh acknowledged commit returns a committed `Receipt`, the original
`Issue.ExpiresAt` and one permitted credential borrow through `Issue.Reveal`.
Its grant lasts exactly fifteen minutes from
original issuance and is bound to the named recipient, organization and
enforcement revision. A matching committed retry returns the original command
and audit metadata without a credential or reconstructed expiry. Changing
the intent under the same key conflicts. The signed capability retains the
canonical original command ID; keyed journal custody still distinguishes the
authenticated original request from an unrelated direct command.

An uncertain commit or a mapped original without a journal reveals nothing.
Retry the same request and key; a new key is a distinct issuance, not recovery.
An absent journal remains unknown until the original preparation deadline,
and only the kernel's permanent command-ID fence can then establish
`NotCommitted`. An existing expired pending journal instead needs every native
participant's negative evidence. Successful negative reconciliation retains
the original `NotCommitted` receipt with `sso.ErrUnavailable` and one failed
issuance audit; it does not issue a capability or session. Inspect the typed
receipt even when an error is returned, and never infer rollback from elapsed
time or the error alone. Missing or conflicting evidence stays unknown.

This selection leaves the direct `CommandID` API unchanged and mounts no
HTTP route. Issuance and recovery never consume the grant or start a recovery
session.

## Emergency recovery grant redemption

Select `NewBreakGlassConsumeService` after installing the same capability,
command, audit, and enforcement schemas, the session pre-authentication
schema, and `session/postgres.SSORecoverySessionMigrationSource` at an unused
version in the same session schema. Configure one trusted HTTPS origin, the
service account and its exact policy, browser-cookie keys and current key
version, separate recovery lookup and CSRF keys, and an authorized receipt
query policy. The adapter builds the dedicated strict-cookie browser issuer
from that same configuration. Browser authorization must explicitly allow
`identity.session.preauth-issue` for its exact anonymous-flow scope; this
permission does not authorize ordinary sign-in or receipt reads.

Call `BeginBreakGlassRecovery` with the original credential and expected
organization revision to obtain the original recovery-flow cookie. Pass the
same proof and cookie, the returned flow ID and a separate original command
ID to `BreakGlassConsume` after validating the transport's exact Origin.
Redemption burns both proofs, persists an isolated session limited to the
same organization's emergency enforcement disable, and records one protected
use audit. The original browser and grant expiries both bound the result;
an acknowledgment never extends either. `Reveal` is available once on a
fresh confirmed commit. On an unknown outcome retain the command ID and use
`RecoverBreakGlassConsume` with the authorized service context for the original
receipt, never for reissuance. This adapter creates no ordinary session,
publishes no routes and does not change enforcement policy at redemption.

Browser owners that cannot safely carry a native command ID can explicitly
select `NewBreakGlassConsumeCanonicalService`. Install the existing request-key,
preparation and expiry histories and reserve a distinct trusted namespace.
Retain its lookup, fingerprint and wrapping keys for original recovery. Pass
the same scoped proof and browser flow on retry; the service selects the
original command without any client key or raw credential retention. Pending
or historical outcomes do not yield another recovery session or its secrets.

## Required SSO and emergency disable

Apply `RequiredEnforcementMigrationSource` after the original enforcement
migration. Apply `session/postgres.SSORecoverySessionUseMigrationSource` after
installing the recovery-session table. Both use caller-allocated migration
versions. These sources do not change existing policy modes or issue recovery
credentials.

Select `EnforcementSigninPolicy` in the native password sign-in config (in
Reference, `PasswordSignin.Native.SigninPolicy`). Install the native
organization and policy schemas before starting that graph. Use this initial
profile only for a deployment where all ordinary password sessions run through
the selected gate and no other ungated primary sign-in method can issue sessions
for its tenants. The configured current administrator can begin a password
challenge and complete it with the original TOTP enrollment and factor
authority. Other members cannot use an ordinary password fallback while their
organization requires SSO.

`NewEnforcementActivationService` uses the same primary as the configured
provider router and break-glass issuer. An owner with an original fresh
password/TOTP cookie and CSRF synchronizer calls `Activate` with the expected
disabled revision and an explicit current OIDC provider/domain. It checks
separate grant-issuance permission, current domain/provider eligibility, and
that the owner's original password/TOTP path can pass the successor policy.
It stores one required successor, one protected audit and one lifecycle event
without issuing a session or recovery grant.

For an ordinary policy change, construct `NewEnforcementDeactivationService`
with the same primary and an ordinary administration and receipt policy. Call
`Deactivate` with the original fresh password/TOTP cookie, its CSRF synchronizer,
the exact required revision and a command ID. The service rechecks the caller's
`org:sso-enforce` authority before commit. It clears the obsolete recovery
binding and commits one disabled successor, one audit and one lifecycle event.
It does not require an available provider or a break-glass credential. Recover
an ambiguous outcome using the original command ID through `Recover`.

After approved recovery grant redemption, pass the original restricted cookie,
its CSRF synchronizer, exact origin, session ID and current policy revision to
`BreakGlassConsumeService.EmergencyDisableEnforcement`. It commits one disabled
successor and consumes the restricted session in the same primary transaction.
It never returns an ordinary credential. Use the corresponding authorized
receipt lookup on an ambiguous outcome; retain the original command ID. These
Go operations do not mount HTTP routes.

## Domain recovery

The exact original safe organization `CommandBinding` is compare-and-set before
Apply. Neither a saved binding nor an observation grants proof. Only the native
organization/coordinator determines committed, not-committed or unknown outcomes.
An uncertain acknowledgement of that save retains Unknown and the original
scope; SSO does not call Apply after the save reports an error.
After process loss construct a fresh root invocation with current authentication,
reload the exact original request, then recover. Do not reconstruct/execute a new
prepared command or repeat the external DNS lookup.

A lost successful COMMIT response recovers the identical historical proof from
the native coordinator. A saved-but-never-applied preparation instead retains
the original Unknown: generic native recovery deliberately does not disclose
whether a denied/absent command exists. Absence is not rollback proof and cannot
authorize automatic observation or execution. An explicit current-authorized
withdrawal followed by a new immutable claim is the supported operator option
when abandoning the old attempt. Current proof reads always consult the real
organization primary owner and reject expired/withdrawn/revoked proof, even when
historical committed recovery remains available.

## Checks

Run inside this module with the pinned Go toolchain and task-owned Go caches:

```sh
go test -tags=integration ./...
go test -race -tags=integration ./...
go vet -tags=integration ./...
```

`GOLIB_ORGANIZATION_TEST_POSTGRES_DSN` **must identify an isolated task-owned
cluster**, not an existing/shared database. Tests create/drop their own databases
and native audit roles. The fixtures accept only a URL whose host is
`127.0.0.1`, and refuse any fallback host or port; `localhost` and `::1` fail. The query-scale test populates 100,001 synthetic
challenge rows, captures actual pgx SQL/binding types and plans and measures
bounded local operation cost. Its synthetic ciphertext is never treated as
authority; local timings are not production promises. This profile's behavioral
proof is distinct from complete SSO unit/release qualification.
