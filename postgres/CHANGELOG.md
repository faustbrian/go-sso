# Changelog

## Unreleased

- `EnforcementActivationService` and `EnforcementDeactivationService` no
  longer print their coordinator configuration, whose retained fingerprint
  keys `%v` wrote out byte by byte, and the OIDC, OAuth 2.0 and SAML login
  completion services no longer print their identifier admission policy.
  All five redact Format and refuse JSON and text encodings.

- 21 requests, evidence values, configurations and queries that hold a
  redacted value now redact as a whole: Format and LogValue show only the
  type, and JSON and text encodings return `ErrSensitiveSerialization`.
  Among them are the browser request types, the enforcement requests,
  `SAMLSigninStartRequest`, `ProviderLogoutStartRequest`, the login
  completion, grant and deletion configurations, and the session deletion
  queries.

- `ProviderSAMLLogoutResponseResult`, which `SettleResponse` and
  `SettleResponseWithRelayState` return, now redacts Format and LogValue
  output and refuses JSON and text encodings, like the other SAML logout
  results.

- `ProviderDeletionSessionCacheTarget` and
  `ProviderDeletionSessionCacheTargetPage`, which
  `ListProviderDeletionSessionCacheTargets` returns, now redact Format and
  LogValue output and refuse JSON and text encodings. They previously
  exposed the revoked Identity session IDs.

- Every exported type that redacts Format now refuses both JSON and text
  encodings with `ErrSensitiveSerialization`; 49 types gained a refusing
  `MarshalText`, and nine of them a refusing `MarshalJSON` as well.
  `ProviderLoginJITConfig.MarshalJSON` now returns
  `ErrSensitiveSerialization` instead of `ErrInvalidInput`.

- `ProviderSAMLLogoutStartResult` and `ProviderSAMLIDPLogoutResult`, which
  `ProviderSAMLLogoutService.Start` and `ProviderSAMLIDPLogoutService.HandleRequest`
  return directly, now redact Format and LogValue output and refuse JSON and
  text encodings. They previously exposed the revoked session IDs and the
  command binding through `%v`, slog and `json.Marshal`.
  `ProviderSAMLLogoutRedirectResult` gains a matching LogValue.

- `ProviderSAMLLogoutRedirectResult`, `ProviderSAMLIDPLogoutRelayResult`,
  `Config`, `ProviderOIDCLocalDispositionRequest` and
  `DirectorySyncSCIMDeletionDirectoryWork` now refuse JSON and text
  encodings with `ErrSensitiveSerialization`, as their redacted Format
  already implied. The SAML logout results previously wrote out the
  revoked session IDs and the command binding, and the others their key
  reference or command IDs.

- Add `OrganizationDeletionDirectoryClose`, which closes a deleted
  organization's open directory sync generation as the organization
  deletion service actor, authorized for
  `OrganizationDeletionDirectoryCloseAction`, under the organization
  owner's pending deletion fence. Each call is one transition: a running
  generation without a batch, and a canceling one, close as canceled; a
  reconciling one goes to canceling first. A held batch and its original
  and selected source pass pages are dropped, never applied.

- `OrganizationDeletionSCIMAcknowledgement` refuses open directory sync
  work before reserving its command, and an attempt refused inside its
  Work no longer blocks the acknowledgement: the next call runs a new
  deterministic attempt. Its command identities change.

- `SSOOrganizationDeletion` keeps a grant for revocation only while it was
  issued under its provider's current enabled installation and credential;
  a grant from an earlier epoch, after the provider was disabled, updated
  or had its credential rotated, can never be revoked and is erased at once
  and sealed limited instead of keeping the deletion pending forever. An
  unacknowledged revocation is classified from its receipt. With providers
  opted into revocation, readiness now plans that check against the
  migrated schema and refuses a graph without the OAuth2 provider
  installation.

- Add `OrganizationDeletionSCIMAcknowledgement`, which produces SSO's signed
  retirement proof for a deleted organization's SCIM connection deletion as
  the organization deletion service actor, authorized for
  `OrganizationDeletionSCIMAcknowledgeAction`. A connection with a
  directory source has it permanently retired exactly as the
  administrator's acknowledgement does; a connection without one, such as a
  bootstrap connection, has that absence recorded permanently. Both proofs
  use the administrator's producer keys and format. A proof already stored
  for the connection deletion, by either path, is returned as stored. Install
  `OrganizationDeletionSCIMAcknowledgementMigrationSource`, which also stops
  a provider or a directory sync generation from ever being created for a
  source whose absence was acknowledged.

- Add `SSOOrganizationDeletionRevocation`, which revokes, as a configured
  service actor, the remote grant of each token set an organization
  deletion keeps for revocation. Its action
  `identity.sso.organization-deletion.revoke-grant` is refused for a grant
  outside an admitted deletion of its own organization, and its audit names
  the service actor and the deletion. Each grant gets exactly one attempt;
  a replay returns the committed receipt without a second send.
  `SSOOrganizationDeletion` then erases what the attempt left: an
  acknowledged revocation reaches applied, while a refused, unknown or
  unsent one is erased locally and sealed `outcome-unknown`, with the
  revocation receipt naming which. Providers opted into revocation now
  require the grant fence and revocation receipt custody.
- A completed login retired by organization deletion is now refused
  definitely by every reader instead of failing as unavailable.
- `SSOOrganizationDeletion` now also retires the organization's expired
  login transactions, whose callbacks can no longer complete, dropping the
  PKCE verifier and replacing the sealed binding with a deletion marker,
  and the SAML logout subjects of sessions that expired or are finally
  revoked, with basis `expired` or `revoked`. An unexpired login or a live
  session's subject keeps it pending until then. The new
  `SSOOrganizationDeletionConfig.SessionSchema` names the session owner's
  schema and is required with composed SAML logout subjects; readiness
  checks its final-revocation trigger and the subject retirement basis.
- Add `SSOOrganizationDeletion`, the "sso" consumer of organization
  deletion. In the caller's transaction it crypto-erases the organization's
  enterprise token sets at providers without revocation, with the new
  reason `organization-deleted`, deletes their credentials and its legacy
  domain challenges, erases each retained domain challenge generation's
  capability envelope, and retires its open SAML IdP confirmations and
  logout requests. A provider opted into revocation keeps its retained
  token sets and its credential for revocation. The consumer stays pending
  while a login transaction is open, a SAML logout subject is unretired, a
  directory sync runs, or a token set is retained for revocation; otherwise
  it seals applied, or limited with `external-operation-unsupported` when
  it erased a grant whose provider has no revocation. Its acknowledgements
  carry consumer contract version 1. Enforcement policies
  stay as inert configuration. Install
  `SSOOrganizationDeletionTokenErasureMigrationSource`,
  `SSOOrganizationDeletionDomainChallengeMigrationSource` whenever the
  domain challenge generation history is installed, and
  `SSOOrganizationDeletionAcknowledgementMigrationSource`.
- Add `ProviderOIDCLocalDispositionStandaloneMigrationSource`, the local
  token disposition without its foreign key to provider deletion cascades,
  so a host that erases tokens for user anonymization needs no
  provider-deletion schema; `ProviderTokenErasureMigrationSource` accepts
  either variant. Add `ProviderOIDCLocalDispositionCascadeMigrationSource`,
  which adds that key forward (NOT VALID, then validated) once such a host
  installs provider deletion, and changes nothing where the key exists. The
  landed `ProviderOIDCLocalDispositionMigrationSource` is unchanged.
- Add `ProviderOIDCLocalDispositionService.CheckReadiness`, which refuses a
  local token disposition whose cascade foreign key is missing or not yet
  validated; `Erase` refuses the same state inside its Work, so a skipped
  cascade step never records a deletion disposition.
- `RetireReconciledProviderLogin` now also retires OIDC and OAuth2 sign-ins
  whose callback Work failed after its claim (a canonical known-noncommit,
  dependency-failure receipt), not only SAML ones. Such a login could
  otherwise never be retired after provider deletion, so the `sso` deletion
  consumer stayed pending. `RetireUnstartedProviderLogin` now refuses a
  login with a terminal callback record as ErrForbidden instead of
  ErrUnavailable, since it can never become unstarted.
- Add `ProviderService.RetireRevokedSAMLLogoutSubject` and
  `RetireExpiredSAMLLogoutSubject`. A SAML logout subject whose user never
  logged out could never be retired after provider deletion, so the `sso`
  deletion consumer stayed pending forever. It is now retired once its
  session is durably revoked by any revocation (proved inside the Work by
  the session owner) or past its absolute expiry on the database clock.
  `SAMLLogoutSubjectRetirementBasisMigrationSource` records the basis; only
  a local logout carries a local logout command. Composed subject custody
  now requires the basis migration and the session schema's final
  revocation trigger (`SessionRevocationFinalMigrationSource`), checked at
  readiness and again in the revoked retirement's Work.
- `SSOAnonymization` is asserted at compile time to implement the kernel's
  `UserAnonymizeSSOCompletionSource`; go-identity is pinned to a version
  that has it.
- `SSOAnonymization.ReadUserAnonymizeSSOCompletion` now reports a missing
  acknowledgement as the kernel's retryable
  `ErrUserAnonymizeCompletionPending`, wrapping the new
  `ErrSSOAnonymizationPending` instead of leaking `pgx.ErrNoRows`.
- Add `ProviderService.RetireExpiredSAMLLogoutRequest`. An unsettled
  outbound SAML logout request of a deleted provider could never be
  retired (the response writer needs an enabled provider), so the `sso`
  deletion consumer stayed pending forever. Once the request has expired
  on the database clock it is now retired by its own audited command
  (`identity.sso.saml-logout-request.retire-expired`) under the same
  authority, hold and migration rules as the settled retirement.
  Both request retirements now also accept a request carrying RelayState
  when called with a RelayState-selected outbound composition; its one-use
  settlement capability is consumed by settlement or expires with the
  request.
- Add `ProviderDeletionSSOCustody`, `ProviderService.WithProviderDeletionSSOCustody`
  and `CheckProviderDeletionSSOCustodyReadiness`. A deployment now declares
  which optional sso custody features it composes (login transactions,
  SAML IdP confirmations, logout requests, responses and subjects, token
  vault, grant fences and receipts, directory sync); the credential table is
  always required. `CheckProviderDeletionSSOCustodyReadiness` verifies the
  declaration against the catalog and refuses at startup when they
  disagree, including a composed SAML custody table without its retirement
  migration. The `sso` drain reads only the declared custody tables.
  `ApplyProviderDeletionSSOAcknowledgement`, `RetireExpiredSAMLLogoutRequest`
  and `ListProviderDeletionSAMLLogoutRequests` require it and decide which
  items and receipts apply from it, instead of probing the catalog at run
  time. Breaking for callers of `ApplyProviderDeletionSSOAcknowledgement`,
  which must now compose the custody declaration.
- Add `ProviderService.ListProviderDeletionSAMLLogoutRequests`, a keyset
  page (1..64) of a deleted SAML provider's outbound logout requests with
  their settled and retired state, and
  `SAMLLogoutRequestDeletionInventoryMigrationSource`, the concurrent
  provider-scoped index it requires. It needs current deletion authority
  and the pending cascade generation, fails closed without the index or
  the request retirement migration, and changes nothing.
- Add `ProviderService.ApplyProviderDeletionSSOAcknowledgement`, the `sso`
  deletion consumer for enabled providers. While any sso custody of the
  deleted provider remains (pending login transaction, logout still within
  its 10-minute window of the deletion, pending SAML IdP confirmation, SAML
  logout request or subject, retained token set, unsettled grant fence,
  installed credential, open directory-sync generation) it returns the
  remaining item codes and records nothing. Otherwise one native audited
  command (`identity.sso.provider-deletion.acknowledge-sso`) re-runs the
  same proof under the provider, cascade and consumer locks and records the
  signed applied acknowledgement with the committed credential erasure.
  It uses the SSO acknowledgement keys from
  `WithProviderDeletionSSOOIDCAcknowledgement`; the never-enabled OIDC
  profile keeps its own acknowledgement. Retired SAML confirmations,
  logout requests and subjects, and fences of erased grants, no longer
  count. An acknowledgement already recorded is returned as recorded,
  without a new command, even under a later hold.
- A provider grant refresh in flight when its grant is crypto-erased now
  settles: the receipt records the provider outcome (`unknown` for a
  rotated or retained answer) without a successor, and the erased
  tombstone is left unchanged instead of the refresh retrying forever.

- Add `ProviderService.EraseDeletedProviderCredential`. For a provider whose
  deletion is admitted, of any protocol, version or credential generation, it
  removes the installed credential envelope (OIDC or OAuth 2.0 client secret,
  or SAML SP signing key) in one native command
  (`identity.sso.provider-deletion.erase-credential`) whose required audit
  names the administrator, keeping the rotation history. It shares the
  authority, cascade, legal-hold, Failed-successor and repeat rules of
  `EraseDeletedProviderTokens`.

- `SSOAnonymization.Complete` now returns a recorded acknowledgement before
  checking the legal hold, so a hold placed after the erasure committed no
  longer reports the scope as held.

- `SSOAnonymization.ReadUserAnonymizeSSOCompletion` implements go-identity's
  `UserAnonymizeSSOCompletionSource`: inside the caller's transaction it
  returns the authenticated acknowledgement already stored for the exact
  scope and frozen contract, without signing, erasing or committing.

- Add `ProviderService.EraseDeletedProviderTokens`. For a provider whose
  deletion is admitted, it crypto-erases every retained OIDC and OAuth 2.0
  token set (reason `provider-deleted`, the cascade as source), keeping
  each row's linkage, as one native command
  (`identity.sso.provider-deletion.erase-tokens`) whose required audit names
  the administrator. It needs current provider-delete authority and the exact
  pending cascade, runs nothing under a cascade or provider legal hold, and
  recovers the original command on repeat. It does not acknowledge the SSO
  deletion consumer.

- The revocation settlement over an erased grant now reads the tombstone's
  digest as `bytea` instead of comparing its text form, so it no longer
  depends on `bytea_output`. `ProviderGrantRevocationResult.LocalErased`
  documents that an already erased tombstone counts as local removal. The
  not_applicable anonymization consumer now fails closed with
  `sso.ErrConflict` when `sso_providers` exists but the role cannot use it,
  instead of treating SSO as absent.

- Add `SSOAnonymization`, the `sso` consumer of user anonymization, and
  `UserAnonymizeSSOAcknowledgementMigrationSource` for its signed
  generation-bound acknowledgements in a host-selected schema.
  `NewSSOAnonymization` crypto-erases every retained OIDC and OAuth 2.0 token
  set of the user (reason `user-anonymized`, the cascade as source), keeping
  each row's linkage, and records the applied acknowledgement in the same
  transaction; a legal hold leaves the generation pending. Cascades admitted
  before installation complete once it is installed. A host that composes no
  SSO uses `NewSSOAnonymizationNotApplicable`, which needs only the
  acknowledgement table and records `not_applicable`; it refuses with
  `sso.ErrConflict` when the host stores SSO token custody and the user
  still has a retained token set.

- An enterprise OAuth 2.0 grant that is crypto-erased while its revocation
  is in flight now settles that revocation: the provider acknowledgement
  counts as local removal already satisfied, the erased tombstone stays and
  the receipt records the outcome once. A refresh of an erased grant fails
  closed before contacting the provider. Hosts without
  `ProviderTokenErasureMigrationSource` keep the previous settlement.

- Add `ProviderTokenErasureMigrationSource`, which lets any retained
  enterprise token set, OIDC or OAuth 2.0 and any token version or credential
  generation, become a terminal crypto-erased tombstone: the ciphertext is
  removed, the row and its user, account, provider and origin linkage stay,
  and the erasure records its reason (unlinked, user-anonymized or
  provider-deleted), a 16-byte source identity, its time and the erased
  ciphertext's SHA-256. Install it after
  `ProviderOIDCLocalDispositionMigrationSource` (the expansion refuses to run
  otherwise) and commit the validation step before selecting an erasure
  writer. It replaces the local-disposition CHECK and trigger function with
  the original retained and erased-local rules unchanged. No writer is
  selected yet.

- Add `ProviderHooks` (`NewProviderHooks`), provider lifecycle policy over
  the kernel `identity.HookRunner`, selected by the optional
  `ProviderServiceConfig.Hooks`. Register (OIDC, OAuth 2.0, SAML), enable,
  update and credentials-rotate run the kernel prepared-request profile:
  Before once per new request key, before any durable write, with only
  operation, tenant, actor and command; After observes the outcome, replays
  marked. Disable and delete run the same hooks directly at request-key
  preparation with read-only operation, protocol, provider and organization
  fields; After observes a fresh committed or not-committed outcome. A
  rejection is `sso.ErrForbidden` with nothing written; a hook failure or
  timeout fails closed; replayed keys run no Before.

- Provider sign-in start and its OIDC, OAuth 2.0 and SAML callbacks no
  longer refuse a browser's pre-auth flow issued on an application clock
  ahead of the clock that judges it. The flow was judged exactly at database
  time or the router's clock, so a flow issued moments earlier on a host whose
  clock led was refused as not yet issued. It is now judged at go-identity's
  `DeadlineInstant` of that time and the flow's issue stamp: a flow stamped up
  to `MaximumStampLead` ahead counts as issued then, one further ahead is
  refused, and its expiry is never judged earlier than the reading.

- Add `LoginHooks` (`NewLoginHooks`), the SSO login policy over the kernel
  `identity.HookRunner`, selected by the optional `Hooks` field of
  `ProviderLoginCompletionConfig` (OIDC, OAuth2 and explicit link),
  `ProviderSAMLLoginCompletionConfig` and `ProviderSAMLIDPConfirmationConfig`.
  Before sees a redacted read-only proposal (kind repeat-login, jit-create or
  link-existing; protocol; provider; organization; existing user ID, empty for
  JIT; up to 32 proposed role IDs, comma-joined) after the protocol exchange
  and before Work, never a token, claim or email; enrichment is refused. A
  rejection is the generation's terminal refusal (`sso.ErrForbidden`) with
  nothing written; a hook failure or timeout fails closed. After observes a
  fresh committed or not-committed outcome after the transaction closes.
  Neither runs on replay or recovery.

- A definitive SAML ACS or unsolicited SAML confirmation refusal now settles
  through the Kernel refusal terminal instead of an unknown, retryable
  outcome: the login transaction or pending confirmation custody is erased,
  the original one-use grant is released and one denial audit commits with
  the denied receipt. A retry returns `sso.ErrForbidden`. A confirmation that
  expires before it is refused keeps its previous outcome.

- Breaking: `EnforcementUpdateKeyedService.Update` is now the v1
  `identity.sso.enforcement.update` operation for a browser.
  `EnforcementUpdateKeyedRequest` carries `VerifiedDomains` (1..128) and
  `RecoveryExclusions` (0..32) instead of one `Provider` and `Domain`, and
  `Update` returns `sso.EnforcementUpdateResult` with v1 error variants;
  `EnforcementUpdateKeyedResult` is removed. The browser holds no command ID:
  the one idempotency key maps to a server-owned command ID, so the same key
  and request replay the original completion and the same key with another
  request conflicts. Commands prepared under the previous keyed intent are not
  recovered under the new one.

- `EnforcementUpdateKeyedService.EnforcementUpdate` in required mode accepts
  1..128 verified domains, as v1 requires, instead of refusing more than one.
  Each domain is routed once through the deterministic domain routing, under
  one organization authority observed before the routes, to the provider
  enabled for that domain. Inside the activation transaction every route is
  checked on its own for a working sign-in path (an active provider with its
  current credential before the route's deadline), and the whole set is
  recorded for the new revision, so one unusable route refuses the activation.
  A single-domain activation keeps its original command intent; several
  domains bind their count and a route digest. `EnforcementActivationService.
  Activate` canonicalizes its domain before routing, as before.
  A provider is enabled with exactly one domain's proof and routes only that
  domain, so enforcing N domains needs N enabled providers; two enforced
  domains never share a provider. The many-domain routing reads the
  organization's providers once and decrypts each enablement proof once, so
  128 domains cost about 256 decrypts (each route also authenticates its
  credential) rather than one provider window per domain.
  Capacity: the 1..128 bound is reachable only with one enabled provider per
  domain, and the router reads at most `MaximumProviders` (at most 128)
  provider rows per organization, disabled rows included; an organization
  with more rows than that cannot route and refuses the activation.

- Every native v1 entry point (provider enable, disable, delete, get, list,
  update and register, credentials rotation and SAML metadata refresh,
  break-glass issue and consume, enforcement update, activation and
  deactivation, domain challenge and verify, sign-in start) returns its error
  mapped onto its operation's v1 variant through `sso.<Operation>V1Error`.
  The native cause stays reachable; compare with `errors.Is`, not `==`.

- Breaking: the native browser domain challenge and verification require an
  explicit proof `Method`. `DomainChallengeBrowserConfig.HTTPSEngine` admits
  the HTTPS well-known method: the challenge is bound to its method, verify
  conflicts on a different method before observing, and HTTPS is refused
  without the engine. The DNS owner-length bound applies to DNS only.

- Pin go-identity/postgres at 7ed1c23b, which adds
  `Coordinator.TerminalReplayError`. No behaviour change here.

- SAML registration, native and browser, accepts a submitted IdP metadata
  document. It is imported with its own digest and declared entity, validated
  by the selected SAML validator like explicit fields, and its SHA-256 is pinned
  on the stored configuration. A metadata refresh re-pins the refreshed
  document; an update that changes the Redirect endpoint, or an IdP pin
  replacement that changes the certificates, clears the pin. An exact retry
  after the document's validUntil is refused as invalid input.

- Administrative writes that require a fresh session, such as credential
  rotation, enablement, disablement, browser registration and directory sync,
  and the enable service's credential checkpoint read, no longer refuse a
  just-issued password session when the database clock trails the
  application clock that stamped it. Their admission and their check inside
  Work judged the session on database time, before its issue stamp; an 80ms
  clock step was enough. They now judge it with go-identity's
  `Session.LifetimeAcross`: a session stamped up to `MaximumStampLead` (five
  seconds) ahead of database time counts as issued then, and its expiry and
  freshness are judged no earlier than database time. A session stamped
  further ahead is still refused. Requires go-identity, go-identity/session
  and go-identity/session/postgres v0.0.0-20261224042005-8e2cdad00f5e,
  go-organization v0.0.0-20261224022044-0147e32dc8eb and
  go-organization/postgres v0.0.0-20261224043633-d8d4e1d4a024.
  Account linking judges the member's password session the same way, both
  when it starts and when it checks the link payload's consent instant, so a
  just-issued session is no longer refused while the database trails.

- Enforcement administrator admission accepts a password and TOTP session,
  and its factor's verification time, stamped on database time up to
  `MaximumStampLead` ahead of the application clock it judges them on,
  through `DeadlineInstant`: it judges the session's lifetime, its freshness
  and the factor's TOTP age at the latest of the application clock, the
  session's stamps and the factor's verification time. It refused them
  while the application clock was behind those stamps. The TOTP age limit
  is now judged at that instant instead of at the application clock, so a
  factor older than the limit at the session's latest stamp is refused.

- Provider enablement, disablement and deletion, the browser registration,
  credential, update and read services, the directory sync generation
  service, role-source adoption and the domain challenge browser service
  observe the organization on the service's `Clock`, on which admission
  validates that observation. They used the system clock, so a fresh session
  was refused whenever `Clock` trailed it. Enforcement administrator
  admission likewise observes the organization on its session validation
  clock.

- Break-glass consume config, service, begin and consume requests, and the
  consume result now log only a redacted label through `slog` instead of a
  serialization error. `BreakGlassConsume` documents that a used grant is
  refused like a never-issued one, with its original or a new command.
  Configured origins for break-glass consume and provider login must now be
  the canonical serialized origin: a lowercase host and no explicit `:443`.

- Add `LoginMethod` ("sso") and `LastLoginMethod` on
  `ProviderLoginCompletionConfig` (OIDC, OAuth 2.0, JIT and role-sync
  completions), `ProviderSAMLLoginCompletionConfig` and
  `ProviderSAMLIDPConfirmationConfig`: every successful enterprise signin
  records "sso" as the durable last-login method inside its own commit when
  the policy allows it. The ID names no organization or connection.

- Break-glass issuance honours a shortened expiry: `BreakGlassIssueRequest`
  and `BreakGlassIssueKeyedRequest` gain `ExpiresAt`, which signs the grant
  through `PrepareSSOBreakGlassUntil` and binds the expiry into the kernel
  intent and, for keyed requests, the request-key intent. Zero keeps exactly
  fifteen minutes and the original intents. An expiry that is not after the
  issuance instant or exceeds fifteen minutes is refused with
  `ErrInvalidInput`, never clamped. Recipients follow the identity user ID
  profile, so UTF-8 IDs are accepted. A keyed request checks the expiry
  against its observed issuance instant before the key is mapped, so an
  out-of-bound expiry consumes no key. Pins the go-sso root with the bounded
  expiry and the go-identity kernel and go-capability issuer that accept it.
- A keyed issuance prepared before the Zl/Zp/Cf reason tightening whose
  reason contains such a character fails its exact retry with
  `ErrInvalidInput`; issue a new request with a plain reason.

- A selected source pass now also withdraws this connection's team grant, and
  the team role of a role-bearing Group, when the source deactivated or deleted
  a User and also removed it from the Group. Before, an organization member
  kept through another contribution also kept that grant and role. The
  retained-groups lane commits go-scim's
  `DirectoryGroupAbsentInactiveUserWithdrawalField` or
  `DirectoryGroupRoleAbsentInactiveUserWithdrawalField`, so the withdrawal
  holds only while the edge stays absent and the User stays inactive or
  tombstoned. Requires go-scim/postgres with those fields. As with the listed
  profile, an older instance that resumes a held page with this profile fails
  closed until every instance runs this version.

- `EnforcementUpdate` binds the idempotency key and the whole original request
  into the command correlation and, before recomputing anything, returns the
  journaled outcome of a retry with the same `CommandID`, key and request.
  Route, domain-proof or MFA version drift between the attempts no longer turns
  that replay into a conflict; the same `CommandID` with another key or request
  still conflicts. The owners' receipt `QueryPolicy` must authorize the
  administrator's own enforcement-update receipts for the lookup to find them. A
  replay discloses only the caller's own command for the same organization;
  another administrator's, organization's, key's or request's command under
  that `CommandID` is a `ConflictError` with no completion. A terminal
  NotCommitted command is a conflict (retry with a new `CommandID`), and a
  pending or unknown one returns `EnforcementUpdateUnknownCompletionError`.
  The command `CorrelationID` changes from the `CommandID` to this binding, so
  a v1 command journaled by the previous version conflicts on retry; retry it
  under a new `CommandID`.

- Add `EnforcementPolicyDomainsMigrationSource`, which records each required
  enforcement revision's verified domains. Install it before running this
  version: activation writes its routed domain in the same transaction and
  fails closed without the table. There is no backfill, because the command
  journal stores intent only as keyed digests; a revision activated before the
  migration has no recorded domain and its ordinary disable fails with a
  conflict. The emergency break-glass disable never reads domains. Operator
  recovery: disable such a policy with the emergency break-glass disable,
  then activate it again, which records its domain. The migration bounds its
  brief foreign-key lock with a five-second `lock_timeout`; the runner must
  retry it on that timeout. The foreign key is NO ACTION, so a future
  organization-deletion cascade must delete domain rows before the policy row.
- Consumer notes for this version: install
  `EnforcementPolicyDomainsMigrationSource` before upgrading; the http/sso
  enforcement-update disable must now carry the current domain; and a keyed
  disable that was in flight across the upgrade cannot be retried under its
  original key, because its intent now includes the domain.
- `EnforcementDeactivationRequest` gains `VerifiedDomains`, compared exactly
  with the recorded set under the policy row lock. The keyed update's disabled
  mode now carries the current domain in `Domain`. A mismatch is a conflict.
- Add `EnforcementUpdateKeyedService.EnforcementUpdate`, the v1
  `identity.sso.enforcement.update` operation keyed by `CommandID`, with the
  idempotency key bound into the intent. Required mode routes every declared
  domain to its provider (see the multi-domain entry above). Declared domains and recovery exclusions must equal
  the derived sets; every mismatch is the same `ConflictError`.
- `EnforcementUpdateKeyedResult` is again a native struct, no longer an alias
  of the root result; it still redacts and refuses serialization.
- `NewEnforcementUpdateKeyedRequest` is removed; use `EnforcementUpdate` for
  the v1 shape.

- Add `NewBreakGlassIssueKeyedRequest`, which binds the root
  `sso.BreakGlassIssueRequest` to the authenticated cookie scope, and
  `BreakGlassIssueKeyedResult.Operation`, which projects the root result with
  the reveal-once credential only for the fresh original commit. Reason
  validation now uses `sso.ValidateBreakGlassReason`, so reasons containing
  Zl, Zp or Cf characters are refused.

- Add `NewEnforcementUpdateKeyedRequest`, which binds the root
  `sso.EnforcementUpdateRequest` to the authenticated cookie scope and refuses
  a tenant or organization mismatch. `EnforcementUpdateKeyedResult` is now an
  alias of `sso.EnforcementUpdateResult`, so it now redacts under fmt and slog
  and refuses JSON and text marshalling. Keyed validation delegates to the root
  contract with unchanged rules.

- Add `WithEnabledCredentialCutover` to the OAuth 2.0 and SAML original-browser
  credential services so their routes can select the enabled immediate cutover.
  The ordinary browser services keep refusing the enabled policy.

- Extend enabled immediate credential cutover to OAuth 2.0 client secrets and
  SAML SP signing keys. Predecessor-bound callbacks and starts are refused, the
  successor selection signs in with the new credential, and SAML IdP trust
  stays with pin rotation and metadata refresh. OAuth 2.0 grants stored before
  a cutover can no longer be refreshed or revoked, and their upstream tokens
  stay valid at the IdP: revoke them before cutting over. The OAuth 2.0 and SAML
  original-browser services select it through `WithEnabledCredentialCutover`.

- Add `ProviderUpdateBrowserService.WithSAMLRegistration` so the original
  browser update route can apply the static SAML update profile for one SP
  origin and local validator. The ordinary browser service still refuses SAML.

- Add `ProviderCredentialsBrowserService.WithEnabledCredentialCutover` so the
  original cookie/CSRF credential route can select the OIDC enabled immediate
  cutover. Browser custody, fresh authority and exact key recovery are
  unchanged; the ordinary browser service still refuses the enabled policy.

- Update a disabled SAML provider's IdP HTTP-Redirect endpoint and mapping
  through `ProviderUpdate` with the root static SAML profile. Entity ID, pinned
  IdP certificates, the SP signer, origin and domains are retained and the
  successor passes the composition's SAML validator, where deployments can
  enforce an endpoint host policy. Other origins are refused.

- Add `DirectoryGroupSyncService.ForGenerationWithRetainedGroupReplay` so an
  original single Group membership batch can replay its exact recovered
  committed result after a later batch advanced the same running generation.
  The result comes from the original receipt, never the latest checkpoint, and
  replay advances nothing. Pending, canceled and foreign generations and
  multi-child, User and role batches are refused; ordinary replay is unchanged.

- Add `ProviderCredentialsService.WithEnabledCredentialCutover` for the root
  enabled no-overlap policy, limited to an enabled OIDC provider's client
  secret. It advances provider version, enabled credential generation and the
  re-sealed original domain proof atomically with audit/outbox. Predecessor-
  bound starts and callbacks are refused, so static login profiles must select
  version+1 and generation+1. OAuth 2.0 and SAML cutover stay refused, and the
  copy is exclusive with SAML metadata refresh.

- A selected source pass now withdraws this connection's team grant, and the
  team role of a role-bearing Group, from a Group that still lists a User the
  source deactivated or deleted. Before, an organization member kept through
  another contribution also kept that grant and role. The retained-groups lane
  commits go-scim's `DirectoryGroupInactiveUserWithdrawalField` or
  `DirectoryGroupRoleInactiveUserWithdrawalField`, so the withdrawal holds only
  while the User stays inactive or tombstoned. Requires go-scim/postgres with
  those fields. A connection with role-bearing Group mappings must install
  go-organization's `DirectoryTeamRoleSuccessorMigrationSource` before
  selecting the pass; without it, the first role withdrawal stalls the pass.
  During a rolling deploy, an older instance that resumes a held page with the
  new inactive-User profile fails closed and leaves the hold in place until
  every instance runs this version.

- A directory source pass no longer stalls on a Group that still lists a User
  the source deleted. The positive Groups lane skips a tombstoned member like
  an inactive one, with no add. A member whose tombstone expired is unknown and
  still refuses the page.

- A directory source pass no longer stalls on a Group that still lists a User
  the source deactivated. The positive Groups lane skips that member, which the
  Users lane already deprovisioned, and selects the rest of the page. Missing
  and unproven members still refuse the page.

- `ProviderRouter` now passes its `Clock` to the go-organization repository
  it composes, so credential-authority observations on login are stamped and
  judged on the same application clock as the router. Requires
  go-organization/postgres with `Config.Clock`. With it, a `ProviderRouter`
  login refuses the observation when the router clock leads database time by
  more than five seconds, including with `clock.System` under drift.

- `EnforcementSigninPolicy` keeps refusing trusted-device reuse. The updated
  go-identity password owner now passes that sign-in stage to the policy
  instead of denying it itself, so the error is now `sso.ErrInvalidInput`
  rather than go-identity's password work error.

- Adapt an existing native Group directory generation to the public
  `DirectorySyncContributor` port with `ForGeneration`. Preserve original
  service-account admission, registered child Work and source checkpoint
  recovery without introducing another grant writer or journal.

- Add explicit SP-initiated SAML first-login JIT from the installed signed
  mapping, retaining original browser, preparation and replay custody. Create
  identity, ordinary membership, known-empty MFA and session in the same Work;
  default linked-only and separate protocol/role profiles remain unchanged.

- Select scoped OAuth2 role snapshot synchronization through the existing
  registered callback and original organization Work. Retain ordinary linked
  login and fail closed for incomplete or malformed selected observations.

- Preserve the selected enterprise OAuth2 first-login terminal conflict on
  original callback recovery. Reuse the retained result without repeating
  exchange or child effects; unknown and ordinary paths are unchanged.

- Select independently approved overlapping SAML metadata refresh through the
  existing native credential owner. Keep active provider state and original
  enablement-proof freshness, refuse live predecessor sign-in custody, and
  preserve ordinary disabled-only no-overlap rotation.

- Add explicit generic OAuth2 enterprise first-login provisioning through the
  existing identity, organization, MFA and session owners. Preserve default-off
  selection, original callback/recovery custody and existing linked sign-in.

- Record selected domain engine results before native typed-error translation
  using the same redacted process-local observation counters.

- Compose optional exact signed SAML authentication-context selection through
  original SP intent, callback verification and IdP confirmation custody.
  Missing or foreign observations deny; unselected defaults stay unchanged.

- Retain the complete original inbound IdP logout session set in typed errors,
  preserving each exact local revocation outcome and existing cause identity.
  Keep the signed target snapshot, atomic owner and replay behavior unchanged.

- Preserve the selected local-session revocation in typed SP logout start and
  response-settlement errors, including denied, unavailable and unknown outcomes,
  without changing the original error identity or durable owners.

- Select SP-initiated SAML without wire RelayState while retaining original
  browser, encrypted one-use capability and atomic replay/session ownership.
  Default emitted-relay flows reject stripped state; no extra table is needed.

- Admit already-installed shared OAuth2 Basic grant refresh/revocation through
  existing native custody. Keep exact encrypted metadata method equality, Post
  defaults, serialization, replay and unknown-outcome fences unchanged.

- Preserve wrapped domain-observation outcomes and closed enum denial, and
  erase native proof custody without detaching caller cancellation.

- Bind optional mapped OIDC UserInfo policy to original encrypted start custody
  and current static selection. Require the selected callback adapter, preserve
  distinct provenance, and keep JIT/role decisions signed-ID-token-only.

- Bind an explicitly selected NameID-format policy to the configured native SAML
  profile. Apply the same closed validator before SP, role-sync or IdP evidence
  can reach replay/session authority; zero/default profile bytes stay unchanged.

- Select initial provider-bound native DNS verification for an installed disabled
  OIDC provider. Fence its configured domain/version in original issuance and
  proof Work, consume the authenticated original one-use grant, and recover the
  original keyed proof without DNS or renewed expiry. Install the additive
  provider-binding history before selecting this reader/writer; domain-only
  issuance and original Organization proof authority remain unchanged.

- Preserve the exact selected SAML logout session and noncommitted revocation
  projection when current authorization denies, mismatches its revision or is
  unavailable. Pre-selection denial and retained recovery are unchanged.

- Add native generation-bound SSO domain-challenge issuance preparation,
  encrypted custody and exact organization claim fencing. No serving or proof
  consumption profile is selected by this change.

- Persist explicit enterprise OAuth2 client authentication with the installed
  provider version and reject a transport method mismatch before exchange.
  Existing configurations retain Post; generic updates preserve the selection.

- Added: opt in to local ciphertext erasure for one completed static OIDC
  token deposit from the first enabled, drained and deletion-pending provider
  lineage. Install both `ProviderOIDCLocalDispositionMigrationSource` phases
  before selecting `NewProviderOIDCLocalDispositionService`. Exact native
  origins, current administration, holds and the original deadline remain
  required; this does not revoke remotely, retire provider credentials or
  acknowledge provider deletion.

- Fixed: SSO login start and callback no longer deny a valid browser when the
  application and database clocks differ by a few milliseconds in either
  direction. Each not-before check compares a time with the clock that stamped
  it, and emergency enforcement disable checks the recovery session on database
  time; deadlines keep database time.

- Fixed: provider and SSO enforcement administration no longer deny an
  accepted session when the database clock trails the application clock. The
  session's acceptance time and the admission's evaluation time are checked
  against the application clock that stamped them; database time still bounds
  deadlines.

- Fixed: provider enablement no longer rejects its credential checkpoint as
  invalid input when the database clock trails the application clock. The
  checkpoint's expiry is bounded on the database clock it was observed on, and
  ProviderEnable no longer forbids a domain proof observed inside that clock
  skew: the proof is compared with the application clock that observed it.

- Fixed: provider credential rotation no longer forbids a credential reference
  that the caller issued on its application clock when the database clock
  trails it. The reference is validated on the application clock; database time
  still bounds the work.

- Add an explicit native SourcePass profile that checks bounded retained ordinary
  Group contributions after positive inventory, withdraws only an exactly
  attributed absent direct edge for a still-active mapped User, and retains
  original generation/page/child custody across restart. Install
  both forward phases of `DirectorySyncSourcePassGroupWithdrawalMigrationSource`
  after the frontier expansion before selecting `WithSCIMSourcePassGroupWithdrawal`. Completion
  requires retained-parent exhaustion; roles, local/sibling permissions and the
  existing positive-only profile are unchanged. Exhaustion is not a directory
  snapshot or full-directory equality assertion.

- Opt in to advancing and finishing a native SCIM directory source pass.
  Keep the original Users and Groups inventory, deadline and page ownership
  through restart, exact replay and cancellation. Ordinary mixed synchronization
  remains unchanged until the source pass is selected.

- Use Role-only inventory for paged discovered role withdrawal. Preserve
  original recovery on installations without ordinary member history.

- Find and withdraw one exact role-backed Group contribution across bounded
  retained inventory pages. Reuse the original sealed role authority and
  preserve other role sources, ordinary grants and local membership.

- Find and withdraw one exact ordinary Group contribution across bounded pages
  of retained membership. Recheck the active SCIM User under locked Work and
  restore the same fence when resuming the sealed original.

- Discover and durably withdraw one exact role-backed Group contribution for
  an explicitly active User whose direct SCIM edge is explicitly absent.
  Retain mixed Apply and role-inventory permission, locked active-User fences,
  and the sealed original profile through reconstruction and acknowledgement
  loss; preserve sibling sources and local membership without changing ordinary
  role-removal or legacy original-command semantics.

- Correlate selected browser break-glass consumption with its original native
  command without accepting a client request key or retaining a raw credential.

- Observe the authenticated original break-glass recipient for browser
  rate admission, without spending the grant or creating a recovery session.

- Opt in to native keyed break-glass issuance with the actual organization's
  fresh password/TOTP owner, separate permission and stored CSRF. Reveal the
  original fifteen-minute capability only after a fresh acknowledged commit;
  recover exact request metadata without reissuing or revealing credentials.
  Use the existing request-key, preparation and expiry histories to reconcile
  uncertain or abandoned originals without another journal or session effect.

- Select session-source manifests at original browser admission for provider
  deletion. Existing deletions cannot acquire the profile on retry.

- Opt in to rotating a disabled SAML provider's SP signing credential
  from the original authenticated browser. Preserve the native keyed
  retry, exact IdP pins, and certificate expiry fence without activation.

- Let a managed static OIDC provider supply trusted authorization prompts
  and login hints. Recover the originally prepared options on retry; keep
  unconfigured OIDC and generic OAuth2 behavior unchanged.

- Opt in to original-browser OAuth2 credential rotation for a disabled
  provider. Keep the existing native cookie, synchronizer, exact prepared-key
  recovery and encrypted reference requirements without calling the provider.

- Discover and withdraw one ordinary attributed Group contribution for an active
  User without caller-supplied resource IDs or deltas. Keep existing inspection,
  exact-edge authorization and source uniqueness, preserve independent grants
  and organization membership, and recover the sealed original before selection.

- Select native provider deletion admission and original pending-generation
  recovery with the original cookie and CSRF. Keep cleanup and confirmed
  rollback retry under the existing native owners.

- Opt in to original-cookie credentials rotation for one disabled static
  OIDC provider. Recovery uses the same prepared key and fresh authorization
  without repeating the original rotation or changing the bearer contract.

- Let a retained mixed generation adopt one explicitly withdrawn User from
  bounded SCIM pages without reading the full directory. Recover the exact
  original child first, even if a later call has a smaller page limit. This
  does not finish the generation or attest to whole-directory convergence.

- Let an opted-in retained mixed generation adopt one explicit mapped
  inactive or deleted User directly from bounded SCIM inventory. Keep
  the original child and source revision across interrupted adoption or
  withdrawal; inventory absence never authorizes removal.

- Derive an explicit `WithTargetedGroupPreview` owner for bounded native Group
  pages that reads only their distinct direct User IDs at the original epoch.
  Preserve per-edge limits, mapping and attribution checks, no-prefix overflow,
  and original permission/deadline custody across real process restart. Legacy
  whole-User lookup, sealed cursor bytes and Apply remain unchanged; sealed
  cursors cannot cross the targeted and legacy preview profiles.

- Continue a retained native Group inventory preview in a fresh process.
  Keep the original cursor deadline and use only read-only SCIM attribution.

- Opt into retaining a sealed User-preview cursor across native processes.
  Continue from the original generation, checkpoint, source and deadline
  without applying or removing anything.

- Preview bounded native Group pages using the existing SSO inspection
  purpose, without applying changes or advancing the checkpoint. Reject the
  page without a successor when retained User attribution exceeds its budget.

- Preview larger native User inventories in bounded pages without
  advancing the selected directory checkpoint. Retain the original cursor
  authority and deadline. This does not select Apply or durable restart.

- Preview retained membership-only Group grants without supplied member or
  Group IDs. Keep uncertain source evidence and removal authority separate.

- Adopt a missing directory-role source for an already-enabled provider with
  exact current versions and fresh organization authority, without changing
  provider serving state. Audit and notification commit with the import.

- Opt ordinary Group and mixed membership children into retaining the exact
  authenticated SCIM resource and source epochs in the organization grant's
  original transaction. Existing grants and receipts are not relabeled.

- Preview bounded retained role drift without previously knowing Group or User
  resource IDs. Require separately authorized inventory inspection and keep
  explicit native withdrawals separate from missing or unproven authority.

- Preview bounded positive direct-User Group drift from complete native Group
  and User inventories under distinct enumeration permission. Require exact
  immutable mapping and persisted local links, preserve independent grants,
  return explicit unproven/mapping conflicts and disclose no budget prefix.
  Nested, deleted and absent references do not become removal authority.

- Inspect one complete bounded retained User inventory at an exact running
  directory generation and checkpoint, with distinct source-account inspection
  permission. Preserve native/local identities and revisions, classify existing
  drift without writes, and disclose no prefix on excess budget or changed
  source, local attribution, provider, generation or authorization evidence.

- Resume the retained original for a known provider and configured directory
  connection without a saved generation ID. Keep current source authorization
  and the existing cancellation rules.

- Construct a retained-input mixed directory executor directly from trusted
  startup scope and the existing envelope owner, without a human session.
  Existing service-account authorization and provider custody rules still apply.

- Resume an interrupted mixed directory batch from its generation ID using
  sealed pending input and the original child receipts. Cancellation adds no
  suffix effects, and settlement erases the sealed input.

- Let an already-started SP-linked SAML login complete after its exact
  provider drain. A revoke or changed authority still denies completion,
  and neither disposition permits a new start.

- Disable a static SAML provider through the original authorized browser.
  Preserve the exact canonical drain/revoke disposition and historical result
  on repeat without requiring a usable signer or changing its custody.

- Enable an explicitly selected static SAML provider through the original
  authorized browser. Preserve exact signer and verified-domain checkpoints,
  including the original certificate cutoff, across keyed recovery.

- Register an explicitly selected static SAML provider through the original
  authorized browser. Exact recovery returns the same disabled provider and
  pending domain requirements without issuing signer-backed metadata.

- Register an explicitly selected static OAuth2 provider through native
  original-browser authorization. Exact keyed recovery keeps the original
  disabled provider and pending domain requirements.

- Select browser registration from deployment-approved OIDC discovery.
  Bind the original metadata snapshot to the existing native request key
  and recover it without refetching on exact retained-key retries.

- Add static OIDC registration from an original password browser session.
  Bind the operation key to one disabled provider under fresh organization
  authority; keep the existing direct bearer path unchanged.

- Add static OAuth2 browser provider enablement with current original
  session and explicit disable authorization. Preserve OIDC key custody.

- Enable a selected static OIDC provider from fresh original browser
  authority. Preserve the first primary readiness observations in the
  existing keyed mapping and never renew them during retries.

- Select ordinary keyed enforcement activation and deactivation under current
  native organization and recovery-readiness authority. Recover only the
  original successor bound to the prepared request.

- Opt in to original-browser provider disable for OIDC and OAuth2.
  Preserve current CSRF/organization authority, canonical repeat recovery,
  native drain/revoke disposition, and retained credentials and domain proof.

- Read safe SSO provider metadata through an explicitly selected original
  browser session. Return the actual persisted enforcement revision and
  reject missing policy without creating or changing any state.

- Update disabled static OIDC and OAuth2 settings through the native browser
  service. Require the current session, CSRF and organization authority, and
  recover the original command and result for an exact keyed retry.

- Update the non-secret settings of a disabled static OAuth2 provider under
  current organization authority. Preserve credential custody and return the
  original safe outcome on an exact retry or recovery.

- Accept a signed SAML Assertion in the selected native role-sync login when
  every audience restriction includes the configured service provider.

- Verify bounded discovery and optional disposal of the original terminal
  precondition PATCH input during SSO-managed SCIM deletion. Keep its original
  outcome, the winning update, local state and pending cascade intact.

- Verify separately authorized disposal of a retired managed User PATCH
  preparation while preserving its terminal projection and original receipt.

- Verify separately authorized disposal of a retired managed Bulk mutation's
  original preparation while preserving its terminal result and local state.

- Verify bounded native external-ID disposal using real target and sibling
  provisioning in the managed SCIM deletion journey. Preserve unmapped
  local directory state and retain exact original page recovery.

- Verify independently authorized managed SCIM mapping disposal through the
  same native deletion journey without changing the local directory or
  closing the pending connection.

- Verify stored managed SCIM verifier disposal after actual SSO, organization,
  Bulk and retained-audit checkpoints and a current clear hold decision.
  Preserve the pending connection, local organization and unaffected siblings.

- Verify that the published managed SCIM consumer uses a real SSO retirement
  proof and exhausted Bulk checkpoint to acknowledge organization preservation
  without terminalizing either deletion aggregate.

- Consume authentication v3 proof and assurance contracts while retaining
  stable v2 bearer credentials. Original provider-login proof deadlines,
  consent bindings and durable session and lifecycle effects are unchanged.

- Finalize a settled managed SCIM directory source under fresh SSO authority.
  Persist the original signed acknowledgement and fence future generations,
  including older writers, without closing the SCIM deletion.

- Observe current open directory work for one exact pending managed SCIM
  deletion under fresh human administration, without disclosing child data
  or acknowledging, signing or closing its deletion consumer.

- Reconcile one already committed direct Group job after managed SCIM
  deletion without rerunning provisioning or reviving its generation.

- Select a trusted managed SCIM source for directory-sync Start without
  requiring fresh source admission for an exact authorized retry.

- Opt into native SCIM source fencing for directory-sync Start, preserving
  exact authorized replay without readmitting a closed source.

- Settle an eligible never-enabled OIDC provider after all nine native
  owners acknowledge deletion. Commit and recover the terminal event without
  changing the original pending admission.

- Acknowledge authorization cache withdrawal only after the selected Valkey
  projection confirms the current PostgreSQL epoch. Retain the original
  signed proof for exact replay, without closing sibling consumers.

- Sign and apply the SSO consumer acknowledgement for a never-enabled OIDC
  provider after its original installed credential retirement is proven.
  Recover the same signed result without settling sibling consumers.

- Erase the initial installed credential of a never-enabled static OIDC
  provider after permanent deletion, preserving held material and original
  rotation recovery.

- Retire a non-final managed SCIM membership grant from a deleted provider
  without interrupting access before the authorized last-source removal.

- Sign and apply the independent SCIM organization acknowledgement only after
  both protected directory grant inventories are exhausted. Recover the
  original signed proof after an uncertain commit.

- List bounded active directory work under current provider-deletion authority
  and prepare exact SCIM versions for membership removal. Retire an exact
  source separately when independently authorized membership must remain.

- Retire one exact directory team grant during provider deletion. Preserve
  local membership and role history, and recover the original scoped result.

- Remove an ordinary member's last managed SCIM contribution during provider
  deletion when the revoked connection retained the removal policy. Scope the
  access change to the selected organization and retain the original receipt.

- Settle bounded SCIM retirement batches during provider deletion. Sign only
  the SCIM acknowledgement, in the terminal checkpoint transaction, and
  recover its original receipt after an uncertain commit.

- Retire one exact managed SCIM connection from an admitted provider deletion
  and recover the original native result without closing the SCIM consumer.

- Apply the native authorization acknowledgement from the exact applied
  organization proof without changing unrelated grants or cache state.

- Retire exact organization role links from an admitted provider deletion and
  recover the original bounded batch after uncertain commit or later progress.

- Sign and apply only the organization consumer acknowledgement after the
  exact terminal retirement batch; replay the retained proof after uncertainty.

- Verify and acknowledge the original provider deletion audit, then apply
  only the audit consumer without requiring session or cache configuration.

- Sign and apply the exact exhausted provider session cache acknowledgement.
  Recover the original receipt without calling Valkey or closing siblings.

- Invalidate bounded exact provider session cache targets against one selected
  Valkey projection. Persist confirmed progress without skipping unknown
  replies or closing the cache consumer.

- Page the exact retained provider revocation targets for cache cleanup,
  including sessions whose live PostgreSQL payload has already expired.

- Apply the signed session receipt to one exact provider-deletion consumer.
  Preserve the original receipt and leave the provider and other consumers
  pending.

- Acknowledge the exact provider-deletion session checkpoint only after all
  frozen sources are proved exhausted. Recover the original signed session
  receipt without finalizing the provider or other consumers.

- Freeze the required session source streams in opt-in provider deletion
  admission. Preserve legacy tombstones without guessing applicability.

- Add opt-in resumable provider-session settlement with ordered durable progress,
  exact revocation lineage, and no advancement over unresolved sources.

- Observe exact terminal non-issuance for retired provider sources without
  treating pending, issued, or unknown custody as complete cleanup.

- List bounded provider-deletion session candidates by original SP or IdP source.
  Match durable issuance receipts without scanning sessions. Preserve unresolved
  rows, provider scope, and pending deletion consumers.

- Durably revoke one original provider-issued session for its exact deletion
  generation. Preserve the source session record, other providers' sessions,
  and all pending deletion consumers, including when legal hold is in effect.

- Clear one settled outbound SAML logout request without RelayState after
  provider deletion. Preserve its signed response and original request key.
  Keep unsettled requests and requests under legal hold unchanged.

- Clear one original SAML logout subject after its matching native local
  logout and provider deletion commit. Retain redacted retry correlation,
  respect legal holds, and leave remote logout and deletion acknowledgements
  unchanged.

- Let an authorized deletion owner retire one still-unclaimed IdP-initiated
  SAML confirmation. Remove the sealed browser custody without recording a
  successful confirmation or changing the original arrival receipt.

- Retire an original SAML login after its exact callback has a canonical
  terminal local-rollback receipt. Preserve the receipt and unused terminal
  grant, and leave pending or unknown claims untouched.

- Extend unstarted provider-login retirement to OAuth2 and SP-initiated SAML.
  OAuth2 clears its original verifier; SAML retires the executable RelayState
  binding without creating PKCE custody. The same hold and callback-claim
  checks apply to all three protocols.

- Let an authorized deletion owner retire one original OIDC sign-in after
  provider deletion if its callback has never been claimed. Retain terminal
  correlation and remove the executable binding and verifier. Held or
  uncertain custody remains untouched; no deletion acknowledgement is issued.

- Let a canceling directory run settle its exact batch if all children are
  known, or stop at its original checkpoint if only a committed prefix is
  known. After provider deletion, no new child may run and cursor settlement
  does not acknowledge broader provider cleanup.

- Admit deletion of an exact OIDC, OAuth 2.0, or SAML provider revision without
  calling that provider. Stop local routing and retain the original pending
  cascade, legal-hold state, and consumer contracts with its audit and outbox
  event. An authorized repeat recovers the original cascade. No consumer is
  acknowledged and no credential is erased by admission alone.

- Allow a freshly authenticated organization owner or administrator to disable
  one required SSO revision through the ordinary policy update. Commit the
  disabled successor, audit and lifecycle event together, without contacting a
  provider or issuing or consuming emergency credentials.

- Activate required SSO with an original owner password/TOTP session, a verified
  current OIDC route, and a separately authorized recovery path. Emergency
  disable consumes the original restricted recovery session in the same
  transaction as the disabled successor, audit and lifecycle event.

- Select native password admission from every current active organization.
  Required SSO permits only the exact persisted owner/administrator recovery
  user's pending challenge and matching TOTP completion; ordinary fallback and
  unavailable authority deny. Install the additive required-enforcement recovery
  migration before selection. Selecting the reader does not change policy mode.

- Redeem the original SSO recovery grant and browser cookie together. Commit
  one restricted session and protected use audit without changing enforcement
  or signing the recipient into an ordinary session.

- Issue an organization-scoped, one-use SSO recovery grant to a named active
  recipient. Require the current owner's fresh password/TOTP and explicit
  permission; reveal only on the original acknowledged commit. Recovery
  returns the audit receipt, never the credential.

- Fence the original SSO enforcement administrator through both protected
  callbacks. Session, CSRF, factor, credential, membership and policy evidence
  must still match and may not extend their original deadline.

- Observe a native organization's SSO enforcement administrator using the
  original password and TOTP cookie, session CSRF, current membership and
  exact permission. The observation does not change or enforce policy.

- Opt into provider reads with the persisted organization enforcement
  revision. An authorized provider registration initializes the disabled
  baseline atomically without resetting existing policy.

- Preview an ordered mixed batch of User, Group and role drift under
  separate authorization. Report current state without simulating Apply;
  changed observations return no partial report.

- Preview one exact directory role contribution at its running checkpoint.
  Separate inspection authorization reports missing, stale or unexpected
  retained role rows without changing access or advancing the generation.

- Preview exact SCIM User membership drift under independent authorization,
  preserving source revisions and local or other-source attribution.

- Preview ordered drift for a bounded Group batch at one running directory
  checkpoint. Incomplete or changed observations return no partial report and
  never write a grant, command, or cursor.

- Continue a mixed generation after an effective role change, including a
  restart recovering that original role receipt. Stale source authority
  cannot admit a suffix.

- Execute explicitly selected User, Group membership, and Group role
  children in their original order. Preserve source freshness across User
  successors and recover the exact committed prefix before a new suffix.

- Recover the original committed Group child even after its target membership
  is removed. New Group commands still require a current eligible member.

- Inspect one exact Group source grant at the current generation checkpoint
  under separate read authorization. Report local grants and unproven links
  without writing a repair, receipt or successor.

- Opt into a role-bearing directory Group edge on a native SSO generation.
  Recover the exact receipt independently of ordinary Group Apply and
  authorize organization permissions only from a current explicit mapping,
  provider and direct SCIM edge.

- Select an exact directory User grant or withdrawal in a native SSO
  generation. Settle from the original Work receipt and recover it after
  a lost acknowledgment, even when the last membership was removed.

- Apply a mapped Group batch using the opaque generation ID returned by
  Start. The executor resolves the stored sequence number on the same
  primary while retaining the original provider, mapping and predecessor.

- Select direct Group Apply independently of human administration. The
  configured SCIM service account, generation and original Work fences
  retain authority; the existing `WithGroupEdges` path remains supported.

- Select native directory administration with a primary browser cookie and
  exact session-bound CSRF for writes. Keyless versioned cancellation can
  recover its original outcome without changing the existing keyed API.

- Reconcile bounded mapped Group-member batches in their original order.
  Recover issued child commands before continuing, and settle the cursor
  once from complete terminal receipts. Cancellation stops subsequent grant
  writes and preserves the predecessor when only a prefix executed.

- Cancel an exact directory generation with fresh administrator authority.
  Do not change committed grants or its cursor; if a child is held, settle
  only the original child before closing the generation. Recover cancellation
  by its original idempotency key without producing another audit or event.

- Opt in to one exact SCIM Group/User edge through native SSO. Apply and
  withdraw the matching team source grant in original identity Work;
  retain the predecessor until the original child receipt is known.
  An original retry reconciles a lost acknowledgment without duplicating
  audit, event, grant or successor.

- Start an opt-in directory generation against an enabled provider and
  exact mapping. A fresh authorized caller retains one replayable creation
  outcome; scoped status reads expose only the safe current projection.
  Install the additive directory-generation migration before use. No
  membership changes, cursor advancement or HTTP routes are enabled.

- Replace a disabled SAML provider's IdP signing certificates through the
  dedicated credential rotation operation. Preserve the installed SP signer,
  IdP identity, endpoints, domains and mapping. Original retries recover the
  same outcome without applying rotation again.

- Opt into provider-owned role replacement on SAML SP linked sign-in with
  `WithRoleSync`. Signed booleans grant or withdraw only the selected
  provider's roles; the exact role update, replay reservation and new session
  commit together. Missing or ill-typed claims fail closed and local roles
  are not changed.

- Preserve selected native IdP logout targets when user authorization is
  denied or interrupted. Require reconciliation rather than claiming an
  unobserved outcome, and return no signed response or RelayState.

- Opt into SP-generated SAML logout RelayState with `WithRelayState`.
  Acknowledged local logout survives remote failure. The signed request and
  one-use grant commit together; only the original handle and signed response
  can settle it. An exact replay does not reveal the continuation again.

- Echo optional opaque RelayState only with a fresh, signed IdP-initiated
  logout response. A changed value cannot reopen the original request and
  no-state requests retain their existing replay identity.

- Add SAML logout constructors with an explicit request-key namespace
  independent of canonical sign-in. Existing constructors retain their
  replay namespace and configuration shapes.

- Handle opt-in signed SAML IdP LogoutRequests against the installed provider
  and complete retained subject selection. Recheck targets and provider in the
  same native command as session revocation. Return a signed POST response only
  after known commit; exact retries recover the local result without changing
  sessions or signing again.

- Settle signed SAML LogoutResponses against the one original request and
  installed provider. Preserve previously committed local revocation on
  provider failure, expiry and unavailable settlement. Exact replay can
  recover the status without redisclosing the application continuation.
  Install the additive response migration before enabling this native path.

- Add an opt-in signed SAML provider redirect after exact local revocation.
  Reserve one encrypted request before disclosure and reuse its exact wire
  on authorized retries. No provider route or storage failure erases a
  committed local revocation. Install the request migration before opting in.

- Add opt-in native local SAML logout using the original cookie, CSRF and
  linked provider. A disabled provider does not prevent local revocation.
  The exact keyed retry recovers the original outcome without revoking
  again. Install the SAML session-revocation journal migration before enabling
  this workflow. No provider operation or HTTP route is installed.

- Optionally retain encrypted SAML logout correlation with the original issued
  session on either sign-in path. A failed correlation write rolls back
  issuance. Install the subject migration before selecting this custody.

- Let selected SAML sign-in verifiers return the exact signed logout subject
  alongside login evidence. Preserve it in existing encrypted preparation for
  both sign-in paths; existing callers and payloads are unchanged.

- Expose authenticated read-only quota correlation for an original pending
  SAML IdP confirmation. Return only its provider, ID and retained lifetime.

- Confirm explicitly selected unsolicited SAML for a linked member from the
  original same-origin browser pair. Consume pending custody, the one-use
  grant and both replay IDs with the session in one transaction. Receipt
  recovery is authorized and never reissues credentials. No HTTP route is
  installed by the PostgreSQL adapter.

- Prepare an explicitly selected unsolicited SAML arrival by committing the
  existing linked user's encrypted pending record and single confirmation
  grant together. Return the independent browser pair only after a fresh
  commit; receipt recovery never reveals it. This does not create a session
  or enable an HTTP route.

- Resolve eligible linked users from verified unsolicited SAML evidence on
  the existing native account, organization, factor, and policy readers.
  Preserve bounded original evidence without a prior SP start. Add the
  separate, exact-purpose IdP replay reservation and recovery statements.
  These paths alone do not write a session or expose a route.

- Add optional PostgreSQL storage for pending unsolicited SAML confirmation.
  Preserve the original expiry, erase pending custody only on exact completion,
  and extend the existing replay table without splitting replay uniqueness.
  No browser route, confirmation writer or session issuer is enabled.

- Admit detached IdP-initiated SAML evidence for explicitly allowed current
  providers, without an SP start or RelayState. Recheck current native
  provider and domain authority after the borrowed wire verification.

- Expose the exact installed SAML SP entity, ACS and public signing certificate
  for the selected current route, without exporting credential custody.

- Attribute SP-initiated SAML POST callbacks to their authenticated original
  provider, frontchannel flow, callback command and initial lifetime for
  transport quotas. Read-only attribution does not process the response,
  reserve grants or change custody; native completion repeats protected checks.

- Complete the opt-in SP-initiated SAML callback for an existing linked member.
  Bind the trusted response verifier to the installed provider and original
  browser, and reserve the replay pair in the same native Work as the session.
  Only a fresh acknowledged commit discloses session and CSRF custody.

- Start an explicitly configured SP-initiated SAML sign-in using its original
  ACS browser flow and installed signer. Retain the exact signed redirect
  through restarts and optional key retries without PKCE or renewed expiry.
  This does not install an HTTP route or complete the ACS/session flow.

- Expand shared login transaction custody for SAML without PKCE, preserving
  populated OIDC and OAuth 2.0 rows and their original verifier rules.

- Opt into explicit SAML provider routing with current verified domain proof
  and an installed signer whose certificate bounds the original route lifetime.

- Enable an explicitly selected SAML provider only with current domain proof,
  trusted origin, and the original installed signer lifetime. Add exact SAML
  disable, including durable disposition and keyed recovery. No browser route
  is installed by these administrative operations.

- Select SAML SP signing credential installation and disabled-provider
  replacement through the existing encrypted rotation transaction. Require
  the current trusted origin and a local signer validator; retain the
  certificate's exclusive expiry in the write admission. No provider is
  enabled by installing a credential.

- Register explicitly configured, disabled SAML providers through the
  current organization authority and keyed native coordinator. Retain pinned
  IdP configuration encrypted and return only safe metadata. Mixed readers
  preserve the protocol; registration alone cannot activate login.

- Add optional forward-only provider protocol expansion for SAML and a
  distinct stable namespace for existing SAML account links. Neither change
  enables registration or a sign-in route.

- Add optional forward-only SAML replay storage after the provider and
  identity command migrations. Reserve the authenticated Response and
  Assertion IDs atomically and retain the exact pair for recovery. This
  prerequisite enables neither a SAML callback nor local session issuance.

- Add opt-in native grant refresh for linked enterprise OAuth2 members. Use
  one provider attempt per generation, commit the encrypted successor and
  receipt together, and recover the original result without resending.

- Add optional forward-only schema for enterprise OAuth2 refresh generations
  and safe outcome history. Applying it alone does not enable refresh.

- Add opt-in native revocation for restorable enterprise OAuth2 grants. Check
  current session, factor and organization authority, fence the provider call,
  and recover the committed provider disposition with the original key. Erase
  the encrypted grant only on acknowledged settlement. No HTTP route is added.

- Add the optional enterprise grant-attempt fence. Competing revocation and
  refresh commands cannot both claim the same grant generation. The private
  revocation transport distinguishes acknowledgement, refusal and ambiguity
  without resending; no public lifecycle operation is enabled yet.

- Allow an opt-in OAuth2 vault format that retains restorable encrypted grant
  custody after callback preparation is erased. Keep OIDC and legacy OAuth2
  writes unchanged by default; no provider-token lifecycle API is enabled.

- Add native RP-initiated enterprise OIDC logout backed by one-use PostgreSQL
  state and the original session's revocation. The callback settles provider
  success, refusal or timeout without reactivating the local cookie. No HTTP
  routes are installed by this module.

- Allow selected OIDC sign-in and explicit-link completion to use the original
  parsed callback with a protocol adapter inside the native acknowledged
  reservation. Keep token-vault and account/session effects native.

- Allow configured static OIDC login profiles to use an optional protocol
  adapter for committed start redirects without changing native state,
  callback ownership, or existing unselected profiles.

- Select one standalone adapter for original OAuth2 redirect rendering and
  reserved callback completion. Start discloses only the committed state and
  S256 challenge against the exact current provider, with no callback custody.

- Allow a trusted standalone OAuth2 adapter to complete the already reserved
  native callback. The original coordinator retains credential custody, linked
  recipient checks, encrypted token staging and atomic session issuance.

- Before provider exchange, bind the shared adapter transaction to the original
  enterprise OAuth2 command, exact redirect, credential generation, expiry and
  resolved remember policy. Substituted custody fails before provider I/O.

- Attribute native OAuth2 browser callbacks to their authenticated original
  provider, flow, callback command and immutable lifetime for transport quotas.
  Attribution leaves custody untouched, including definitive issuer refusals;
  native callback completion still performs every protected check.

- Complete native enterprise OAuth2 sign-in for already linked members.
  Reserve the original OAuth state before exchange, confirm identity through
  the installed TLS endpoint, and commit the session, encrypted token vault,
  and custody erasure together. Definitive refusals erase executable custody;
  ambiguous outcomes keep original custody without resubmitting the code.

- Support OAuth2-only deposits in the existing enterprise token vault. Bind
  access/refresh tokens to exact scopes, callback generation and linked
  account, use a separate encryption profile, and require no ID token.
  The vault alone does not enable OAuth callback completion.

- Allow the existing enterprise token vault schema to accept native OAuth
  callback origins without rewriting grants or relaxing command and account
  provenance. Keep OAuth callback state and verifier custody separate from OIDC.

- Add opt-in native enterprise OAuth sign-in start for an exact installed
  provider and browser flow. Commit separate encrypted PKCE custody and one
  OAuth state grant before returning the original code/S256 redirect.

- Resolve one exact activated OAuth 2.0 route from the explicit protocol
  registry. Authenticate its protocol-bound domain proof and installed
  encrypted credential without falling back to OIDC.
- Provide additive login-transaction protocol expansion and separate
  validation migrations. Existing encrypted OIDC custody and indexes remain
  unchanged; no OAuth login writer is activated by the schema.

- Enable and disable explicitly selected static OAuth 2.0 providers using
  exact encrypted credential and current domain proof. Both operations
  preserve historical retry semantics, with separate protocol bindings.
- Let existing OIDC routers opt into the mixed provider registry. OAuth
  rows cannot enter OIDC routing or change its explicit/default selection.

- Install and replace protocol-bound OAuth 2.0 client secrets for disabled
  providers through the existing credential command. Exact retries retain one
  encrypted generation, audit and outbox effect. OIDC enablement and credential
  use cannot substitute OAuth custody; OAuth routing remains inactive.

- Add a selected native registration path for disabled static OAuth2
  providers. The provider registry retains existing OIDC metadata, encrypts
  the OAuth configuration with its own protocol binding, and recovers exact
  retries through the existing coordinator. Registration does not enable
  OAuth routing or sign-in.

- Add native `SharedCallbackRateSource` attribution for a shared enterprise
  sign-in/member-link callback. Authenticated stored mode selects only its
  original flow or fresh local password cookie, with no cross-mode fallback,
  callback reservation, provider exchange, writes or renewed lifetime. The
  existing anonymous-only rate source retains its behavior.

- Add opt-in static enterprise OIDC linking for an existing active member
  using the original fresh password cookie and same-origin consent. Commit
  the new provider credential, encrypted token deposit and lifecycle once;
  leave session issuance to later ordinary sign-in.

- Add opt-in first-login provisioning for enabled enterprise OIDC profiles.
  An exact verified-domain mailbox and never-linked subject create an ordinary
  member and session in the original callback transaction. Existing-account
  auto-linking is not supported.

- Add opt-in static OIDC custom-role synchronization for existing linked
  members. Verified boolean claims replace only that provider's grants in the
  session transaction; unrelated grants, previous start ordering, and replay
  boundaries are preserved. An additive migration tracks provider eligibility.

- Add `SigninProtocolProfile` for exact organization/provider selection of
  detached, secret-free validated protocol metadata and effective parser limits.
  This read-only construction snapshot grants no callback or session authority.

- Add read-only callback quota attribution through `SigninCallbackRateSource`.
  Authenticate the original tenant, pending state and browser cookie before
  returning the original provider, flow, callback command and stored lifetime.
  No provider exchange, reservation or credential access is performed.

- Add opt-in native static OIDC callback sign-in for existing linked active
  members. Exchange the original code and S256 verifier once. Bind the issued
  cookie, browser use, encrypted provider-token deposit, audit and session
  lifecycle in one transaction. Definitive refusal erases original verifier
  custody; ambiguous exchange cannot retry or disclose credentials.

- Add opt-in native static OIDC provider disablement. The exact authorized
  mutation stops new sign-in starts and records the selected drain or revoke
  mode and original bounded count with required audit and lifecycle outbox.
  The organization proof and stored credential remain intact. Retries recover
  the original result; a separate confirmed-failure retry can start one fresh
  attempt. Callback enforcement and cleanup are not included.

- Add opt-in native static OIDC sign-in start. An original browser flow binds
  the selected provider and the persisted code/S256 redirect; state issuance,
  required audit and lifecycle effects commit together. The same request
  recovers the original redirect without another grant or a renewed lifetime.
  No callback processing or session issuance is included.

- Add the forward-only `LoginTransactionMigrationSource` for static OIDC
  transaction custody and versioned provider disposition. Install it after
  provider enablement schema and before activating later native writers.
  Existing provider data and operations are unchanged.

- Add native `ProviderDiscovery.ForTenantBrowser` to reject an empty or foreign
  trusted transport tenant before creating discovery authority. Existing direct
  single-tenant `ForBrowser` callers remain compatible.

- Compose opt-in anonymous static OIDC discovery from native verified-domain
  routing, counted risk and canonical audit. Publish only explicitly advertised
  provider choices; this does not authorize enterprise sign-in.

- Add opt-in native static OIDC provider routing with current organization
  proof, exact provider and credential rechecks, and deterministic selection.

- Add opt-in native static OIDC provider enablement with exact organization
  proof, authenticated credential generation, fresh policy and versioned
  atomic audit/outbox. Original-key recovery retains the redacted result.
- Add forward-only `ProviderEnableMigrationSource`; install before enabling
  provider administration. Routing, enforcement and protocol login are unchanged.

- Add separately composed disabled-OIDC client-secret initialization/replacement
  with exact configured-envelope ingress, fresh credentials-only authorization,
  shared provider-version fencing and explicit no overlap. Original commands
  retain native key/preparation/recovery ownership; audit/outbox and credential
  replacement commit atomically without enabling the provider or changing policy.
- Add forward-only `ProviderCredentialsMigrationSource` with bounded new-table
  custody and effect evidence; install before the credentials-only opt-in.
  Legacy provider projection and existing registration/update readers coexist.

- Require update-only owner evidence binding the exact policy context, native
  actor authorization epoch and earliest absolute decision expiry; retain the
  original capped deadline through preparation and final commit.
- Reject complete oversized metadata successors before keyed custody, including
  retained domains and JSON escaping. Keep legacy registration bounds unchanged
  and bound update preparation encode/decode consistently for near-limit inputs.

- Add organization-bound disabled static-OIDC metadata/mapping updates through
  the existing native coordinator, current session/organization authority,
  protected counters, encrypted preparation, required audit and lifecycle outbox.
- Add the forward-only `ProviderUpdateMigrationSource`. Install it before new
  provider service code; legacy v1 columns remain unchanged while scoped reads
  project the nullable successor. Original registration retries retain v1 receipts.

- Add opt-in HTTPS method custody on the original encrypted challenge row through
  a separate additive migration and `NewHTTPSStore`. Apply the extension before
  enabling the constructor; historical DNS rows and old DNS-only construction
  remain compatible, while old readers cannot reinterpret HTTPS ciphertext.

- Enforce the provider-registration domain count of 1 through 128 before
  original request preparation and in persisted pending-domain constraints.
- Add native current-organization administration of disabled, metadata-only
  static OIDC providers, scoped bounded get/list, exact-original keyed retries
  and ambiguous-commit recovery through the existing identity coordinator.
- Add the independent forward-only `ProviderMigrationSource`; apply before
  enabling provider callers. It stores envelope-encrypted configuration in a
  separate namespace, enforces owner/issuer uniqueness and retains data on code
  rollback. Existing DNS migrations and stored challenges are unchanged.
- Add encrypted immutable DNS challenge persistence and original safe recovery
  binding custody, composed with the existing native organization evidence
  facade as sole commit/current-proof authority.
- Add the opt-in new-table migration; apply it before enabling DNS callers.
  Code rollback retains original encrypted challenge/recovery data.
