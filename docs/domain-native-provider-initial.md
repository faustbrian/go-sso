# Native initial provider-bound DNS verification

`postgres.NewDomainChallengeBrowserService` explicitly selects one trusted
tenant, organization and actual installed disabled static OIDC provider. It
requires the original password cookie and CSRF synchronizer, current bounded
`org:sso-write` authorization, actual Organization operation service, native
capability issuer/preparation keys, concrete DNS engine and fail-closed
observation admission. Construction does not issue ownership or perform DNS.

Apply the existing provider migration prefix (including metadata versions),
Organization claim/evidence and capability histories first. Append the challenge,
generation and `DomainChallengeProviderMigrationSource` histories before
selecting the provider-bound service. The new nullable provider pair preserves
domain-only history; its `NOT VALID` CHECK avoids scanning retained rows under
the ALTER lock while enforcing new writes. Provider-bound selected slots cannot
be superseded by a rotation.

`ChallengeDomain` accepts an exact current requested claim and initial
generation. The disabled provider's authenticated current configuration must
request exactly that canonical domain. The native issuer binds provider ID and
metadata version to the original immutable intent, signed caveats and retained
generation. Its same-Work fence protects the actual provider configuration,
claim and browser authority. Only the authenticated committed output supplies
the public DNS owner/value; there is no raw secret-output getter.

`VerifyDomain` requires the original selection and an original client key. A
missing-key preparation observes current provider/claim/generation and DNS,
authenticates the original native issued capability and prepares its consumption
for the original Organization proof command. Organization is the only proof
writer. Capability use, proof, audit and event commit together; wrong or stale
selection/publication and a used grant cannot produce proof.

The six domain-only caveats remain unchanged. A complete selected provider pair
adds exactly `provider` and canonical-decimal `provider-version`; a partial pair
is invalid. The signed capability resource remains the original claim ID, while
the consuming Organization command's record remains the organization ID.

Matching historical verification keys restore the original safe binding and
committed snapshot through the existing Organization operation custody, without
DNS or another execution. Later provider enablement does not invalidate this
historical recovery. Expiry is never renewed, and the recovered snapshot is not
present routing authority.

For optional aggregate observation telemetry, set
`DomainChallengeBrowserConfig.Observation.ObservationCounters` to a
deployment-owned `sso.DomainObservationCounters`. The native observer records
the exact engine method and bounded result class even when the observation is
subsequently denied. Read counts by method and result; they are process-local
and do not retain domain, provider, claim, challenge or error details. They do
not replace the Organization proof audit or count historical keyed recovery
that performs no observation.

Normal explicit provider credential installation and enablement retain their
existing owners and current proof requirements. This profile performs no
provider exchange, automatic enablement, takeover, challenge rotation or named
third-party provider integration.
