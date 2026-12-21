# Optional OAuth2 role-bearing snapshot evidence

This root contract represents a consumer-declared guarantee from its trusted,
authenticated identity endpoint: a particular exact top-level field is the
snapshot time of the response's role-bearing data. It does not authenticate a
response, perform wire extraction, select roles or persist a policy or result.
No named provider is claimed to supply this guarantee.

## Explicit selection

Construct `OAuthRoleSnapshotPolicy` from `OAuthRoleSnapshotPolicySpec` and place
it on `IdentityProofPolicySpec.RoleSnapshot`. The endpoint contract ID and
snapshot claim name use the existing exact 1..128-byte printable ASCII grammar.
A dotted claim name is one literal top-level key, not a nested path. MaximumAge
is explicitly 1..20 whole seconds; zero and partial specifications are invalid.
The all-zero optional policy remains disabled and preserves the old proof
profile. Both the optional policy and its containing proof policy remain
comparable immutable values, without pointer identity or mutable selection.

Legacy `IdentityProofPolicy.Spec()` and existing OAuth registration/adapter
consumers reject selected policies rather than silently dropping the selection.
Snapshot-aware consumers must explicitly call `SpecWithRoleSnapshot()` and
preserve and enforce the complete policy. Unselected proof-spec JSON retains
its exact legacy fields and bytes; selected policies still refuse implicit JSON.

The consumer must establish that the exact endpoint contract genuinely attests
the role-bearing snapshot. An ID token's issuance/authentication time, an issuer
assertion time, resource retrieval time, or local callback observation cannot be
relabelled as that snapshot. Merely choosing a field name establishes nothing.

## Immutable evidence

`NewOAuthRoleSnapshotEvidence` accepts an `OAuthRoleSnapshotEvidenceSpec` with
the original proof policy, exact endpoint provenance, organization, unchanged
provider subject and mapping version. Its source must be
`AttributeSourceOAuthIdentityEndpoint`, with the exact configured issuer.

`SnapshotUnixSeconds` is the canonical unsigned decimal representation of the
provider field, supporting positive Unix seconds through calendar year 9999.
The wire adapter must require the actual numeric type before passing that text;
this constructor does not parse a provider document. Leading zeros, signs,
zero, fractions, exponents, whitespace and quoted JSON numbers are rejected.
`SnapshotAt()` returns the original exact UTC whole-second instant.

`ObservedAt` is the trusted observation clock, not a replacement snapshot.
Future timestamps receive no skew allowance. A snapshot is stale at its maximum
age, not only after it. `ValidUntil` is exclusive and must be no later than all
three original bounds: snapshot plus the selected maximum age, resource proof
validity, and the reserved callback validity. Missing bounds fail; no bound is
defaulted, extended or silently clamped.

Attach the immutable value as `ProtocolAssertion.RoleSnapshot`. Existing
`Validate` and `NewProtocolAssertion` check its exact provider/profile,
organization, subject, mapping and attribute provenance binding without adding
a clock to old assertions. It cannot coexist with an OIDC UserInfo selection or
an OIDC/SAML attribute source.

Selected consumers must additionally call
`ValidateOAuthRoleSnapshotAt(retainedPolicy, trustedNow)` at use. It requires the
exact original selected proof policy and fresh evidence; a selected policy with
absent evidence fails. An unselected policy accepts only absent evidence and
retains old clock-free validation. Current native configuration, callback and
resource authority still require comparison by their owning consumer.

## Limits

Freshness metadata does not make an unverified attribute verified, make a field
authoritative, choose a role, grant membership or authorize synchronization.
The role/mapping owner still decides missing/null values, removals, conflicts and
application-owned fields. Protocol adapters and persistence owners must preserve
and enforce this optional selection before claiming integrated support; those
downstream paths are not implemented by this root change.

Evidence/spec formatting is redacted and implicit JSON/text persistence is
refused. Explicit projections are immutable scalar copies for trusted consumers.
No token, credential, service, network or background resource is owned here.

## Explicit disabled registration validation

`ProviderRegisterOauthRequest.ValidateWithRoleSnapshot` and
`ValidateConfigurationWithRoleSnapshot` admit only an explicitly selected
snapshot policy while retaining the ordinary command, static endpoint,
identity-mapping and pending-domain boundaries. The timestamp claim must be
distinct from the stable subject and every selected identity claim. Neither
method authenticates a caller/provider, serializes policy, activates a provider
or grants a role. Ordinary `Validate` and `ValidateConfiguration` remain closed
to selected snapshot policy; native registration must explicitly preserve and
consume the full policy before accepting this profile.
