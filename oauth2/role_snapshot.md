# Selected authenticated identity-endpoint snapshot consumer

`NewWithRoleSnapshot(Config)` explicitly consumes the root
`IdentityProofPolicy` role-snapshot selection and the published generic OAuth2
wire owner's neutral evidence. The configured contract declares that its exact
timestamp field identifies the same role-bearing, subject-bound authenticated
identity response. The consumer must establish that provider guarantee; this
adapter does not infer one from a field name or claim real provider support.

## Explicit configuration

Construct the root `OAuthRoleSnapshotPolicy` with its exact endpoint contract
ID, timestamp claim and explicit whole-second maximum age 1..20, place it on
`IdentityProofPolicySpec.RoleSnapshot`, and supply that proof policy in the
ordinary `Config`. Use `NewWithRoleSnapshot` rather than `New`. The selected
constructor calls the root snapshot-aware policy projection and converts the
selection exactly to the published wire policy. Unsupported wire claim names
or a timestamp field colliding with the stable subject or existing selected
string/bool mapping fields fail before secret borrowing or network work.

Zero selection is invalid for this explicit constructor. Ordinary `New` keeps
using the legacy projection and rejects selected policies. `Config` and the
original transaction, profile, mapping, state/S256, capability, clock and
callback-custody requirements are unchanged. Start-only composition remains
possible, and selection does not change authorization request bytes or expiry.

`Config.RoleClaimNames` optionally selects up to 100 distinct role fields
from that same complete response. Names cannot collide with the stable subject,
identity mapping fields or snapshot timestamp; the existing wire owner retains
its exact claim-name and sensitive-field exclusions. Ordinary `New` rejects a
nonempty selection. The selected constructor snapshots the names without I/O.
Nil preserves the existing evidence-only snapshot profile.

After original snapshot validation, actual booleans (including false) retain
exact endpoint provenance and are marked verified and authoritative for the
consumer's mapping. Explicit absent, null and string observations are preserved
without those flags or coercion to false. The native role-mapping owner must
require complete booleans and retain its terminal refusal in the original
callback handoff; the adapter cannot replace that policy with an unsettled
exchange error. Structurally missing/duplicate/foreign projections still fail.
No role ID, grant or current membership authority is projected or inferred.

## Existing owner, exact projection

The same service retains the original local attempt guard, callback admission,
synchronous secret borrower, wire transport/resource limits and token handoff.
Only its selected provider construction changes: it uses the published shared
OAuth2 role-snapshot constructor and compares that owner's exact retained
selection and profile. No alternative exchange or retry engine is introduced.

After the existing successful exchange and ordinary assertion projection, the
adapter requires the actual wire identity's opaque snapshot evidence and its
original freshness check. Missing evidence fails before handoff. Its exact
policy, provider ID/profile version, issuer, identity endpoint and unchanged
subject must match the configured owner and assertion. The original resource
observation cannot precede the reserved callback observation.

The adapter passes the original canonical timestamp text and resource
observation/cutoff into `sso.NewOAuthRoleSnapshotEvidence`, bound to the exact
retained root proof policy, transaction provider/profile, organization, subject
and mapping version. No timestamp is parsed from another field, inferred from
callback time, rounded, relabelled as an OIDC/SAML assertion or renewed.

The resulting `ProtocolAssertion.RoleSnapshot` retains an exclusive validity
no later than the wire owner's original cutoff and the original reserved
callback cutoff. Root policy-aware assertion validation runs before the same
bounded synchronous token handoff. The handoff's existing final deadline check
still applies; failure requires original-command reconciliation, not code retry.
Ordinary assertions retain absent snapshot evidence and their previous path.

## Authority and proof limits

The identity mapping retains its existing email/display semantics; additional
selected booleans are distinct observations, not identity or privilege updates.
This consumer adds no role replacement, membership, routing, JIT, session,
token-vault or persistence authority. Native role mapping/selection,
current-policy comparison, atomic application and role synchronization remain
separate owners. No named provider guarantee or interoperability is claimed.

Focused offline tests exercise public selection, ordinary construction/start,
configured wire-owner construction, cancellation cleanup, private synthetic
neutral-spec conversion and missing opaque owner-evidence refusal. They do not
mint genuine opaque upstream evidence or execute an exchange. Actual synthetic
transport composition, native execution and role synchronization are separate
unverified acceptance boundaries, not implied by those unit results.
