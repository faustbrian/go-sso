# Changelog

## Unreleased

- Add the 84 v1 per-operation error variants for the 21 sso operations,
  generated from the v1 contract by `scripts/generate-v1-errors.rb`. Each
  message is its stable v1 identity. `errors.Is` matches a variant against its
  class error and legacy sentinel; unknown-completion variants match
  `identity.UnknownCommitError`. Variants never match a sibling operation's.

- Add the v1 typed errors `ConflictError`, `InvalidArgumentError`,
  `UnauthorizedError` and `UnavailableError` (with bounded `RetryAfter`).
  `errors.Is` matches each against `ErrConflict`, `ErrInvalidInput`,
  `ErrForbidden` and `ErrUnavailable` in both directions, so existing callers
  keep working. `ErrThrottled` also matches `UnavailableError`, v1's class
  for retryable throttling. Legacy sentinels match through `errors.Is` only:
  `errors.As(ErrUnavailable, &UnavailableError{})` is false.

- Add the storage-neutral `identity.sso.break-glass.issue` contract:
  `BreakGlassIssueRequest`, `BreakGlassIssueResult`, the reveal-once
  `BreakGlassCredential` and `ValidateBreakGlassReason`. The grant lifetime
  stays adapter-owned.

- Add the storage-neutral `identity.sso.enforcement.update` contract,
  `EnforcementUpdateRequest` and `EnforcementUpdateResult`. Required mode needs
  one provider and one canonical domain; disabled mode accepts neither.
  Recovery exclusions are never caller-supplied.

- Add the closed static SAML provider-update profile,
  `NewStaticSAMLProviderConfiguration`, carrying only the IdP HTTP-Redirect
  endpoint. Entity ID, pinned IdP certificates, SP keys, origin and domains
  remain owned by the registered provider.

- Add explicit enabled-provider no-overlap credential rotation policy.
  Existing disabled-provider validation remains unchanged; active native
  cutover and generation fencing require a separately selected consumer.

- Add explicit registration validation for selected OAuth2 role-snapshot
  policy while retaining ordinary registration profile rejection and framing.

- Add distinct opt-in SAML metadata-document ingress with an exact approved
  digest and bound provider context. Keep generic credential references closed
  to this purpose; parsing, overlap validation and native refresh remain separate.

- Define an optional explicit authenticated identity-endpoint role-snapshot
  policy and immutable bound freshness evidence for generic OAuth2 consumers.
  Preserve unselected OAuth2 and existing OIDC/SAML assertion validation; this
  root contract neither authenticates an endpoint nor applies role changes.

- Retain optional redacted process-local DNS/HTTPS method and engine result
  counters without changing ownership or admission.

- Add immutable optional bounded OIDC UserInfo policy and distinct mapped
  attribute provenance. Explicit selection admits only the same-issuer
  ID-token/UserInfo pair; default single-source validation remains unchanged.

- Define safe initial native domain challenge, publication and keyed verification
  projections with an optional exact installed provider/version binding.

- Allow static enterprise OAuth2 registration to pin client-secret Basic
  authentication. Omitted selection retains the original Post profile.

- Run CI with this repository's own `scripts/check.sh` and standard tools
  pinned in `tools/go.mod`: `go vet`, race-enabled tests, glippy,
  govulncheck, gitleaks and a fuzz smoke, plus a manually started job for the
  PostgreSQL integration tests. The repository no longer
  depends on go-library-tools; `.golib.yaml`, `modules.json`, `packages.json`,
  the Makefile and the cspell setup are removed.

- Validate explicit static SAML registration configuration before command
  admission, without changing direct registration or native DER validation.

- Validate static OAuth2 registration configuration before command admission.
  Direct registration still requires the original command, organization, and
  retry key.

- Define an endpoint-only static OAuth2 update configuration. It cannot change
  provider identity, proof policy, domain custody, or credentials.

- Add the exact-version request and redacted cascade result for provider
  deletion. These Go types do not enable the deletion command or install a
  route. The result distinguishes local denial from completed cleanup.

- Preserve exact `required` organization enforcement policy metadata alongside
  `disabled`, without enabling enforcement or adding a required-mode writer.

- Define the exact named recovery administrator, organization policy revision
  and confirmed TOTP generation binding for enforcement admission.

- Define the explicit disabled organization enforcement policy and its own
  revision without enabling forced sign-in or inventing an absent policy.

- Bind directory User admission to its exact source revision and distinct
  child receipt without selecting policy or changing existing Group-only
  and deprovisioning batch commitments. Unknown admission outcomes retain
  the original checkpoint until reconciliation.

- Bind directory User deprovisioning to the exact source revision and
  its own child receipt. Existing Group-only batch commitments and
  checkpoints stay unchanged.

- Retain the observed prefix of an interrupted directory batch without
  assigning a checkpoint or treating an unobserved child as rolled back.
  The complete-result constructor still requires every original receipt.

- Expose the validated directory batch commitment used by checkpoint
  settlement so native storage can retain exact in-flight batch identity.
  A commitment alone is not authority to write or move a cursor.

- Add bounded directory group-member batch and checkpoint contracts. The
  checkpoint binds the connection and ordered child IDs; an unresolved child
  prevents advancement without losing settled siblings. Native admission and
  durable cursor persistence remain separate.

- Define a bounded SAML IdP certificate pin-set bundle and a dedicated
  encrypted rotation purpose without changing the SP signing generation.

- Preserve the explicitly selected SAML protocol in bounded provider-route
  evidence without granting permission to start a browser transaction.

- Add a distinct, bounded SAML SP-signer readiness checkpoint for native
  provider activation without granting domain, configuration, or key authority.

- Define a SAML SP-signing purpose for the encrypted credential-rotation
  reference, distinct from client secrets, and a local signer-validation port.

- Define a local SAML registration validation port. Composition can select the
  optional wire implementation without introducing it into persistence modules.

- Add bounded, SSO-owned explicit SAML registration intent and detach the
  pinned certificate input. The native owner still validates certificates,
  authorizes the command and persists the disabled provider. The request
  does not accept an SP callback URL or enable login.

- Preserve exact configured SAML IdP entity IDs as assertion claim provenance.
  Existing OIDC and OAuth issuer checks and explicit trust flags are unchanged.

- Add the immutable enterprise token refresh request. It binds one exact
  grant version to a caller retry key without exposing either implicitly.

- Add immutable enterprise grant revocation input bound to the original token
  version and exact retry key. It carries no provider endpoint or access proof.

- Define the shared enterprise protocol adapter and its original-transaction
  projection. Validate exact provider and credential generation, preserve the
  resolved session policy and enforce original redirect expiry without giving
  protocol modules reservation, storage or session authority.

- Retain the exact OIDC or OAuth 2.0 protocol in bounded domain-route
  evidence. Existing OIDC constructors and bindings remain compatible;
  one selection cannot mix evidence from different protocols.

- Bind static OAuth 2.0 client-secret ingress and enablement checkpoints to
  the exact `oauth2` protocol. Existing OIDC envelope bindings and the OIDC
  checkpoint constructor are unchanged. Native adapters still own admission.

- Add storage-neutral enterprise OAuth registration intent and identity proof
  policy. Add bounded OIDC/OAuth assertion observations and opaque enterprise
  token correlation without exposing provider tokens. These values do not
  enable OAuth registration, callback exchange or vault access by themselves.

- Add storage-neutral `SigninStartRequest`, `SigninStartResult` and opaque
  immutable `LoginIntent` values. Shape validation preserves exact HTTPS
  callbacks, the original command/key and a resolved session remember policy;
  callback allowlists and current authority remain native responsibilities.
  Formatting and structured logs redact these values, and implicit JSON/text
  serialization fails closed. No callable login or protocol flow is added.

- Add separate storage-neutral provider-disable request/result values and an
  immutable, provider/version-bound drain-or-revoke selector. Shape validation
  rejects inconsistent bindings, exhausted versions and malformed bounded
  reasons; implicit request/disposition disclosure fails closed. These values
  add no callable disable operation or transaction-cleanup evidence.

- Add a typed opt-in SSO discovery service that accepts exact DNS or plain
  email input and projects only the safe provider choice. The trusted owner
  receives only the DNS domain and must establish abuse and route authority.

- Add bounded native domain-route input, deterministic provider selection, and
  redacted snapshots tied to the original organization proof and expiry.

- Add a separate storage-neutral `ProviderEnableRequest` and result, exact
  organization-owned domain-proof checkpoint and immutable enablement-only
  credential checkpoint. Shape validation binds owners, versions and original
  UTC-microsecond credential lifetimes of at most 20 seconds without granting
  current authority; implicit request/checkpoint disclosure fails closed.

- Add a separate storage-neutral disabled-OIDC credential-rotation request and
  result, explicit no-overlap policy and redacting encrypted-reference value.
  References authenticate exact context-bound envelope custody without exposing
  plaintext; native credential writes require their own current trusted
  ingress and fresh credentials-policy admission.

- Add the closed non-secret static-OIDC `ProviderUpdateRequest` and result
  contracts, preserving provider identity and subject-mapping compatibility
  without credentials, enablement, discovery requests or routing semantics.

- Add explicit opt-in HTTPS well-known domain challenges and method-bound
  observations through the existing organization-owned proof transition.
  Existing DNS constructors and request/config literal shapes remain unchanged;
  original retries and unknown recovery never repeat external observation.

- Require 1 through 128 canonical distinct pending domains for provider
  registration; domainless registration is unsupported.
- Add immutable explicit static-OIDC metadata and flat attribute-mapping values,
  with credential-free disabled-provider registration and safe read request and
  result contracts. Registration never verifies domains or enables sign-in.
- Add an experimental DNS-only domain challenge workflow bound to current
  organization authority, existing capabilities and explicit SSO policy.
- Keep domain proof commits and current reads in the organization owner;
  recover original ambiguous attempts without repeating DNS or inferring
  rollback from an absent/denied command lookup.
