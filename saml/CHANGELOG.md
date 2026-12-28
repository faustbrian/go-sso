# Changelog

## Unreleased

- `LocalRevocation` now redacts its Format and LogValue output and refuses
  JSON and text encodings with `ErrSensitiveSerialization`, because its
  `SessionID` is a live Identity session ID. Comparison and `Validate` are
  unchanged.

- Add `ImportSubmittedIDPMetadata` for a document an authenticated administrator
  submitted directly. It uses the exact bytes' SHA-256 and the entityID the root
  EntityDescriptor declares, applies every `ImportIDPMetadata` rule, and returns
  the digest so callers can pin it.

- Include the exact signed authentication-context observation in detached login
  evidence for selected native consumers, with shared bounded URI validation.

- Preserve the complete ordered local-revocation set in redacted, causal errors
  from inbound signed IdP LogoutRequest processing, without selecting sessions
  or changing their authoritative known/unknown outcomes.

- Retain exact local revocation outcomes in redacted, causal SP logout errors.
  Distinguish invalid requests rejected before local-session selection without
  fabricating a session or revocation version.

- Expose bounded, explicitly unverified POST InResponseTo lookup for an opted-in
  SP flow without wire RelayState. It supplies no trust or login authority.

- Select an immutable closed NameID-format policy for SP and IdP login without
  rewriting the signed subject. Default emailAddress/persistent admission stays
  unchanged; selected policy serialization preserves its exact allowlist.

- Add immutable, opt-in exact authentication-context matching for both login
  profiles. Expose the signed class reference without inferring local factors,
  authentication strength or freshness; defaults and replay ownership remain
  unchanged.

- Accept multiple signed audience values and audience restrictions in both
  login profiles when every restriction permits the exact configured SP
  entity ID. Preserve the existing signature, XML, binding and expiry checks.

- Expose the authenticated Assertion IssueInstant and support opt-in, exact
  boolean role observations. The protocol adapter does not assign roles or
  infer trust from those observations.

- Implement the SSO protocol adapter for a single original SP SAML
  transaction. Sign its retained Redirect request and complete a bounded
  POST with mapped observations and optional detached replay evidence.

- Add opt-in signed SAML assertion mapping for SP and IdP-initiated login.
  Return the exact NameID, issuer and selected scalar observations, preserving
  absent, nil and empty values without granting email, membership or role trust.

- Preserve an installed URN IdP identifier in signed LogoutRequests. The
  browser redirect destination still requires the same approved HTTPS URL.

- Add the comparable local-session revocation projection with distinct
  committed, not-committed and unknown outcomes. Validation preserves the exact
  bounded session identity and does not establish authority or persistence.

- Sign outbound HTTP-POST LogoutResponse messages for the approved IdP
  response destination. Preserve the original request correlation and selected
  Success or PartialLogout status without exposing signing material.

- Verify signed inbound HTTP-POST LogoutRequest and LogoutResponse as
  different message types. A response exposes its signed correlation and
  status, never a subject or session selector.

- Discover the distinct approved IdP logout destinations and optionally
  advertise the SP's canonical POST-only Single Logout endpoint.

- Sign an outbound SP LogoutRequest with the fixed HTTP-Redirect profile.
  Preserve the authenticated NameID and require its correlated SessionIndex.
  Both login verifiers can return the exact signed logout subject context
  without changing the existing login evidence contract.

- Add opt-in SP metadata export for an installed IdP-initiated SAML
  destination. The extra exact HTTP-POST ACS is non-default; ordinary SP
  metadata continues to advertise only its existing default ACS.

- Add a distinct signed IdP-initiated POST verifier that requires an exact
  derived destination, no request correlation fields, and a short signed
  issue-time window. It returns detached evidence and does not enable login.

- Fetch approved IdP metadata over bounded, direct HTTPS before importing the
  exact digest-pinned document. No automatic redirect, trust update or activation.

- Import bounded offline IdP metadata only when its exact entity and raw
  SHA-256 digest match separate approval. Return detached explicit Redirect
  registration inputs, with exclusive entity/role expiry checks and no trust
  discovery, metadata fetching, provider activation or certificate-time claim.

- Project the exact public signing certificate and original exclusive expiry
  from a validated active SP signing credential bundle. The returned DER is
  detached from secret storage; no private key or provider authority is exposed.

- Sign an original AuthnRequest directly with a validated SP signing credential
  bundle without exporting its parsed private key. Return the certificate's
  original exclusive expiry for transaction fencing; the caller retains
  ownership of clearing the plaintext bundle.

- Add a bounded versioned plaintext codec for a validated two-prime RSA SP signing key
  and matching active certificate. Callers must seal and clear the returned
  bytes; validation returns the certificate's original exclusive expiry and
  does not establish trust chains, provider authority or activation.

- Add stateless validation of selected IdP entity, Redirect endpoint and pinned
  signing certificates for protocol-neutral provider registration composition.
  It shares the response certificate policy without granting provider authority
  or checking wall-clock certificate validity.

- Validate a signed SP-initiated HTTP-POST Response and its exact signed
  Assertion against pinned IdP certificates and the original request. Return
  a selected NameID and the replay ID pair without issuing a session.

- Add signed SP-initiated AuthnRequest rendering and SP metadata export for a
  configured HTTP-POST assertion consumer endpoint. This does not enable
  receiving SAML responses or issuing identity sessions.
