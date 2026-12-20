# Explicit SP flow without wire RelayState

Select `StaticSAMLLoginProfile.OmitRelayState = true` for a deployment that
requires SP-initiated login without wire RelayState. Zero preserves the existing
emitted-relay profile. The selection participates in the immutable profile
digest and original encrypted start/binding inputs; omitted false fields retain
legacy encoding. Keep the original selection available for pending transactions.

Only the outbound wire handle is omitted. The original internal state, one-use
capability, signed AuthnRequest, acknowledged native start and exact-ACS
frontchannel browser cookie remain required. No extra state table or migration
is installed. The existing unique original start command index supplies a
bounded candidate lookup from the parser's unverified `InResponseTo` hint.

The original native owner still authenticates retained ciphertext, current
tenant/provider/version, installed issuer/signing pins, exact ACS, original
request, browser cookie, organization/domain authority and expiry. It consumes
the original capability, browser and Response/Assertion replay pair atomically
with the linked session and existing audit/outbox effects. A hint is never
authority. The quota lookup is read-only and completion repeats protected checks.

Default flows do not accept stripped RelayState. Selected omitted mode rejects
any supplied relay value; it does not fall back between modes. The separate
IdP-initiated profile is unchanged. Normal session/CSRF cookies remain SameSite
Lax; the separate five-minute exact-path frontchannel cookie remains Secure,
HttpOnly and SameSite None. Existing unknown/noncommitted recovery semantics
remain authoritative and never disclose a session without fresh acknowledgment.
