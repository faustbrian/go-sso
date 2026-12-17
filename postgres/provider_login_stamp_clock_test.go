package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	authv3 "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
)

// These tests pin each SSO sign-in check that reads one clock and judges a
// time the other clock stamped. Each admitted case has the stamp lead the
// reading clock by 100ms, which the check denied before it judged across
// clocks.

const clockLead = 100 * time.Millisecond

var clockStamp = time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)

func TestProviderLoginStampsOrderedAcrossClocks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		later time.Time
		want  bool
	}{
		{"later stamp trails by 100ms", clockStamp.Add(-clockLead), true},
		{"later stamp trails by the maximum lead", clockStamp.Add(-identity.MaximumStampLead), true},
		{"later stamp trails beyond the maximum lead", clockStamp.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"later stamp follows", clockStamp.Add(time.Second), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := providerLoginStampsOrdered(tc.later, clockStamp); got != tc.want {
				t.Fatalf("providerLoginStampsOrdered = %v, want %v", got, tc.want)
			}
		})
	}
}

// provider_login_callback_recipient.go: the database stamped original.Issued.
func TestLinkedProviderRecipientJudgesTheTransactionAcrossClocks(t *testing.T) {
	original := providerLoginStartInput{Issued: clockStamp, Expires: clockStamp.Add(10 * time.Minute)}
	now := clockStamp.Add(-clockLead)
	if !linkedProviderRecipientTimely(now, original, clockStamp.Add(time.Minute)) {
		t.Fatal("a transaction issued 100ms ahead of the application clock was denied")
	}
	if linkedProviderRecipientTimely(clockStamp.Add(-identity.MaximumStampLead-time.Nanosecond), original, clockStamp.Add(time.Minute)) {
		t.Fatal("a transaction issued beyond the maximum lead was admitted")
	}
	// The proof expiry is judged no earlier than the transaction's stamp.
	if linkedProviderRecipientTimely(now, original, clockStamp.Add(-clockLead/2)) {
		t.Fatal("an identity proof expiring before the judged instant was admitted")
	}
	if linkedProviderRecipientTimely(original.Expires, original, original.Expires.Add(time.Minute)) {
		t.Fatal("an expired transaction was admitted")
	}
}

// provider_login_saml_callback_rate_source.go: the database stamped ObservedAt.
func TestSAMLCallbackRateSourceJudgesTheObservationAcrossClocks(t *testing.T) {
	expires := clockStamp.Add(10 * time.Minute)
	if !samlCallbackRateSourceTimely(clockStamp.Add(-clockLead), clockStamp, expires) {
		t.Fatal("a callback observed 100ms ahead of the application clock was denied")
	}
	if samlCallbackRateSourceTimely(clockStamp.Add(-identity.MaximumStampLead-time.Nanosecond), clockStamp, expires) {
		t.Fatal("a callback observed beyond the maximum lead was admitted")
	}
	if samlCallbackRateSourceTimely(clockStamp.Add(20*time.Second), clockStamp, expires) {
		t.Fatal("a callback past its observation window was admitted")
	}
}

// provider_login_saml_callback_admission.go: the database stamped ObservedAt.
func TestSAMLCallbackAdmissionJudgesTheObservationAcrossClocks(t *testing.T) {
	found := providerLoginCallbackLookup{ObservedAt: clockStamp, Row: providerLoginRowIdentity{IssuedAt: clockStamp.Add(-time.Second), ExpiresAt: clockStamp.Add(10 * time.Minute)}}
	at, deadline, live := samlCallbackAdmissionWindow(clockStamp.Add(-clockLead), found)
	if !live || !at.Equal(clockStamp) || !deadline.Equal(clockStamp.Add(20*time.Second)) {
		t.Fatal("a SAML callback observed 100ms ahead of the application clock was denied", at, deadline, live)
	}
	if _, _, live := samlCallbackAdmissionWindow(clockStamp.Add(-identity.MaximumStampLead-time.Nanosecond), found); live {
		t.Fatal("a SAML callback observed beyond the maximum lead was admitted")
	}
	if _, _, live := samlCallbackAdmissionWindow(clockStamp.Add(20*time.Second), found); live {
		t.Fatal("a SAML callback past its observation window was admitted")
	}
}

// provider_login_callback_output.go: the application clock stamped the
// session, the database the output's ObservedAt.
func TestRestoredProviderLoginSessionAdmitsAnObservationLeadingIt(t *testing.T) {
	until := clockStamp.Add(20 * time.Second)
	spec := session.SessionSpec{IssuedAt: clockStamp.Add(-clockLead), Authentication: session.AuthenticationMetadata{Proof: authenticationProofExpiring(until)}}
	if !restoredProviderLoginSessionTimes(spec, providerLoginCallbackOutput{ObservedAt: clockStamp, ValidUntil: until}) {
		t.Fatal("a session issued 100ms before its database observation was denied on restore")
	}
	spec.IssuedAt = clockStamp.Add(-identity.MaximumStampLead - time.Nanosecond)
	if restoredProviderLoginSessionTimes(spec, providerLoginCallbackOutput{ObservedAt: clockStamp, ValidUntil: until}) {
		t.Fatal("a session issued beyond the maximum lead was restored")
	}
}

// provider_login_callback_refusal.go: the application clock stamped
// RefusedAt, the database ObservedAt.
func TestProviderLoginRefusalAdmitsAnObservationLeadingIt(t *testing.T) {
	found := providerLoginCallbackLookup{ObservedAt: clockStamp, Row: providerLoginRowIdentity{IssuedAt: clockStamp.Add(-time.Second), ExpiresAt: clockStamp.Add(10 * time.Minute)}}
	refused := providerLoginCallbackRefusal{ObservedAt: clockStamp, RefusedAt: clockStamp.Add(-clockLead), EvidenceUntil: clockStamp.Add(20 * time.Second)}
	if !validProviderLoginRefusalTimes(refused, found, refused.RefusedAt) {
		t.Fatal("a refusal stamped 100ms before its database observation was denied on restore")
	}
	refused.RefusedAt = clockStamp.Add(-identity.MaximumStampLead - time.Nanosecond)
	if validProviderLoginRefusalTimes(refused, found, refused.RefusedAt) {
		t.Fatal("a refusal stamped beyond the maximum lead was restored")
	}
}

func authenticationProofExpiring(at time.Time) authv3.Proof {
	return authv3.Proof{ExpiresAt: at}
}

// provider_login_callback_verifier.go: the database stamped Input.IssuedAt.
func TestProviderLoginCallbackVerifierAdmitsATransactionLeadingTheClock(t *testing.T) {
	ctx := t.Context()
	c, input, _, _ := providerLoginPayloadFixture(t)
	output, err := c.generate(ctx, input, 1, risk.PreparedAuthenticationAdmission{})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(output)
	restored, err := c.restore(ctx, input, 1, output)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := restored.State.binding.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(bound)
	stored, err := c.openBinding(ctx, input, bound)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(stored.Proof)
	wire, err := restored.State.verifier.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	called := 0
	use := func(context.Context, []byte) error { called++; return nil }
	if err := c.withCallbackVerifier(ctx, stored.Metadata, stored.Metadata.Input.IssuedAt.Add(-clockLead), wire, use); err != nil || called != 1 {
		t.Fatal("a transaction issued 100ms ahead of the application clock was denied its verifier", err)
	}
}

// provider_login_token_vault.go: the application clock stamped ReceivedAt,
// the database the transaction's IssuedAt.
func TestProviderLoginTokensReceivedWhileTheDatabaseLeads(t *testing.T) {
	service, found, command, tokens := providerLoginVaultFixture(t, false)
	prepared, err := service.prepareProviderLoginTokens(context.Background(), found, command, 3, tokens)
	if err != nil {
		t.Fatal(err)
	}
	shift := func(received time.Time) providerLoginPreparedTokens {
		p := prepared
		p.AccessExpiresAt = received.Add(p.AccessExpiresAt.Sub(p.ReceivedAt))
		p.ReceivedAt = received
		return p
	}
	issued := prepared.Input.IssuedAt.UTC()
	if err := service.validateProviderLoginTokenMetadata(shift(issued.Add(-clockLead))); err != nil {
		t.Fatal("tokens received 100ms before the database-stamped transaction were denied", err)
	}
	if err := service.validateProviderLoginTokenMetadata(shift(issued.Add(-identity.MaximumStampLead - time.Nanosecond))); err == nil {
		t.Fatal("tokens received beyond the maximum lead were admitted")
	}
	if err := service.validateProviderLoginTokenMetadata(shift(prepared.Input.ExpiresAt.UTC())); err == nil {
		t.Fatal("tokens received at the transaction expiry were admitted")
	}
}

// provider_login_saml_idp_confirmation_input.go: the application clock
// stamped the pending arrival; the read observes database time.
func TestSAMLIDPPendingConfirmationReadJudgedOnDatabaseTime(t *testing.T) {
	a := samlIDPPendingArrivalForTest()
	for _, tc := range []struct {
		name     string
		database time.Time
		want     bool
	}{
		{"database trails the arrival by 100ms", a.IssuedAt.Add(-clockLead), true},
		{"database trails beyond the maximum lead", a.IssuedAt.Add(-identity.MaximumStampLead - time.Microsecond), false},
		{"database at the arrival expiry", a.ExpiresAt, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := samlIDPPendingObservedWithin(tc.database, a.IssuedAt, a.ExpiresAt); got != tc.want {
				t.Fatalf("confirmation read admitted = %v, want %v", got, tc.want)
			}
		})
	}
}

// The application clock stamps the original local session; member-link
// checks read database time, which may trail those stamps.
func TestProviderLoginSessionLifetimeJudgesApplicationStampsOnDatabaseTime(t *testing.T) {
	original := providerLoginLinkTestSession(t, clockStamp, func(spec *session.SessionSpec) { spec.LastActivityAt = clockStamp })
	for _, tc := range []struct {
		name     string
		database time.Time
		want     bool
	}{
		{"database trails the session by 100ms", clockStamp.Add(-clockLead), true},
		{"database trails beyond the maximum lead", clockStamp.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"database at the idle expiry", clockStamp.Add(time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := providerLoginSessionLifetime(original, tc.database)
			if (err == nil) != tc.want {
				t.Fatalf("session admitted = %v, want %v (%v)", err == nil, tc.want, err)
			}
		})
	}
}

// provider_login_member_link.go possesses: its database-time callers
// (checkPrimary, PrepareRequestKey, requireLinkStartAuthority and
// checkOriginalInWork) pass database time that may trail the session.
func TestProviderLinkPossessionAdmitsDatabaseTimeTrailingTheSession(t *testing.T) {
	wire := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	token, err := session.ParseToken(wire)
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(1, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.Digest(key, "tenant")
	if err != nil {
		t.Fatal(err)
	}
	original := providerLoginLinkTestSession(t, clockStamp, func(spec *session.SessionSpec) {
		spec.Lookup, spec.LastActivityAt = digest, clockStamp
	})
	link := &ProviderLinkConfig{LookupKeys: []session.DigestKey{key}}
	bearer := authentication.NewBearerCredential(wire)
	if !link.possesses(bearer, original, clockStamp.Add(-clockLead)) {
		t.Fatal("database time trailing the session by 100ms denied possession")
	}
	if link.possesses(bearer, original, clockStamp.Add(-identity.MaximumStampLead-time.Nanosecond)) {
		t.Fatal("database time trailing beyond the maximum lead admitted possession")
	}
}

// provider_login_payload.go: the database stamps the member's consent
// instant; the original session was stamped on the application clock.
func TestProviderLoginLinkPayloadAdmitsConsentTrailingTheSession(t *testing.T) {
	for _, tc := range []struct {
		name string
		lead time.Duration
		want bool
	}{
		{"session stamped 100ms after consent", clockLead, true},
		{"session stamped beyond the maximum lead", identity.MaximumStampLead + time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, anonymous, now, _ := providerLoginPayloadFixture(t)
			original := providerLoginLinkTestSession(t, *now, func(spec *session.SessionSpec) {
				spec.LastActivityAt = anonymous.IssuedAt.Add(tc.lead)
			})
			input := providerLoginLinkTestInput(t, anonymous, original, nil)
			_, err := c.generate(context.Background(), input, 1, risk.PreparedAuthenticationAdmission{})
			if (err == nil) != tc.want {
				t.Fatalf("member consent admitted = %v, want %v (%v)", err == nil, tc.want, err)
			}
		})
	}
}
