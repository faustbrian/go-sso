package postgres

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// The issuer stamps a pre-auth flow on its application clock. A consumer that
// judges the browser on database time must not deny the flow because the
// database clock trails that stamp, and must still deny it once ExpiresAt has
// passed on the clock it judges with. A stamp more than
// identity.MaximumStampLead ahead is refused.
func TestProviderLoginBrowserJudgesOnlyTheFlowDeadline(t *testing.T) {
	const origin, callback = "https://app.example.test", "https://app.example.test/sso/complete"
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{
		Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute,
		RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(1, bytes.Repeat([]byte{0xa3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	binding := session.PreAuthBinding{ID: "AQEBAQEBAQEBAQEBAQEBAQ", IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute), Intent: session.PreAuthIntent{
		TenantID: "tenant-a", Action: providerOIDCCallback, Origin: origin, CallbackURL: callback,
		Nonce: [32]byte{1}, Remember: remember, PolicyID: "native-sso-login", PolicyVersion: 1,
	}}
	digest, err := token.PreAuthDigest(key, binding)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: binding, Cookie: digest, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	s := &ProviderLoginService{config: ProviderLoginConfig{TenantID: "tenant-a", PolicyID: "native-sso-login", FlowKeys: []session.DigestKey{key}}, policyVersion: 1}
	browser := ProviderLoginBrowser{FlowID: binding.ID, FlowCookie: authentication.NewBearerCredential(wire), Origin: origin, Network: netip.MustParseAddr("192.0.2.84"), Device: "browser"}
	for _, tc := range []struct {
		name     string
		now      time.Time
		admitted bool
	}{
		{"database trails the issuer stamp", issued.Add(-100 * time.Millisecond), true},
		{"database trails beyond the maximum lead", issued.Add(-identity.MaximumStampLead - time.Nanosecond), false},
		{"database at the issuer stamp", issued, true},
		{"database just before expiry", binding.ExpiresAt.Add(-time.Nanosecond), true},
		{"database at expiry", binding.ExpiresAt, false},
		{"database after expiry", binding.ExpiresAt.Add(time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := s.requireProviderLoginBrowserForAction(flow, tc.now, browser, callback, remember, providerOIDCCallback)
			if (err == nil) != tc.admitted {
				t.Fatalf("admitted=%v, want %v: %v", err == nil, tc.admitted, err)
			}
		})
	}
}
