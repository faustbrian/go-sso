package oauth2_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/oauth2"
)

// Each refusal of New stands on its own: a configuration that breaks exactly
// one of the profile, proof, mapping or callback custody bindings is refused,
// with every other binding intact.
func TestNewRefusesEachBindingAlone(t *testing.T) {
	for name, mutate := range map[string]func(*testing.T, *adapterFixture){
		"identity proof unset":    func(_ *testing.T, f *adapterFixture) { f.config.IdentityProof = sso.IdentityProofPolicy{} },
		"attribute mapping unset": func(_ *testing.T, f *adapterFixture) { f.config.Mapping = sso.AttributeMapping{} },
		"profile version differs": func(_ *testing.T, f *adapterFixture) { f.config.Profile.Profile.Version++ },
		"profile redirect differs": func(_ *testing.T, f *adapterFixture) {
			f.config.Profile.Profile.RedirectURI = "https://identity.example.com/oauth/other"
		},
		"proof issuer differs": func(t *testing.T, f *adapterFixture) {
			proof, err := sso.NewIdentityProofPolicy(sso.IdentityProofPolicySpec{Version: 2, Issuer: "https://other.example", SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailBooleanClaim})
			if err != nil {
				t.Fatal(err)
			}
			f.config.IdentityProof = proof
		},
		"mapping version differs": func(t *testing.T, f *adapterFixture) {
			mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 5, SubjectClaim: "stable_id", EmailClaim: "mail", DisplayNameClaim: "nickname", VerifiedEmailClaim: "mail_verified"})
			if err != nil {
				t.Fatal(err)
			}
			f.config.Mapping = mapping
		},
		"mapping subject differs": func(t *testing.T, f *adapterFixture) {
			mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 4, SubjectClaim: "other_id", EmailClaim: "mail", DisplayNameClaim: "nickname", VerifiedEmailClaim: "mail_verified"})
			if err != nil {
				t.Fatal(err)
			}
			f.config.Mapping = mapping
		},
		"boolean verification without an email": func(t *testing.T, f *adapterFixture) {
			f.config.Mapping = mappingFor(t, "", "mail_verified", "nickname")
		},
		"no secret borrower": func(_ *testing.T, f *adapterFixture) { f.config.Callback.UseSecrets = nil },
		"no token acceptor":  func(_ *testing.T, f *adapterFixture) { f.config.Callback.AcceptTokens = nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newAdapterFixture(t)
			if _, err := oauth2.New(f.config); err != nil {
				t.Fatal("the unmodified fixture was refused", err)
			}
			mutate(t, f)
			if svc, err := oauth2.New(f.config); svc != nil || !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatal("a configuration with one broken binding was constructed", err)
			}
		})
	}
}

// A clock that reads before the callback was observed, after the exchange,
// leaves the exchange unsettled even though the evidence has not expired.
func TestCompleteRefusesAClockBeforeTheObservedCallback(t *testing.T) {
	f := newAdapterFixture(t)
	clock := &lapsingClock{at: fixtureNow(f), after: f.config.Callback.ObservedAt.Add(-time.Millisecond)}
	f.config.Clock = clock
	original := f.config.Callback.UseSecrets
	f.config.Callback.UseSecrets = func(ctx context.Context, use func([]byte, []byte) error) error {
		err := original(ctx, use)
		clock.lapse(0)
		return err
	}
	assertion, err := complete(t, f)
	if !errors.Is(err, oauth2.ErrExchangeUnsettled) || assertion.ProviderSubject != "" || f.posts.Load() != 1 || f.handoffs.Load() != 0 {
		t.Fatal("a clock before the observed callback reached the token sink", err)
	}
}

// The callback budget is the wire parser's bound: a payload of exactly
// 3*MaxCodeBytes+16 KiB bytes reaches the parser, and one byte more is
// refused before parsing. A payload filling the caller's own budget is
// refused, since the reader may hold more.
func TestCompleteBoundsTheCallbackPayload(t *testing.T) {
	bound := func(f *adapterFixture) int { return 3*f.config.Profile.Profile.MaxCodeBytes + 16*1024 }
	for name, tc := range map[string]struct {
		size   func(*adapterFixture) int
		budget func(*adapterFixture, int) uint64
		parsed bool
	}{
		"at the wire bound":   {bound, func(*adapterFixture, int) uint64 { return 1 << 30 }, true},
		"past the wire bound": {func(f *adapterFixture) int { return bound(f) + 1 }, func(*adapterFixture, int) uint64 { return 1 << 30 }, false},
		"filling the budget":  {func(*adapterFixture) int { return 64 }, func(_ *adapterFixture, n int) uint64 { return uint64(n) }, false},
		"inside the budget":   {func(*adapterFixture) int { return 64 }, func(_ *adapterFixture, n int) uint64 { return uint64(n) + 1 }, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAdapterFixture(t)
			svc, err := oauth2.New(f.config)
			if err != nil {
				t.Fatal(err)
			}
			n := tc.size(f)
			body := &countedBody{Reader: strings.NewReader(strings.Repeat("a", n))}
			_, err = svc.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: body, MaximumBytes: tc.budget(f, n)})
			var wire *oauth.Error
			if reached := errors.As(err, &wire) && wire.Kind() == oauth.InvalidInput; reached != tc.parsed {
				t.Fatalf("a %d-byte payload reached the wire parser: %t, error %v", n, reached, err)
			}
			if !tc.parsed && !errors.Is(err, sso.ErrInvalidInput) {
				t.Fatal("an oversized payload was not refused as invalid input", err)
			}
			if f.borrows.Load() != 0 {
				t.Fatal("an unparseable payload borrowed secrets")
			}
		})
	}
}

// A borrower that panics before lending leaves no exchange behind, so the
// completion is unavailable rather than unsettled.
func TestCompleteRecoversABorrowerPanicBeforeTheExchange(t *testing.T) {
	f := newAdapterFixture(t)
	f.config.Callback.UseSecrets = func(context.Context, func([]byte, []byte) error) error {
		panic("custody store failed")
	}
	assertion, err := complete(t, f)
	if !errors.Is(err, sso.ErrUnavailable) || errors.Is(err, oauth2.ErrExchangeUnsettled) || assertion.ProviderSubject != "" || f.posts.Load() != 0 {
		t.Fatal("a panicking borrower was not reported as unavailable", err)
	}
}

// Only the configured verification claim, under a boolean proof, verifies
// the email: a later boolean in another selected claim does not.
func TestCompleteVerifiesTheEmailOnlyFromItsClaim(t *testing.T) {
	f := newAdapterFixture(t)
	f.identityBody = `{"stable_id":"subject-9","mail":"person@example.com","mail_verified":false,"nickname":true}`
	assertion, err := complete(t, f)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, attribute := range assertion.Attributes {
		spec, err := attribute.Spec()
		if err != nil {
			t.Fatal(err)
		}
		if spec.Name == "mail" {
			found = true
			if spec.Verified || spec.Authoritative || spec.Presence != sso.AttributeValue {
				t.Fatal("a boolean display claim verified the email")
			}
		}
	}
	if !found {
		t.Fatal("the email was not projected")
	}
}
