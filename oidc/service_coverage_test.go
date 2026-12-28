package oidc_test

import (
	"context"
	"encoding"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/oidc"
)

// lapsingClock reads at until lapse is called, then at the custody's end.
type lapsingClock struct {
	mu        sync.Mutex
	at, after time.Time
	lapsed    bool
	afterNext int
}

func (c *lapsingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.afterNext > 0 {
		c.afterNext--
		if c.afterNext == 0 {
			c.lapsed = true
		}
		return c.at
	}
	if c.lapsed {
		return c.after
	}
	return c.at
}

// lapse ends the window now, or after the given number of further reads.
func (c *lapsingClock) lapse(afterReads int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if afterReads == 0 {
		c.lapsed = true
		return
	}
	c.afterNext = afterReads
}

func completeSignin(t *testing.T, f *signinFixture) (sso.ProtocolAssertion, error) {
	t.Helper()
	svc, err := oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	body := f.body(signinState, f.config.Profile.Issuer)
	assertion, err := svc.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: body, MaximumBytes: 4096})
	if body.closes != 1 {
		t.Fatal("the callback payload was not closed")
	}
	return assertion, err
}

func mappingFor(t *testing.T, email, verified, name string) sso.AttributeMapping {
	t.Helper()
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 4, SubjectClaim: "sub", EmailClaim: email, VerifiedEmailClaim: verified, DisplayNameClaim: name})
	if err != nil {
		t.Fatal(err)
	}
	return mapping
}

// New refuses every configuration it could not complete: a non-sub subject,
// UserInfo without a transport, a reserved policy claim and callback custody
// outside its bounded window.
func TestNewRefusesUncompletableSigninConfiguration(t *testing.T) {
	userInfo, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{"email"}})
	if err != nil {
		t.Fatal(err)
	}
	foreignSubject, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 4, SubjectClaim: "oid", EmailClaim: "email"})
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*oidc.Config){
		"foreign generation":           func(c *oidc.Config) { c.CredentialGeneration = 4 },
		"subject is not sub":           func(c *oidc.Config) { c.Mapping = foreignSubject },
		"one claim mapped twice":       func(c *oidc.Config) { c.Mapping = mappingFor(t, "email", "", "email") },
		"reserved mapped claim":        func(c *oidc.Config) { c.Mapping = mappingFor(t, "email", "", "nonce") },
		"verified without email":       func(c *oidc.Config) { c.Mapping = mappingFor(t, "", "email_verified", "") },
		"userinfo without a transport": func(c *oidc.Config) { c.UserInfo, c.HTTPClient = userInfo, nil },
		"reserved policy claim":        func(c *oidc.Config) { c.AdditionalClaims = []string{"nonce"} },
		"no key set":                   func(c *oidc.Config) { c.KeySet = nil },
		"observed in the future":       func(c *oidc.Config) { c.Callback.ObservedAt = signinNow.Add(time.Second) },
		"custody over 20 seconds":      func(c *oidc.Config) { c.Callback.ValidUntil = c.Callback.ObservedAt.Add(21 * time.Second) },
		"custody past the capability":  func(c *oidc.Config) { c.CapabilityExpiresAt = signinNow.Add(5 * time.Second) },
	} {
		f := newSigninFixture(t, signinClaims())
		mutate(&f.config)
		if svc, err := oidc.New(f.config); svc != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal(name, "was constructed", err)
		}
	}
}

// Start refuses a redirect whose capability closed while it was rendered.
func TestStartRefusesACapabilityThatClosesWhileRendering(t *testing.T) {
	f := newSigninFixture(t, signinClaims())
	clock := &lapsingClock{at: signinNow, after: f.config.CapabilityExpiresAt}
	f.config.Clock = clock
	svc, err := oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	clock.lapse(1)
	result, err := svc.Start(t.Context(), sso.ProtocolStartCommand{Transaction: f.config.Transaction, Provider: sso.Provider{
		ID: "provider", OrganizationID: "org", Protocol: "oidc", Version: 9, MappingVersion: 4, Enabled: true,
	}})
	if !errors.Is(err, sso.ErrInvalidInput) || result.Redirect.String() != "" {
		t.Fatal("a redirect outlived its capability", err)
	}
}

// cancellingQuery cancels the caller as its bytes are read.
type cancellingQuery struct {
	io.Reader
	cancel context.CancelFunc
}

func (q cancellingQuery) Read(p []byte) (int, error) { q.cancel(); return q.Reader.Read(p) }
func (cancellingQuery) Close() error                 { return nil }

// Complete refuses a missing payload or zero byte budget, and a caller that
// cancels while the callback is read, before any secret is borrowed.
func TestCompleteRefusesUnreadableCallbacksBeforeSecrets(t *testing.T) {
	f := newSigninFixture(t, signinClaims())
	svc, err := oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a missing payload was completed", err)
	}
	body := f.body(signinState, "https://issuer.example")
	if _, err := svc.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: body, MaximumBytes: 0}); !errors.Is(err, sso.ErrInvalidInput) || body.closes != 1 {
		t.Fatal("a zero byte budget was read", err)
	}
	f = newSigninFixture(t, signinClaims())
	if svc, err = oidc.New(f.config); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	payload := cancellingQuery{Reader: f.body(signinState, "https://issuer.example"), cancel: cancel}
	if _, err := svc.Complete(ctx, sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: payload, MaximumBytes: 4096}); !errors.Is(err, context.Canceled) {
		t.Fatal("a callback read after cancellation was completed", err)
	}
	if f.borrows.Load() != 0 || f.requests.Load() != 0 {
		t.Fatal("an unreadable callback borrowed secrets or exchanged")
	}
}

// The secret borrower's contract: an exchange that started is unsettled
// whenever the borrower lends twice or fails afterward; a borrower that never
// lends is unavailable; a malformed verifier, a failed provider build or a
// lapsed admission refuses before the exchange.
func TestExchangeHonorsTheSecretBorrowerContract(t *testing.T) {
	for _, tc := range []struct {
		name     string
		borrow   func(*signinFixture, *lapsingClock) func(context.Context, func([]byte, []byte) error) error
		want     error
		requests int32
	}{
		{"lends twice", func(*signinFixture, *lapsingClock) func(context.Context, func([]byte, []byte) error) error {
			return func(_ context.Context, use func([]byte, []byte) error) error {
				if err := use([]byte("installed-client-secret"), []byte(signinVerifier)); err != nil {
					return err
				}
				if err := use([]byte("installed-client-secret"), []byte(signinVerifier)); !errors.Is(err, sso.ErrConflict) {
					return fmt.Errorf("a second lend was accepted: %w", err)
				}
				return nil
			}
		}, oidc.ErrExchangeUnsettled, 1},
		{"fails after the exchange", func(*signinFixture, *lapsingClock) func(context.Context, func([]byte, []byte) error) error {
			return func(_ context.Context, use func([]byte, []byte) error) error {
				if err := use([]byte("installed-client-secret"), []byte(signinVerifier)); err != nil {
					return err
				}
				return errors.New("custody write failed")
			}
		}, oidc.ErrExchangeUnsettled, 1},
		{"never lends", func(*signinFixture, *lapsingClock) func(context.Context, func([]byte, []byte) error) error {
			return func(context.Context, func([]byte, []byte) error) error { return nil }
		}, sso.ErrUnavailable, 0},
		{"malformed verifier", func(*signinFixture, *lapsingClock) func(context.Context, func([]byte, []byte) error) error {
			return func(_ context.Context, use func([]byte, []byte) error) error {
				return use([]byte("installed-client-secret"), []byte("short"))
			}
		}, nil, 0},
		{"provider cannot be built", func(*signinFixture, *lapsingClock) func(context.Context, func([]byte, []byte) error) error {
			return func(_ context.Context, use func([]byte, []byte) error) error {
				return use(nil, []byte(signinVerifier))
			}
		}, nil, 0},
		{"admission lapses before lending", func(_ *signinFixture, clock *lapsingClock) func(context.Context, func([]byte, []byte) error) error {
			return func(_ context.Context, use func([]byte, []byte) error) error {
				clock.lapse(0)
				return use([]byte("installed-client-secret"), []byte(signinVerifier))
			}
		}, sso.ErrForbidden, 0},
		{"admission lapses while the provider is built", func(_ *signinFixture, clock *lapsingClock) func(context.Context, func([]byte, []byte) error) error {
			return func(_ context.Context, use func([]byte, []byte) error) error {
				clock.lapse(1)
				return use([]byte("installed-client-secret"), []byte(signinVerifier))
			}
		}, sso.ErrForbidden, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSigninFixture(t, signinClaims())
			clock := &lapsingClock{at: signinNow, after: f.config.Callback.ValidUntil}
			f.config.Clock = clock
			f.config.Callback.UseSecrets = tc.borrow(f, clock)
			assertion, err := completeSignin(t, f)
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) || tc.want == nil && errors.Is(err, oidc.ErrExchangeUnsettled) {
				t.Fatal("unexpected borrower outcome", err)
			}
			if assertion.ProviderSubject != "" || f.requests.Load() != tc.requests || f.hooks.Load() != 0 {
				t.Fatal("a broken borrower produced identity, exchanged unexpectedly or reached token handoff", f.requests.Load())
			}
		})
	}
}

// A mapping that selects only the subject completes with no attributes.
func TestCompleteWithOnlyTheSignedSubject(t *testing.T) {
	f := newSigninFixture(t, signinClaims())
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 4, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	f.config.Mapping = mapping
	assertion, err := completeSignin(t, f)
	if err != nil || assertion.ProviderSubject != "signed-subject-9" || len(assertion.Attributes) != 0 || f.hooks.Load() != 1 {
		t.Fatal("a subject-only mapping did not complete", err)
	}
}

// A signed claim value the native attribute contract refuses leaves the
// exchange unsettled, never a partial assertion or a token handoff.
func TestHandoffRefusesAnUnrepresentableSignedClaim(t *testing.T) {
	claims := signinClaims()
	claims["name"] = "display\x00name"
	f := newSigninFixture(t, claims)
	assertion, err := completeSignin(t, f)
	if !errors.Is(err, oidc.ErrExchangeUnsettled) || assertion.ProviderSubject != "" || f.requests.Load() != 1 || f.hooks.Load() != 0 {
		t.Fatal("an unrepresentable signed claim reached the token sink", err)
	}
}

// lapsingKeys ends the custody window while the signed ID token is verified,
// after the exchange returned and before the handoff.
type lapsingKeys struct {
	inner oauth.SigningKeySet
	clock *lapsingClock
}

func (l lapsingKeys) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	l.clock.lapse(0)
	return l.inner.VerifySignature(ctx, token)
}

// An exchange whose custody lapsed before the handoff is unsettled and never
// reaches the token sink.
func TestHandoffRefusesAfterCustodyLapses(t *testing.T) {
	f := newSigninFixture(t, signinClaims())
	clock := &lapsingClock{at: signinNow, after: f.config.Callback.ValidUntil}
	f.config.Clock = clock
	f.config.KeySet = lapsingKeys{inner: f.config.KeySet, clock: clock}
	assertion, err := completeSignin(t, f)
	if !errors.Is(err, oidc.ErrExchangeUnsettled) || assertion.ProviderSubject != "" || f.requests.Load() != 1 || f.hooks.Load() != 0 {
		t.Fatal("a lapsed custody reached the token sink", err)
	}
}

// The durable token version the sink returns is bound to the original
// tenant, command and credential generation, or the exchange is unsettled.
func TestHandoffBindsTheDurableTokenVersion(t *testing.T) {
	spec := sso.TokenVersionSpec{
		TenantID: "tenant", OrganizationID: "org", ProviderID: "provider", ProviderSubject: "signed-subject-9",
		CommandID: "AgICAgICAgICAgICAgICAg", CredentialGeneration: 3, Version: 1, Purpose: sso.EnterpriseTokenPurpose,
	}
	for name, mutate := range map[string]func(*sso.TokenVersionSpec){
		"bound":              func(*sso.TokenVersionSpec) {},
		"foreign tenant":     func(s *sso.TokenVersionSpec) { s.TenantID = "other-tenant" },
		"foreign command":    func(s *sso.TokenVersionSpec) { s.CommandID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"foreign generation": func(s *sso.TokenVersionSpec) { s.CredentialGeneration = 4 },
		"foreign subject":    func(s *sso.TokenVersionSpec) { s.ProviderSubject = "other-subject" },
		"foreign org":        func(s *sso.TokenVersionSpec) { s.OrganizationID = "other-org" },
		"foreign provider":   func(s *sso.TokenVersionSpec) { s.ProviderID = "other-provider" },
	} {
		t.Run(name, func(t *testing.T) {
			s := spec
			mutate(&s)
			reference, err := sso.NewTokenVersion(s)
			if err != nil {
				t.Fatal(err)
			}
			f := newSigninFixture(t, signinClaims())
			f.config.Callback.AcceptTokens = func(context.Context, oidc.CallbackEvidence, oauth.TokenSet) (sso.TokenVersion, error) {
				f.hooks.Add(1)
				return reference, nil
			}
			assertion, err := completeSignin(t, f)
			if name == "bound" {
				if err != nil || assertion.TokenReference != reference {
					t.Fatal("the bound token version was not referenced", err)
				}
				return
			}
			if !errors.Is(err, oidc.ErrExchangeUnsettled) || assertion.ProviderSubject != "" {
				t.Fatal("a foreign token version was referenced", err)
			}
		})
	}
}

// The configuration and service never reach logs or text encodings.
func TestServiceDiagnosticsAreRedacted(t *testing.T) {
	for _, value := range []any{oidc.Config{}, oidc.Service{}} {
		if text := value.(slog.LogValuer).LogValue().String(); !strings.HasSuffix(text, "(redacted)") {
			t.Fatal("a log value was not redacted", text)
		}
		if data, err := value.(encoding.TextMarshaler).MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) || data != nil {
			t.Fatal("a text encoding was produced", err)
		}
	}
}
