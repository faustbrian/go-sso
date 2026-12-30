package oidc_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/oidc"
)

// New refuses a transaction that was never bound by NewLoginTransaction even
// when every exported field and the expected generation match it.
func TestNewRefusesAnUnboundTransaction(t *testing.T) {
	f := newSigninFixture(t, signinClaims())
	tx := f.config.Transaction
	f.config.Transaction = sso.LoginTransaction{
		TenantID: tx.TenantID, ID: tx.ID, ProviderID: tx.ProviderID, OrganizationID: tx.OrganizationID,
		Protocol: tx.Protocol, Callback: tx.Callback, ExpiresAt: tx.ExpiresAt, ProviderVersion: tx.ProviderVersion,
		MappingVersion: tx.MappingVersion, RememberPolicy: tx.RememberPolicy, CommandID: tx.CommandID,
	}
	f.config.CredentialGeneration = 0
	if s, err := oidc.New(f.config); !errors.Is(err, sso.ErrInvalidInput) || s != nil {
		t.Fatal("an unbound transaction built a service", err)
	}
}

// The HTTP client is required only when UserInfo and callback custody are
// both configured.
func TestNewRequiresAClientOnlyForUserInfoCallbacks(t *testing.T) {
	f := newSigninFixture(t, signinClaims())
	f.config.HTTPClient = nil
	if _, err := oidc.New(f.config); err != nil {
		t.Fatal("a callback without UserInfo needed a client", err)
	}
	policy, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{"email"}})
	if err != nil {
		t.Fatal(err)
	}
	f.config.UserInfo, f.config.Callback = policy, nil
	if _, err := oidc.New(f.config); err != nil {
		t.Fatal("UserInfo without callback custody needed a client", err)
	}
}

// A nil service and a nil context are refused before any field is read.
func TestServiceRefusesNilServiceAndContext(t *testing.T) {
	f := newSigninFixture(t, signinClaims())
	s, err := oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	var none *oidc.Service
	command := sso.ProtocolStartCommand{Transaction: f.config.Transaction}
	if _, err := none.Start(t.Context(), command); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a nil service started", err)
	}
	//glippy:ignore nil-context -- a nil context is the refusal under test
	if _, err := s.Start(nil, command); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a nil context started", err)
	}
	callback := func() sso.ProtocolCallback {
		return sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096}
	}
	if _, err := none.Complete(t.Context(), callback()); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a nil service completed", err)
	}
	//glippy:ignore nil-context -- a nil context is the refusal under test
	if _, err := s.Complete(nil, callback()); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a nil context completed", err)
	}
	if f.requests.Load() != 0 {
		t.Fatal("a refused completion reached the token endpoint")
	}
}

// A completion whose clock reads before the callback observation is not
// admitted, even though New accepted the original time.
func TestCompleteRefusesAClockBeforeTheCallbackObservation(t *testing.T) {
	f := newSigninFixture(t, signinClaims())
	f.config.Clock = &steppingClock{after: f.config.Callback.ObservedAt.Add(-time.Second)}
	s, err := oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096}); !errors.Is(err, sso.ErrForbidden) || f.requests.Load() != 0 {
		t.Fatal("a callback observed in the future was admitted", err)
	}
}

// steppingClock reports the original time for its first reading, which New
// takes, and after for every later one.
type steppingClock struct {
	readings atomic.Int32
	after    time.Time
}

func (c *steppingClock) Now() time.Time {
	if c.readings.Add(1) == 1 {
		return signinNow
	}
	return c.after
}

// handoffClock reports a time before the callback observation only to
// readings taken directly by Service.handoff, and the original time to every
// other reader, including ID-token validation.
type handoffClock struct{}

func (handoffClock) Now() time.Time {
	var callers [2]uintptr
	frames := runtime.CallersFrames(callers[:runtime.Callers(2, callers[:])])
	if frame, _ := frames.Next(); strings.HasSuffix(frame.Function, "oidc.(*Service).handoff") {
		return signinNow.Add(-2 * time.Second)
	}
	return signinNow
}

// The token handoff re-admits the callback at its own clock reading: only
// that reading is before the callback observation, so only the handoff's
// admission check can refuse, before the tokens are offered.
func TestCompleteRefusesHandoffBeforeTheCallbackObservation(t *testing.T) {
	f := newSigninFixture(t, signinClaims())
	f.config.Clock = handoffClock{}
	s, err := oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096})
	if !errors.Is(err, oidc.ErrExchangeUnsettled) || out.ProviderSubject != "" || f.requests.Load() != 1 || f.hooks.Load() != 0 {
		t.Fatal("a handoff before the callback observation was accepted", err)
	}
}

// A secret borrower that panics before lending yields ErrUnavailable, not a
// silent zero result.
func TestCompleteRecoversAPanickingSecretBorrower(t *testing.T) {
	f := newSigninFixture(t, signinClaims())
	f.config.Callback.UseSecrets = func(context.Context, func([]byte, []byte) error) error { panic("synthetic borrower failure") }
	s, err := oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096}); !errors.Is(err, sso.ErrUnavailable) || f.requests.Load() != 0 {
		t.Fatal("a panicking borrower did not yield ErrUnavailable", err)
	}
}

// The callback read budget is 3*MaxCodeBytes+16KiB bytes: a payload of
// exactly that length is read and parsed, so a wrong state is refused as
// forbidden rather than as an oversized payload.
func TestCompleteReadsACallbackAtItsByteBudget(t *testing.T) {
	f := newSigninFixture(t, signinClaims())
	f.config.Profile.MaxCodeBytes = 8192
	s, err := oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	// A canonical state other than the expected one: the final A has zero
	// padding bits.
	wrong := strings.Repeat("B", len(signinState)-1) + "A"
	query := url.Values{"state": {wrong}, "iss": {f.config.Profile.Issuer}, "code": {strings.Repeat("c", 8192)}}.Encode()
	// Extension members carry at most 4096 decoded bytes each.
	for member := 0; len(query) < 3*8192+16*1024; member++ {
		name := "&e" + strconv.Itoa(member) + "="
		query += name + strings.Repeat("x", min(4096, 3*8192+16*1024-len(query)-len(name)))
	}
	if len(query) != 3*8192+16*1024 {
		t.Fatalf("the payload has %d bytes", len(query))
	}
	out, err := s.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: &signinBody{Reader: strings.NewReader(query)}, MaximumBytes: 1 << 20})
	if !errors.Is(err, sso.ErrForbidden) || out.ProviderSubject != "" || f.requests.Load() != 0 {
		t.Fatal("a callback at the byte budget was not parsed", err)
	}
}

// A UserInfo response that is not 200 OK is unavailable even when its body
// is a valid document for the signed subject.
func TestUserInfoRefusesANonOKResponseWithAValidBody(t *testing.T) {
	f, calls := userInfoFixture(t, signinClaims(), `{"sub":"signed-subject-9"}`, http.StatusServiceUnavailable)
	s, err := oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096})
	// A UserInfo failure after the exchange leaves it unsettled; the server
	// answered once, so the refusal is the response's status.
	if !errors.Is(err, oidc.ErrExchangeUnsettled) || out.ProviderSubject != "" || calls.Load() != 1 || f.hooks.Load() != 0 {
		t.Fatal("a non-OK UserInfo response was used", err)
	}
}

// userInfoServer points a signin fixture's UserInfo endpoint at server, which
// the caller has configured but not started.
func userInfoServer(t *testing.T, claims map[string]any, server *httptest.Server) *signinFixture {
	t.Helper()
	claims["iss"] = "https://example.com"
	f := newSigninFixture(t, claims)
	f.config.Profile.Issuer = "https://example.com"
	server.StartTLS()
	t.Cleanup(server.Close)
	transport := f.config.HTTPClient.Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "example.com:443" {
			address = server.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	t.Cleanup(transport.CloseIdleConnections)
	f.config.HTTPClient = &http.Client{Transport: transport}
	policy, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://example.com/userinfo", Method: "GET", Claims: []string{"email", "email_verified", "name"}})
	if err != nil {
		t.Fatal(err)
	}
	f.config.UserInfo = policy
	return f
}

// A UserInfo response declaring exactly the size limit is read.
func TestUserInfoAcceptsTheDeclaredSizeLimit(t *testing.T) {
	const limit = 16 << 10
	body := `{"sub":"signed-subject-9","name":"display name"}`
	body += strings.Repeat(" ", limit-len(body))
	f := userInfoServer(t, func() map[string]any { c := signinClaims(); delete(c, "name"); return c }(), httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = io.WriteString(w, body)
	})))
	if f.config.Profile.MaxResponseBytes < limit {
		t.Fatalf("the profile allows only %d response bytes", f.config.Profile.MaxResponseBytes)
	}
	s, err := oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := s.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096}); err != nil || out.ProviderSubject != "signed-subject-9" {
		t.Fatal("a response of exactly the size limit was refused", err)
	}
}

// UserInfo keeps a transport's own TLS minimum: a TLS 1.3 minimum cannot
// reach a TLS 1.2-only endpoint.
func TestUserInfoKeepsTheTransportTLSMinimum(t *testing.T) {
	for _, minimum := range []uint16{0, tls.VersionTLS13} {
		t.Run(tls.VersionName(minimum), func(t *testing.T) {
			served := new(atomic.Int32)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				served.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"sub":"signed-subject-9","name":"display name"}`)
			}))
			server.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
			f := userInfoServer(t, func() map[string]any { c := signinClaims(); delete(c, "name"); return c }(), server)
			transport := f.config.HTTPClient.Transport.(*http.Transport)
			if transport.TLSClientConfig == nil {
				t.Fatal("the fixture transport has no TLS configuration")
			}
			transport.TLSClientConfig.MinVersion = minimum
			s, err := oidc.New(f.config)
			if err != nil {
				t.Fatal(err)
			}
			out, err := s.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096})
			if minimum == 0 {
				// The control: without the minimum, TLS 1.2 completes.
				if err != nil || out.ProviderSubject != "signed-subject-9" || served.Load() != 1 {
					t.Fatal("the TLS 1.2 control did not complete", err)
				}
				return
			}
			// The handshake fails before any request reaches the server.
			if !errors.Is(err, oidc.ErrExchangeUnsettled) || out.ProviderSubject != "" || served.Load() != 0 || f.hooks.Load() != 0 {
				t.Fatal("UserInfo lowered the transport's TLS minimum", err)
			}
		})
	}
}
