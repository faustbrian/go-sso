package oidc_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-sso"
	"github.com/faustbrian/go-sso/oidc"
)

func userInfoFixture(t *testing.T, claims map[string]any, body string, status int) (*signinFixture, *atomic.Int32) {
	t.Helper()
	claims["iss"] = "https://example.com"
	f := newSigninFixture(t, claims)
	f.config.Profile.Issuer = "https://example.com"
	calls := new(atomic.Int32)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/userinfo" || r.Host != "example.com" || r.Header.Get("Authorization") != "Bearer borrowed-access" || r.Header.Get("Cookie") != "" {
			t.Error("UserInfo lost exact private request binding")
		}
		w.Header().Set("Content-Type", "application/json")
		if status >= 300 && status < 400 {
			w.Header().Set("Location", "https://example.com/alternate")
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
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
	p, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://example.com/userinfo", Method: "GET", Claims: []string{"email", "email_verified", "name"}})
	if err != nil {
		t.Fatal(err)
	}
	f.config.UserInfo = p
	return f, calls
}

func TestUserInfoFillsOnlyAbsentMappedClaimsAfterSignedSubjectValidation(t *testing.T) {
	claims := signinClaims()
	delete(claims, "email")
	delete(claims, "email_verified")
	delete(claims, "name")
	claims["member_active"] = true
	f, calls := userInfoFixture(t, claims, `{"sub":"signed-subject-9","email":"person@example.com","email_verified":true,"name":"display name"}`, http.StatusOK)
	f.config.AdditionalClaims = []string{"member_active"}
	s, err := oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096})
	if err != nil || calls.Load() != 1 || f.requests.Load() != 1 || f.hooks.Load() != 1 || out.ProviderSubject != "signed-subject-9" || len(out.Attributes) != 3 {
		t.Fatal("configured UserInfo did not complete exact signed subject", err)
	}
	for _, attr := range out.Attributes {
		spec, err := attr.Spec()
		if err != nil || spec.Presence != sso.AttributeValue || spec.Provenance.Source != sso.AttributeSourceOIDCUserInfo {
			t.Fatal("mapped UserInfo observation lost value or distinct provenance", err)
		}
	}
	signed := (oauth.ExchangeResult{Identity: f.evidence.Identity}).VerifiedOIDCClaims()
	if len(signed) != 4 || signed[0].Kind() != oauth.OIDCClaimAbsent || signed[3].Name() != "member_active" {
		t.Fatal("UserInfo rewrote original signed/policy-only observations")
	}
	if _, err := s.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096}); !errors.Is(err, sso.ErrConflict) || calls.Load() != 1 {
		t.Fatal("UserInfo repeated an original completed exchange", err)
	}
}

func TestUserInfoPartialFillPreservesMixedSignedAndUserInfoOrigins(t *testing.T) {
	claims := signinClaims()
	delete(claims, "name")
	f, calls := userInfoFixture(t, claims, `{"sub":"signed-subject-9","name":"display name"}`, http.StatusOK)
	service, err := oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	out, err := service.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096})
	if err != nil || calls.Load() != 1 || f.hooks.Load() != 1 || len(out.Attributes) != 3 {
		t.Fatal("same-subject partial UserInfo fill rejected a valid mixed mapped projection", err)
	}
	for _, attribute := range out.Attributes {
		spec, _ := attribute.Spec()
		expected := sso.AttributeSourceOIDCIDToken
		if spec.Name == "name" {
			expected = sso.AttributeSourceOIDCUserInfo
		}
		if spec.Provenance.Source != expected || spec.Presence != sso.AttributeValue {
			t.Fatal("partial fill relabeled the original per-attribute evidence")
		}
	}
}

func TestUserInfoMismatchUnavailableAndUnknownFieldsNeverReachTokenHandoff(t *testing.T) {
	for _, test := range []struct {
		name, body string
		status     int
	}{
		{"subject mismatch", `{"sub":"other"}`, http.StatusOK},
		{"missing subject", `{"name":"display"}`, http.StatusOK},
		{"unknown field", `{"sub":"signed-subject-9","groups":"admin"}`, http.StatusOK},
		{"duplicate", `{"sub":"signed-subject-9","sub":"signed-subject-9"}`, http.StatusOK},
		{"conflicting email", `{"sub":"signed-subject-9","email":"different@example.com"}`, http.StatusOK},
		{"null cannot be replaced", `{"sub":"signed-subject-9","name":"display"}`, http.StatusOK},
		{"non scalar", `{"sub":"signed-subject-9","email":{}}`, http.StatusOK},
		{"wrong scalar type", `{"sub":"signed-subject-9","email_verified":"true"}`, http.StatusOK},
		{"redirect", `{}`, http.StatusSeeOther},
		{"unavailable", `{}`, http.StatusServiceUnavailable},
		{"oversized", strings.Repeat(" ", 16<<10+1), http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			f, calls := userInfoFixture(t, signinClaims(), test.body, test.status)
			s, err := oidc.New(f.config)
			if err != nil {
				t.Fatal(err)
			}
			out, err := s.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096})
			if err == nil || out.ProviderSubject != "" || calls.Load() != 1 || f.hooks.Load() != 0 || f.requests.Load() != 1 {
				t.Fatal("unusable UserInfo produced assertion, token handoff or retry", err)
			}
		})
	}
}

func TestUserInfoRunsOnlyAfterSignedTokenValidationAndZeroRemainsDisabled(t *testing.T) {
	claims := signinClaims()
	claims["nonce"] = "wrong-signed-nonce"
	f, calls := userInfoFixture(t, claims, `{"sub":"signed-subject-9"}`, http.StatusOK)
	service, err := oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096}); err == nil || calls.Load() != 0 || f.hooks.Load() != 0 || f.requests.Load() != 1 {
		t.Fatal("UserInfo preceded authenticated signed identity validation", err)
	}
	f, calls = userInfoFixture(t, signinClaims(), `{}`, http.StatusServiceUnavailable)
	f.config.UserInfo = sso.OIDCUserInfoPolicy{}
	service, err = oidc.New(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096}); err != nil || calls.Load() != 0 || f.hooks.Load() != 1 {
		t.Fatal("zero policy depended on unavailable UserInfo", err)
	}
}

func TestUserInfoPreservesMatchingPresentAndOmittedClaims(t *testing.T) {
	for _, body := range []string{`{"sub":"signed-subject-9"}`, `{"sub":"signed-subject-9","email":"person@example.com","email_verified":true,"name":null}`} {
		f, calls := userInfoFixture(t, signinClaims(), body, http.StatusOK)
		service, err := oidc.New(f.config)
		if err != nil {
			t.Fatal(err)
		}
		out, err := service.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096})
		if err != nil || calls.Load() != 1 || f.hooks.Load() != 1 {
			t.Fatal("matching/missing UserInfo claims replaced original signed observations", err)
		}
		for _, attribute := range out.Attributes {
			spec, _ := attribute.Spec()
			if spec.Provenance.Source != sso.AttributeSourceOIDCIDToken {
				t.Fatal("UserInfo relabeled original signed observations")
			}
		}
	}
}

func TestUserInfoCannotReplaceSignedFalseOrEmptyValues(t *testing.T) {
	for _, test := range []struct {
		name  string
		value any
		body  string
	}{
		{"email_verified", false, `{"sub":"signed-subject-9","email_verified":true}`},
		{"email", "", `{"sub":"signed-subject-9","email":"person@example.com"}`},
	} {
		claims := signinClaims()
		claims[test.name] = test.value
		f, calls := userInfoFixture(t, claims, test.body, http.StatusOK)
		service, err := oidc.New(f.config)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.Complete(t.Context(), sso.ProtocolCallback{Transaction: f.config.Transaction, Payload: f.body(signinState, f.config.Profile.Issuer), MaximumBytes: 4096}); !errors.Is(err, oidc.ErrExchangeUnsettled) || calls.Load() != 1 || f.hooks.Load() != 0 {
			t.Fatal("UserInfo replaced an explicit original signed false/empty observation", err)
		}
	}
}

func TestUserInfoSelectionCannotExpandPolicyOnlyClaimMapping(t *testing.T) {
	f, _ := userInfoFixture(t, signinClaims(), `{"sub":"signed-subject-9"}`, http.StatusOK)
	f.config.UserInfo, _ = sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://example.com/userinfo", Method: "GET", Claims: []string{"member_active"}})
	f.config.AdditionalClaims = []string{"member_active"}
	if _, err := oidc.New(f.config); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("UserInfo was allowed to become a new policy-only claim authority", err)
	}
}
