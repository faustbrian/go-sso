package oidc

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-sso"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func userInfoService(t *testing.T, transport http.RoundTripper) *Service {
	t.Helper()
	policy, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: "https://issuer.example/userinfo", Method: "GET", Claims: []string{"email"}})
	if err != nil {
		t.Fatal(err)
	}
	return &Service{
		cfg:     Config{UserInfo: policy, HTTPClient: &http.Client{Transport: transport}, Profile: oauth.ProviderProfile{Timeout: time.Second, MaxResponseBytes: 1 << 14}},
		mapping: sso.AttributeMappingSpec{SubjectClaim: "sub", EmailClaim: "email"},
	}
}

// UserInfo isolates only a standard transport bound to its own endpoint, and
// sends nothing without token custody.
func TestUserInfoRefusesTransportsItCannotIsolate(t *testing.T) {
	sent := false
	custom := roundTripFunc(func(*http.Request) (*http.Response, error) { sent = true; return nil, errors.New("unused") })
	for name, transport := range map[string]http.RoundTripper{
		"not a standard transport": custom,
		"bound to another host":    &http.Transport{TLSClientConfig: &tls.Config{ServerName: "other.example"}},
	} {
		if observations, err := userInfoService(t, transport).fetchUserInfo(t.Context(), oauth.ExchangeResult{}); !errors.Is(err, sso.ErrInvalidInput) || observations != nil {
			t.Fatal(name, "was used", err)
		}
	}
	// A standard transport passes isolation; zero token custody then refuses
	// before any request.
	if observations, err := userInfoService(t, &http.Transport{}).fetchUserInfo(t.Context(), oauth.ExchangeResult{}); err == nil || observations != nil {
		t.Fatal("zero token custody fetched UserInfo", err)
	}
	// A transport with its own dialer and no TLS settings is not given HTTP/2
	// defaults by Clone, so UserInfo installs the TLS 1.2 minimum itself.
	dialerOnly := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		sent = true
		return nil, errors.New("unused")
	}}
	if observations, err := userInfoService(t, dialerOnly).fetchUserInfo(t.Context(), oauth.ExchangeResult{}); err == nil || observations != nil {
		t.Fatal("zero token custody fetched UserInfo over a dialer-only transport", err)
	}
	invalidBudget := userInfoService(t, &http.Transport{})
	invalidBudget.cfg.Profile.Timeout = -time.Second
	if observations, err := invalidBudget.fetchUserInfo(t.Context(), oauth.ExchangeResult{}); err == nil || observations != nil {
		t.Fatal("a negative request budget built a client", err)
	}
	if sent {
		t.Fatal("a refused transport sent a request")
	}
}

// UserInfo documents must be UTF-8, complete per member and end after the
// object.
func TestUserInfoDocumentRefusesMalformedJSON(t *testing.T) {
	service := userInfoService(t, &http.Transport{})
	for name, document := range map[string]string{
		"invalid UTF-8":  "{\"sub\":\"subject\",\"email\":\"\xff\"}",
		"missing value":  `{"sub":}`,
		"trailing value": `{"sub":"subject"} {}`,
	} {
		if observations, err := service.decodeUserInfo([]byte(document), "subject"); !errors.Is(err, sso.ErrInvalidInput) || observations != nil {
			t.Fatal(name, "was decoded", err)
		}
	}
}

// Registration documents must be UTF-8 JSON with string member names.
func TestRegistrationMetadataDocumentRefusesMalformedJSON(t *testing.T) {
	for name, document := range map[string]string{
		"invalid UTF-8":      "{\"issuer\":\"\xff\"}",
		"non-string members": `{1:2}`,
	} {
		if metadata, err := decodeRegistrationMetadata([]byte(document), registrationIssuer); !errors.Is(err, sso.ErrInvalidInput) || metadata != (sso.OIDCStaticMetadata{}) {
			t.Fatal(name, "was decoded", err)
		}
	}
}

// The fetcher never produces a text encoding of its approved pairing.
func TestRegistrationMetadataFetcherRefusesTextEncoding(t *testing.T) {
	fetcher, err := NewRegistrationMetadataFetcher(registrationIssuer, registrationMetadataURL(t, registrationSource))
	if err != nil {
		t.Fatal(err)
	}
	if data, err := fetcher.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) || data != nil {
		t.Fatal("the fetcher produced a text encoding", err)
	}
}

// Egress refuses a discovery port outside 1..65535.
func TestRegistrationMetadataEgressRefusesInvalidPorts(t *testing.T) {
	for _, source := range []string{"https://metadata.example.com:0/x", "https://metadata.example.com:65536/x"} {
		if egress, err := registrationMetadataEgress(registrationMetadataURL(t, source)); !errors.Is(err, sso.ErrInvalidInput) || egress != nil {
			t.Fatal("an invalid port was admitted", source, err)
		}
	}
}
