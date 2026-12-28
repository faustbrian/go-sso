package sso_test

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

// NewLoginTransaction refuses every projection outside its shape, and an
// already bound transaction; start commands and results refuse an invalid
// transaction.
func TestLoginTransactionRefusals(t *testing.T) {
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 22, 20, 0, 0, 0, time.UTC)
	projection := sso.LoginTransaction{
		TenantID: "example-tenant", ID: "AQEBAQEBAQEBAQEBAQEBAQ", ProviderID: "example-provider",
		OrganizationID: "example-organization", Protocol: "oauth2", CommandID: "AgICAgICAgICAgICAgICAg",
		Callback:  url.URL{Scheme: "https", Host: "identity.example.com", Path: "/sso/oauth/callback"},
		ExpiresAt: now.Add(time.Minute), ProviderVersion: 11, MappingVersion: 7, RememberPolicy: remember,
	}
	if _, err := sso.NewLoginTransaction(projection, 0); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a zero credential generation was bound", err)
	}
	for name, mutate := range map[string]func(*sso.LoginTransaction){
		"invalid tenant":       func(p *sso.LoginTransaction) { p.TenantID = "" },
		"invalid ID":           func(p *sso.LoginTransaction) { p.ID = "not-a-command-id" },
		"invalid command ID":   func(p *sso.LoginTransaction) { p.CommandID = "not-a-command-id" },
		"unknown protocol":     func(p *sso.LoginTransaction) { p.Protocol = "ldap" },
		"callback with query":  func(p *sso.LoginTransaction) { p.Callback.RawQuery = "a=b" },
		"zero remember policy": func(p *sso.LoginTransaction) { p.RememberPolicy = session.RememberPolicy{} },
	} {
		candidate := projection
		mutate(&candidate)
		if _, err := sso.NewLoginTransaction(candidate, 5); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("a projection with an", name, "was bound", err)
		}
	}
	bound, err := sso.NewLoginTransaction(projection, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sso.NewLoginTransaction(bound, 5); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a bound transaction was bound again", err)
	}
	if _, err := (sso.ProtocolStartCommand{}).ValidateAt(now); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a start command without a transaction validated", err)
	}
	if err := (sso.ProtocolStartResult{}).ValidateFor(sso.LoginTransaction{}, now, now.Add(time.Minute)); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("a start result for no transaction validated", err)
	}
}

// OAuth registration refuses empty or oversized domains, an endpoint whose
// wire form exceeds its bound, and an identity endpoint that matches another
// endpoint once the default path and an explicit port are taken into account.
func TestOAuthRegistrationEndpointAndDomainBounds(t *testing.T) {
	parse := func(raw string) url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return *u
	}
	for name, mutate := range map[string]func(*sso.ProviderRegisterOauthRequest){
		"empty domain":     func(r *sso.ProviderRegisterOauthRequest) { r.Domains = []string{""} },
		"oversized domain": func(r *sso.ProviderRegisterOauthRequest) { r.Domains = []string{strings.Repeat("a", 250) + ".com"} },
		"wire over the bound": func(r *sso.ProviderRegisterOauthRequest) {
			r.IdentityEndpoint = parse("https://" + strings.Repeat("h", 1000) + ".example/" + strings.Repeat("p", 1100))
		},
		"same endpoint with an explicit port": func(r *sso.ProviderRegisterOauthRequest) {
			r.TokenEndpoint, r.IdentityEndpoint = parse("https://login.example:8443/exchange"), parse("https://login.example:8443/exchange")
		},
		"same endpoint with the default path": func(r *sso.ProviderRegisterOauthRequest) {
			r.AuthorizationEndpoint, r.IdentityEndpoint = parse("https://login.example/"), parse("https://login.example")
		},
	} {
		r := oauthRegistration(t)
		mutate(&r)
		if err := r.ValidateConfiguration(); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("a registration with", name, "was accepted", err)
		}
	}
}
