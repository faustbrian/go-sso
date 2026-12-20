//go:build integration

package postgres_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-sso"
	oidcadapter "github.com/faustbrian/go-sso/oidc"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeOIDCUserInfoOriginalPolicySameSubjectAndRefusal(t *testing.T) {
	for _, mode := range []string{"same subject", "subject mismatch", "current policy dropped"} {
		t.Run(mode, func(t *testing.T) {
			// Use the existing installed mapped-mail profile, but prelink the
			// original subject. This slice deliberately does not enable JIT.
			x := newNativeCallbackJourneyFixture(t, "jit")
			seedNativeCallbackJourneyRecipient(t, x.start)
			policy, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: nativeCallbackJourneyIssuer + "/userinfo", Method: "GET", Claims: []string{"work_mail", "verified_work_mail"}})
			if err != nil {
				t.Fatal(err)
			}
			x.start.config.Profiles[0].UserInfo = policy
			x.start.service, err = ssopg.NewProviderLoginService(newProviderRouter(t, x.start.enable, 4), x.start.config)
			if err != nil {
				t.Fatal(err)
			}
			browser, started := newNativeCallbackJourneyAttempt(t, x.start, "userinfo-"+strings.ReplaceAll(mode, " ", "-"))
			x.started, x.start.browser = started, browser
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			x.idToken = nativeCallbackJourneyIDToken(t, key, started.RedirectURI.Query().Get("nonce"), nil, time.Now().UTC(), map[string]any{"work_mail": "owner@example.com"})
			var posts, gets atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodPost && r.URL.Path == "/token" {
					posts.Add(1)
					_ = json.NewEncoder(w).Encode(map[string]any{"access_token": nativeCallbackJourneyAccessToken, "refresh_token": nativeCallbackJourneyRefreshToken, "id_token": x.idToken, "token_type": "Bearer", "expires_in": 3600, "scope": "openid email"})
					return
				}
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/userinfo" || r.Host != nativeCallbackJourneyHost || r.Header.Get("Authorization") != "Bearer "+nativeCallbackJourneyAccessToken {
					t.Error("UserInfo changed the configured authenticated request")
					http.Error(w, "fixture denied", http.StatusBadRequest)
					return
				}
				gets.Add(1)
				subject := nativeCallbackJourneySubject
				if mode == "subject mismatch" {
					subject = "another-subject"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"sub": subject, "work_mail": "owner@example.com", "verified_work_mail": true})
			}))
			certificate, roots := nativeCallbackJourneyTLSCertificate(t)
			server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
			server.StartTLS()
			t.Cleanup(server.Close)
			transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				if address != nativeCallbackJourneyHost+":443" {
					t.Error("provider used a nonconfigured endpoint")
				}
				return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, server.Listener.Addr().String())
			}}
			t.Cleanup(transport.CloseIdleConnections)
			x.completionConfig.Profiles[0].HTTPClient = &http.Client{Transport: transport}
			x.completionConfig.Profiles[0].Keys = &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}
			if mode == "current policy dropped" {
				x.start.config.Profiles[0].UserInfo = sso.OIDCUserInfoPolicy{}
				x.start.service, err = ssopg.NewProviderLoginService(newProviderRouter(t, x.start.enable, 4), x.start.config)
				if err != nil {
					t.Fatal(err)
				}
			}
			x.completion, err = ssopg.NewProviderLoginCompletionService(x.start.service, x.completionConfig)
			if err != nil {
				t.Fatal(err)
			}
			profile := x.start.config.Profiles[0]
			protocol, err := x.completion.SigninProtocolProfile(profile.OrganizationID, profile.ProviderID)
			if err != nil {
				t.Fatal(err)
			}
			ctx := x.start.enable.f.ctx
			parsed, err := oauth.ParseQueryCallback(ctx, url.Values{"code": {"userinfo-code"}, "state": {started.RedirectURI.Query().Get("state")}, "iss": {protocol.Issuer}}.Encode(), protocol)
			if err != nil {
				t.Fatal(err)
			}
			defer parsed.Destroy()
			calls, accepted := 0, 0
			selected, err := x.completion.WithOIDCCallbackAdapter(func(config ssopg.OIDCCallbackAdapterConfig) (ssopg.OIDCParsedCallbackAdapter, error) {
				calls++
				if !config.UserInfo.Equal(policy) || config.Transaction.ID != started.TransactionID || config.Transaction.OrganizationID != profile.OrganizationID || config.Transaction.TenantID != x.start.config.TenantID {
					t.Fatal("native callback changed the original policy/tenant/provider transaction")
				}
				return oidcadapter.New(oidcadapter.Config{Transaction: config.Transaction, CredentialGeneration: config.CredentialGeneration,
					Profile: config.Profile, Mapping: config.Mapping, AdditionalClaims: config.AdditionalClaims, Authorization: config.Authorization,
					AuthorizationOptions: config.AuthorizationOptions, UserInfo: config.UserInfo, CapabilityExpiresAt: config.CapabilityExpiresAt,
					Clock: config.Clock, HTTPClient: config.HTTPClient, KeySet: config.KeySet,
					Callback: &oidcadapter.CallbackCustody{ObservedAt: config.ObservedAt, ValidUntil: config.ValidUntil, UseSecrets: config.UseSecrets,
						AcceptTokens: func(call context.Context, evidence oidcadapter.CallbackEvidence, tokens oauth.TokenSet) (sso.TokenVersion, error) {
							accepted++
							for _, attribute := range evidence.Assertion.Attributes {
								spec, err := attribute.Spec()
								expectedSource := sso.AttributeSourceOIDCUserInfo
								if spec.Name == "work_mail" {
									expectedSource = sso.AttributeSourceOIDCIDToken
								}
								if err != nil || spec.Provenance.Source != expectedSource {
									t.Fatal("same-subject mapped observation lost its distinct source", err)
								}
							}
							for _, claim := range (oauth.ExchangeResult{Identity: evidence.Identity}).VerifiedOIDCClaims() {
								if claim.Name() == "work_mail" {
									value, _ := claim.StringValue()
									if value != "owner@example.com" {
										t.Fatal("mixed projection rewrote signed mailbox")
									}
									continue
								}
								if claim.Kind() != oauth.OIDCClaimAbsent {
									t.Fatal("UserInfo rewrote original signed policy observations")
								}
							}
							return config.AcceptTokens(call, ssopg.OIDCCallbackEvidence{Transaction: evidence.Transaction, Assertion: evidence.Assertion, Identity: evidence.Identity, ExpiresAt: evidence.ExpiresAt}, tokens)
						}}})
			})
			if err != nil {
				t.Fatal(err)
			}
			result, err := selected.SigninParsedCallback(ctx, browser, profile.ProtocolRedirectURI, parsed)
			if mode != "same subject" {
				assertNativeCallbackRefusalWithholdsIssuance(t, result)
				if err == nil || result.Completion.Outcome == identity.CommitOutcomeCommitted || accepted != 0 {
					t.Fatal("UserInfo refusal or policy drift issued local authority", err)
				}
				if mode == "current policy dropped" && (calls != 0 || posts.Load() != 0 || gets.Load() != 0) {
					t.Fatal("changed current policy reached the provider")
				}
				return
			}
			if err != nil || result.Completion.Outcome != identity.CommitOutcomeCommitted || calls != 1 || accepted != 1 || posts.Load() != 1 || gets.Load() != 1 || x.posts.Load() != 0 {
				t.Fatal("same-subject optional UserInfo did not commit exactly one original linked session", err)
			}
			bearer, bearerErr := result.Issuance.Token.Reveal()
			csrf, csrfErr := result.CSRF.Reveal()
			if bearerErr != nil || csrfErr != nil {
				t.Fatal("committed original session was not deliverable")
			}
			assertNativeCallbackJourneyCommit(t, x, result, bearer, csrf)
			if replay, err := selected.SigninParsedCallback(ctx, browser, profile.ProtocolRedirectURI, parsed); err == nil || replay.Completion.Outcome == identity.CommitOutcomeCommitted || posts.Load() != 1 || gets.Load() != 1 {
				t.Fatal("completed original callback repeated provider exchange/UserInfo")
			}
		})
	}
}
