package oauth2

import (
	"context"
	"errors"
	"io"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

type snapshotClock struct{ at time.Time }

func (c snapshotClock) Now() time.Time { return c.at }

func snapshotFixture(t *testing.T, selected bool) (Config, oauth.OAuth2RoleSnapshotEvidenceSpec, sso.ProtocolAssertion, time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	redirect := url.URL{Scheme: "https", Host: "application.example", Path: "/sso/callback"}
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := sso.NewLoginTransaction(sso.LoginTransaction{TenantID: "tenant", ID: "AQEBAQEBAQEBAQEBAQEBAQ", ProviderID: "provider", OrganizationID: "ordinary-org", Protocol: "oauth2", Callback: redirect, ExpiresAt: now.Add(time.Minute), ProviderVersion: 9, MappingVersion: 4, RememberPolicy: remember, CommandID: "AgICAgICAgICAgICAgICAg"}, 3)
	if err != nil {
		t.Fatal(err)
	}
	proofSpec := sso.IdentityProofPolicySpec{Version: 2, Issuer: "https://identity.example", SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailUnverified}
	if selected {
		proofSpec.RoleSnapshot, err = sso.NewOAuthRoleSnapshotPolicy(sso.OAuthRoleSnapshotPolicySpec{EndpointContractID: "ordinary-role-response-v1", SnapshotClaim: "roles_updated_at", MaximumAge: 20 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
	}
	proof, err := sso.NewIdentityProofPolicy(proofSpec)
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 4, SubjectClaim: "sub", DisplayNameClaim: "name"})
	if err != nil {
		t.Fatal(err)
	}
	base := oauth.ProviderProfile{ID: "configured-provider", Version: 9, Issuer: proofSpec.Issuer, ClientID: "synthetic-client-id", AuthorizationEndpoint: proofSpec.Issuer + "/authorize", TokenEndpoint: proofSpec.Issuer + "/token", RedirectURI: redirect.String(), ClientAuthentication: oauth.ClientSecretPost, Scopes: []string{"identity"}, ResponseMode: "query", PKCEMethod: "S256", StateBytes: 32, Timeout: 5 * time.Second, ClockSkew: time.Minute, MaxResponseBytes: 4096, MaxTokenBytes: 1024, MaxCodeBytes: 1024}
	cfg := Config{Transaction: tx, CredentialGeneration: 3, Profile: oauth.OAuth2UserInfoProfile{Profile: base, Details: oauth.OAuth2UserInfoDetails{UserInfoEndpoint: proofSpec.Issuer + "/identity", SubjectClaim: "sub", SubjectEncoding: oauth.OAuth2StringSubject, ProofLifetime: 10 * time.Second}}, IdentityProof: proof, Mapping: mapping, Authorization: oauth.AuthorizationParameters{State: strings.Repeat("A", 43), PKCEChallenge: strings.Repeat("A", 43)}, CapabilityExpiresAt: now.Add(30 * time.Second), Clock: snapshotClock{now}, Callback: &CallbackCustody{ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(8 * time.Second), UseSecrets: func(context.Context, func([]byte, []byte) error) error {
		t.Fatal("unit conversion opened secrets")
		return nil
	}, AcceptTokens: func(context.Context, CallbackEvidence, oauth.TokenSet) (sso.TokenVersion, error) {
		t.Fatal("unit conversion handed off tokens")
		return sso.TokenVersion{}, nil
	}}}
	wirePolicy, err := oauth.NewOAuth2RoleSnapshotPolicy(oauth.OAuth2RoleSnapshotPolicySpec{EndpointContractID: "ordinary-role-response-v1", SnapshotClaim: "roles_updated_at", MaximumAge: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	neutral := oauth.OAuth2RoleSnapshotEvidenceSpec{Policy: wirePolicy, ProviderID: base.ID, ProviderProfileVersion: base.Version, Issuer: base.Issuer, IdentityEndpoint: cfg.Profile.Details.UserInfoEndpoint, ProviderSubject: "subject-9", SnapshotUnixSeconds: strconv.FormatInt(now.Add(-2*time.Second).Unix(), 10), ObservedAt: now, ResourceValidUntil: now.Add(10 * time.Second), ValidUntil: now.Add(10 * time.Second)}
	value := "Ordinary user"
	attribute, err := sso.NewVerifiedAttribute(sso.VerifiedAttributeSpec{Name: "name", Presence: sso.AttributeValue, StringValue: &value, Provenance: sso.AttributeProvenance{ProviderID: sso.ProviderID(tx.ProviderID), ProviderProfileVersion: tx.ProviderVersion, Issuer: base.Issuer, Source: sso.AttributeSourceOAuthIdentityEndpoint}})
	if err != nil {
		t.Fatal(err)
	}
	assertion := sso.ProtocolAssertion{ProviderID: sso.ProviderID(tx.ProviderID), OrganizationID: tx.OrganizationID, ProviderSubject: neutral.ProviderSubject, ProviderProfileVersion: tx.ProviderVersion, MappingVersion: tx.MappingVersion, Attributes: []sso.VerifiedAttribute{attribute}}
	return cfg, neutral, assertion, now
}

func TestRoleSnapshotSelectedConfigurationKeepsLegacyNewClosed(t *testing.T) {
	cfg, _, _, _ := snapshotFixture(t, true)
	if service, err := New(cfg); err != sso.ErrInvalidInput || service != nil {
		t.Fatal("legacy New accepted selected policy", err)
	}
	service, err := NewWithRoleSnapshot(cfg)
	if err != nil || service == nil {
		t.Fatal("explicit selected configuration rejected", err)
	}
	if service.roleSnapshot != mustWireSnapshotPolicy(t, cfg.IdentityProof) {
		t.Fatal("wire selection did not match root policy")
	}
	legacy, _, _, _ := snapshotFixture(t, false)
	if service, err := New(legacy); err != nil || service == nil {
		t.Fatal("ordinary New changed", err)
	}
	if service, err := NewWithRoleSnapshot(legacy); err != sso.ErrInvalidInput || service != nil {
		t.Fatal("selected constructor accepted absent policy", err)
	}
}

func mustWireSnapshotPolicy(t *testing.T, policy sso.IdentityProofPolicy) oauth.OAuth2RoleSnapshotPolicy {
	t.Helper()
	proof, err := policy.SpecWithRoleSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := proof.RoleSnapshot.Spec()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := oauth.NewOAuth2RoleSnapshotPolicy(oauth.OAuth2RoleSnapshotPolicySpec{EndpointContractID: selected.EndpointContractID, SnapshotClaim: selected.SnapshotClaim, MaximumAge: selected.MaximumAge})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestRoleSnapshotConversionPreservesOriginalSourceAndCallbackCutoff(t *testing.T) {
	cfg, neutral, assertion, now := snapshotFixture(t, true)
	service, err := NewWithRoleSnapshot(cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := service.projectRoleSnapshotSpec(neutral, assertion, cfg.Callback.ValidUntil, now)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := got.RoleSnapshot.Spec()
	if err != nil || evidence.Policy != cfg.IdentityProof || evidence.SnapshotUnixSeconds != neutral.SnapshotUnixSeconds || evidence.ObservedAt != neutral.ObservedAt || evidence.ResourceValidUntil != neutral.ResourceValidUntil || evidence.CallbackValidUntil != cfg.Callback.ValidUntil || evidence.ValidUntil != cfg.Callback.ValidUntil || evidence.ProviderSubject != assertion.ProviderSubject || evidence.OrganizationID != assertion.OrganizationID || evidence.MappingVersion != assertion.MappingVersion {
		t.Fatal("original neutral/callback binding was changed", err)
	}
	if !reflect.DeepEqual(got.Attributes, assertion.Attributes) || got.ProviderID != assertion.ProviderID || got.ProviderProfileVersion != assertion.ProviderProfileVersion {
		t.Fatal("snapshot conversion changed assertion attributes or profile")
	}
	if got.ValidateOAuthRoleSnapshotAt(cfg.IdentityProof, now) != nil || got.ValidateOAuthRoleSnapshotAt(cfg.IdentityProof, cfg.Callback.ValidUntil) == nil {
		t.Fatal("selected evidence freshness was not retained")
	}
	snapshot, err := got.RoleSnapshot.SnapshotAt()
	if err != nil || snapshot != now.Add(-2*time.Second) || snapshot == cfg.Callback.ObservedAt {
		t.Fatal("provider snapshot was inferred from callback observation", err)
	}
}

func TestRoleSnapshotConversionRejectsForeignOrExpiredEvidence(t *testing.T) {
	cfg, original, assertion, now := snapshotFixture(t, true)
	service, err := NewWithRoleSnapshot(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*oauth.OAuth2RoleSnapshotEvidenceSpec){
		"provider": func(s *oauth.OAuth2RoleSnapshotEvidenceSpec) { s.ProviderID = "other" },
		"profile":  func(s *oauth.OAuth2RoleSnapshotEvidenceSpec) { s.ProviderProfileVersion++ },
		"issuer":   func(s *oauth.OAuth2RoleSnapshotEvidenceSpec) { s.Issuer = "https://other.example" },
		"endpoint": func(s *oauth.OAuth2RoleSnapshotEvidenceSpec) { s.IdentityEndpoint += "/other" },
		"subject":  func(s *oauth.OAuth2RoleSnapshotEvidenceSpec) { s.ProviderSubject = "other" },
		"policy":   func(s *oauth.OAuth2RoleSnapshotEvidenceSpec) { s.Policy = oauth.OAuth2RoleSnapshotPolicy{} },
		"future": func(s *oauth.OAuth2RoleSnapshotEvidenceSpec) {
			s.SnapshotUnixSeconds = strconv.FormatInt(now.Add(time.Second).Unix(), 10)
		},
		"stale": func(s *oauth.OAuth2RoleSnapshotEvidenceSpec) {
			s.SnapshotUnixSeconds = strconv.FormatInt(now.Add(-20*time.Second).Unix(), 10)
		},
		"resource cutoff": func(s *oauth.OAuth2RoleSnapshotEvidenceSpec) { s.ResourceValidUntil = now },
		"owner cutoff":    func(s *oauth.OAuth2RoleSnapshotEvidenceSpec) { s.ValidUntil = now },
		"observation before original callback": func(s *oauth.OAuth2RoleSnapshotEvidenceSpec) {
			s.ObservedAt = cfg.Callback.ObservedAt.Add(-time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := original
			change(&candidate)
			if got, err := service.projectRoleSnapshotSpec(candidate, assertion, cfg.Callback.ValidUntil, now); err == nil || got.ProviderSubject != "" {
				t.Fatal("ineligible neutral metadata became assertion evidence", err)
			}
		})
	}
	if _, err := service.projectRoleSnapshotSpec(original, assertion, original.ValidUntil.Add(time.Second), now); err == nil {
		t.Fatal("original owner deadline was extended")
	}
}

func TestRoleSnapshotWireFactoryAndStartKeepExistingOwnership(t *testing.T) {
	cfg, _, _, _ := snapshotFixture(t, true)
	selected, err := NewWithRoleSnapshot(cfg)
	if err != nil {
		t.Fatal(err)
	}
	legacy, _, _, _ := snapshotFixture(t, false)
	ordinary, err := New(legacy)
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range []*Service{ordinary, selected} {
		provider, err := service.provider([]byte("synthetic-unused-test-only"))
		if err != nil {
			t.Fatal("configured wire owner was not retained", err)
		}
		t.Cleanup(provider.Close)
		if provider.RoleSnapshotPolicy() != service.roleSnapshot || !reflect.DeepEqual(provider.Profile(), service.config.Profile.Profile) {
			t.Fatal("wire owner lost exact policy or profile")
		}
	}
	command := sso.ProtocolStartCommand{Transaction: legacy.Transaction, Provider: sso.Provider{ID: cfg.Transaction.ProviderID, OrganizationID: string(cfg.Transaction.OrganizationID), Protocol: cfg.Transaction.Protocol, Version: cfg.Transaction.ProviderVersion, MappingVersion: cfg.Transaction.MappingVersion, Enabled: true}}
	first, err := ordinary.Start(context.Background(), command)
	if err != nil {
		t.Fatal(err)
	}
	command.Transaction = cfg.Transaction
	second, err := selected.Start(context.Background(), command)
	if err != nil || first.Redirect.String() != second.Redirect.String() || first.ExpiresAt != second.ExpiresAt {
		t.Fatal("selection changed original authorization bytes or cutoff", err)
	}
}

func TestRoleSnapshotConfigurationRefusesConflictingWireSelection(t *testing.T) {
	for _, field := range []string{"sub", "name", "*"} {
		t.Run(field, func(t *testing.T) {
			cfg, _, _, _ := snapshotFixture(t, true)
			proof, _ := cfg.IdentityProof.SpecWithRoleSnapshot()
			var err error
			proof.RoleSnapshot, err = sso.NewOAuthRoleSnapshotPolicy(sso.OAuthRoleSnapshotPolicySpec{EndpointContractID: "ordinary-role-response-v1", SnapshotClaim: field, MaximumAge: 20 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			cfg.IdentityProof, err = sso.NewIdentityProofPolicy(proof)
			if err != nil {
				t.Fatal(err)
			}
			if service, err := NewWithRoleSnapshot(cfg); err != sso.ErrInvalidInput || service != nil {
				t.Fatal("unrepresentable or conflicting timestamp field accepted", err)
			}
		})
	}
}

type snapshotBody struct {
	io.Reader
	closes int
}

func (b *snapshotBody) Close() error { b.closes++; return nil }

func TestRoleSnapshotCancelledCompletionUsesOriginalGuardAndClosesPayload(t *testing.T) {
	cfg, _, _, _ := snapshotFixture(t, true)
	service, err := NewWithRoleSnapshot(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	body := &snapshotBody{Reader: strings.NewReader("ordinary-unused-query")}
	assertion, err := service.Complete(ctx, sso.ProtocolCallback{Transaction: cfg.Transaction, Payload: body, MaximumBytes: 1024})
	if !errors.Is(err, context.Canceled) || assertion.ProviderSubject != "" || body.closes != 1 || service.attempt.Load() {
		t.Fatal("cancellation changed original pre-exchange admission or cleanup", err)
	}
}

func TestRoleSnapshotRequiresOpaqueOwnerEvidenceAndPreservesOrdinaryProjection(t *testing.T) {
	cfg, _, assertion, now := snapshotFixture(t, true)
	service, err := NewWithRoleSnapshot(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := service.withRoleSnapshot(oauth.ExchangeResult{}, assertion, cfg.Callback.ValidUntil, now); err == nil || got.ProviderSubject != "" {
		t.Fatal("missing opaque upstream owner evidence accepted", err)
	}
	legacy, _, _, _ := snapshotFixture(t, false)
	ordinary, err := New(legacy)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ordinary.withRoleSnapshot(oauth.ExchangeResult{}, assertion, legacy.Callback.ValidUntil, now)
	if err != nil || !reflect.DeepEqual(got, assertion) {
		t.Fatal("ordinary projection acquired a snapshot requirement", err)
	}
}
