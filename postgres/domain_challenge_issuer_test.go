package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func domainIssuerPreparationFixture(t *testing.T) (*domainChallengeGenerationStore, identity.Command, []byte, time.Time) {
	t.Helper()
	keys, err := keyring.New(map[string][]byte{"key": bytes.Repeat([]byte{0x41}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	store := &domainChallengeGenerationStore{pool: &database.Pool{}, claims: &organizationpg.Repository{}, config: Config{MaximumDuration: time.Second, Envelope: crypto, KeyReference: "key"}}
	op := kernel.SSODomainChallengeOperation()
	binding := identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant", UserID: "member", ActorID: "member", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: "claim", PolicyID: "policy", PolicyVersion: 1, CorrelationID: "original"}
	fields, err := kernel.SSODomainChallengeFields(kernel.SSODomainChallengeIntent{OrganizationID: "org", ClaimID: "claim", Domain: "example.com", OwnershipVersion: 7, ClaimVersion: 1, Method: "https", Generation: 2})
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields}, authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := kernel.SSODomainChallengeCommandIntent(command); !ok {
		t.Fatal("fixture command rejected by closed intent")
	}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	secret := []byte("test-only-original-capability")
	wire, err := store.prepare(t.Context(), command, sha256.Sum256(secret), now, now.Add(time.Hour), secret)
	if err != nil {
		t.Fatal("prepare fixture", err)
	}
	return store, command, wire, now
}

func TestDomainIssuerCommandKeepsOriginalCookieCSRFSessionAndExactMethod(t *testing.T) {
	_, _, _, now := domainIssuerPreparationFixture(t)
	original := providerLoginLinkTestSession(t, now, nil)
	spec, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewCSRFKey(1, bytes.Repeat([]byte{0x61}, 32))
	if err != nil {
		t.Fatal(err)
	}
	state, err := csrf.Digest(key, session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version})
	if err != nil {
		t.Fatal(err)
	}
	original, err = session.NewSessionWithCSRF(spec, state)
	if err != nil {
		t.Fatal(err)
	}
	service := &ProviderService{config: ProviderServiceConfig{PolicyID: "policy", PolicyVersion: 1}, authentication: organization.Authentication{TenantID: "tenant", Bearer: authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")}, updateOrganization: "org", directoryBrowser: &directoryBrowserSession{token: csrf, keys: []session.CSRFKey{key}}}
	intent := kernel.SSODomainChallengeIntent{OrganizationID: "org", ClaimID: "claim", Domain: "example.com", OwnershipVersion: 7, ClaimVersion: 1, Method: "https", Generation: 2}
	command, err := domainChallengeOriginalCommand(service, original, intent)
	if err != nil {
		t.Fatal("seal original browser intent", err)
	}
	got, ok := kernel.SSODomainChallengeCommandIntent(command)
	if !ok || got != intent {
		t.Fatal("selected method or ownership drifted")
	}
	fields, err := sessionpg.OriginalSessionFields(original)
	if err != nil {
		t.Fatal(err)
	}
	feature, _ := command.Feature()
	var originalFields []identity.FeatureField
	for _, field := range feature.Fields {
		if strings.HasPrefix(field.Name, "source-session.") {
			originalFields = append(originalFields, field)
		}
	}
	if !reflect.DeepEqual(fields, originalFields) {
		t.Fatal("complete original session projection was not preserved")
	}
	token, ok := command.SessionToken()
	if !ok || token.Token() != service.authentication.Bearer.Token() {
		t.Fatal("original cookie carrier was replaced")
	}
	next, err := domainChallengeOriginalCommand(service, original, intent)
	nextFeature, _ := next.Feature()
	if err != nil || nextFeature.Binding.CommandID == feature.Binding.CommandID {
		t.Fatal("separate original reused an internal command")
	}
	for name, change := range map[string]func(*ProviderService, *kernel.SSODomainChallengeIntent){
		"bearer-only": func(s *ProviderService, _ *kernel.SSODomainChallengeIntent) { s.directoryBrowser = nil },
		"missing CSRF": func(s *ProviderService, _ *kernel.SSODomainChallengeIntent) {
			browser := *s.directoryBrowser
			browser.token = session.CSRFToken{}
			s.directoryBrowser = &browser
		},
		"other tenant":       func(s *ProviderService, _ *kernel.SSODomainChallengeIntent) { s.authentication.TenantID = "another" },
		"other organization": func(s *ProviderService, _ *kernel.SSODomainChallengeIntent) { s.updateOrganization = "another" },
		"unselected method":  func(_ *ProviderService, i *kernel.SSODomainChallengeIntent) { i.Method = "DNS" },
		"zero ownership":     func(_ *ProviderService, i *kernel.SSODomainChallengeIntent) { i.OwnershipVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			selected, changed := *service, intent
			change(&selected, &changed)
			if command, err := domainChallengeOriginalCommand(&selected, original, changed); err == nil || command != (identity.Command{}) {
				t.Fatal("invalid original acquired a cookie command")
			}
		})
	}
}

func TestDomainIssuerRestoresExactEncryptedOriginalWithoutRegeneration(t *testing.T) {
	store, command, wire, now := domainIssuerPreparationFixture(t)
	restored, err := restoreDomainChallengePreparation(t.Context(), store, command, wire, now)
	if err != nil || !bytes.Equal(restored, wire) {
		t.Fatal("original encrypted preparation was not retained", err)
	}
	restored[0] ^= 1
	again, err := restoreDomainChallengePreparation(t.Context(), store, command, wire, now)
	if err != nil || !bytes.Equal(again, wire) {
		t.Fatal("caller changed retained original", err)
	}
}

func TestDomainIssuerRejectsChangedOrExpiredOriginal(t *testing.T) {
	store, command, wire, now := domainIssuerPreparationFixture(t)
	for name, change := range map[string]func(*domainChallengeGenerationPrepared){
		"method":     func(p *domainChallengeGenerationPrepared) { p.Intent.Method = "dns" },
		"ownership":  func(p *domainChallengeGenerationPrepared) { p.Intent.OwnershipVersion++ },
		"generation": func(p *domainChallengeGenerationPrepared) { p.Intent.Generation++ },
		"digest":     func(p *domainChallengeGenerationPrepared) { p.Digest[0] ^= 1 },
		"expiry":     func(p *domainChallengeGenerationPrepared) { p.ExpiresAt = p.ExpiresAt.Add(time.Minute) },
		"ciphertext": func(p *domainChallengeGenerationPrepared) { p.Ciphertext[len(p.Ciphertext)/2] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			var prepared domainChallengeGenerationPrepared
			if err := json.Unmarshal(wire, &prepared); err != nil {
				t.Fatal(err)
			}
			change(&prepared)
			altered, err := json.Marshal(prepared)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := restoreDomainChallengePreparation(t.Context(), store, command, altered, now); err == nil || result != nil {
				t.Fatal("changed original returned continuation")
			}
		})
	}
	for _, at := range []time.Time{now.Add(-time.Microsecond), now.Add(time.Hour)} {
		if result, err := restoreDomainChallengePreparation(t.Context(), store, command, wire, at); err == nil || result != nil {
			t.Fatal("invalid original lifetime returned continuation")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := restoreDomainChallengePreparation(canceled, store, command, wire, now); err == nil || result != nil {
		t.Fatal("canceled restoration returned continuation")
	}
}
