//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

func samlProviderUpdateRequest(t *testing.T, provider string, version, mappingVersion uint64, endpoint, subject, key string) sso.ProviderUpdateRequest {
	t.Helper()
	configuration, err := sso.NewStaticSAMLProviderConfiguration(sso.StaticSAMLProviderConfiguration{RedirectEndpoint: endpoint})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: mappingVersion, SubjectClaim: subject, DisplayNameClaim: "display_name"})
	if err != nil {
		t.Fatal(err)
	}
	idempotency, err := identity.NewIdempotencyKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return sso.ProviderUpdateRequest{CommandID: commandID(t), ProviderID: provider, ExpectedVersion: version, Configuration: configuration, Mapping: mapping, IdempotencyKey: idempotency}
}

func TestNativeSAMLProviderUpdateReplacesEndpointAndKeepsTrust(t *testing.T) {
	f, legacy, config := newProviderFixtureWithUpdates(t, false)
	installSAMLProviderCredentialHistory(t, f)
	rejectNext := false
	validator := func(ctx context.Context, entity, endpoint string, certificates [][]byte) error {
		if rejectNext {
			return sso.ErrInvalidInput
		}
		return validateSAMLRegistrationFixture(ctx, entity, endpoint, certificates)
	}
	service, err := legacy.WithSAMLRegistration("https://sso.example.com", validator)
	if err != nil {
		t.Fatal(err)
	}
	registration := providerSAMLRegistrationRequest(t, "01ARZ3NDEKTSV4RRFFQ69G5FAV")
	created, err := service.ProviderRegisterSaml(f.ctx, registration)
	if err != nil || created.Provider.Version != 1 {
		t.Fatal("register disabled SAML provider", err)
	}
	bound, err := service.ForOrganization(registration.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	unselected, err := legacy.ForOrganization(registration.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	type stored struct {
		IdP     sso.SAMLConfigurationSpec
		Origin  string
		Mapping sso.AttributeMappingSpec
		Domains []string
	}
	read := func(version string) (stored, []byte) {
		t.Helper()
		var wire, issuer []byte
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT COALESCE(metadata_configuration_envelope,configuration_envelope),issuer_digest FROM sso_providers.providers WHERE provider_id=$1`, created.Provider.ID).Scan(&wire, &issuer); err != nil {
			t.Fatal(err)
		}
		aad, _ := envelope.NewContext(map[string]string{"owner": "sso/provider", "tenant": "org-test-basic", "organization": registration.OrganizationID, "provider": created.Provider.ID, "protocol": "saml", "purpose": "static-configuration", "version": version})
		sealed, err := envelope.ParseEnvelope(wire)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := config.Envelope.Decrypt(f.ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
		if err != nil {
			t.Fatal("stored SAML configuration is not readable at its version", err)
		}
		var out stored
		if json.Unmarshal(plain, &out) != nil {
			t.Fatal("decode stored SAML configuration")
		}
		return out, issuer
	}
	before, beforeIssuer := read("1")
	const next = "https://idp.example.com/saml/new-redirect?tenant=enterprise"
	request := samlProviderUpdateRequest(t, created.Provider.ID, 1, 4, next, "name_id", "saml-update-original")
	if denied, err := unselected.ProviderUpdate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || denied.Provider.ID != "" {
		t.Fatal("composition without SAML registration updated a SAML provider", err)
	}
	for name, changed := range map[string]sso.ProviderUpdateRequest{
		"subject claim":   samlProviderUpdateRequest(t, created.Provider.ID, 1, 4, next, "email", "saml-update-subject"),
		"skipped mapping": samlProviderUpdateRequest(t, created.Provider.ID, 1, 5, next, "name_id", "saml-update-skip"),
		"stale version":   samlProviderUpdateRequest(t, created.Provider.ID, 2, 4, next, "name_id", "saml-update-stale"),
	} {
		t.Run(name, func(t *testing.T) {
			if denied, err := bound.ProviderUpdate(f.ctx, changed); err == nil || denied.Provider.ID != "" {
				t.Fatal("invalid SAML update committed", err)
			}
		})
	}
	rejectNext = true
	if denied, err := bound.ProviderUpdate(f.ctx, samlProviderUpdateRequest(t, created.Provider.ID, 1, 4, next, "name_id", "saml-update-rejected")); err == nil || denied.Provider.ID != "" {
		t.Fatal("SAML update bypassed local IdP validation", err)
	}
	rejectNext = false
	if unchanged, _ := read("1"); !reflect.DeepEqual(unchanged, before) {
		t.Fatal("refused SAML updates changed stored configuration")
	}
	updated, err := bound.ProviderUpdate(f.ctx, request)
	if err != nil || updated.Completion.Outcome != identity.CommitOutcomeCommitted || updated.Provider.ID != created.Provider.ID || updated.Provider.Protocol != "saml" ||
		updated.Provider.Version != 2 || updated.Provider.MappingVersion != 4 || updated.Provider.Enabled || len(updated.Provider.VerifiedDomains) != 0 {
		t.Fatal("disabled SAML successor did not commit", updated.Completion.Outcome, err)
	}
	after, afterIssuer := read("2")
	want := before
	want.IdP.RedirectEndpoint = next
	want.Mapping = sso.AttributeMappingSpec{Version: 4, SubjectClaim: "name_id", DisplayNameClaim: "display_name"}
	if !reflect.DeepEqual(after, want) || !bytes.Equal(afterIssuer, beforeIssuer) {
		t.Fatal("SAML update changed entity, pinned certificates, origin, domains or issuer identity")
	}
	if retry, err := bound.ProviderUpdate(f.ctx, request); err != nil || !reflect.DeepEqual(retry, updated) {
		t.Fatal("SAML update retry lost original result", err)
	}
	if replay, _ := read("2"); !reflect.DeepEqual(replay, after) {
		t.Fatal("SAML update retry rewrote configuration")
	}
	got, err := bound.ProviderGet(f.ctx, sso.ProviderGetRequest{OrganizationID: registration.OrganizationID, ProviderID: sso.ProviderID(created.Provider.ID)})
	if err != nil || !reflect.DeepEqual(got.Provider, updated.Provider) {
		t.Fatal("safe read lost updated SAML metadata", err)
	}
	var audits, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.update' AND outcome=1),(SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_updated.v1')`).Scan(&audits, &events); err != nil || audits != 1 || events != 1 {
		t.Fatal("SAML update wrote the wrong audit effects", audits, events, err)
	}
	// A SAML profile never updates a provider of another protocol.
	oidc, err := legacy.ProviderRegisterOidc(f.ctx, providerRequest(t, "https://other.example.com", "saml-update-oidc-target"))
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := bound.ProviderUpdate(f.ctx, samlProviderUpdateRequest(t, oidc.Provider.ID, 1, 2, next, "sub", "saml-update-cross-protocol")); err == nil || denied.Provider.ID != "" {
		t.Fatal("SAML profile updated an OIDC provider", err)
	}
}

func TestNativeSAMLProviderUpdateKeepsSignerAndRefusesOtherProfiles(t *testing.T) {
	x := newProviderSAMLActivationFixture(t)
	f, provider := x.f, x.request.ProviderID
	type state struct {
		version, mapping, generation, installed string
		configuration, credential, context      []byte
	}
	snapshot := func() state {
		t.Helper()
		var s state
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT p.metadata_version::text,COALESCE(p.metadata_mapping_version,p.mapping_version)::text,c.generation::text,c.provider_version::text,COALESCE(p.metadata_configuration_envelope,p.configuration_envelope),c.envelope,c.credential_context
 FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id) WHERE p.provider_id=$1`, provider).Scan(&s.version, &s.mapping, &s.generation, &s.installed, &s.configuration, &s.credential, &s.context); err != nil {
			t.Fatal(err)
		}
		return s
	}
	const next = "https://idp.example.com/saml/next-redirect?tenant=enterprise"
	before := snapshot()
	otherOrigin, err := x.base.WithSAMLRegistration("https://other-origin.example", validateSAMLRegistrationFixture)
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := otherOrigin.ProviderUpdate(f.ctx, samlProviderUpdateRequest(t, provider, 2, 4, next, "name_id", "saml-update-other-origin")); !errors.Is(err, sso.ErrForbidden) || denied.Provider.ID != "" {
		t.Fatal("SAML update crossed its SP origin", err)
	}
	metadata, err := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{Issuer: "https://idp.example.com", AuthorizationEndpoint: "https://idp.example.com/authorize", TokenEndpoint: "https://idp.example.com/token", JWKSURI: "https://idp.example.com/keys"})
	if err != nil {
		t.Fatal(err)
	}
	oidc, err := sso.NewStaticOIDCProviderConfiguration(metadata)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := func(path string) url.URL { return url.URL{Scheme: "https", Host: "idp.example.com", Path: path} }
	oauth2, err := sso.NewStaticOAuth2ProviderConfiguration(sso.StaticOAuth2ProviderConfiguration{AuthorizationEndpoint: endpoint("/authorize"), TokenEndpoint: endpoint("/token"), IdentityEndpoint: endpoint("/identity")})
	if err != nil {
		t.Fatal(err)
	}
	for name, configuration := range map[string]sso.TypedProviderConfiguration{"oidc": oidc, "oauth2": oauth2} {
		t.Run(name, func(t *testing.T) {
			request := samlProviderUpdateRequest(t, provider, 2, 4, next, "name_id", "saml-update-as-"+name)
			request.Configuration = configuration
			if denied, err := x.service.ProviderUpdate(f.ctx, request); err == nil || denied.Provider.ID != "" {
				t.Fatal("another protocol profile updated the SAML provider", err)
			}
		})
	}
	if !reflect.DeepEqual(snapshot(), before) {
		t.Fatal("refused updates changed the SAML provider or its signer")
	}
	updated, err := x.base.ProviderUpdate(f.ctx, samlProviderUpdateRequest(t, provider, 2, 4, next, "name_id", "saml-update-with-signer"))
	if err != nil || updated.Completion.Outcome != identity.CommitOutcomeCommitted || updated.Provider.Version != 3 || updated.Provider.MappingVersion != 4 {
		t.Fatal("disabled SAML provider with an installed signer did not update", err)
	}
	after := snapshot()
	if after.version != "3" || after.mapping != "4" || after.generation != before.generation || after.installed != before.installed ||
		!bytes.Equal(after.credential, before.credential) || !bytes.Equal(after.context, before.context) {
		t.Fatal("SAML update changed the installed SP signing credential")
	}
	// Enable the successor; generic update stays disabled-only.
	enable := x.request
	enable.ExpectedVersion = 3
	enable.CredentialCheckpoint, err = x.service.ObserveSAMLProviderCredentialCheckpoint(f.ctx, provider, 3)
	if err != nil {
		t.Fatal(err)
	}
	if enabled, err := x.service.ProviderEnable(f.ctx, enable); err != nil || !enabled.Provider.Enabled || enabled.Provider.Version != 4 {
		t.Fatal("enable updated SAML provider", err)
	}
	active := snapshot()
	if denied, err := x.base.ProviderUpdate(f.ctx, samlProviderUpdateRequest(t, provider, 4, 5, next+"&v=2", "name_id", "saml-update-enabled")); err == nil || denied.Provider.ID != "" {
		t.Fatal("generic update changed an enabled SAML provider", err)
	}
	if !reflect.DeepEqual(snapshot(), active) {
		t.Fatal("refused enabled update changed provider state")
	}
}
