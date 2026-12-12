//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

func oauthProviderUpdateRequest(t *testing.T, registration sso.ProviderRegisterOauthRequest, provider string, version, mappingVersion uint64, key string) sso.ProviderUpdateRequest {
	t.Helper()
	authorization, token, identityEndpoint := registration.AuthorizationEndpoint, registration.TokenEndpoint, registration.IdentityEndpoint
	authorization.Path, token.Path, identityEndpoint.Path = "/new-authorize", "/new-token", "/new-identity"
	configuration, err := sso.NewStaticOAuth2ProviderConfiguration(sso.StaticOAuth2ProviderConfiguration{
		AuthorizationEndpoint: authorization, TokenEndpoint: token, IdentityEndpoint: identityEndpoint, RevocationEndpoint: registration.RevocationEndpoint,
	})
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: mappingVersion, SubjectClaim: "stable_id", DisplayNameClaim: "name"})
	if err != nil {
		t.Fatal(err)
	}
	idempotency, err := identity.NewIdempotencyKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return sso.ProviderUpdateRequest{CommandID: commandID(t), ProviderID: provider, ExpectedVersion: version, Configuration: configuration, Mapping: mapping, IdempotencyKey: idempotency}
}

func TestNativeOAuth2ProviderUpdatePreservesCustodyAndOriginal(t *testing.T) {
	f, legacy, config := newProviderFixtureWithUpdates(t, false)
	installOAuthProviderCredentialHistory(t, f)
	service, err := legacy.WithOAuthRegistration()
	if err != nil {
		t.Fatal(err)
	}
	registration := providerOAuthRegistrationRequest(t, "01ARZ3NDEKTSV4RRFFQ69G5FAV")
	created, err := service.ProviderRegisterOauth(f.ctx, registration)
	if err != nil {
		t.Fatal(err)
	}
	service, _ = service.ForOrganization(registration.OrganizationID)
	credential := nativeCredentialRequest(t, f, config, created.Provider.ID, 1, 1)
	binding := credential.CredentialReference.Context()
	binding.Protocol = "oauth2"
	aad, _ := binding.EncryptionContext()
	secret := bytes.Repeat([]byte{0x71}, 32)
	defer clear(secret)
	sealed, err := config.Envelope.Encrypt(f.ctx, envelope.EncryptRequest{Plaintext: secret, KeyReference: binding.EnvelopeKeyID, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	credential.CredentialReference, err = sso.NewEncryptedCredentialReference(f.ctx, config.Envelope, wire, binding)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := nativeCredentialService(t, service).ProviderCredentialsRotate(f.ctx, credential)
	if err != nil || installed.Version != 2 {
		t.Fatal("install disjoint OAuth credential", err)
	}
	var beforeCredential, beforeContext, beforeIssuer []byte
	if err = f.pool.Raw().QueryRow(f.ctx, `SELECT c.envelope,c.credential_context,p.issuer_digest FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id) WHERE p.provider_id=$1`, created.Provider.ID).Scan(&beforeCredential, &beforeContext, &beforeIssuer); err != nil {
		t.Fatal(err)
	}
	request := oauthProviderUpdateRequest(t, registration, created.Provider.ID, 2, 3, "oauth-update-original")
	unselected, _ := legacy.ForOrganization(registration.OrganizationID)
	if denied, err := unselected.ProviderUpdate(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || denied.Provider.ID != "" {
		t.Fatal("legacy profile updated OAuth provider", err)
	}
	updated, err := service.ProviderUpdate(f.ctx, request)
	if err != nil || updated.Completion.Outcome != identity.CommitOutcomeCommitted || updated.Provider.ID != created.Provider.ID || updated.Provider.Protocol != "oauth2" || updated.Provider.Version != 3 || updated.Provider.MappingVersion != 3 || updated.Provider.Enabled || len(updated.Provider.VerifiedDomains) != 0 {
		t.Fatal("disabled OAuth metadata successor did not commit", updated.Completion.Outcome, err)
	}
	var afterCredential, afterContext, afterIssuer, metadataWire []byte
	var generation, installedVersion string
	if err = f.pool.Raw().QueryRow(f.ctx, `SELECT c.envelope,c.credential_context,p.issuer_digest,p.metadata_configuration_envelope,c.generation::text,c.provider_version::text FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id) WHERE p.provider_id=$1`, created.Provider.ID).Scan(&afterCredential, &afterContext, &afterIssuer, &metadataWire, &generation, &installedVersion); err != nil || !bytes.Equal(beforeCredential, afterCredential) || !bytes.Equal(beforeContext, afterContext) || !bytes.Equal(beforeIssuer, afterIssuer) || generation != "1" || installedVersion != "2" {
		t.Fatal("non-secret update changed identity or credential custody", err)
	}
	aad, _ = envelope.NewContext(map[string]string{"owner": "sso/provider", "tenant": "org-test-basic", "organization": registration.OrganizationID, "provider": created.Provider.ID, "protocol": "oauth2", "purpose": "static-configuration", "version": "3"})
	sealed, err = envelope.ParseEnvelope(metadataWire)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := config.Envelope.Decrypt(f.ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	var stored struct {
		AuthorizationEndpoint, TokenEndpoint, IdentityEndpoint, RevocationEndpoint string
		Proof                                                                      sso.IdentityProofPolicySpec
		Mapping                                                                    sso.AttributeMappingSpec
		Domains                                                                    []string
	}
	proof, _ := registration.IdentityProofPolicy.Spec()
	if err != nil || json.Unmarshal(plain, &stored) != nil || stored.Proof != proof || !reflect.DeepEqual(stored.Domains, registration.Domains) || stored.Mapping.SubjectClaim != "stable_id" || stored.Mapping.Version != 3 || stored.TokenEndpoint != "https://provider.example.com/new-token" || stored.IdentityEndpoint != "https://provider.example.com/new-identity" {
		t.Fatal("OAuth successor lost exact endpoints, identity proof, mapping or pending domains", err)
	}
	if retry, err := service.ProviderUpdate(f.ctx, request); err != nil || !reflect.DeepEqual(retry, updated) {
		t.Fatal("OAuth update retry lost original safe result", err)
	}
	read, err := service.ProviderGet(f.ctx, sso.ProviderGetRequest{OrganizationID: registration.OrganizationID, ProviderID: sso.ProviderID(created.Provider.ID)})
	if err != nil || !reflect.DeepEqual(read.Provider, updated.Provider) {
		t.Fatal("safe current read lost updated OAuth metadata", err)
	}
	page, err := service.ProviderList(f.ctx, sso.ProviderListRequest{OrganizationID: registration.OrganizationID, Limit: 2})
	if err != nil || len(page.Providers) != 1 || !reflect.DeepEqual(page.Providers[0], updated.Provider) {
		t.Fatal("safe listing lost updated OAuth metadata", err)
	}
	if next, err := service.ProviderUpdate(f.ctx, oauthProviderUpdateRequest(t, registration, created.Provider.ID, 3, 4, "oauth-update-next")); err != nil || next.Provider.Version != 4 {
		t.Fatal("second disabled OAuth update failed", err)
	}
	if retry, err := service.ProviderUpdate(f.ctx, request); err != nil || !reflect.DeepEqual(retry, updated) {
		t.Fatal("later OAuth successor changed retained original", err)
	}
	if retry, err := service.ProviderRegisterOauth(f.ctx, registration); err != nil || !reflect.DeepEqual(retry, created) {
		t.Fatal("metadata update changed original registration", err)
	}
	for _, name := range []string{"command", "version", "mapping", "configuration"} {
		t.Run(name, func(t *testing.T) {
			changed := request
			switch name {
			case "command":
				changed.CommandID = commandID(t)
			case "version":
				changed.ExpectedVersion++
			case "mapping":
				changed.Mapping, _ = sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 3, SubjectClaim: "stable_id", DisplayNameClaim: "other"})
			case "configuration":
				endpoints, _ := changed.Configuration.StaticOAuth2()
				endpoints.TokenEndpoint.Path = "/changed-token"
				changed.Configuration, _ = sso.NewStaticOAuth2ProviderConfiguration(endpoints)
			}
			if result, err := service.ProviderUpdate(f.ctx, changed); !errors.Is(err, sso.ErrConflict) || result.Provider.ID != "" {
				t.Fatal("changed input reused original OAuth update key", err)
			}
		})
	}
	var effects, audits, events, credentialEffects int
	if err = f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM sso_providers.command_effects),(SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.update' AND outcome=1),(SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_updated.v1'),(SELECT count(*) FROM sso_providers.credential_effects)`).Scan(&effects, &audits, &events, &credentialEffects); err != nil || effects != 3 || audits != 2 || events != 2 || credentialEffects != 1 {
		t.Fatal("OAuth update retries repeated or mixed lifecycle effects", effects, audits, events, credentialEffects, err)
	}
}

func TestNativeOAuth2ProviderUpdateRequiresDisabledAndCompatibleMapping(t *testing.T) {
	x := newProviderOAuthLoginStartFixture(t)
	f := x.enable.f
	service, err := x.providers.WithProviderUpdateAuthorization(boundedProviderUpdateAuthorization{policy: fixturePolicy{}, until: time.Now().UTC().Add(time.Hour), epoch: 1})
	if err != nil {
		t.Fatal(err)
	}
	registration := providerOAuthRegistrationRequest(t, string(x.profile.OrganizationID))
	request := oauthProviderUpdateRequest(t, registration, string(x.profile.ProviderID), 3, 3, "active-oauth-update")
	if result, err := service.ProviderUpdate(f.ctx, request); !errors.Is(err, sso.ErrInvalidInput) || result.Provider.ID != "" {
		t.Fatal("active OAuth provider accepted generic update", err)
	}
	disposition, _ := sso.NewActiveTransactionDisposition(x.profile.ProviderID, 3, sso.ActiveTransactionRevoke)
	disabled, err := service.ProviderDisableOAuth2(f.ctx, sso.ProviderDisableRequest{ProviderID: string(x.profile.ProviderID), ExpectedVersion: 3, Reason: "Update non-secret static endpoints", ActiveTransactionDisposition: disposition})
	if err != nil || !disabled.Disabled {
		t.Fatal(err)
	}
	for _, name := range []string{"stale", "subject", "mapping-version", "email-evidence", "oidc", "foreign-organization"} {
		t.Run(name, func(t *testing.T) {
			r := oauthProviderUpdateRequest(t, registration, string(x.profile.ProviderID), 4, 3, "oauth-update-denied-"+name)
			selected, want := service, sso.ErrInvalidInput
			switch name {
			case "stale":
				r.ExpectedVersion = 3
				want = sso.ErrConflict
			case "subject":
				r.Mapping, _ = sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 3, SubjectClaim: "other"})
			case "mapping-version":
				r.Mapping, _ = sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 4, SubjectClaim: "stable_id"})
			case "email-evidence":
				r.Mapping, _ = sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 3, SubjectClaim: "stable_id", EmailClaim: "email", VerifiedEmailClaim: "verified"})
			case "oidc":
				metadata, _ := sso.NewOIDCStaticMetadata(sso.OIDCStaticMetadataSpec{Issuer: "https://provider.example.com/Enterprise", AuthorizationEndpoint: "https://provider.example.com/authorize", TokenEndpoint: "https://provider.example.com/token", JWKSURI: "https://provider.example.com/keys"})
				r.Configuration, _ = sso.NewStaticOIDCProviderConfiguration(metadata)
			case "foreign-organization":
				selected, _ = service.ForOrganization("foreign-organization")
				want = sso.ErrForbidden
			}
			if result, err := selected.ProviderUpdate(f.ctx, r); err == nil || result.Provider.ID != "" || name != "oidc" && !errors.Is(err, want) {
				t.Fatal("incompatible OAuth update admitted", name, err)
			}
		})
	}
	successRequest := oauthProviderUpdateRequest(t, registration, string(x.profile.ProviderID), 4, 3, "disabled-oauth-update")
	updated, err := service.ProviderUpdate(f.ctx, successRequest)
	if err != nil || updated.Provider.Enabled || updated.Provider.Version != 5 || updated.Provider.MappingVersion != 3 || updated.Provider.Protocol != "oauth2" {
		t.Fatal("explicitly disabled OAuth provider cannot update", err)
	}
	if _, err = f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET state='removed' WHERE tenant_id=$1 AND user_id='owner'`, string(x.enable.proof.TenantID)); err != nil {
		t.Fatal(err)
	}
	if result, err := service.ProviderUpdate(f.ctx, successRequest); !errors.Is(err, sso.ErrForbidden) || result.Provider.ID != "" {
		t.Fatal("withdrawn administrator recovered OAuth update metadata", err)
	}
}

func TestNativeOAuth2ProviderUpdateLostCommitRecoversOriginalOnly(t *testing.T) {
	for _, boundary := range []string{"committed", "precommit", "key-mapping"} {
		t.Run(boundary, func(t *testing.T) {
			f, normal, config := newProviderFixtureWithUpdates(t, false)
			installProviderProtocolHistory(t, f)
			normal, _ = normal.WithOAuthRegistration()
			registration := providerOAuthRegistrationRequest(t, "01ARZ3NDEKTSV4RRFFQ69G5FAV")
			created, err := normal.ProviderRegisterOauth(f.ctx, registration)
			if err != nil {
				t.Fatal(err)
			}
			target := "UPDATE sso_providers.providers SET metadata_version"
			if boundary == "key-mapping" {
				target = "INSERT INTO identity.request_key_mappings"
			}
			lossy, fault := providerLossService(t, f, config, target)
			lossy, _ = lossy.WithOAuthRegistration()
			lossy, _ = lossy.ForOrganization(registration.OrganizationID)
			normal, _ = normal.ForOrganization(registration.OrganizationID)
			fault.beforeCommit.Store(boundary == "precommit")
			request := oauthProviderUpdateRequest(t, registration, created.Provider.ID, 1, 3, "lost-oauth-update-original")
			out, err := lossy.ProviderUpdate(f.ctx, request)
			if !fault.lost.Load() || err == nil || out.Provider.ID != "" {
				t.Fatal("lost OAuth update commit disclosed success", out.Completion.Outcome, err)
			}
			if boundary == "precommit" {
				id, decodeErr := base64.RawURLEncoding.Strict().DecodeString(string(out.Completion.Binding.CommandID))
				if decodeErr != nil || out.Completion.Outcome != identity.CommitOutcomeUnknown {
					t.Fatal("no original pending OAuth update", decodeErr)
				}
				tag, expireErr := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 microsecond' WHERE command_id=$1 AND tenant_id=$2 AND purpose='identity.sso.provider.update' AND state='pending' AND command_plan IS NOT NULL AND preparation_ciphertext IS NOT NULL`, id, "org-test-basic")
				if expireErr != nil || tag.RowsAffected() != 1 {
					t.Fatal("pending original OAuth update not attached", expireErr)
				}
			}
			retry, retryErr := normal.ProviderUpdate(f.ctx, request)
			switch boundary {
			case "committed":
				if retryErr != nil || retry.Completion.Outcome != identity.CommitOutcomeCommitted || retry.Provider.Protocol != "oauth2" || retry.Provider.Version != 2 || retry.Provider.MappingVersion != 3 || retry.Provider.ID != created.Provider.ID {
					t.Fatal("lost committed OAuth update not recovered", retry.Completion.Outcome, retryErr)
				}
			case "precommit":
				if !errors.Is(retryErr, sso.ErrUnavailable) || retry.Completion.Outcome != identity.CommitOutcomeNotCommitted || retry.Provider.ID != "" {
					t.Fatal("precommit original OAuth update was reexecuted", retry.Completion.Outcome, retryErr)
				}
			case "key-mapping":
				var unknown identity.UnknownCommitError
				if !errors.As(retryErr, &unknown) || retry.Completion.Outcome != identity.CommitOutcomeUnknown || retry.Provider.ID != "" {
					t.Fatal("OAuth mapping without command became fresh update", retry.Completion.Outcome, retryErr)
				}
			}
			var version string
			var effects, audits, events int
			if err = f.pool.Raw().QueryRow(f.ctx, `SELECT metadata_version::text,(SELECT count(*) FROM sso_providers.command_effects),(SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.update' AND outcome=1),(SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_updated.v1') FROM sso_providers.providers WHERE provider_id=$1`, created.Provider.ID).Scan(&version, &effects, &audits, &events); err != nil {
				t.Fatal(err)
			}
			wantVersion, wantEffects, wantEvents := "1", 1, 0
			if boundary == "committed" {
				wantVersion, wantEffects, wantEvents = "2", 2, 1
			}
			if version != wantVersion || effects != wantEffects || audits != wantEvents || events != wantEvents {
				t.Fatal("OAuth recovery repeated or leaked atomic effects", version, effects, audits, events)
			}
		})
	}
}

func TestNativeOAuth2ProviderUpdateRequiredEffectsAndAuthorityRollBack(t *testing.T) {
	for _, boundary := range []string{"audit", "outbox", "session", "user-status"} {
		t.Run(boundary, func(t *testing.T) {
			f, service, _ := newProviderFixtureWithUpdates(t, false)
			installProviderProtocolHistory(t, f)
			service, _ = service.WithOAuthRegistration()
			registration := providerOAuthRegistrationRequest(t, "01ARZ3NDEKTSV4RRFFQ69G5FAV")
			created, err := service.ProviderRegisterOauth(f.ctx, registration)
			if err != nil {
				t.Fatal(err)
			}
			service, _ = service.ForOrganization(registration.OrganizationID)
			var sql string
			switch boundary {
			case "audit":
				sql = `CREATE FUNCTION sso_providers.reject_oauth_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'controlled OAuth update audit rollback'; END $$; CREATE TRIGGER reject_oauth_update BEFORE INSERT ON audit.records FOR EACH ROW WHEN (NEW.action='identity.sso.provider.update' AND NEW.outcome=1) EXECUTE FUNCTION sso_providers.reject_oauth_update()`
			case "outbox":
				sql = `CREATE FUNCTION sso_providers.reject_oauth_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'controlled OAuth update outbox rollback'; END $$; CREATE TRIGGER reject_oauth_update BEFORE INSERT ON public.identity_outbox_bindings FOR EACH ROW EXECUTE FUNCTION sso_providers.reject_oauth_update()`
			case "session":
				sql = `CREATE FUNCTION sso_providers.reject_oauth_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN UPDATE organization_sessions.sessions SET state='revoked' WHERE tenant_id=NEW.tenant_id AND user_id='owner'; RETURN NEW; END $$; CREATE TRIGGER reject_oauth_update AFTER UPDATE OF metadata_version ON sso_providers.providers FOR EACH ROW EXECUTE FUNCTION sso_providers.reject_oauth_update()`
			case "user-status":
				sql = `CREATE FUNCTION sso_providers.reject_oauth_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN UPDATE identity.users SET status='suspended',authority_version=authority_version+1,version=version+1 WHERE tenant_id=NEW.tenant_id AND user_id='owner'; RETURN NEW; END $$; CREATE TRIGGER reject_oauth_update AFTER UPDATE OF metadata_version ON sso_providers.providers FOR EACH ROW EXECUTE FUNCTION sso_providers.reject_oauth_update()`
			}
			if _, err = f.pool.Raw().Exec(f.ctx, sql); err != nil {
				t.Fatal(err)
			}
			out, err := service.ProviderUpdate(f.ctx, oauthProviderUpdateRequest(t, registration, created.Provider.ID, 1, 3, "atomic-oauth-update"))
			if err == nil || out.Completion.Outcome == identity.CommitOutcomeCommitted || out.Provider.ID != "" {
				t.Fatal("required OAuth update boundary failure committed metadata", boundary, err)
			}
			var version string
			var effects, audits, events int
			if err = f.pool.Raw().QueryRow(f.ctx, `SELECT metadata_version::text,(SELECT count(*) FROM sso_providers.command_effects),(SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.update' AND outcome=1),(SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_updated.v1') FROM sso_providers.providers WHERE provider_id=$1`, created.Provider.ID).Scan(&version, &effects, &audits, &events); err != nil || version != "1" || effects != 1 || audits != 0 || events != 0 {
				t.Fatal("failed OAuth update leaked durable effects", version, effects, audits, events, err)
			}
		})
	}
}

func TestNativeOAuth2ProviderUpdateAndCredentialsHaveOneSuccessor(t *testing.T) {
	f, legacy, config := newProviderFixtureWithUpdates(t, false)
	installOAuthProviderCredentialHistory(t, f)
	service, _ := legacy.WithOAuthRegistration()
	registration := providerOAuthRegistrationRequest(t, "01ARZ3NDEKTSV4RRFFQ69G5FAV")
	created, err := service.ProviderRegisterOauth(f.ctx, registration)
	if err != nil {
		t.Fatal(err)
	}
	service, _ = service.ForOrganization(registration.OrganizationID)
	credentials := nativeCredentialService(t, service)
	request := nativeCredentialRequest(t, f, config, created.Provider.ID, 1, 1)
	binding := request.CredentialReference.Context()
	binding.Protocol = "oauth2"
	aad, _ := binding.EncryptionContext()
	secret := bytes.Repeat([]byte{0x72}, 32)
	defer clear(secret)
	sealed, err := config.Envelope.Encrypt(f.ctx, envelope.EncryptRequest{Plaintext: secret, KeyReference: binding.EnvelopeKeyID, Context: aad})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	request.CredentialReference, err = sso.NewEncryptedCredentialReference(f.ctx, config.Envelope, wire, binding)
	if err != nil {
		t.Fatal(err)
	}
	update := oauthProviderUpdateRequest(t, registration, created.Provider.ID, 1, 3, "oauth-update-versus-credentials")
	var updateErr, credentialErr error
	var group sync.WaitGroup
	group.Add(2)
	go func() { defer group.Done(); _, updateErr = service.ProviderUpdate(f.ctx, update) }()
	go func() { defer group.Done(); _, credentialErr = credentials.ProviderCredentialsRotate(f.ctx, request) }()
	group.Wait()
	if (updateErr == nil) == (credentialErr == nil) {
		t.Fatal("metadata and credential writes did not select one successor", updateErr, credentialErr)
	}
	for _, err := range []error{updateErr, credentialErr} {
		if err != nil && !errors.Is(err, sso.ErrConflict) {
			t.Fatal("unexpected same-version successor refusal", err)
		}
	}
	var version, mapping string
	var providerEffects, credentialEffects, credentialsCount, updateAudits, rotateAudits int
	if err = f.pool.Raw().QueryRow(f.ctx, `SELECT metadata_version::text,COALESCE(metadata_mapping_version,mapping_version)::text,(SELECT count(*) FROM sso_providers.command_effects),(SELECT count(*) FROM sso_providers.credential_effects),(SELECT count(*) FROM sso_providers.credentials),(SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.update' AND outcome=1),(SELECT count(*) FROM audit.records WHERE action='identity.sso.provider.credentials-rotate' AND outcome=1) FROM sso_providers.providers WHERE provider_id=$1`, created.Provider.ID).Scan(&version, &mapping, &providerEffects, &credentialEffects, &credentialsCount, &updateAudits, &rotateAudits); err != nil || version != "2" {
		t.Fatal("same-version writes lost atomic provider successor", err)
	}
	if updateErr == nil {
		if mapping != "3" || providerEffects != 2 || credentialEffects != 0 || credentialsCount != 0 || updateAudits != 1 || rotateAudits != 0 {
			t.Fatal("losing credential write leaked effects")
		}
	} else if mapping != "2" || providerEffects != 1 || credentialEffects != 1 || credentialsCount != 1 || updateAudits != 0 || rotateAudits != 1 {
		t.Fatal("losing metadata update leaked effects")
	}
}
