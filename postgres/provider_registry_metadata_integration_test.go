//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestNativeProviderRegistryMetadataMixedInventoryAndCurrentDenial(t *testing.T) {
	f, legacy, config := newProviderFixture(t)
	oidcRequest := providerRequest(t, "https://registry-oidc.example.com", "registry-oidc")
	oidc, err := legacy.ProviderRegisterOidc(f.ctx, oidcRequest)
	if err != nil {
		t.Fatal("register actual OIDC metadata", err)
	}
	installProviderProtocolHistory(t, f)
	oauthOwner, err := legacy.WithOAuthRegistration()
	if err != nil {
		t.Fatal(err)
	}
	oauthRequest := providerOAuthRegistrationRequest(t, oidcRequest.OrganizationID)
	oauth, err := oauthOwner.ProviderRegisterOauth(f.ctx, oauthRequest)
	if err != nil {
		t.Fatal("register actual OAuth2 metadata", err)
	}
	installSAMLProviderRegistrationHistory(t, f)
	samlOwner, err := oauthOwner.WithSAMLRegistration("https://sso.example.com", validateSAMLRegistrationFixture)
	if err != nil {
		t.Fatal(err)
	}
	samlRequest := providerSAMLRegistrationRequest(t, oidcRequest.OrganizationID)
	saml, err := samlOwner.ProviderRegisterSaml(f.ctx, samlRequest)
	if err != nil {
		t.Fatal("register actual SAML metadata", err)
	}
	want := []sso.Provider{oidc.Provider, oauth.Provider, saml.Provider}
	slices.SortFunc(want, func(a, b sso.Provider) int { return strings.Compare(a.ID, b.ID) })

	readAllowed := true
	config.Authorization = providerBrowserReadPolicyFunc(func(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		if dc.Request.Action == "org:sso-read" && !readAllowed {
			return authorization.Decision{Outcome: authorization.Deny, Revision: dc.PolicyRevision}, nil
		}
		return (fixturePolicy{}).Decide(ctx, dc)
	})
	base, err := ssopg.NewProviderService(f.pool, config, f.auth("org-test-basic", "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := base.WithProviderRegistryMetadata()
	if err != nil {
		t.Fatal("select bearer registry reader without mutation profiles", err)
	}
	if observed, err := legacy.ProviderGet(f.ctx, sso.ProviderGetRequest{OrganizationID: oidcRequest.OrganizationID, ProviderID: sso.ProviderID(oidc.Provider.ID)}); err != nil || !reflect.DeepEqual(observed.Provider, oidc.Provider) {
		t.Fatal("selected copy changed ordinary OIDC Get", err)
	}
	// Safe registry metadata requires no decrypt authority. Corrupt only opaque
	// fixture custody, after legitimate registration, to prove it is not opened.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE sso_providers.providers SET configuration_envelope=$1 WHERE tenant_id=$2`, []byte{1}, "org-test-basic"); err != nil {
		t.Fatal(err)
	}
	for _, expected := range want {
		got, err := reader.ProviderGet(f.ctx, sso.ProviderGetRequest{OrganizationID: oidcRequest.OrganizationID, ProviderID: sso.ProviderID(expected.ID)})
		if err != nil || !reflect.DeepEqual(got.Provider, expected) {
			t.Fatal("mixed native Get lost safe stored metadata", expected.Protocol, err)
		}
	}
	var listed []sso.Provider
	var cursor sso.ProviderID
	for index := range len(want) {
		page, err := reader.ProviderList(f.ctx, sso.ProviderListRequest{OrganizationID: oidcRequest.OrganizationID, Cursor: cursor, Limit: 1})
		if err != nil || len(page.Providers) != 1 || !reflect.DeepEqual(page.Providers[0], want[index]) {
			t.Fatal("stable native registry page changed", index, err)
		}
		listed = append(listed, page.Providers...)
		cursor = page.NextCursor
		if index < len(want)-1 && cursor != sso.ProviderID(want[index].ID) || index == len(want)-1 && cursor != "" {
			t.Fatal("registry continuation changed organization/order")
		}
	}
	if !reflect.DeepEqual(listed, want) {
		t.Fatal("registry pages repeated or omitted a protocol")
	}
	last := sso.ProviderID(want[len(want)-1].ID)
	if page, err := reader.ProviderList(f.ctx, sso.ProviderListRequest{OrganizationID: oidcRequest.OrganizationID, Cursor: last, Limit: 100}); err != nil || len(page.Providers) != 0 || page.NextCursor != "" {
		t.Fatal("exhausted registry page was not empty", err)
	}
	if denied, err := reader.ProviderRegisterOauth(f.ctx, oauthRequest); !errors.Is(err, sso.ErrForbidden) || denied.Provider.ID != "" {
		t.Fatal("read selection enabled OAuth mutation", err)
	}
	if denied, err := reader.ProviderRegisterSaml(f.ctx, samlRequest); !errors.Is(err, sso.ErrForbidden) || denied.Provider.ID != "" {
		t.Fatal("read selection enabled SAML mutation", err)
	}
	request := sso.ProviderGetRequest{OrganizationID: oidcRequest.OrganizationID, ProviderID: sso.ProviderID(oidc.Provider.ID)}
	for _, id := range []sso.ProviderID{"missing", sso.ProviderID(oidc.Provider.ID)} {
		foreign := request
		foreign.OrganizationID = "foreign-organization"
		foreign.ProviderID = id
		if got, err := reader.ProviderGet(f.ctx, foreign); !errors.Is(err, sso.ErrForbidden) || got.Provider.ID != "" {
			t.Fatal("foreign organization disclosed registry metadata", err)
		}
	}
	other, err := ssopg.NewProviderService(f.pool, config, f.auth("org-test-other", "owner"), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	other, err = other.WithProviderRegistryMetadata()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := other.ProviderGet(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || got.Provider.ID != "" {
		t.Fatal("foreign tenant acquired registry metadata", err)
	}
	if got, err := other.ProviderList(f.ctx, sso.ProviderListRequest{OrganizationID: request.OrganizationID, Limit: 100}); !errors.Is(err, sso.ErrForbidden) || len(got.Providers) != 0 || got.NextCursor != "" {
		t.Fatal("foreign tenant acquired registry page", err)
	}
	readAllowed = false
	if got, err := reader.ProviderGet(f.ctx, request); !errors.Is(err, sso.ErrForbidden) || got.Provider.ID != "" {
		t.Fatal("prior read bypassed current policy denial", err)
	}
	if got, err := reader.ProviderList(f.ctx, sso.ProviderListRequest{OrganizationID: request.OrganizationID, Cursor: sso.ProviderID(want[0].ID), Limit: 1}); !errors.Is(err, sso.ErrForbidden) || len(got.Providers) != 0 || got.NextCursor != "" {
		t.Fatal("prior cursor bypassed current policy denial", err)
	}
	var providers, effects, events, credentials int
	err = f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM sso_providers.providers),(SELECT count(*) FROM sso_providers.command_effects),
 (SELECT count(*) FROM outbox_messages WHERE topic='sso.provider_registered.v1'),
 (SELECT count(*) FROM pg_catalog.pg_class WHERE oid=pg_catalog.to_regclass('sso_providers.credentials'))`).Scan(&providers, &effects, &events, &credentials)
	if err != nil || providers != 3 || effects != 3 || events != 3 || credentials != 0 {
		t.Fatal("read-only registry added native mutation/credential state", providers, effects, events, credentials, err)
	}
}
