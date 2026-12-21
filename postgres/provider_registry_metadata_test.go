package postgres

import (
	"errors"
	"testing"

	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-sso"
)

func TestProviderRegistryMetadataPreservesStoredProtocolWithoutMutationSelection(t *testing.T) {
	legacy := &ProviderService{pool: new(database.Pool)}
	selected, err := legacy.WithProviderRegistryMetadata()
	if err != nil || selected == nil || selected == legacy {
		t.Fatal("select immutable registry metadata copy", err)
	}
	for _, protocol := range []string{"oidc", "oauth2", "saml"} {
		provider, err := selected.scanProviderMetadata(providerRegistryMetadataRow(protocol), "organization")
		if err != nil || provider.Protocol != protocol || provider.ID != "provider" || provider.Version != 4 || provider.MappingVersion != 2 || !provider.Enabled {
			t.Fatal("selected registry reader lost persisted metadata", protocol, err)
		}
	}
	if selected.oauthRegistration || selected.samlOrigin != "" || selected.samlValidator != nil || selected.enableAuthorization != nil || selected.disableAuthorization != nil || selected.enforcementMetadata || selected.browserReadMetadata {
		t.Fatal("read-only registry selection enabled a mutation, browser or enforcement profile")
	}
	if provider, err := legacy.scanProviderMetadata(providerRegistryMetadataRow("oauth2"), "organization"); err != nil || provider.Protocol != "oidc" {
		t.Fatal("selected copy changed the legacy static-only projection", err)
	}
	if provider, err := selected.scanProviderMetadata(providerRegistryMetadataRow("unsupported"), "organization"); !errors.Is(err, sso.ErrUnavailable) || provider.ID != "" {
		t.Fatal("unsupported stored protocol became usable metadata", err)
	}
}

func TestProviderRegistryMetadataRetainsSelectedEnforcementRevision(t *testing.T) {
	base := &ProviderService{pool: new(database.Pool), enforcementMetadata: true,
		authentication: organization.Authentication{TenantID: "tenant"}}
	selected, err := base.WithProviderRegistryMetadata()
	if err != nil {
		t.Fatal(err)
	}
	provider, err := selected.scanProviderMetadata(providerBrowserReadRow{version: new("37"), mode: new("disabled")}, "01ARZ3NDEKTSV4RRFFQ69G5FAV")
	if err != nil || provider.Protocol != "oauth2" || provider.EnforcementVersion != 37 || !selected.enforcementMetadata || selected.browserReadMetadata {
		t.Fatal("registry selection replaced existing enforcement metadata selection", err)
	}
}

func TestProviderRegistryMetadataRejectsAbsentOwner(t *testing.T) {
	for _, service := range []*ProviderService{nil, {}} {
		if selected, err := service.WithProviderRegistryMetadata(); !errors.Is(err, sso.ErrInvalidInput) || selected != nil {
			t.Fatal("absent native owner acquired registry selection", err)
		}
	}
}

// Only the database Scan seam is synthetic here. Actual authentication,
// organization/policy and keyset SQL use the genuine integration fixture.
type providerRegistryMetadataRow string

func (r providerRegistryMetadataRow) Scan(fields ...any) error {
	if len(fields) != 4 && len(fields) != 5 {
		return errors.New("unexpected registry projection")
	}
	*fields[0].(*string) = "provider"
	*fields[1].(*string) = "2"
	*fields[2].(*string) = "4"
	*fields[3].(*bool) = true
	if len(fields) == 5 {
		*fields[4].(*string) = string(r)
	}
	return nil
}
