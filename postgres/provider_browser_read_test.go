package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func TestProviderBrowserReadRejectsUnselectedService(t *testing.T) {
	for _, service := range []*ProviderBrowserReadService{nil, {}} {
		if out, err := service.ProviderGet(context.Background(), "provider"); !errors.Is(err, sso.ErrInvalidInput) || out.Provider.ID != "" {
			t.Fatal("unselected browser service returned provider metadata", err)
		}
		if out, err := service.ProviderList(context.Background(), ProviderBrowserReadListRequest{Limit: 1}); !errors.Is(err, sso.ErrInvalidInput) || len(out.Providers) != 0 {
			t.Fatal("unselected browser service returned provider inventory", err)
		}
	}
}

func TestProviderBrowserReadBoundsOriginalSelectors(t *testing.T) {
	service := &ProviderBrowserReadService{provider: &ProviderService{updateOrganization: "organization"}}
	for _, id := range []sso.ProviderID{"", "provider id", sso.ProviderID(strings.Repeat("p", 129)), "provider\n"} {
		if out, err := service.ProviderGet(context.Background(), id); !errors.Is(err, sso.ErrInvalidInput) || out.Provider.ID != "" {
			t.Fatal("malformed exact provider identity entered browser read", err)
		}
	}
	for _, request := range []ProviderBrowserReadListRequest{
		{}, {Limit: 101}, {Limit: ^uint32(0)}, {Limit: 1, Cursor: "foreign cursor"},
		{Limit: 1, Cursor: sso.ProviderID(strings.Repeat("p", 129))},
	} {
		if out, err := service.ProviderList(context.Background(), request); !errors.Is(err, sso.ErrInvalidInput) || len(out.Providers) != 0 {
			t.Fatal("unbounded or malformed cursor entered browser read", err)
		}
	}
	if _, err := service.ProviderGet(nil, "provider"); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("nil read context accepted", err)
	}
	if _, err := service.ProviderList(nil, ProviderBrowserReadListRequest{Limit: 1}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("nil list context accepted", err)
	}
}

func TestProviderBrowserReadRedactsSelection(t *testing.T) {
	for _, value := range []any{
		ProviderBrowserReadConfig{Network: "original-network", OrganizationID: "private-organization"},
		ProviderBrowserReadService{provider: &ProviderService{network: "original-network"}},
	} {
		if wire, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) || len(wire) != 0 {
			t.Fatal("browser read selection was serializable", err)
		}
		text := fmt.Sprintf("%+v", value)
		if !strings.Contains(text, "(redacted)") || strings.Contains(text, "original-network") || strings.Contains(text, "private-organization") {
			t.Fatal("browser read selection exposed trusted transport input")
		}
	}
}

func TestProviderBrowserReadUsesProtocolMetadataWithoutMutationSelection(t *testing.T) {
	legacy := &ProviderService{}
	read := &ProviderService{browserReadMetadata: true}
	if strings.Contains(legacy.providerMetadataSelect(), ",protocol") || !strings.Contains(read.providerMetadataSelect(), ",protocol") {
		t.Fatal("read selection changed legacy projection or lost stored protocol")
	}
	if read.oauthRegistration || read.samlOrigin != "" {
		t.Fatal("metadata read selected a provider mutation profile")
	}
}

func TestProviderBrowserReadPreservesActualEnforcementRevision(t *testing.T) {
	read := &ProviderService{browserReadMetadata: true, authentication: organization.Authentication{TenantID: "tenant"}}
	provider, err := read.scanProviderMetadata(providerBrowserReadRow{version: new("37"), mode: new("disabled")}, "01ARZ3NDEKTSV4RRFFQ69G5FAV")
	if err != nil || provider.EnforcementVersion != 37 || provider.Protocol != "oauth2" || provider.Version != 4 || provider.MappingVersion != 2 {
		t.Fatal("browser projection omitted or fabricated an actual persisted policy revision", err)
	}
	for _, row := range []providerBrowserReadRow{{}, {version: new("0"), mode: new("disabled")}, {version: new("37"), mode: new("unsupported")}} {
		if provider, err := read.scanProviderMetadata(row, "01ARZ3NDEKTSV4RRFFQ69G5FAV"); !errors.Is(err, sso.ErrUnavailable) || provider.ID != "" {
			t.Fatal("absent or invalid persisted policy became usable browser metadata", err)
		}
	}
}

// The scan boundary supplies database values without replacing authentication,
// authorization or persistence in the real integration fixture.
type providerBrowserReadRow struct{ version, mode *string }

func (r providerBrowserReadRow) Scan(fields ...any) error {
	if len(fields) != 7 {
		return errors.New("browser metadata omitted its persisted enforcement columns")
	}
	*fields[0].(*string) = "provider"
	*fields[1].(*string) = "2"
	*fields[2].(*string) = "4"
	*fields[3].(*bool) = false
	*fields[4].(*string) = "oauth2"
	*fields[5].(**string) = r.version
	*fields[6].(**string) = r.mode
	return nil
}
