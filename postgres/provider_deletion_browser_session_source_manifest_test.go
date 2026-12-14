package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-sso"
)

type browserSessionSourceManifestSelection interface {
	WithProviderDeletionSessionSourceManifest() (*ProviderDeletionBrowserService, error)
}

func TestProviderDeletionBrowserSessionManifestRejectsUnselectedService(t *testing.T) {
	for _, service := range []*ProviderDeletionBrowserService{nil, {}} {
		selection, ok := any(service).(browserSessionSourceManifestSelection)
		if !ok {
			t.Fatal("browser deletion has no explicit original session source manifest selection")
		}
		selected, err := selection.WithProviderDeletionSessionSourceManifest()
		if selected != nil || !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("unselected browser service acquired session source manifest authority", err)
		}
	}
}
