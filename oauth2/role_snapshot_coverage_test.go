package oauth2

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-sso"
)

// A start-only role-snapshot service has no callback custody to bound the
// evidence, so it refuses to project a snapshot.
func TestRoleSnapshotProjectionRequiresCallbackCustody(t *testing.T) {
	cfg, neutral, assertion, now := snapshotFixture(t, true)
	cfg.Callback = nil
	service, err := NewWithRoleSnapshot(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := service.projectRoleSnapshotSpec(neutral, assertion, now.Add(5e9), now); !errors.Is(err, sso.ErrInvalidInput) || got.ProviderSubject != "" {
		t.Fatal("a start-only service projected a role snapshot", err)
	}
}
