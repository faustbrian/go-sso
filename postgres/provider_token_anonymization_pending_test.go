package postgres

import (
	"errors"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// Only "nothing stored yet" becomes the kernel's retryable pending class,
// keeping the sso sentinel; every other result passes through unchanged.
func TestSSOAnonymizationCompletionPendingClass(t *testing.T) {
	absent := userAnonymizeCompletionPending(pgx.ErrNoRows)
	if !errors.Is(absent, kernel.ErrUserAnonymizeCompletionPending) || !errors.Is(absent, ErrSSOAnonymizationPending) || errors.Is(absent, pgx.ErrNoRows) {
		t.Fatal("absent completion did not match both pending classes alone", absent)
	}
	for _, other := range []error{nil, sso.ErrUnavailable, sso.ErrInvalidInput, sso.ErrConflict} {
		if got := userAnonymizeCompletionPending(other); got != other {
			t.Fatal("a non-absent result changed", other, got)
		}
	}
}
