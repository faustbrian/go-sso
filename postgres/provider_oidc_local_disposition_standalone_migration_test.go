package postgres

import (
	"strings"
	"testing"
)

// The standalone expansion is the landed expansion with exactly its cascade
// foreign key removed, so a change to the landed text cannot silently leave
// the key in or drop anything else.
func TestProviderOIDCLocalDispositionStandaloneDropsOnlyTheCascadeKey(t *testing.T) {
	if !strings.Contains(providerOIDCLocalDispositionSQL, providerOIDCLocalDispositionCascadeKeySQL) {
		t.Fatal("the landed expansion no longer contains the cascade key clause")
	}
	if strings.Contains(providerOIDCLocalDispositionStandaloneSQL, "provider_deletion_cascades") ||
		strings.Contains(providerOIDCLocalDispositionStandaloneSQL, "local_disposition_cascade_fk") {
		t.Fatal("the standalone expansion still references provider deletion")
	}
	if len(providerOIDCLocalDispositionSQL)-len(providerOIDCLocalDispositionStandaloneSQL) != len(providerOIDCLocalDispositionCascadeKeySQL) {
		t.Fatal("the standalone expansion differs by more than the cascade key")
	}
	if strings.Contains(providerOIDCLocalDispositionStandaloneValidationSQL, "cascade_fk") {
		t.Fatal("the standalone validation validates a key it never added")
	}
}
