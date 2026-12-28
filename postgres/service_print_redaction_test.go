package postgres

import (
	"fmt"
	"strings"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// fmt prints a struct's unexported fields raw, without calling their own
// Format, so a service that holds a redacted configuration must redact
// itself. The enforcement services hold fingerprint key material.
func TestServicesHoldingRedactedConfigurationRedactFormatting(t *testing.T) {
	keys := kernel.CoordinatorConfig{RetainedFingerprintKeys: map[uint32][32]byte{7: {0xab, 0xcd, 0xef}}}
	policy := sessionpg.IdentifierAdmissionConfig{PolicyNamespace: "private-namespace"}
	for _, tc := range []struct {
		value    any
		redacted string
	}{
		{&EnforcementActivationService{coordinatorConfig: keys}, "sso.postgres.EnforcementActivationService(redacted)"},
		{&EnforcementDeactivationService{coordinatorConfig: keys}, "sso.postgres.EnforcementDeactivationService(redacted)"},
		{&ProviderLoginCompletionService{policy: policy}, "sso.postgres.ProviderLoginCompletionService(redacted)"},
		{&ProviderOAuth2LoginCompletionService{policy: policy}, "sso.postgres.ProviderOAuth2LoginCompletionService(redacted)"},
		{&ProviderSAMLLoginCompletionService{policy: policy}, "sso.postgres.ProviderSAMLLoginCompletionService(redacted)"},
	} {
		t.Run(tc.redacted, func(t *testing.T) {
			for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
				got := fmt.Sprintf(format, tc.value)
				if got != tc.redacted || strings.Contains(got, "171") || strings.Contains(got, "private-namespace") {
					t.Fatalf("%s rendered %q", format, got)
				}
			}
		})
	}
}
