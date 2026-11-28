package sso_test

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

func recoveryExclusionSpec() sso.RecoveryExclusionSpec {
	return sso.RecoveryExclusionSpec{
		TenantID:               identity.TenantID("tenant-One"),
		OrganizationID:         organization.ID("organization-Two"),
		UserID:                 identity.UserID("administrator-Three"),
		PolicyVersion:          28,
		FactorID:               identity.CommandID("AQEBAQEBAQEBAQEBAQEBAQ"),
		EnrollmentVersion:      7,
		FactorAuthorityVersion: 11,
	}
}

func TestRecoveryExclusionPreservesExactOriginalBinding(t *testing.T) {
	for _, version := range []uint64{1, 28, math.MaxUint64} {
		want := recoveryExclusionSpec()
		want.PolicyVersion = version
		want.EnrollmentVersion = version
		want.FactorAuthorityVersion = version
		exclusion, err := sso.NewRecoveryExclusion(want)
		if err != nil {
			t.Fatal("valid exact recovery binding rejected", err)
		}
		got, err := exclusion.Spec()
		if err != nil || got != want {
			t.Fatal("original administrator, policy or factor binding changed", err)
		}
	}
}

func TestRecoveryExclusionOwnsDetachedScalarSnapshot(t *testing.T) {
	input := recoveryExclusionSpec()
	want := input
	exclusion, err := sso.NewRecoveryExclusion(input)
	if err != nil {
		t.Fatal(err)
	}
	input.UserID = "changed-input-administrator"
	input.EnrollmentVersion = 0
	projected, err := exclusion.Spec()
	if err != nil || projected != want {
		t.Fatal("caller mutation changed the original snapshot", err)
	}
	projected.UserID = "changed-administrator"
	projected.PolicyVersion = 0
	if got, err := exclusion.Spec(); err != nil || got != want {
		t.Fatal("projection mutation changed the original snapshot", err)
	}
}

func TestRecoveryExclusionAcceptsExactProviderMetadataIDBounds(t *testing.T) {
	for _, id := range []string{"!", "~", strings.Repeat("A", 128), "Case.Exact:ID/_-"} {
		spec := recoveryExclusionSpec()
		spec.TenantID = identity.TenantID(id)
		spec.OrganizationID = organization.ID(id)
		spec.UserID = identity.UserID(id)
		exclusion, err := sso.NewRecoveryExclusion(spec)
		if err != nil {
			t.Fatal("exact bounded printable ASCII identity rejected", err)
		}
		if got, err := exclusion.Spec(); err != nil || got != spec {
			t.Fatal("identity profile silently normalized an accepted ID", err)
		}
	}
}

func TestRecoveryExclusionRejectsMissingOrNoncanonicalBinding(t *testing.T) {
	for _, field := range []string{"tenant", "organization", "user"} {
		for _, invalid := range []string{"", " leading", "trailing ", "embedded space", "tab\t", "line\n", "nul\x00", "del\x7f", "nonascii-ä", string([]byte{0xff}), strings.Repeat("A", 129)} {
			spec := recoveryExclusionSpec()
			switch field {
			case "tenant":
				spec.TenantID = identity.TenantID(invalid)
			case "organization":
				spec.OrganizationID = organization.ID(invalid)
			case "user":
				spec.UserID = identity.UserID(invalid)
			}
			exclusion, err := sso.NewRecoveryExclusion(spec)
			if !errors.Is(err, sso.ErrInvalidInput) || exclusion != (sso.RecoveryExclusion{}) {
				t.Fatalf("invalid %s produced a recovery exclusion", field)
			}
		}
	}
	for _, field := range []string{"policy", "enrollment", "factor authority"} {
		spec := recoveryExclusionSpec()
		switch field {
		case "policy":
			spec.PolicyVersion = 0
		case "enrollment":
			spec.EnrollmentVersion = 0
		case "factor authority":
			spec.FactorAuthorityVersion = 0
		}
		exclusion, err := sso.NewRecoveryExclusion(spec)
		if !errors.Is(err, sso.ErrInvalidInput) || exclusion != (sso.RecoveryExclusion{}) {
			t.Fatalf("absent %s revision produced a recovery exclusion", field)
		}
	}
	for _, invalid := range []identity.CommandID{"", "factor", "AAAAAAAAAAAAAAAAAAAAAA", "AQEBAQEBAQEBAQEBAQEBAQ=", "AQEBAQEBAQEBAQEBAQEBAR", " AQEBAQEBAQEBAQEBAQEBAQ", "AQEBAQEBAQEBAQEBAQEBAQ\n", identity.CommandID(strings.Repeat("A", 129))} {
		spec := recoveryExclusionSpec()
		spec.FactorID = invalid
		exclusion, err := sso.NewRecoveryExclusion(spec)
		if !errors.Is(err, sso.ErrInvalidInput) || exclusion != (sso.RecoveryExclusion{}) {
			t.Fatal("noncanonical random128 factor identity produced a recovery exclusion")
		}
	}
	if exclusion, err := sso.NewRecoveryExclusion(sso.RecoveryExclusionSpec{}); !errors.Is(err, sso.ErrInvalidInput) || exclusion != (sso.RecoveryExclusion{}) {
		t.Fatal("absent binding produced a recovery exclusion")
	}
	if spec, err := (sso.RecoveryExclusion{}).Spec(); !errors.Is(err, sso.ErrInvalidInput) || spec != (sso.RecoveryExclusionSpec{}) {
		t.Fatal("zero exclusion selected a recovery administrator")
	}
}

func TestRecoveryExclusionRedactsImplicitDiagnosticsAndSerialization(t *testing.T) {
	spec := recoveryExclusionSpec()
	exclusion, err := sso.NewRecoveryExclusion(spec)
	if err != nil {
		t.Fatal(err)
	}
	zero := sso.RecoveryExclusion{}
	for _, value := range []any{exclusion, &exclusion, zero, &zero} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
			formatted := fmt.Sprintf(format, value)
			if !strings.Contains(formatted, "redacted") {
				t.Fatal("implicit diagnostic is not explicitly redacted")
			}
			for _, private := range []string{string(spec.TenantID), string(spec.OrganizationID), string(spec.UserID), string(spec.FactorID)} {
				if strings.Contains(formatted, private) {
					t.Fatal("implicit diagnostic disclosed a recovery binding")
				}
			}
		}
		if data, err := json.Marshal(value); !errors.Is(err, sso.ErrSensitiveSerialization) || len(data) != 0 {
			t.Fatal("implicit JSON disclosed a recovery binding")
		}
		marshaler, ok := value.(encoding.TextMarshaler)
		if !ok {
			t.Fatal("recovery exclusion lacks text serialization rejection")
		}
		if data, err := marshaler.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) || len(data) != 0 {
			t.Fatal("implicit text disclosed a recovery binding")
		}
	}
}
