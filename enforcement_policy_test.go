package sso_test

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/faustbrian/go-sso"
)

func TestEnforcementPolicyPreservesExactOrganizationRevision(t *testing.T) {
	for _, name := range []string{"disabled", "required"} {
		t.Run(name, func(t *testing.T) {
			mode, err := sso.ParseEnforcementMode(name)
			if err != nil || mode.Name() != name {
				t.Fatalf("exact %q mode unavailable: %v", name, err)
			}
			for _, revision := range []uint64{1, 28, math.MaxUint64} {
				want := sso.EnforcementPolicySpec{TenantID: "tenant-One", OrganizationID: "organization-Two", Version: revision, Mode: mode}
				input := want
				policy, err := sso.NewEnforcementPolicy(input)
				if err != nil {
					t.Fatal(err)
				}
				input.TenantID = "tenant-changed"
				input.OrganizationID = "organization-changed"
				input.Version = 0
				input.Mode = sso.EnforcementMode{}
				got, err := policy.Spec()
				if err != nil || got != want {
					t.Fatalf("policy did not preserve exact scope, revision and mode: got %+v, error %v", got, err)
				}
				got.TenantID = "tenant-changed"
				got.OrganizationID = "organization-changed"
				got.Version = 0
				got.Mode = sso.EnforcementMode{}
				if again, err := policy.Spec(); err != nil || again != want {
					t.Fatalf("detached spec mutation changed the policy: got %+v, error %v", again, err)
				}
				if strings.Contains(fmt.Sprintf("%+v", policy), string(want.OrganizationID)) {
					t.Fatal("implicit diagnostics disclose the exact policy owner")
				}
			}
		})
	}
}

func TestEnforcementPolicyRejectsImplicitOrUnsupportedAuthority(t *testing.T) {
	for _, name := range []string{"", "Disabled", "Required", "enabled", "enforced", "optional", "disabled ", " required", "required ", "required\t", "disabled\x00", "required\x00"} {
		if mode, err := sso.ParseEnforcementMode(name); !errors.Is(err, sso.ErrInvalidInput) || mode.Name() != "" {
			t.Fatalf("unsupported input %q produced an enforcement mode", name)
		}
	}
	valid, err := sso.ParseEnforcementMode("disabled")
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range []sso.EnforcementPolicySpec{
		{},
		{TenantID: "tenant", OrganizationID: "organization", Version: 1},
		{TenantID: "tenant", OrganizationID: "organization", Mode: valid},
		{TenantID: "tenant", OrganizationID: "bad organization", Version: 1, Mode: valid},
		{TenantID: "", OrganizationID: "organization", Version: 1, Mode: valid},
	} {
		policy, err := sso.NewEnforcementPolicy(spec)
		if !errors.Is(err, sso.ErrInvalidInput) || policy != (sso.EnforcementPolicy{}) {
			t.Fatal("invalid policy input produced a usable value")
		}
	}
	if spec, err := (sso.EnforcementPolicy{}).Spec(); !errors.Is(err, sso.ErrInvalidInput) || spec != (sso.EnforcementPolicySpec{}) {
		t.Fatal("zero policy selected an authority snapshot")
	}
}
