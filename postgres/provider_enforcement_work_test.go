package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestEnforcementWorkRejectsMissingOrForeignObservation(t *testing.T) {
	first, second := &EnforcementAdminAdmissionService{}, &EnforcementAdminAdmissionService{}
	for _, tc := range []struct {
		name      string
		service   *EnforcementAdminAdmissionService
		admission EnforcementAdminAdmission
	}{
		{"missing service", nil, EnforcementAdminAdmission{}},
		{"missing observation", first, EnforcementAdminAdmission{}},
		{"another service", first, EnforcementAdminAdmission{state: &enforcementAdminEvidence{owner: second}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.service.RequireForUpdate(t.Context(), kernel.Work{}, nil, identity.Command{}, tc.admission, session.CSRFToken{})
			if !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("missing or foreign observation reached protected Work", err)
			}
		})
	}
}
