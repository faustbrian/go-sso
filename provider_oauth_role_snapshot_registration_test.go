package sso_test

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

func selectedOAuthSnapshotRegistration(t *testing.T, claim string) sso.ProviderRegisterOauthRequest {
	t.Helper()
	r := oauthRegistration(t)
	proof, err := r.IdentityProofPolicy.Spec()
	if err != nil {
		t.Fatal(err)
	}
	proof.RoleSnapshot, err = sso.NewOAuthRoleSnapshotPolicy(sso.OAuthRoleSnapshotPolicySpec{
		EndpointContractID: "selected-complete-role-response-v1", SnapshotClaim: claim, MaximumAge: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.IdentityProofPolicy, err = sso.NewIdentityProofPolicy(proof)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOAuthRoleSnapshotRegistrationRequiresExplicitAwareValidation(t *testing.T) {
	r := selectedOAuthSnapshotRegistration(t, "role_snapshot_at")
	if r.Validate() != sso.ErrInvalidInput || r.ValidateConfiguration() != sso.ErrInvalidInput {
		t.Fatal("ordinary registration silently accepted a selected snapshot policy")
	}
	if err := r.ValidateWithRoleSnapshot(); err != nil {
		t.Fatal("explicit snapshot registration rejected its complete original request", err)
	}
	if err := r.ValidateConfigurationWithRoleSnapshot(); err != nil {
		t.Fatal("explicit configuration rejected the same selected metadata", err)
	}
	proof, err := r.IdentityProofPolicy.SpecWithRoleSnapshot()
	if err != nil || !proof.RoleSnapshot.Enabled() {
		t.Fatal("validation changed the original selected policy", err)
	}
	legacy := oauthRegistration(t)
	if legacy.Validate() != nil || legacy.ValidateConfiguration() != nil {
		t.Fatal("ordinary registration changed")
	}
	if legacy.ValidateWithRoleSnapshot() != sso.ErrInvalidInput || legacy.ValidateConfigurationWithRoleSnapshot() != sso.ErrInvalidInput {
		t.Fatal("explicit snapshot validation accepted absent endpoint contract")
	}
}

func TestOAuthRoleSnapshotRegistrationRetainsExactOriginalBoundaries(t *testing.T) {
	for _, claim := range []string{"stable_id", "email", "verified"} {
		t.Run("timestamp collides with "+claim, func(t *testing.T) {
			r := selectedOAuthSnapshotRegistration(t, claim)
			if r.ValidateConfigurationWithRoleSnapshot() != sso.ErrInvalidInput {
				t.Fatal("selected timestamp reused a subject or identity observation field")
			}
		})
	}
	for name, change := range map[string]func(*sso.ProviderRegisterOauthRequest){
		"command":           func(r *sso.ProviderRegisterOauthRequest) { r.CommandID = "invalid" },
		"organization":      func(r *sso.ProviderRegisterOauthRequest) { r.OrganizationID = "" },
		"idempotency":       func(r *sso.ProviderRegisterOauthRequest) { r.IdempotencyKey = identity.IdempotencyKey{} },
		"identity endpoint": func(r *sso.ProviderRegisterOauthRequest) { r.IdentityEndpoint.Scheme = "http" },
		"duplicate domain":  func(r *sso.ProviderRegisterOauthRequest) { r.Domains = append(r.Domains, r.Domains[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			r := selectedOAuthSnapshotRegistration(t, "role_snapshot_at")
			change(&r)
			if r.ValidateWithRoleSnapshot() != sso.ErrInvalidInput {
				t.Fatal("selected registration bypassed the original request boundary")
			}
		})
	}
}
