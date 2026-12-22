package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type enforcementSigninUnavailableWork struct {
	intent  passwordpg.PasswordSigninPolicyIntent
	queries int
}

func (w *enforcementSigninUnavailableWork) Intent() passwordpg.PasswordSigninPolicyIntent {
	return w.intent
}
func (w *enforcementSigninUnavailableWork) DatabaseTime(context.Context) (time.Time, error) {
	return time.Time{}, errors.New("unavailable")
}
func (w *enforcementSigninUnavailableWork) Query(context.Context, string, ...any) (*kernel.WorkRows, error) {
	w.queries++
	return nil, errors.New("sensitive storage failure")
}

func TestEnforcementSigninPolicyRejectsInvalidIntentAndUnavailableAuthority(t *testing.T) {
	var policy passwordpg.PasswordSigninPolicy = ssopg.EnforcementSigninPolicy{}
	for _, intent := range []passwordpg.PasswordSigninPolicyIntent{
		{}, {Stage: 255},
		{Stage: passwordpg.PasswordSigninPolicyChallenge, TOTPFactorID: "factor"},
		{Stage: passwordpg.PasswordSigninPolicySingleFactor, EnrollmentVersion: 1},
		{Stage: passwordpg.PasswordSigninPolicyOtherMFA, FactorAuthorityVersion: 1},
		{Stage: passwordpg.PasswordSigninPolicyTOTP},
		{Stage: passwordpg.PasswordSigninPolicyTOTP, TOTPFactorID: "factor", EnrollmentVersion: 1},
		{Stage: passwordpg.PasswordSigninPolicyTrustedDevice},
	} {
		w := &enforcementSigninUnavailableWork{intent: intent}
		if err := policy.CheckPasswordSignin(t.Context(), w, "tenant", "user"); err == nil || w.queries != 0 {
			t.Fatal("invalid native intent reached authority or was admitted", intent.Stage, w.queries)
		}
	}
	w := &enforcementSigninUnavailableWork{intent: passwordpg.PasswordSigninPolicyIntent{Stage: passwordpg.PasswordSigninPolicySingleFactor}}
	if err := policy.CheckPasswordSignin(t.Context(), w, "tenant", "user"); !errors.Is(err, sso.ErrUnavailable) || w.queries != 1 {
		t.Fatal("unavailable current membership authority did not fail closed", err, w.queries)
	}
	if err := policy.CheckPasswordSignin(t.Context(), nil, identity.TenantID("tenant"), identity.UserID("user")); err == nil {
		t.Fatal("missing borrowed Work admitted")
	}
}
