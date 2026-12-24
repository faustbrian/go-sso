package postgres

import (
	"context"
	organization "github.com/faustbrian/go-organization"
	"slices"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// The initial activation profile is self-proving: these values come from
// the actual owner's password/TOTP session, never from a recovery selector
// in the request. The MFA owner independently fences them in Work.
type enforcementRecoveryOwner struct {
	user       identity.UserID
	totp       string
	enrollment uint64
	authority  uint64
}

func newEnforcementRecoveryOwner(user identity.UserID, factor session.MFAAuthenticationSpec) (enforcementRecoveryOwner, error) {
	if !providerID(string(user)) || factor.Method != "totp" || factor.EnrollmentVersion == 0 || factor.FactorAuthorityVersion == 0 {
		return enforcementRecoveryOwner{}, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(factor.FactorID); err != nil {
		return enforcementRecoveryOwner{}, identity.ForbiddenError{}
	}
	return enforcementRecoveryOwner{user: user, totp: factor.FactorID, enrollment: factor.EnrollmentVersion, authority: factor.FactorAuthorityVersion}, nil
}

func (e enforcementRecoveryOwner) fields(organization string) []identity.FeatureField {
	return []identity.FeatureField{
		{Name: "sso.enforcement.recovery.organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: organization}},
		{Name: "sso.enforcement.recovery.user", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(e.user)}},
		{Name: "sso.enforcement.recovery.factor", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: e.totp}},
		{Name: "sso.enforcement.recovery.enrollment-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: e.enrollment}},
		{Name: "sso.enforcement.recovery.factor-authority-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: e.authority}},
	}
}

func (e enforcementRecoveryOwner) readinessIntent() passwordpg.PasswordSigninPolicyIntent {
	return passwordpg.PasswordSigninPolicyIntent{
		Stage: passwordpg.PasswordSigninPolicyTOTP, TOTPFactorID: e.totp,
		EnrollmentVersion: e.enrollment, FactorAuthorityVersion: e.authority,
	}
}

const stageEnforcementActivationSQL = `UPDATE sso_providers.enforcement_policies
 SET version=$4::numeric,mode='required',recovery_user_id=$5,recovery_totp_id=$6,
 recovery_totp_version=$7::numeric,recovery_factor_authority_version=$8::numeric
 WHERE tenant_id=$1 AND organization_id=$2 AND version=$3::numeric AND mode='disabled'`

const checkEnforcementActivationSQL = `SELECT EXISTS(SELECT 1 FROM sso_providers.enforcement_policies
 WHERE tenant_id=$1 AND organization_id=$2 AND version=$3::numeric AND mode='required'
 AND recovery_user_id=$4 AND recovery_totp_id=$5 AND recovery_totp_version=$6::numeric AND recovery_factor_authority_version=$7::numeric)`

func validEnforcementActivationPredecessor(version uint64) bool {
	// Activation consumes one revision and must leave room for a later
	// emergency disable; otherwise even a live recovery proof cannot act.
	return version > 0 && version < ^uint64(0)-1
}

func stageEnforcementActivation(ctx context.Context, w kernel.Work, binding identity.CommandBinding, lifecycle kernel.LifecyclePlan, owner enforcementRecoveryOwner, domains []string) error {
	if binding.UserID != owner.user || !validEnforcementActivationPredecessor(lifecycle.BeforeVersion) ||
		enforcementAdminUpdate.ValidateRecordVersions(lifecycle.BeforeVersion, lifecycle.AfterVersion) != nil {
		return identity.ForbiddenError{}
	}
	count, err := w.Exec(ctx, stageEnforcementActivationSQL, string(binding.TenantID), binding.RecordID,
		strconv.FormatUint(lifecycle.BeforeVersion, 10), strconv.FormatUint(lifecycle.AfterVersion, 10), string(owner.user), owner.totp,
		strconv.FormatUint(owner.enrollment, 10), strconv.FormatUint(owner.authority, 10))
	if err != nil {
		return err
	}
	if count != 1 {
		return identity.ConflictError{}
	}
	if len(domains) == 0 || len(domains) > maximumEnforcementDomains || !slices.IsSorted(domains) {
		return identity.ForbiddenError{}
	}
	for _, domain := range domains {
		if canonical, err := organization.CanonicalDomain(domain); err != nil || canonical != domain {
			return identity.ForbiddenError{}
		}
		inserted, err := w.Exec(ctx, insertEnforcementPolicyDomainSQL, string(binding.TenantID), binding.RecordID,
			strconv.FormatUint(lifecycle.AfterVersion, 10), domain)
		if err != nil {
			return err
		}
		if inserted != 1 {
			return identity.UnavailableError{}
		}
	}
	return nil
}

// readEnforcementPolicyDomains returns the recorded domain set of one exact
// required revision. Callers hold the policy row lock from their CAS.
func readEnforcementPolicyDomains(ctx context.Context, w kernel.Work, tenant identity.TenantID, org string, version uint64) ([]string, error) {
	rows, err := w.Query(ctx, readEnforcementPolicyDomainsSQL, string(tenant), org, strconv.FormatUint(version, 10))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var domains []string
	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			return nil, err
		}
		domains = append(domains, domain)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(domains) > 128 {
		return nil, identity.UnavailableError{}
	}
	return domains, nil
}

func requireEnforcementActivationRecord(ctx context.Context, w kernel.Work, binding identity.CommandBinding, version uint64, owner enforcementRecoveryOwner, expected []string) error {
	domains, err := readEnforcementPolicyDomains(ctx, w, binding.TenantID, binding.RecordID, version)
	if err != nil {
		return err
	}
	if !slices.Equal(domains, expected) {
		return identity.UnavailableError{}
	}
	rows, err := w.Query(ctx, checkEnforcementActivationSQL, string(binding.TenantID), binding.RecordID,
		strconv.FormatUint(version, 10), string(owner.user), owner.totp,
		strconv.FormatUint(owner.enrollment, 10), strconv.FormatUint(owner.authority, 10))
	if err != nil {
		return err
	}
	defer rows.Close()
	var present bool
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.UnavailableError{}
	}
	if err := rows.Scan(&present); err != nil {
		return err
	}
	if rows.Next() || !present {
		return identity.UnavailableError{}
	}
	return rows.Err()
}
