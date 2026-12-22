package postgres

import (
	"context"
	"encoding/json"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-sso"
)

// EnforcementSigninPolicy is the closed, stateless native password admission
// policy. Select its zero value in password/postgres and the password-primary
// MFA completion owners after RequiredEnforcementMigrationSource is installed.
// Missing or disabled organization policy is elective; unavailable, malformed
// or incomplete authority denies. Every active organization must admit.
//
// Only a required policy's exact current owner/administrator recovery user may
// create a pending challenge or complete its exact persisted TOTP enrollment and
// authority versions. Password-only and other MFA never bypass required SSO.
// A pending challenge is not authentication; the native MFA owner still verifies
// and fences the factor before committing any authenticated session.
//
// The native caller supplies its authenticated tenant/user and synchronous Work,
// retaining identity's tenant coordinator fence through commit. All enforcement
// writers, including out-of-band writers, must share that fence before changing
// policies; row locks alone cannot fence missing elective records. This policy
// owns no transaction, cache, network call, credential or retained Work.
type EnforcementSigninPolicy struct{}

var _ passwordpg.PasswordSigninPolicy = EnforcementSigninPolicy{}

// OFFSET 0 retains one indexed point lookup per member instead of permitting a
// hash join that scans the tenant's entire policy history for a bounded set.
// The organization-owned reader rejects more than 64 active memberships. JSON
// text is a single bounded scalar because Work intentionally has no slice codec.
const enforcementSigninPoliciesSQL = `SELECT ids.organization_id,p.tenant_id,p.version::text,p.mode,p.recovery_user_id,p.recovery_totp_id,p.recovery_totp_version::text,p.recovery_factor_authority_version::text
FROM jsonb_array_elements_text($2::jsonb) WITH ORDINALITY AS ids(organization_id,ordinal)
LEFT JOIN LATERAL (
 SELECT tenant_id,version,mode,recovery_user_id,recovery_totp_id,recovery_totp_version,recovery_factor_authority_version
 FROM sso_providers.enforcement_policies
 WHERE tenant_id=$1 AND organization_id=ids.organization_id COLLATE "C" OFFSET 0
) p ON true
ORDER BY ids.ordinal`

// CheckPasswordSignin evaluates only current primary facts on the supplied
// borrowed Work. Errors must abort the native operation. Cancellation remains
// recognizable; storage details are redacted as ErrUnavailable. The native
// password owner calls this in Apply and again in its final commit callback.
func (EnforcementSigninPolicy) CheckPasswordSignin(ctx context.Context, w passwordpg.PasswordSigninPolicyWork, tenant identity.TenantID, user identity.UserID) error {
	if ctx == nil || w == nil {
		return sso.ErrInvalidInput
	}
	return checkEnforcementSigninPolicy(ctx, w, w.Intent(), tenant, user)
}

// The activation owner reuses this exact read decision for its freshly observed
// owner/TOTP after the provisional write. That readiness check does not create
// password authentication or bypass the activation owner's protected admission.
func checkEnforcementSigninPolicy(ctx context.Context, w organizationpg.ActiveUserMembershipReader, intent passwordpg.PasswordSigninPolicyIntent, tenant identity.TenantID, user identity.UserID) error {
	if ctx == nil || w == nil {
		return sso.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validEnforcementSigninIntent(intent) {
		return sso.ErrInvalidInput
	}
	members, err := organizationpg.ReadActiveUserMemberships(ctx, w, tenant, user)
	if err != nil {
		return enforcementSigninFailure(ctx)
	}
	if len(members) == 0 {
		return ctx.Err()
	}
	ids := make([]string, len(members))
	for i, member := range members {
		ids[i] = string(member.OrganizationID)
	}
	wire, err := json.Marshal(ids)
	if err != nil {
		return sso.ErrUnavailable
	}
	rows, err := w.Query(ctx, enforcementSigninPoliciesSQL, string(tenant), string(wire))
	if err != nil || rows == nil {
		return enforcementSigninFailure(ctx)
	}
	defer rows.Close()
	index := 0
	for rows.Next() {
		if index == len(members) {
			return sso.ErrUnavailable
		}
		var organizationID string
		var rowTenant, revision, mode, recoveryUser, factor, enrollment, authority *string
		if err := rows.Scan(&organizationID, &rowTenant, &revision, &mode, &recoveryUser, &factor, &enrollment, &authority); err != nil {
			return enforcementSigninFailure(ctx)
		}
		member := members[index]
		index++
		if organizationID != string(member.OrganizationID) {
			return sso.ErrUnavailable
		}
		if rowTenant == nil {
			if revision != nil || mode != nil || recoveryUser != nil || factor != nil || enrollment != nil || authority != nil {
				return sso.ErrUnavailable
			}
			continue
		}
		if *rowTenant != string(tenant) || !positiveEnforcementVersion(revision) || mode == nil {
			return sso.ErrUnavailable
		}
		parsed, err := sso.ParseEnforcementMode(*mode)
		if err != nil {
			return sso.ErrUnavailable
		}
		if parsed.Name() == "disabled" {
			if recoveryUser != nil || factor != nil || enrollment != nil || authority != nil {
				return sso.ErrUnavailable
			}
			continue
		}
		if recoveryUser == nil || factor == nil || !positiveEnforcementVersion(enrollment) || !positiveEnforcementVersion(authority) {
			return sso.ErrUnavailable
		}
		if _, err := identity.ParseIdentifierID(*recoveryUser); err != nil {
			return sso.ErrUnavailable
		}
		if _, err := identity.ParseCommandID(*factor); err != nil {
			return sso.ErrUnavailable
		}
		if *recoveryUser != string(user) || member.Role != organization.RoleOwner && member.Role != organization.RoleAdministrator {
			return sso.ErrForbidden
		}
		switch intent.Stage {
		case passwordpg.PasswordSigninPolicyChallenge:
		case passwordpg.PasswordSigninPolicyTOTP:
			if intent.TOTPFactorID != *factor || strconv.FormatUint(intent.EnrollmentVersion, 10) != *enrollment || strconv.FormatUint(intent.FactorAuthorityVersion, 10) != *authority {
				return sso.ErrForbidden
			}
		default:
			return sso.ErrForbidden
		}
	}
	if rows.Err() != nil || index != len(members) {
		return enforcementSigninFailure(ctx)
	}
	return ctx.Err()
}

func validEnforcementSigninIntent(intent passwordpg.PasswordSigninPolicyIntent) bool {
	switch intent.Stage {
	case passwordpg.PasswordSigninPolicySingleFactor, passwordpg.PasswordSigninPolicyChallenge, passwordpg.PasswordSigninPolicyOtherMFA:
		return intent.TOTPFactorID == "" && intent.EnrollmentVersion == 0 && intent.FactorAuthorityVersion == 0
	case passwordpg.PasswordSigninPolicyTOTP:
		_, err := identity.ParseCommandID(intent.TOTPFactorID)
		return err == nil && intent.EnrollmentVersion > 0 && intent.FactorAuthorityVersion > 0
	case passwordpg.PasswordSigninPolicyTrustedDevice:
		// Trusted-device reuse has no enforcement intent shape yet, so it stays
		// refused as it was before the stage existed.
		return false
	default:
		return false
	}
}

func positiveEnforcementVersion(value *string) bool {
	if value == nil || len(*value) > 20 {
		return false
	}
	version, err := strconv.ParseUint(*value, 10, 64)
	return err == nil && version > 0 && strconv.FormatUint(version, 10) == *value
}

func enforcementSigninFailure(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return sso.ErrUnavailable
}
