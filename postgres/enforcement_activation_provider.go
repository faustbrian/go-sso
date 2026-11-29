package postgres

import (
	"context"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// Enforcement activation needs a usable federation route, not a provider flag.
// Keep the original verified domain, credential generation, organization
// version and route deadline for both protected callbacks.
type enforcementProviderReadiness struct {
	owner     *ProviderRouter
	authority providerLoginAuthority
}

func (r *ProviderRouter) observeEnforcementProvider(ctx context.Context, tenant identity.TenantID, owner organization.ID, domain string, provider sso.ProviderID) (enforcementProviderReadiness, error) {
	if r == nil || ctx == nil || provider == "" || !providerID(string(owner)) {
		return enforcementProviderReadiness{}, sso.ErrInvalidInput
	}
	request, err := sso.NewDomainRouteRequest(tenant, domain, provider)
	if err != nil {
		return enforcementProviderReadiness{}, err
	}
	// This profile selects OIDC explicitly. Never fall back to a default
	// provider or silently accept another protocol as a recovery route.
	route, err := r.Route(ctx, request)
	if err != nil {
		return enforcementProviderReadiness{}, err
	}
	selected, err := route.Bindings()
	if err != nil || !matchesEnforcementActivationRoute(selected, r.config.Clock.Now(), tenant, owner, provider) {
		return enforcementProviderReadiness{}, sso.ErrForbidden
	}
	authority, err := r.observeProviderLoginAuthority(ctx, route)
	if err != nil {
		return enforcementProviderReadiness{}, err
	}
	return enforcementProviderReadiness{owner: r, authority: authority}, nil
}

func matchesEnforcementActivationRoute(route sso.DomainRouteBinding, at time.Time, tenant identity.TenantID, owner organization.ID, provider sso.ProviderID) bool {
	proof := route.Proof.Key
	return !route.ObservedAt.IsZero() && !at.Before(route.ObservedAt) && at.Before(route.ValidUntil) &&
		proof.TenantID == tenant && proof.OrganizationID == owner && provider != "" && route.ProviderID == provider
}

// Reuse the routed provider's exact active/current-credential predicate. The
// deadline is evaluated after the provider lock, so a wait cannot extend it.
const enforcementActivationProviderSQL = `WITH current_provider AS MATERIALIZED (
 SELECT 1` + routeCurrentCredentialWhere + ` FOR SHARE OF p
)
SELECT true FROM current_provider WHERE clock_timestamp() < $6::timestamptz`

func (e enforcementProviderReadiness) require(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, provider sso.ProviderID) error {
	if ctx == nil || e.owner == nil || e.authority.route.Protocol() != providerProtocolOIDC {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, _, err := w.FeatureScope(owner)
	selected, routeErr := e.authority.route.Bindings()
	if err != nil || registration.Operation != enforcementAdminUpdate || registration.Contributor != enforcementAdminContributor || routeErr != nil ||
		!matchesEnforcementActivationRoute(selected, e.owner.config.Clock.Now(), binding.TenantID, organization.ID(binding.RecordID), provider) {
		return identity.ForbiddenError{}
	}
	org := e.authority.organization
	if org.TenantID != binding.TenantID || org.OrganizationID != organization.ID(binding.RecordID) || org.Actor.UserID != "" {
		return identity.ForbiddenError{}
	}
	// Domain-proof writers advance the observed organization generation. Keep
	// that exact generation locked before selecting the provider row.
	if err := e.owner.organizations.RequireCredentialAuthority(ctx, w, owner, org); err != nil {
		return err
	}
	rows, err := w.Query(ctx, enforcementActivationProviderSQL, string(binding.TenantID), binding.RecordID, string(provider),
		strconv.FormatUint(selected.ProviderVersion, 10), strconv.FormatUint(selected.CredentialGeneration, 10), providerLoginDeadline(selected, org))
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	var eligible bool
	if err := rows.Scan(&eligible); err != nil {
		return err
	}
	if rows.Next() || !eligible {
		return identity.UnavailableError{}
	}
	return rows.Err()
}
