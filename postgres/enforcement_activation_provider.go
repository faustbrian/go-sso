package postgres

import (
	"context"
	"slices"
	"strconv"
	"strings"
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

// observeEnforcementRoutes observes every target's route for activation. The
// organization authority is observed once, before any route's proof read, and
// each domain is routed once: targets without a provider take their
// deterministic routes in one pass that decrypts each provider's enablement
// proof once; a target with a provider must route to exactly it. Every
// route must be a current OIDC route of this organization for exactly its
// domain. Routes return in canonical domain order with that sorted set.
func (r *ProviderRouter) observeEnforcementRoutes(ctx context.Context, tenant identity.TenantID, org organization.ID, targets []enforcementActivationTarget) ([]enforcementActivationRoute, []string, error) {
	if r == nil || r.organizations == nil || ctx == nil || !providerID(string(org)) || len(targets) == 0 || len(targets) > maximumEnforcementDomains {
		return nil, nil, sso.ErrInvalidInput
	}
	observeCtx, cancel := context.WithTimeout(ctx, r.config.MaximumDuration)
	owner, err := r.organizations.ObserveCredentialAuthority(observeCtx, organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: org})
	cancel()
	if err != nil {
		return nil, nil, providerError(ctx, err)
	}
	// The v1 profile names no provider: route every domain in one pass over
	// the organization's providers. The native profile names its provider.
	observed := make([]sso.DomainRoute, 0, len(targets))
	if targets[0].provider == "" {
		domains := make([]string, len(targets))
		for i, target := range targets {
			if target.provider != "" {
				return nil, nil, sso.ErrInvalidInput
			}
			domains[i] = target.domain
		}
		if observed, err = r.routeOIDCDomains(ctx, tenant, org, domains); err != nil {
			return nil, nil, err
		}
	} else {
		for _, target := range targets {
			request, err := sso.NewDomainRouteRequest(tenant, target.domain, target.provider)
			if err != nil {
				return nil, nil, err
			}
			route, err := r.Route(ctx, request)
			if err != nil {
				return nil, nil, err
			}
			observed = append(observed, route)
		}
	}
	routes := make([]enforcementActivationRoute, 0, len(targets))
	for i, target := range targets {
		// This profile requires OIDC. Never accept another protocol as a
		// recovery route.
		route := observed[i]
		selected, err := route.Bindings()
		if err != nil || route.Protocol() != providerProtocolOIDC || selected.Proof.Key.Domain != target.domain ||
			target.provider != "" && selected.ProviderID != target.provider ||
			!matchesEnforcementActivationRoute(selected, r.config.Clock.Now(), tenant, org, selected.ProviderID) {
			return nil, nil, sso.ErrForbidden
		}
		authority, err := r.providerLoginAuthorityAfter(ctx, route, owner)
		if err != nil {
			return nil, nil, err
		}
		routes = append(routes, enforcementActivationRoute{provider: selected.ProviderID,
			readiness: enforcementProviderReadiness{owner: r, authority: authority}, selected: selected})
	}
	slices.SortFunc(routes, func(a, b enforcementActivationRoute) int {
		return strings.Compare(a.selected.Proof.Key.Domain, b.selected.Proof.Key.Domain)
	})
	domains := make([]string, len(routes))
	for i, route := range routes {
		domains[i] = route.selected.Proof.Key.Domain
		if i > 0 && domains[i] == domains[i-1] {
			return nil, nil, sso.ErrInvalidInput
		}
	}
	return routes, domains, nil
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
	if ctx == nil || e.owner == nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	if err := e.requireAuthorityBinding(w, owner); err != nil {
		return err
	}
	// Domain-proof writers advance the observed organization generation. Keep
	// that exact generation locked before selecting the provider row.
	if err := e.owner.organizations.RequireCredentialAuthority(ctx, w, owner, e.authority.organization); err != nil {
		return err
	}
	return e.requireSigninRoute(ctx, w, owner, provider)
}

// requireAuthorityBinding checks that the observed organization authority is
// this command's organization, observed without an acting member.
func (e enforcementProviderReadiness) requireAuthorityBinding(w kernel.Work, owner kernel.FeatureExecutionContributor) error {
	binding, _, _, err := w.FeatureScope(owner)
	org := e.authority.organization
	if err != nil || org.TenantID != binding.TenantID || org.OrganizationID != organization.ID(binding.RecordID) || org.Actor.UserID != "" {
		return identity.ForbiddenError{}
	}
	return nil
}

// requireSigninRoute is the lockout-safety check of one route: inside Work,
// the route is still an OIDC route of this organization for its provider and
// inside its window, and the provider row is still the routed active provider
// with its current credential before the route's login deadline, so the
// route's domain keeps a working sign-in path. The caller holds the
// organization authority lock that fences the domain proof.
func (e enforcementProviderReadiness) requireSigninRoute(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, provider sso.ProviderID) error {
	if ctx == nil || e.owner == nil || e.authority.route.Protocol() != providerProtocolOIDC {
		return identity.ForbiddenError{}
	}
	binding, registration, _, err := w.FeatureScope(owner)
	selected, routeErr := e.authority.route.Bindings()
	if err != nil || registration.Operation != enforcementAdminUpdate || registration.Contributor != enforcementAdminContributor || routeErr != nil ||
		!matchesEnforcementActivationRoute(selected, e.owner.config.Clock.Now(), binding.TenantID, organization.ID(binding.RecordID), provider) {
		return identity.ForbiddenError{}
	}
	org := e.authority.organization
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
