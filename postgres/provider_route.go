package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// ProviderRouteDefault is trusted deployment selection for one exact tenant,
// organization and domain. It never proves that the provider is eligible.
type ProviderRouteDefault struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	Domain         string
	ProviderID     sso.ProviderID
}

// ProviderRouterConfig borrows a clock and the same envelope authority used by
// enablement. Defaults are snapshotted on construction. MaximumProviders
// bounds the complete automatic selection window; explicit/default lookups
// remain exact even when the verified owner's provider set exceeds that limit.
type ProviderRouterConfig struct {
	Clock            clock.Clock
	Envelope         *envelope.Service
	MaximumDuration  time.Duration
	Lifetime         time.Duration
	PolicyVersion    uint64
	MaximumProviders uint32
	Defaults         []ProviderRouteDefault
}

type providerRouteScope struct {
	tenant       identity.TenantID
	organization organization.ID
	domain       string
}

// ProviderRouter is the explicitly composed, concurrent-safe trusted native
// static-provider read boundary. It owns no pool lifecycle or background retries.
// It is not an HTTP endpoint, an authentication grant or public discovery.
type ProviderRouter struct {
	pool              *database.Pool
	organizations     *organizationpg.Repository
	config            ProviderRouterConfig
	defaults          map[providerRouteScope]sso.ProviderID
	protocolRegistry  bool
	samlRouteValidate sso.SAMLSigningCredentialValidator
}

// NewProviderRouter borrows a migrated primary pool. The organization owner is
// composed on that exact primary so different databases cannot independently
// supply positive provider state and organization authority.
func NewProviderRouter(pool *database.Pool, config ProviderRouterConfig) (*ProviderRouter, error) {
	if pool == nil || pool.Raw() == nil || config.Clock == nil || config.Envelope == nil || config.MaximumDuration <= 0 || config.MaximumDuration > 5*time.Second || config.Lifetime < time.Microsecond || config.Lifetime > 20*time.Second || config.PolicyVersion == 0 || config.MaximumProviders == 0 || config.MaximumProviders > 128 || len(config.Defaults) > 1024 {
		return nil, sso.ErrInvalidInput
	}
	defaults := make(map[providerRouteScope]sso.ProviderID, len(config.Defaults))
	for _, entry := range config.Defaults {
		request, err := sso.NewDomainRouteRequest(entry.TenantID, entry.Domain, entry.ProviderID)
		if err != nil || !providerID(string(entry.OrganizationID)) || entry.ProviderID == "" {
			return nil, sso.ErrInvalidInput
		}
		lookup, _ := request.Bindings()
		scope := providerRouteScope{entry.TenantID, entry.OrganizationID, lookup.Domain}
		if defaults[scope] != "" {
			return nil, sso.ErrInvalidInput
		}
		defaults[scope] = entry.ProviderID
	}
	config.Defaults = nil
	organizations, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: config.MaximumDuration, Clock: config.Clock})
	if err != nil {
		return nil, sso.ErrInvalidInput
	}
	return &ProviderRouter{pool: pool, organizations: organizations, config: config, defaults: defaults}, nil
}

// WithProtocolRegistry returns an immutable opt-in copy for a primary with both
// ProviderProtocolMigrationSource migrations installed. It performs no I/O and
// leaves the original router's schema requirements unchanged. Route selection
// remains OIDC-only: OAuth providers count toward MaximumProviders but are
// ineligible; use RouteOAuth2 for an exact OAuth route. Unsupported protocol
// values and malformed OIDC state fail closed. Explicit
// and configured-default foreign-protocol choices never fall back to OIDC.
func (r *ProviderRouter) WithProtocolRegistry() (*ProviderRouter, error) {
	if r == nil || r.pool == nil || r.pool.Raw() == nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *r
	selected.protocolRegistry = true
	return &selected, nil
}

// WithSAMLRouteValidation opts a copy of a migrated router into explicit SAML
// routing. The local validator must check the installed SP signer without
// leaking, retaining or mutating the borrowed plaintext. It is called outside
// Work and must be bounded, context-aware and safe for concurrent requests.
// Selection does not register an HTTP route or grant browser authority.
func (r *ProviderRouter) WithSAMLRouteValidation(validate sso.SAMLSigningCredentialValidator) (*ProviderRouter, error) {
	if r == nil || r.pool == nil || r.pool.Raw() == nil || !r.protocolRegistry || validate == nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *r
	selected.samlRouteValidate = validate
	return &selected, nil
}

func (ProviderRouter) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.ProviderRouter(redacted)"))
}
func (ProviderRouter) MarshalJSON() ([]byte, error) { return nil, sso.ErrSensitiveSerialization }
func (ProviderRouter) MarshalText() ([]byte, error) { return nil, sso.ErrSensitiveSerialization }

// Route resolves current organization proof in the supplied tenant, then
// selects the exact explicit provider, verified configured default, or sole
// eligible automatic OIDC choice. It never falls back after a negative preferred
// choice. The selected provider's current credential is authenticated without
// disclosure. Callers cannot use the result to skip fresh transactional login
// admission, and a retained result never renews its original bounded lifetime.
func (r *ProviderRouter) Route(ctx context.Context, request sso.DomainRouteRequest) (sso.DomainRoute, error) {
	return r.route(ctx, request, providerProtocolOIDC)
}

// RouteOAuth2 reads one exact activated OAuth 2.0 provider on the migrated
// protocol registry. The request must name the provider and domain; there is
// no default, automatic choice or OIDC fallback. Positive evidence carries
// only the original credential generation, exact current proof and bounded
// deadline. It grants no transaction or session authority.
func (r *ProviderRouter) RouteOAuth2(ctx context.Context, request sso.DomainRouteRequest) (sso.DomainRoute, error) {
	return r.route(ctx, request, providerProtocolOAuth2)
}

// RouteSAML selects the exact enabled SAML provider for a verified domain.
// The request must name both; generic/default routing never selects SAML.
// Returned evidence expires no later than the installed signer's certificate
// and grants no permission to start or complete a browser transaction.
func (r *ProviderRouter) RouteSAML(ctx context.Context, request sso.DomainRouteRequest) (sso.DomainRoute, error) {
	return r.route(ctx, request, providerProtocolSAML)
}

func (r *ProviderRouter) route(ctx context.Context, request sso.DomainRouteRequest, protocol string) (sso.DomainRoute, error) {
	lookup, err := request.Bindings()
	if r == nil || r.pool == nil || ctx == nil || err != nil {
		return sso.DomainRoute{}, sso.ErrInvalidInput
	}
	if protocol == providerProtocolOAuth2 && (!r.protocolRegistry || lookup.ProviderID == "") {
		return sso.DomainRoute{}, sso.ErrForbidden
	}
	if protocol == providerProtocolSAML && (!r.protocolRegistry || r.samlRouteValidate == nil || lookup.ProviderID == "") {
		return sso.DomainRoute{}, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, min(r.config.MaximumDuration, r.config.Lifetime))
	defer cancel()
	started := r.config.Clock.Now().UTC().Truncate(time.Microsecond)
	proof, err := r.organizations.ResolveDomainProof(ctx, lookup.TenantID, lookup.Domain)
	if err != nil {
		return sso.DomainRoute{}, providerError(ctx, err)
	}
	if proof.TenantID != lookup.TenantID || proof.Domain != lookup.Domain || proof.Revoked || started.Before(proof.ObservedAt) || !started.Before(proof.ExpiresAt) {
		return sso.DomainRoute{}, sso.ErrForbidden
	}
	deadline := started.Add(r.config.Lifetime).UTC().Truncate(time.Microsecond)
	if proof.ExpiresAt.Before(deadline) {
		deadline = proof.ExpiresAt
	}
	preferred := r.defaults[providerRouteScope{proof.TenantID, proof.OrganizationID, proof.Domain}]
	target := lookup.ProviderID
	if target == "" {
		target = preferred
	}
	stored, err := r.readRouteCandidates(ctx, proof.TenantID, proof.OrganizationID, target)
	if err != nil {
		return sso.DomainRoute{}, err
	}
	candidates, err := r.decodeRouteCandidates(ctx, stored, proof.TenantID, proof.OrganizationID, protocol)
	if err != nil {
		return sso.DomainRoute{}, err
	}
	return r.selectRoute(ctx, request, protocol, proof, preferred, started, deadline, candidates)
}

// routeOIDCDomains routes several domains of one organization the way Route
// routes each, with no explicit provider, but reads and decrypts the
// organization's provider window once for all of them: each enabled
// candidate's enablement proof is decrypted once, not once per domain. A
// domain whose proof belongs to another organization is refused.
func (r *ProviderRouter) routeOIDCDomains(ctx context.Context, tenant identity.TenantID, org organization.ID, domains []string) ([]sso.DomainRoute, error) {
	if r == nil || r.pool == nil || ctx == nil || len(domains) == 0 {
		return nil, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, min(r.config.MaximumDuration, r.config.Lifetime))
	defer cancel()
	started := r.config.Clock.Now().UTC().Truncate(time.Microsecond)
	var candidates []routeCandidate
	loaded := false
	routes := make([]sso.DomainRoute, 0, len(domains))
	for _, domain := range domains {
		request, err := sso.NewDomainRouteRequest(tenant, domain, "")
		if err != nil {
			return nil, err
		}
		lookup, err := request.Bindings()
		if err != nil {
			return nil, sso.ErrInvalidInput
		}
		proof, err := r.organizations.ResolveDomainProof(ctx, lookup.TenantID, lookup.Domain)
		if err != nil {
			return nil, providerError(ctx, err)
		}
		if proof.TenantID != lookup.TenantID || proof.OrganizationID != org || proof.Domain != lookup.Domain || proof.Revoked ||
			started.Before(proof.ObservedAt) || !started.Before(proof.ExpiresAt) {
			return nil, sso.ErrForbidden
		}
		deadline := started.Add(r.config.Lifetime).UTC().Truncate(time.Microsecond)
		if proof.ExpiresAt.Before(deadline) {
			deadline = proof.ExpiresAt
		}
		preferred := r.defaults[providerRouteScope{proof.TenantID, proof.OrganizationID, proof.Domain}]
		if preferred != "" {
			// A configured default is Route's exact read of that provider.
			route, err := r.route(ctx, request, providerProtocolOIDC)
			if err != nil {
				return nil, err
			}
			routes = append(routes, route)
			continue
		}
		if !loaded {
			stored, err := r.readRouteCandidates(ctx, tenant, org, "")
			if err != nil {
				return nil, err
			}
			if candidates, err = r.decodeRouteCandidates(ctx, stored, tenant, org, providerProtocolOIDC); err != nil {
				return nil, err
			}
			loaded = true
		}
		route, err := r.selectRoute(ctx, request, providerProtocolOIDC, proof, "", started, deadline, candidates)
		if err != nil {
			return nil, err
		}
		routes = append(routes, route)
	}
	return routes, nil
}

// routeCandidate is one enabled provider row of the selected protocol with
// its enablement proof decrypted and authenticated once.
type routeCandidate struct {
	row                 routeProviderRecord
	version, generation uint64
	proof               organization.DomainProof
}

// decodeRouteCandidates keeps the enabled rows of protocol and decrypts each
// one's enablement proof once.
func (r *ProviderRouter) decodeRouteCandidates(ctx context.Context, stored []routeProviderRecord, tenant identity.TenantID, org organization.ID, protocol string) ([]routeCandidate, error) {
	candidates := make([]routeCandidate, 0, len(stored))
	for _, candidate := range stored {
		if r.protocolRegistry {
			switch candidate.protocol {
			case providerProtocolOIDC, providerProtocolOAuth2, providerProtocolSAML:
			default:
				return nil, sso.ErrUnavailable
			}
			if candidate.protocol != protocol {
				continue
			}
		}
		if !candidate.enabled {
			continue
		}
		decoded, err := r.decodeRouteCandidate(ctx, candidate, tenant, org, protocol)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, decoded)
	}
	return candidates, nil
}

// selectRoute selects among decoded candidates for one resolved domain proof,
// then authenticates the selected provider's current credential and rereads
// the proof. A candidate enabled for another domain's proof is not eligible:
// a provider routes only the one domain its enablement proof binds.
func (r *ProviderRouter) selectRoute(ctx context.Context, request sso.DomainRouteRequest, protocol string, proof organization.DomainProof,
	preferred sso.ProviderID, started, deadline time.Time, candidates []routeCandidate,
) (sso.DomainRoute, error) {
	newRoute := sso.NewDomainRoute
	switch protocol {
	case providerProtocolOAuth2:
		newRoute = sso.NewOAuth2DomainRoute
	case providerProtocolSAML:
		newRoute = sso.NewSAMLDomainRoute
	}
	choices := make([]sso.DomainRoute, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.proof != proof {
			// An enabled row for a different or retired proof isn't eligible for
			// this domain, even if it belongs to the same current organization.
			continue
		}
		b := sso.DomainRouteBinding{ProviderID: sso.ProviderID(candidate.row.id), ProviderVersion: candidate.version, CredentialGeneration: candidate.generation,
			Proof: sso.DomainProofCheckpoint{Key: organization.DomainProofKey(proof), ProofVersion: proof.ProofVersion}}
		b.PolicyVersion, b.ObservedAt, b.ValidUntil = r.config.PolicyVersion, started, deadline
		choice, err := newRoute(b)
		if err != nil {
			return sso.DomainRoute{}, sso.ErrUnavailable
		}
		choices = append(choices, choice)
	}
	route, err := sso.SelectDomainRoute(request, preferred, choices, r.config.Clock.Now())
	if err != nil {
		return sso.DomainRoute{}, err
	}
	b, _ := route.Bindings()
	if protocol == providerProtocolSAML {
		var signerExpiry time.Time
		err = r.withRouteCredential(ctx, b, protocol, func(ctx context.Context, plain []byte) error {
			var validationErr error
			signerExpiry, validationErr = checkedSAMLSigningExpiry(ctx, r.samlRouteValidate, plain, b.ObservedAt)
			return validationErr
		})
		if err != nil {
			return sso.DomainRoute{}, err
		}
		if signerExpiry.Before(b.ValidUntil) {
			b.ValidUntil = signerExpiry
			route, err = newRoute(b)
			if err != nil {
				return sso.DomainRoute{}, sso.ErrForbidden
			}
		}
	} else if err = r.withRouteCredential(ctx, b, protocol, func(ctx context.Context, _ []byte) error { return ctx.Err() }); err != nil {
		return sso.DomainRoute{}, err
	}
	current, err := r.organizations.GetDomainProof(ctx, b.Proof.Key)
	if err != nil {
		return sso.DomainRoute{}, providerError(ctx, err)
	}
	if current != proof {
		return sso.DomainRoute{}, sso.ErrForbidden
	}
	if err = r.requireCurrentRoute(ctx, b); err != nil {
		return sso.DomainRoute{}, err
	}
	if err = ctx.Err(); err != nil {
		return sso.DomainRoute{}, err
	}
	return sso.SelectDomainRoute(request, preferred, []sso.DomainRoute{route}, r.config.Clock.Now())
}

const routeProviderProjection = `SELECT provider_id,metadata_version::text,enabled,enablement_proof,COALESCE(enablement_credential_generation,0)::text FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2`
const routeExactProviderSQL = routeProviderProjection + ` AND provider_id=$3`

// Apply the limit before filtering by readiness. The existing scoped primary
// key can stop at the limit even when the organization has many disabled rows.
const routeProviderWindowSQL = routeProviderProjection + ` ORDER BY provider_id LIMIT $3`

const routeProtocolProviderProjection = `SELECT p.provider_id,p.metadata_version::text,p.enabled,p.enablement_proof,COALESCE(p.enablement_credential_generation,0)::text,p.protocol FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.organization_id=$2`
const routeExactProtocolProviderSQL = routeProtocolProviderProjection + ` AND p.provider_id=$3`
const routeProtocolProviderWindowSQL = routeProtocolProviderProjection + ` ORDER BY p.provider_id LIMIT $3`

type routeProviderRecord struct {
	id, version, generation string
	protocol                string
	enabled                 bool
	proof                   []byte
}

func (r *ProviderRouter) readRouteCandidates(ctx context.Context, tenant identity.TenantID, org organization.ID, target sso.ProviderID) ([]routeProviderRecord, error) {
	if target != "" {
		var row routeProviderRecord
		query := routeExactProviderSQL
		destinations := []any{&row.id, &row.version, &row.enabled, &row.proof, &row.generation}
		if r.protocolRegistry {
			query = routeExactProtocolProviderSQL
			destinations = append(destinations, &row.protocol)
		}
		if err := r.pool.Raw().QueryRow(ctx, query, string(tenant), string(org), string(target)).Scan(destinations...); err != nil {
			return nil, providerError(ctx, err)
		}
		return []routeProviderRecord{row}, nil
	}
	query := routeProviderWindowSQL
	if r.protocolRegistry {
		query = routeProtocolProviderWindowSQL
	}
	rows, err := r.pool.Raw().Query(ctx, query, string(tenant), string(org), int32(r.config.MaximumProviders+1))
	if err != nil {
		return nil, providerError(ctx, err)
	}
	defer rows.Close()
	result := make([]routeProviderRecord, 0, r.config.MaximumProviders)
	for rows.Next() {
		if len(result) == int(r.config.MaximumProviders) {
			return nil, sso.ErrConflict
		}
		var row routeProviderRecord
		destinations := []any{&row.id, &row.version, &row.enabled, &row.proof, &row.generation}
		if r.protocolRegistry {
			destinations = append(destinations, &row.protocol)
		}
		if err = rows.Scan(destinations...); err != nil {
			return nil, providerError(ctx, err)
		}
		result = append(result, row)
	}
	if err = rows.Err(); err != nil {
		return nil, providerError(ctx, err)
	}
	return result, nil
}

// decodeRouteCandidate decrypts and authenticates one enabled row's
// enablement proof, which must belong to the routed organization.
func (r *ProviderRouter) decodeRouteCandidate(ctx context.Context, row routeProviderRecord, tenant identity.TenantID, org organization.ID, protocol string) (routeCandidate, error) {
	version, versionErr := strconv.ParseUint(row.version, 10, 64)
	generation, generationErr := strconv.ParseUint(row.generation, 10, 64)
	if versionErr != nil || generationErr != nil || version == 0 || generation == 0 || !providerID(row.id) || len(row.proof) == 0 || len(row.proof) > providerEnableProofMaximumBytes {
		return routeCandidate{}, sso.ErrUnavailable
	}
	aad, err := providerProofContext(protocol, string(tenant), string(org), row.id, version)
	if err != nil {
		return routeCandidate{}, sso.ErrUnavailable
	}
	sealed, err := envelope.ParseEnvelope(row.proof)
	if err != nil {
		return routeCandidate{}, sso.ErrUnavailable
	}
	plain, err := r.config.Envelope.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) == 0 || len(plain) > 4096 {
		return routeCandidate{}, providerError(ctx, sso.ErrUnavailable)
	}
	var stored organization.DomainProof
	if json.Unmarshal(plain, &stored) != nil {
		return routeCandidate{}, sso.ErrUnavailable
	}
	canonical, err := json.Marshal(stored)
	if err != nil || !bytes.Equal(canonical, plain) || stored.TenantID != tenant || stored.OrganizationID != org {
		return routeCandidate{}, sso.ErrUnavailable
	}
	return routeCandidate{row: row, version: version, generation: generation, proof: stored}, nil
}

const routeCurrentCredentialWhere = ` FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id) WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND p.metadata_version=$4::numeric AND p.enabled AND p.enablement_credential_generation=$5::numeric AND c.generation=p.enablement_credential_generation`
const routeReadCredentialSQL = `SELECT c.provider_version::text,c.envelope,c.credential_context` + routeCurrentCredentialWhere
const routeCurrentCredentialSQL = `SELECT EXISTS(SELECT 1` + routeCurrentCredentialWhere + `)`

func (r *ProviderRouter) withRouteCredential(ctx context.Context, b sso.DomainRouteBinding, protocol string, use func(context.Context, []byte) error) error {
	var installed string
	var wire, contextWire []byte
	proof := b.Proof.Key
	if err := r.pool.Raw().QueryRow(ctx, routeReadCredentialSQL, string(proof.TenantID), string(proof.OrganizationID), string(b.ProviderID), strconv.FormatUint(b.ProviderVersion, 10), strconv.FormatUint(b.CredentialGeneration, 10)).Scan(&installed, &wire, &contextWire); err != nil {
		return providerError(ctx, err)
	}
	version, err := strconv.ParseUint(installed, 10, 64)
	if err != nil || version > b.ProviderVersion {
		return sso.ErrUnavailable
	}
	return withAuthenticatedProtocolProviderCredential(ctx, r.config.Envelope, protocol, string(proof.TenantID), string(proof.OrganizationID), string(b.ProviderID), wire, contextWire, b.CredentialGeneration, version, use)
}

func (r *ProviderRouter) requireCurrentRoute(ctx context.Context, b sso.DomainRouteBinding) error {
	var current bool
	proof := b.Proof.Key
	if err := r.pool.Raw().QueryRow(ctx, routeCurrentCredentialSQL, string(proof.TenantID), string(proof.OrganizationID), string(b.ProviderID), strconv.FormatUint(b.ProviderVersion, 10), strconv.FormatUint(b.CredentialGeneration, 10)).Scan(&current); err != nil {
		return providerError(ctx, err)
	}
	if !current {
		return sso.ErrForbidden
	}
	return nil
}
