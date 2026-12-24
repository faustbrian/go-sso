//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// EnforcementRoutesForTest is the opaque result of the v1 activation's
// pre-transaction routing, for the in-Work check timing below.
type EnforcementRoutesForTest struct{ routes []enforcementActivationRoute }

// Len reports how many routes were observed.
func (r EnforcementRoutesForTest) Len() int { return len(r.routes) }

// ObserveEnforcementRoutesForTest runs the v1 activation's pre-transaction
// routing for domains: one organization observation, one pass over the
// organization's providers and one proof reread per domain.
func ObserveEnforcementRoutesForTest(ctx context.Context, r *ProviderRouter, tenant identity.TenantID, org organization.ID, domains []string) (EnforcementRoutesForTest, error) {
	targets := make([]enforcementActivationTarget, 0, len(domains))
	for _, domain := range domains {
		targets = append(targets, enforcementActivationTarget{domain: domain})
	}
	routes, _, err := r.observeEnforcementRoutes(ctx, tenant, org, targets)
	return EnforcementRoutesForTest{routes: routes}, err
}

// RouteOIDCDomainsForTest runs the many-domain routing pass on its own.
func RouteOIDCDomainsForTest(ctx context.Context, r *ProviderRouter, tenant identity.TenantID, org organization.ID, domains []string) ([]sso.DomainRoute, error) {
	return r.routeOIDCDomains(ctx, tenant, org, domains)
}

// RunEnforcementSigninChecksForTest runs each route's in-Work sign-in check
// query, exactly as requireSigninRoute issues it, inside one transaction that
// is rolled back. It times the per-route database cost of the activation
// checks without composing an activation.
func RunEnforcementSigninChecksForTest(ctx context.Context, pool *database.Pool, routes EnforcementRoutesForTest) error {
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	for _, route := range routes.routes {
		selected := route.selected
		var eligible bool
		if err := tx.QueryRow(ctx, enforcementActivationProviderSQL, string(selected.Proof.Key.TenantID), string(selected.Proof.Key.OrganizationID), string(route.provider),
			strconv.FormatUint(selected.ProviderVersion, 10), strconv.FormatUint(selected.CredentialGeneration, 10),
			providerLoginDeadline(selected, route.readiness.authority.organization)).Scan(&eligible); err != nil || !eligible {
			return sso.ErrForbidden
		}
	}
	return nil
}

// SeedEnabledOIDCProviderCloneForTest copies an enabled OIDC provider and its
// installed credential to clone, enabled for proof instead: the credential is
// re-sealed for the clone's identity and the enablement proof is sealed for
// the clone, as enablement would. It is a scale fixture only.
func SeedEnabledOIDCProviderCloneForTest(ctx context.Context, pool *database.Pool, crypto *envelope.Service, keyReference string,
	tenant identity.TenantID, org organization.ID, source, clone string, proof organization.DomainProof,
) error {
	var metadata, installed, generation string
	var wire, contextWire []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT p.metadata_version::text,c.provider_version::text,c.generation::text,c.envelope,c.credential_context
 FROM sso_providers.providers p JOIN sso_providers.credentials c USING(tenant_id,organization_id,provider_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND p.enabled`, string(tenant), string(org), source).Scan(&metadata, &installed, &generation, &wire, &contextWire); err != nil {
		return err
	}
	version, err := strconv.ParseUint(metadata, 10, 64)
	if err != nil {
		return err
	}
	installedVersion, err := strconv.ParseUint(installed, 10, 64)
	if err != nil {
		return err
	}
	credentialGeneration, err := strconv.ParseUint(generation, 10, 64)
	if err != nil {
		return err
	}
	var plain []byte
	if err := withAuthenticatedProtocolProviderCredential(ctx, crypto, providerProtocolOIDC, string(tenant), string(org), source, wire, contextWire, credentialGeneration, installedVersion,
		func(_ context.Context, secret []byte) error { plain = append([]byte(nil), secret...); return nil }); err != nil {
		return err
	}
	defer clear(plain)
	var binding sso.CredentialReferenceContext
	if err := json.Unmarshal(contextWire, &binding); err != nil {
		return err
	}
	binding.ProviderID = clone
	cloneContext, err := json.Marshal(binding)
	if err != nil {
		return err
	}
	credentialAAD, err := binding.EncryptionContext()
	if err != nil {
		return err
	}
	sealedCredential, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: binding.EnvelopeKeyID, Context: credentialAAD})
	if err != nil {
		return err
	}
	cloneCredential, err := sealedCredential.MarshalBinary()
	if err != nil {
		return err
	}
	proofAAD, err := providerProofContext(providerProtocolOIDC, string(tenant), string(org), clone, version)
	if err != nil {
		return err
	}
	proofPlain, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	sealedProof, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: proofPlain, KeyReference: keyReference, Context: proofAAD})
	if err != nil {
		return err
	}
	cloneProof, err := sealedProof.MarshalBinary()
	if err != nil {
		return err
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO sso_providers.providers
 SELECT (jsonb_populate_record(NULL::sso_providers.providers, to_jsonb(p) || jsonb_build_object('provider_id',$4::text,
  'issuer_digest',to_jsonb(sha256(convert_to($4::text,'UTF8'))),'enablement_proof',to_jsonb($5::bytea)))).*
 FROM sso_providers.providers p WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3`, string(tenant), string(org), source, clone, cloneProof); err != nil {
		return err
	}
	_, err = pool.Raw().Exec(ctx, `INSERT INTO sso_providers.credentials(tenant_id,organization_id,provider_id,generation,provider_version,envelope,credential_context)
 SELECT tenant_id,organization_id,$4,generation,provider_version,$5,$6 FROM sso_providers.credentials WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`,
		string(tenant), string(org), source, clone, cloneCredential, cloneContext)
	return err
}
