package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// ProviderDeletionSAMLLogoutRequest is one outbound SAML logout request of a
// deleted provider. A settled, unretired request can be retired now; an
// unsettled request becomes retirable once it has expired on the database
// clock (RetireExpiredSAMLLogoutRequest). A deleted provider is disabled, so
// no response can settle it any more.
type ProviderDeletionSAMLLogoutRequest struct {
	StartCommandID identity.CommandID
	Settled        bool
	Retired        bool
}

// ProviderDeletionSAMLLogoutRequestPage is one keyset page. An empty
// NextAfter means no further request was observed.
type ProviderDeletionSAMLLogoutRequestPage struct {
	Requests  []ProviderDeletionSAMLLogoutRequest
	NextAfter identity.CommandID
}

// ListProviderDeletionSAMLLogoutRequests returns up to limit (1..64)
// outbound logout requests of the deleted provider after the exclusive
// start command after, in start command order. It needs current deletion
// authority, the pending cascade generation, composed logout request custody
// (WithProviderDeletionSSOCustody; readiness verifies it includes the
// retirement migration) and a valid
// SAMLLogoutRequestDeletionInventoryMigrationSource index; otherwise it fails
// closed. It changes nothing.
func (s *ProviderService) ListProviderDeletionSAMLLogoutRequests(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, after identity.CommandID, limit uint16,
) (ProviderDeletionSAMLLogoutRequestPage, error) {
	var zero ProviderDeletionSAMLLogoutRequestPage
	if ctx == nil || s == nil || s.pool == nil || !providerID(s.updateOrganization) || !providerID(string(provider)) ||
		generation == 0 || limit == 0 || limit > 64 {
		return zero, sso.ErrInvalidInput
	}
	if s.deletionSSOCustody == nil || !s.deletionSSOCustody.SAMLLogoutRequests {
		return zero, sso.ErrForbidden
	}
	encoding := base64.RawURLEncoding.Strict()
	rawAfter := []byte{} // zero-width sorts before every native 16-byte ID
	if after != "" {
		if _, err := identity.ParseCommandID(string(after)); err != nil {
			return zero, sso.ErrInvalidInput
		}
		rawAfter, _ = encoding.DecodeString(string(after))
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return zero, sso.ErrInvalidInput
	}
	rawCascade, _ := encoding.DecodeString(string(cascade))
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	tenant := string(s.authentication.TenantID)
	var ready bool
	err := s.pool.Raw().QueryRow(ctx, providerDeletionSAMLLogoutRequestScopeSQL,
		tenant, s.updateOrganization, string(provider), rawCascade, strconv.FormatUint(generation, 10)).Scan(&ready)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, sso.ErrForbidden
	}
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if !ready {
		return zero, sso.ErrUnavailable
	}
	rows, err := s.pool.Raw().Query(ctx, fmt.Sprintf(providerDeletionSAMLLogoutRequestPageSQL, samlLogoutReceiptColumn(s.deletionSSOCustody.SAMLLogoutResponses)),
		tenant, s.updateOrganization, string(provider), rawAfter, int32(limit)+1)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	defer rows.Close()
	var page ProviderDeletionSAMLLogoutRequestPage
	for rows.Next() {
		var start []byte
		var item ProviderDeletionSAMLLogoutRequest
		if err := rows.Scan(&start, &item.Retired, &item.Settled); err != nil {
			return zero, providerError(ctx, err)
		}
		item.StartCommandID = identity.CommandID(encoding.EncodeToString(start))
		if _, err := identity.ParseCommandID(string(item.StartCommandID)); err != nil {
			return zero, sso.ErrUnavailable
		}
		if len(page.Requests) == int(limit) {
			page.NextAfter = page.Requests[len(page.Requests)-1].StartCommandID
			break
		}
		page.Requests = append(page.Requests, item)
	}
	if err := rows.Err(); err != nil {
		return zero, providerError(ctx, err)
	}
	rows.Close()
	// Disclosure is subject to current authority at the end of the read too.
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return page, nil
}

const providerDeletionSAMLLogoutRequestScopeSQL = `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_index WHERE indexrelid=pg_catalog.to_regclass('sso_providers.saml_logout_requests_deletion_inventory_idx') AND indisvalid)
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled AND p.protocol='saml'
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version AND c.state='pending'
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1'`

// Both ends of the composite range are bounded so the page walks only this
// provider's prefix of the inventory index, in native cursor order. The
// settlement probe is one primary-key lookup per returned row, or a constant
// false without the optional response table.
const providerDeletionSAMLLogoutRequestPageSQL = `SELECT r.start_command_id,r.retired_at IS NOT NULL%s
 FROM sso_providers.saml_logout_requests r
 WHERE (r.provider_id,r.tenant_id,r.organization_id,r.start_command_id)>($3,$1,$2,$4)
 AND (r.provider_id,r.tenant_id,r.organization_id)<=($3,$1,$2)
 ORDER BY r.provider_id,r.tenant_id,r.organization_id,r.start_command_id LIMIT $5`
