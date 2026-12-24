package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// RetireSettledSAMLLogoutRequest erases one exact settled outbound request
// after provider deletion. A request carrying RelayState needs a
// RelayState-selected outbound composition. The original local logout and
// signed response receipt stay intact; settlement alone does not claim the
// provider ended a remote session. Both retirement migration steps and
// current provider deletion authority are required. An exact repeat during
// the same pending deletion has no new effect. Held and unsettled custody
// is not retired, and no deletion consumer is acknowledged.
func (s *ProviderService) RetireSettledSAMLLogoutRequest(ctx context.Context, outbound *ProviderSAMLLogoutRedirectService,
	provider sso.ProviderID, cascade organization.CascadeID, start identity.CommandID,
) error {
	if ctx == nil || s == nil || s.pool == nil || outbound == nil || outbound.local == nil || outbound.local.login == nil ||
		outbound.local.login.router == nil || outbound.local.login.router.pool != s.pool ||
		outbound.local.login.config.TenantID != s.authentication.TenantID || !providerID(string(provider)) || !providerID(s.updateOrganization) {
		return sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(start)); err != nil {
		return sso.ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return sso.ErrInvalidInput
	}
	encoding := base64.RawURLEncoding.Strict()
	rawStart, _ := encoding.DecodeString(string(start))
	rawCascade, _ := encoding.DecodeString(string(cascade))

	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return err
	}
	prepared, already, err := s.prepareSettledSAMLLogoutRequest(ctx, outbound, provider, rawCascade, start, rawStart)
	if err != nil || already {
		return providerError(ctx, err)
	}
	phase := &providerCustodyRetirementPhase{service: s, admission: admission, provider: provider, cascade: rawCascade, prepared: prepared}
	return providerError(ctx, phase.execute(ctx, cascade, start))
}

type samlLogoutRequestRetirement struct {
	start                []byte
	requestID            string
	responseID, response [32]byte
	expiresAt            time.Time
	relay                bool
	responses            bool
}

// retirableSAMLLogoutRelay admits a request without RelayState, or one
// with RelayState only through a RelayState-selected composition. The
// relay's one-use settlement capability expires with the request, and
// settlement consumes it, so erasing its stored proof with the envelope
// removes no live capability.
func retirableSAMLLogoutRelay(outbound *ProviderSAMLLogoutRedirectService, relay *samlLogoutRelayIssueCustody, row samlLogoutRequestRow) bool {
	if relay == nil {
		return true
	}
	return outbound.relayKeys != nil && !relay.ExpiresAt.After(row.ExpiresAt)
}

func (b providerCustodyRetirementBasis) logoutRequest() bool {
	return b == providerRetirementSAMLLogoutRequest || b == providerRetirementSAMLLogoutRequestExpired
}

// An exact, durable signed receipt and original committed deletion are required
// before opening the retained request. The native writer already checks its
// response deadline; its database timestamp cannot be ordered against request
// issuance on the router clock. Neither expiry nor an HTTP acknowledgement
// supplies settlement.
const prepareSettledSAMLLogoutRequestSQL = `SELECT r.request_id,r.issued_at,r.expires_at,r.request_envelope,r.retired_at,
 r.retirement_command_id,r.retirement_cascade_id,t.response_id_digest,t.response_digest,p.metadata_version::text
 FROM sso_providers.saml_logout_requests r
 JOIN sso_providers.saml_logout_responses t ON t.tenant_id=r.tenant_id AND t.request_id=r.request_id
 JOIN sso_providers.providers p ON p.tenant_id=r.tenant_id AND p.organization_id=r.organization_id AND p.provider_id=r.provider_id
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 WHERE r.tenant_id=$1 AND r.organization_id=$2 AND r.provider_id=$3 AND r.start_command_id=$5
 AND NOT p.enabled AND p.protocol='saml' AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1' AND c.state='pending'
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold`

func (s *ProviderService) prepareSettledSAMLLogoutRequest(ctx context.Context, outbound *ProviderSAMLLogoutRedirectService,
	provider sso.ProviderID, cascade []byte, start identity.CommandID, rawStart []byte,
) (providerCustodyRetirement, bool, error) {
	var out providerCustodyRetirement
	row := samlLogoutRequestRow{Tenant: s.authentication.TenantID, Organization: s.updateOrganization, Provider: string(provider), Command: start}
	var requestID, deletionVersion string
	var wire, retiredCommand, retiredCascade, responseID, response []byte
	var retiredAt *time.Time
	err := s.pool.Raw().QueryRow(ctx, prepareSettledSAMLLogoutRequestSQL, string(row.Tenant), row.Organization, row.Provider, cascade, rawStart).
		Scan(&requestID, &row.IssuedAt, &row.ExpiresAt, &wire, &retiredAt, &retiredCommand, &retiredCascade, &responseID, &response, &deletionVersion)
	defer clear(wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, false, identity.ForbiddenError{}
	}
	if err != nil {
		return out, false, err
	}
	if requestID != row.requestID() || len(responseID) != 32 || len(response) != 32 {
		return out, false, identity.UnavailableError{}
	}
	if retiredAt != nil {
		if !bytes.Equal(retiredCascade, cascade) {
			return out, false, identity.ForbiddenError{}
		}
		if _, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(retiredCommand)); err != nil || wire != nil {
			return out, false, identity.UnavailableError{}
		}
		return out, true, nil
	}
	if retiredCommand != nil || retiredCascade != nil || len(wire) == 0 {
		return out, false, identity.UnavailableError{}
	}
	payload, err := outbound.local.login.openSAMLLogoutRequest(ctx, row, wire)
	if err != nil {
		return out, false, err
	}
	version, err := strconv.ParseUint(deletionVersion, 10, 64)
	if err != nil || version == 0 {
		return out, false, identity.UnavailableError{}
	}
	anchor := payload.Anchor
	if !retirableSAMLLogoutRelay(outbound, payload.Relay, row) || payload.ProviderVersion == 0 || payload.ProviderVersion >= version ||
		anchor.Tenant != string(row.Tenant) || anchor.Organization != row.Organization || anchor.Provider != row.Provider {
		return out, false, identity.ForbiddenError{}
	}
	proof := &samlLogoutRequestRetirement{start: rawStart, requestID: requestID, responseID: [32]byte(responseID), response: [32]byte(response), relay: payload.Relay != nil}
	return providerCustodyRetirement{basis: providerRetirementSAMLLogoutRequest, protocol: providerProtocolSAML,
		originalDigest: sha256.Sum256(wire), logoutRequest: proof}, false, nil
}

// Protect both holds through commit and compare the original encrypted request
// and signed settlement under their unique keys. No response data is altered.
const retireSettledSAMLLogoutRequestSQL = `WITH deleted AS MATERIALIZED (
 SELECT p.provider_id FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled AND p.protocol='saml'
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1' AND c.state='pending'
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold FOR SHARE OF p,c
 ), settled AS MATERIALIZED (
 SELECT tenant_id,request_id FROM sso_providers.saml_logout_responses
 WHERE tenant_id=$1 AND request_id=$6 AND response_id_digest=$8 AND response_digest=$9 FOR SHARE
 ) UPDATE sso_providers.saml_logout_requests r
 SET retired_at=clock_timestamp(),retirement_command_id=$10,retirement_cascade_id=$4,request_envelope=NULL
 FROM deleted,settled t WHERE r.tenant_id=t.tenant_id AND r.request_id=t.request_id
 AND r.tenant_id=$1 AND r.organization_id=$2 AND r.provider_id=deleted.provider_id AND r.start_command_id=$5 AND r.request_id=$6
 AND r.retired_at IS NULL AND sha256(r.request_envelope)=$7`

func (p *providerCustodyRetirementPhase) applySAMLLogoutRequestRetirement(ctx context.Context, w kernel.Work) (identity.FeatureReceipt, error) {
	proof := p.prepared.logoutRequest
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	if err != nil || len(command) != 16 || proof == nil || p.prepared.originalDigest == ([32]byte{}) {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	count, err := w.Exec(ctx, retireSettledSAMLLogoutRequestSQL, string(p.binding.TenantID), p.service.updateOrganization, string(p.provider), p.cascade,
		proof.start, proof.requestID, p.prepared.originalDigest[:], proof.responseID[:], proof.response[:], command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.operation(), AfterVersion: 1}, nil
}

// RetireExpiredSAMLLogoutRequest erases one exact unsettled outbound request after provider deletion once its expiry has passed on the
// database clock. A deleted provider is disabled, so no response can settle
// the request any more; without this an unsettled request would keep its
// custody forever. A request carrying RelayState needs a RelayState-selected
// outbound composition; its one-use capability expired with the request.
// The original local logout stays intact and nothing claims
// the provider ended a remote session. It has the same authority, hold,
// migration and repeat rules as RetireSettledSAMLLogoutRequest; a settled
// request must use that operation instead. It needs composed logout request
// custody (WithProviderDeletionSSOCustody), which also says whether signed
// receipts exist to rule out.
func (s *ProviderService) RetireExpiredSAMLLogoutRequest(ctx context.Context, outbound *ProviderSAMLLogoutRedirectService,
	provider sso.ProviderID, cascade organization.CascadeID, start identity.CommandID,
) error {
	if ctx == nil || s == nil || s.pool == nil || outbound == nil || outbound.local == nil || outbound.local.login == nil ||
		outbound.local.login.router == nil || outbound.local.login.router.pool != s.pool ||
		outbound.local.login.config.TenantID != s.authentication.TenantID || !providerID(string(provider)) || !providerID(s.updateOrganization) {
		return sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(start)); err != nil {
		return sso.ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return sso.ErrInvalidInput
	}
	encoding := base64.RawURLEncoding.Strict()
	rawStart, _ := encoding.DecodeString(string(start))
	rawCascade, _ := encoding.DecodeString(string(cascade))

	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return err
	}
	if s.deletionSSOCustody == nil || !s.deletionSSOCustody.SAMLLogoutRequests {
		return sso.ErrForbidden
	}
	prepared, already, err := s.prepareExpiredSAMLLogoutRequest(ctx, outbound, provider, rawCascade, start, rawStart)
	if err != nil || already {
		return providerError(ctx, err)
	}
	phase := &providerCustodyRetirementPhase{service: s, admission: admission, provider: provider, cascade: rawCascade, prepared: prepared}
	return providerError(ctx, phase.execute(ctx, cascade, start))
}

// The request must have no signed receipt and must have expired on the
// database clock. An already retired request is recognised by cascade
// whichever basis retired it.
const prepareExpiredSAMLLogoutRequestSQL = `SELECT r.request_id,r.issued_at,r.expires_at,r.request_envelope,r.retired_at,
 r.retirement_command_id,r.retirement_cascade_id,p.metadata_version::text,
 r.expires_at<clock_timestamp()%s
 FROM sso_providers.saml_logout_requests r
 JOIN sso_providers.providers p ON p.tenant_id=r.tenant_id AND p.organization_id=r.organization_id AND p.provider_id=r.provider_id
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 WHERE r.tenant_id=$1 AND r.organization_id=$2 AND r.provider_id=$3 AND r.start_command_id=$5
 AND NOT p.enabled AND p.protocol='saml' AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1' AND c.state='pending'
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold`

func (s *ProviderService) prepareExpiredSAMLLogoutRequest(ctx context.Context, outbound *ProviderSAMLLogoutRedirectService,
	provider sso.ProviderID, cascade []byte, start identity.CommandID, rawStart []byte,
) (providerCustodyRetirement, bool, error) {
	var out providerCustodyRetirement
	row := samlLogoutRequestRow{Tenant: s.authentication.TenantID, Organization: s.updateOrganization, Provider: string(provider), Command: start}
	var requestID, deletionVersion string
	var wire, retiredCommand, retiredCascade []byte
	var retiredAt *time.Time
	var expired, settled bool
	responses := s.deletionSSOCustody.SAMLLogoutResponses
	err := s.pool.Raw().QueryRow(ctx, fmt.Sprintf(prepareExpiredSAMLLogoutRequestSQL, samlLogoutReceiptColumn(responses)), string(row.Tenant), row.Organization, row.Provider, cascade, rawStart).
		Scan(&requestID, &row.IssuedAt, &row.ExpiresAt, &wire, &retiredAt, &retiredCommand, &retiredCascade, &deletionVersion, &expired, &settled)
	defer clear(wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, false, identity.ForbiddenError{}
	}
	if err != nil {
		return out, false, err
	}
	if requestID != row.requestID() {
		return out, false, identity.UnavailableError{}
	}
	if retiredAt != nil {
		if !bytes.Equal(retiredCascade, cascade) {
			return out, false, identity.ForbiddenError{}
		}
		if _, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(retiredCommand)); err != nil || wire != nil {
			return out, false, identity.UnavailableError{}
		}
		return out, true, nil
	}
	if settled || !expired {
		return out, false, identity.ForbiddenError{}
	}
	if retiredCommand != nil || retiredCascade != nil || len(wire) == 0 {
		return out, false, identity.UnavailableError{}
	}
	payload, err := outbound.local.login.openSAMLLogoutRequest(ctx, row, wire)
	if err != nil {
		return out, false, err
	}
	version, err := strconv.ParseUint(deletionVersion, 10, 64)
	if err != nil || version == 0 {
		return out, false, identity.UnavailableError{}
	}
	anchor := payload.Anchor
	if !retirableSAMLLogoutRelay(outbound, payload.Relay, row) || payload.ProviderVersion == 0 || payload.ProviderVersion >= version ||
		anchor.Tenant != string(row.Tenant) || anchor.Organization != row.Organization || anchor.Provider != row.Provider {
		return out, false, identity.ForbiddenError{}
	}
	proof := &samlLogoutRequestRetirement{start: rawStart, requestID: requestID, expiresAt: row.ExpiresAt, relay: payload.Relay != nil, responses: responses}
	return providerCustodyRetirement{basis: providerRetirementSAMLLogoutRequestExpired, protocol: providerProtocolSAML,
		originalDigest: sha256.Sum256(wire), logoutRequest: proof}, false, nil
}

// Work re-proves expiry on the database clock and the absence of a receipt
// under the request row lock, so a receipt cannot commit alongside it.
const retireExpiredSAMLLogoutRequestSQL = `WITH deleted AS MATERIALIZED (
 SELECT p.provider_id FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=1
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND e.tenant_id=p.tenant_id AND e.organization_id=p.organization_id AND e.provider_id=p.provider_id
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled AND p.protocol='saml'
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version
 AND c.trigger_event_type='enterprise_provider.deletion_requested.v1' AND c.state='pending'
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold FOR SHARE OF p,c
 ) UPDATE sso_providers.saml_logout_requests r
 SET retired_at=clock_timestamp(),retirement_command_id=$8,retirement_cascade_id=$4,request_envelope=NULL
 FROM deleted WHERE r.tenant_id=$1 AND r.organization_id=$2 AND r.provider_id=deleted.provider_id
 AND r.start_command_id=$5 AND r.request_id=$6 AND r.retired_at IS NULL AND sha256(r.request_envelope)=$7
 AND r.expires_at<clock_timestamp()%s`

// Responses are an optional composed feature (ProviderDeletionSSOCustody);
// without them no receipt can exist, so the statements read a constant and
// filter nothing.
func samlLogoutReceiptColumn(responses bool) string {
	if !responses {
		return ",false"
	}
	return ",EXISTS(SELECT 1 FROM sso_providers.saml_logout_responses t WHERE t.tenant_id=r.tenant_id AND t.request_id=r.request_id)"
}

func samlLogoutReceiptAbsent(responses bool) string {
	if !responses {
		return ""
	}
	return "\n AND NOT EXISTS(SELECT 1 FROM sso_providers.saml_logout_responses t WHERE t.tenant_id=r.tenant_id AND t.request_id=r.request_id)"
}

func (p *providerCustodyRetirementPhase) applyExpiredSAMLLogoutRequestRetirement(ctx context.Context, w kernel.Work) (identity.FeatureReceipt, error) {
	proof := p.prepared.logoutRequest
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	if err != nil || len(command) != 16 || proof == nil || p.prepared.originalDigest == ([32]byte{}) || p.service.deletionSSOCustody == nil {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := verifySSOCustody(ctx, workRows{w}, *p.service.deletionSSOCustody); err != nil {
		return identity.FeatureReceipt{}, err
	}
	count, err := w.Exec(ctx, fmt.Sprintf(retireExpiredSAMLLogoutRequestSQL, samlLogoutReceiptAbsent(proof.responses)), string(p.binding.TenantID), p.service.updateOrganization, string(p.provider), p.cascade,
		proof.start, proof.requestID, p.prepared.originalDigest[:], command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.operation(), AfterVersion: 1}, nil
}
