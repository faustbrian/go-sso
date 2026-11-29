package postgres

import (
	"bytes"
	"context"
	"encoding/hex"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

type providerDeletionSessionAcknowledgementEvidence struct {
	EventID          string
	EventSchemaMajor uint16
	EventSchemaMinor uint16
	SPRevision       uint64
	IDPRevision      uint64
}

// Share the settlement writer's provider/cascade/consumer locks before reading
// progress (providerDeletionSessionCheckpointPhase.ApplyFeature). Also lock the
// original command scope: command_effects has no immutable update guard.
const providerDeletionSessionAcknowledgementOwnerSQL = `SELECT p.protocol,c.trigger_event_id,c.trigger_schema_version
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id AND c.generation=$5::numeric
 JOIN sso_providers.command_effects e ON e.command_id=c.command_id
  AND (e.tenant_id,e.organization_id,e.provider_id)=(p.tenant_id,p.organization_id,p.provider_id)
 JOIN sso_providers.provider_deletion_consumers u ON (u.cascade_id,u.generation)=(c.cascade_id,c.generation)
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND NOT p.enabled
 AND p.deletion_cascade_id=$4 AND p.metadata_version=c.aggregate_version AND c.state='pending'
 AND c.manifest_version='identity-lifecycle-consumers-v1' AND c.trigger_event_type=$6 AND c.trigger_schema_version=1
 AND u.consumer_id='identity/session' AND u.state='pending' AND u.contract_version=$7 AND u.contract_fingerprint=$8`

const lockProviderDeletionSessionAcknowledgementOwnerSQL = providerDeletionSessionAcknowledgementOwnerSQL + "\n FOR SHARE OF p,c,u,e"
const lockProviderDeletionSessionAcknowledgementApplicationSQL = providerDeletionSessionAcknowledgementOwnerSQL + "\n FOR SHARE OF p,c,e FOR NO KEY UPDATE OF u"

const lockProviderDeletionSessionAcknowledgementManifestSQL = `SELECT profile_version,protocol,required_streams
 FROM sso_providers.provider_deletion_session_source_manifests
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session' FOR SHARE`

// lockProviderDeletionSessionAcknowledgementEvidence is only an owner-proof
// read inside the caller's already admitted, current exact feature Work. It
// grants no command or actor authority. All locks belong to that Work, so the
// consumer acknowledgement can commit against the same frozen source proof.
func (s *ProviderService) lockProviderDeletionSessionAcknowledgementEvidence(ctx context.Context, w kernel.Work,
	provider sso.ProviderID, rawCascade []byte, generation uint64, applyReceipt bool,
) (providerDeletionSessionAcknowledgementEvidence, error) {
	var zero providerDeletionSessionAcknowledgementEvidence
	var emptyCascade [16]byte
	if ctx == nil || s == nil || s.pool == nil || s.deletion == nil || !providerID(s.updateOrganization) ||
		!providerID(string(provider)) || generation == 0 || len(rawCascade) != 16 || bytes.Equal(rawCascade, emptyCascade[:]) {
		return zero, sso.ErrInvalidInput
	}
	scope, err := w.Scope()
	if err != nil {
		return zero, err
	}
	if scope.TenantID != s.authentication.TenantID {
		return zero, sso.ErrForbidden
	}
	contract := s.deletion.ConsumerContracts["identity/session"]
	ownerQuery := lockProviderDeletionSessionAcknowledgementOwnerSQL
	if applyReceipt {
		// Concurrent owner applications must not acquire a shared consumer
		// lock and then both try to upgrade it.
		ownerQuery = lockProviderDeletionSessionAcknowledgementApplicationSQL
	}
	rows, err := w.Query(ctx, ownerQuery, string(s.authentication.TenantID),
		s.updateOrganization, string(provider), rawCascade, strconv.FormatUint(generation, 10), providerDeletionRequested,
		int64(contract.Version), contract.Fingerprint[:])
	if err != nil {
		return zero, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return zero, err
		}
		return zero, sso.ErrForbidden
	}
	var evidence providerDeletionSessionAcknowledgementEvidence
	var protocol string
	var schema int16
	if err := rows.Scan(&protocol, &evidence.EventID, &schema); err != nil {
		return zero, err
	}
	if rows.Next() {
		return zero, sso.ErrUnavailable
	}
	if err := rows.Err(); err != nil {
		return zero, err
	}
	rows.Close()
	if schema != 1 {
		return zero, sso.ErrUnavailable
	}
	// Admission stores the v1 trigger schema, whose lifecycle event version is
	// major 1/minor 0 (insertProviderDeletionCascadeSQL), not a caller version.
	evidence.EventSchemaMajor = 1

	rows, err = w.Query(ctx, lockProviderDeletionSessionAcknowledgementManifestSQL, rawCascade, strconv.FormatUint(generation, 10))
	if err != nil {
		return zero, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return zero, err
		}
		return zero, sso.ErrUnavailable
	}
	var manifestProtocol string
	var version, streams int16
	if err := rows.Scan(&version, &manifestProtocol, &streams); err != nil {
		return zero, err
	}
	if rows.Next() {
		return zero, sso.ErrUnavailable
	}
	if err := rows.Err(); err != nil {
		return zero, err
	}
	rows.Close()
	required, err := providerDeletionSessionAcknowledgementRequiredSources(protocol, manifestProtocol, version, streams)
	if err != nil {
		return zero, err
	}
	for _, source := range []ProviderDeletionSessionSource{ProviderDeletionSessionSP, ProviderDeletionSessionIDP} {
		bit := deletionSessionSourceSP
		if source == ProviderDeletionSessionIDP {
			bit = deletionSessionSourceIDP
		}
		if required&bit == 0 {
			continue
		}
		revision, err := s.lockProviderDeletionSessionAcknowledgementSource(ctx, w, rawCascade, generation, source)
		if err != nil {
			return zero, err
		}
		if source == ProviderDeletionSessionSP {
			evidence.SPRevision = revision
		} else {
			evidence.IDPRevision = revision
		}
	}
	if err := evidence.validate(required); err != nil {
		return zero, err
	}
	return evidence, nil
}

func providerDeletionSessionAcknowledgementRequiredSources(protocol, manifestProtocol string, version, streams int16) (int16, error) {
	required := requiredProviderDeletionSessionSources(protocol)
	if version != 1 || manifestProtocol != protocol || required == 0 || streams != required {
		return 0, sso.ErrUnavailable
	}
	return required, nil
}

func (s *ProviderService) lockProviderDeletionSessionAcknowledgementSource(ctx context.Context, w kernel.Work,
	rawCascade []byte, generation uint64, source ProviderDeletionSessionSource,
) (uint64, error) {
	// The frozen stream set, not current protocol configuration or table
	// absence, selects every retention guard required by the settlement owner.
	table, trigger := "sso_providers.login_transactions", "login_transactions_deletion_session_source_guard"
	if source == ProviderDeletionSessionIDP {
		table, trigger = "sso_providers.saml_idp_confirmations", "saml_idp_confirmations_deletion_session_source_guard"
	}
	rows, err := w.Query(ctx, providerDeletionSessionSettlementRetentionSQL, table, trigger)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return 0, err
		}
		return 0, sso.ErrUnavailable
	}
	var retained bool
	if err := rows.Scan(&retained); err != nil {
		return 0, err
	}
	if rows.Next() {
		return 0, sso.ErrUnavailable
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	rows.Close()
	if !retained {
		return 0, sso.ErrUnavailable
	}

	rows, err = w.Query(ctx, readProviderDeletionSessionSettlementSQL+" FOR SHARE", rawCascade,
		strconv.FormatUint(generation, 10), int16(source))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return 0, err
		}
		return 0, sso.ErrConflict
	}
	var revision, count int64
	var after string
	var exhausted bool
	if err := rows.Scan(&revision, &after, &count, &exhausted); err != nil {
		return 0, err
	}
	if rows.Next() {
		return 0, sso.ErrUnavailable
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	rows.Close()
	return providerDeletionSessionAcknowledgementRevision(revision, count, after, exhausted)
}

func providerDeletionSessionAcknowledgementRevision(revision, count int64, after string, exhausted bool) (uint64, error) {
	if revision <= 0 || count < 0 {
		return 0, sso.ErrUnavailable
	}
	if after == "" {
		if count != 0 || !exhausted {
			return 0, sso.ErrUnavailable
		}
	} else if _, err := identity.ParseCommandID(after); err != nil || count == 0 {
		return 0, sso.ErrUnavailable
	}
	if !exhausted {
		return 0, sso.ErrConflict
	}
	return uint64(revision), nil
}

func (e providerDeletionSessionAcknowledgementEvidence) validate(required int16) error {
	if required != deletionSessionSourceSP && required != deletionSessionSourceSP|deletionSessionSourceIDP {
		return sso.ErrUnavailable
	}
	if e.EventSchemaMajor != 1 || e.EventSchemaMinor != 0 || len(e.EventID) != 64 || e.SPRevision == 0 {
		return sso.ErrUnavailable
	}
	event, err := hex.DecodeString(e.EventID)
	if err != nil || hex.EncodeToString(event) != e.EventID {
		return sso.ErrUnavailable
	}
	if (required&deletionSessionSourceIDP != 0) != (e.IDPRevision != 0) {
		return sso.ErrUnavailable
	}
	return nil
}
