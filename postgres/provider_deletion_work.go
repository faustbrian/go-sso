package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

type providerDeletion struct {
	request             sso.ProviderDeleteRequest
	predecessorEnvelope []byte
	predecessorHash     [32]byte
	mappingVersion      string
	rawID               []byte
	eventID             string
	hold                bool
	holdVersion         string
}

const prepareProviderDeletionSQL = `SELECT protocol,metadata_version::text,COALESCE(metadata_mapping_version,mapping_version)::text,
 COALESCE(metadata_configuration_envelope,configuration_envelope),deletion_cascade_id IS NOT NULL
 FROM sso_providers.providers WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`

const applyProviderDeletionSQL = `UPDATE sso_providers.providers SET enabled=false,metadata_version=$4::numeric,
 metadata_configuration_envelope=$5,metadata_mapping_version=$6::numeric,enablement_proof=NULL,
 enablement_credential_generation=NULL,deletion_cascade_id=$7
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND metadata_version=$8::numeric AND protocol=$9
 AND COALESCE(metadata_configuration_envelope,configuration_envelope)=$10 AND deletion_cascade_id IS NULL
 RETURNING deletion_legal_hold,deletion_legal_hold_version::text`

const insertProviderDeletionCascadeSQL = `INSERT INTO sso_providers.provider_deletion_cascades
 (cascade_id,generation,command_id,manifest_version,aggregate_version,organization_version,
  trigger_event_id,trigger_schema_version,requested_at,deadline,legal_hold,legal_hold_version,state)
 VALUES($1,1,$2,'identity-lifecycle-consumers-v1',$3::numeric,$4::numeric,$5,1,$6,$7,$8,$9::numeric,'pending')`

const insertProviderDeletionConsumersSQL = `INSERT INTO sso_providers.provider_deletion_consumers
 (cascade_id,generation,consumer_id,contract_version,contract_fingerprint,state)
 SELECT $1,1,id,version,decode(fingerprint,'hex'),'pending'
 FROM jsonb_to_recordset($2::jsonb) AS pinned(id text,version bigint,fingerprint text)`

const readProviderDeletionReceiptSQL = `SELECT e.binding,r.cascade_id,r.generation::text
 FROM sso_providers.command_effects e
 LEFT JOIN sso_providers.providers p USING(tenant_id,organization_id,provider_id)
 LEFT JOIN sso_providers.provider_deletion_cascades r ON r.command_id=e.command_id
  AND r.cascade_id=p.deletion_cascade_id AND r.aggregate_version=$5::numeric AND NOT p.enabled
 WHERE e.command_id=$1 AND e.tenant_id=$2 AND e.organization_id=$3 AND e.provider_id=$4`

func (p *ProviderContributor) prepareDeletion(ctx context.Context) error {
	d := p.deletion
	tenant := string(p.service.authentication.TenantID)
	var protocol, version, mapping string
	var wire []byte
	var marked bool
	if err := p.service.pool.Raw().QueryRow(ctx, prepareProviderDeletionSQL, tenant, p.request.OrganizationID, d.request.ProviderID).
		Scan(&protocol, &version, &mapping, &wire, &marked); err != nil {
		return providerError(ctx, err)
	}
	if marked || version != strconv.FormatUint(d.request.ExpectedVersion, 10) {
		return sso.ErrConflict
	}
	switch protocol {
	case providerProtocolOIDC, providerProtocolOAuth2, providerProtocolSAML:
	default:
		return sso.ErrUnavailable
	}
	if n, err := strconv.ParseUint(mapping, 10, 64); err != nil || n == 0 || strconv.FormatUint(n, 10) != mapping {
		return sso.ErrUnavailable
	}
	// Retain the authenticated metadata bytes at their new version without
	// contacting the IdP, opening its credential or requiring it to be healthy.
	aad, err := envelope.NewContext(map[string]string{"owner": "sso/provider", "tenant": tenant, "organization": p.request.OrganizationID,
		"provider": d.request.ProviderID, "protocol": protocol, "purpose": "static-configuration", "version": version})
	if err != nil {
		return sso.ErrUnavailable
	}
	plain, err := p.openUpdateConfiguration(ctx, aad, wire)
	if err != nil {
		return err
	}
	p.configuration = plain
	p.request.protocol = protocol
	d.predecessorEnvelope, d.predecessorHash, d.mappingVersion = wire, sha256.Sum256(wire), mapping
	return nil
}

type deletionContract struct {
	ID          string `json:"id"`
	Version     uint32 `json:"version"`
	Fingerprint string `json:"fingerprint"`
}

func (p *ProviderContributor) deletionContracts() []deletionContract {
	contracts := make([]deletionContract, 0, len(providerDeletionConsumers))
	for _, id := range providerDeletionConsumers {
		contract := p.service.deletion.ConsumerContracts[id]
		contracts = append(contracts, deletionContract{ID: id, Version: contract.Version, Fingerprint: hex.EncodeToString(contract.Fingerprint[:])})
	}
	return contracts
}

func (p *ProviderContributor) deletionCommitment(intent, configuration [32]byte) [32]byte {
	// This scalar-only frame cannot fail JSON encoding. The same selected
	// contract versions and deadline bounds are persisted by native Apply.
	wire, _ := json.Marshal(struct {
		Intent, Configuration, Predecessor [32]byte
		Protocol, Mapping                  string
		DurationNanos                      int64
		Contracts                          []deletionContract
	}{intent, configuration, p.deletion.predecessorHash, p.request.protocol, p.deletion.mappingVersion,
		int64(p.service.deletion.MaximumCascadeDuration), p.deletionContracts()})
	return sha256.Sum256(wire)
}

func (p *ProviderContributor) writeDeletion(ctx context.Context, w kernel.Work, b identity.CommandBinding) error {
	d := p.deletion
	if d.eventID != "" || d.mappingVersion == "" || len(d.predecessorEnvelope) == 0 || p.admission.organization.Version == math.MaxUint64 {
		return identity.ConflictError{}
	}
	id, err := identity.NewCascadeID()
	if err != nil {
		return identity.UnavailableError{}
	}
	d.rawID, err = base64.RawURLEncoding.Strict().DecodeString(string(id))
	if err != nil || len(d.rawID) != 16 {
		return identity.UnavailableError{}
	}
	d.eventID, err = w.StageProviderDeletionCascade(ctx, p, p.command, id)
	if err != nil {
		return err
	}
	rows, err := w.Query(ctx, applyProviderDeletionSQL, string(b.TenantID), p.request.OrganizationID, b.RecordID,
		strconv.FormatUint(p.afterVersion(), 10), p.configuration, d.mappingVersion, d.rawID,
		strconv.FormatUint(p.beforeVersion(), 10), p.request.protocol, d.predecessorEnvelope)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ConflictError{}
	}
	if err := rows.Scan(&d.hold, &d.holdVersion); err != nil {
		return err
	}
	if rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *ProviderContributor) persistDeletionReceipt(ctx context.Context, w kernel.Work, b identity.CommandBinding) error {
	d := p.deletion
	if d.eventID == "" || len(d.rawID) != 16 || d.holdVersion == "" {
		return identity.UnavailableError{}
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	deadline := at.Add(p.service.deletion.MaximumCascadeDuration)
	n, err := w.Exec(ctx, insertProviderDeletionCascadeSQL, d.rawID, string(b.CommandID), strconv.FormatUint(p.afterVersion(), 10),
		strconv.FormatUint(p.admission.organization.Version+1, 10), d.eventID, at, deadline, d.hold, d.holdVersion)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.UnavailableError{}
	}
	contracts, err := json.Marshal(p.deletionContracts())
	if err != nil {
		return identity.UnavailableError{}
	}
	n, err = w.Exec(ctx, insertProviderDeletionConsumersSQL, d.rawID, string(contracts))
	if err != nil {
		return err
	}
	if n != int64(len(providerDeletionConsumers)) {
		return identity.UnavailableError{}
	}
	if p.service.deletionSessionSources {
		// writeDeletion authenticated the prepared protocol against the
		// exact locked provider revision that became this tombstone.
		streams := requiredProviderDeletionSessionSources(p.request.protocol)
		if streams == 0 {
			return identity.UnavailableError{}
		}
		n, err := w.Exec(ctx, insertProviderDeletionSessionSourceManifestSQL, d.rawID, p.request.protocol, streams)
		if err != nil {
			return err
		}
		if n != 1 {
			return identity.UnavailableError{}
		}
	}
	return nil
}

type providerDeletionReceiptRow struct {
	binding, id []byte
	generation  *string
}

func (r *providerDeletionReceiptRow) scan(row interface{ Scan(...any) error }) error {
	return row.Scan(&r.binding, &r.id, &r.generation)
}

func (r *providerDeletionReceiptRow) result(b identity.CommandBinding) (sso.ProviderDeleteResult, error) {
	var zero sso.ProviderDeleteResult
	want, err := json.Marshal(providerStoredBinding(b))
	if err != nil || !bytes.Equal(r.binding, want) || len(r.id) != 16 || r.generation == nil || *r.generation != "1" {
		return zero, sso.ErrUnavailable
	}
	id, err := organization.ParseCascadeID(base64.RawURLEncoding.EncodeToString(r.id))
	if err != nil {
		return zero, sso.ErrUnavailable
	}
	return sso.ProviderDeleteResult{Cascade: organization.LifecycleCascadeResult{CascadeID: id, Generation: 1, Status: organization.CascadeDeletionPending}}, nil
}

func (p *ProviderContributor) readDeletionReceipt(ctx context.Context, b identity.CommandBinding) (sso.ProviderDeleteResult, error) {
	var row providerDeletionReceiptRow
	if err := row.scan(p.service.pool.Raw().QueryRow(ctx, readProviderDeletionReceiptSQL, string(b.CommandID), string(b.TenantID),
		p.request.OrganizationID, b.RecordID, strconv.FormatUint(p.afterVersion(), 10))); err != nil {
		return sso.ProviderDeleteResult{}, providerError(ctx, err)
	}
	return row.result(b)
}

func (p *ProviderContributor) recoverDeletion(ctx context.Context, w kernel.RecoveryWork, b identity.CommandBinding) (kernel.RecoveryStatus, error) {
	rows, err := w.Query(ctx, readProviderDeletionReceiptSQL, string(b.CommandID), string(b.TenantID),
		p.request.OrganizationID, b.RecordID, strconv.FormatUint(p.afterVersion(), 10))
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return kernel.RecoveryUnknown, err
		}
		return kernel.RecoveryNotCommitted, nil
	}
	var row providerDeletionReceiptRow
	if err := row.scan(rows); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if _, err := row.result(b); err != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, sso.ErrUnavailable
	}
	return kernel.RecoveryCommitted, nil
}
