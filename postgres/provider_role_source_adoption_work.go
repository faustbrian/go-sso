package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

// Adoption must retain both ordinary lifecycle invalidation and deletion
// denial. Merely finding the projector would allow a source whose provider's
// next transition does not retire it. The optional profile therefore requires
// the already-shipped deletion-aware provider projection and source histories.
const providerRoleSourceAdoptionGuardSQL = `SELECT
 pg_catalog.current_setting('session_replication_role')='origin'
 AND pg_catalog.to_regprocedure('organization.project_provider_role_source(text,text,text,numeric,numeric,boolean)') IS NOT NULL
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
   WHERE t.tgrelid=pg_catalog.to_regclass('sso_providers.providers')
   AND t.tgname='provider_role_source_change' AND NOT t.tgisinternal
   AND t.tgenabled='O' AND t.tgtype=29
   AND t.tgfoid=pg_catalog.to_regprocedure('sso_providers.project_provider_role_source_change()')
   AND (SELECT a.attnum FROM pg_catalog.pg_attribute a
     WHERE a.attrelid=t.tgrelid AND a.attname='deletion_cascade_id' AND NOT a.attisdropped)=ANY(t.tgattr))
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
   WHERE t.tgrelid=pg_catalog.to_regclass('organization.provider_role_sources')
   AND t.tgname='organization_provider_role_source_policy' AND NOT t.tgisinternal
   AND t.tgenabled='O' AND t.tgtype=17 AND t.tgdeferrable AND t.tginitdeferred
   AND t.tgfoid=pg_catalog.to_regprocedure('organization.invalidate_provider_role_source_policy()'))
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
   WHERE t.tgrelid=pg_catalog.to_regclass('organization.provider_role_sources')
   AND t.tgname='organization_provider_role_source_deletion_guard' AND NOT t.tgisinternal
   AND t.tgenabled='O' AND t.tgtype=27
   AND t.tgfoid=pg_catalog.to_regprocedure('organization.guard_provider_role_source_deletion()'))`

const providerRoleSourceAdoptionProviderSQL = `SELECT 1
 FROM sso_providers.providers
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
 AND metadata_version=$4::numeric
 AND COALESCE(metadata_mapping_version,mapping_version)=$5::numeric
 AND enabled AND deletion_cascade_id IS NULL
 FOR UPDATE`

const providerRoleSourceAdoptionSourceSQL = `SELECT generation::text,mapping_version::text,active,deletion_cascade_id IS NULL
 FROM organization.provider_role_sources
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
 FOR UPDATE`

const providerRoleSourceAdoptionProjectSQL = `SELECT organization.project_provider_role_source($1,$2,$3,$4::numeric,$5::numeric,true)`

func (p *providerRoleSourceAdoptionPhase) requireAuthority(ctx context.Context, work kernel.Work, command identity.Command) error {
	if command != p.command {
		return identity.ForbiddenError{}
	}
	binding, feature, lifecycle, err := work.FeatureScope(p)
	if err != nil || binding != p.binding || feature != p.registration() || lifecycle != p.lifecycle() {
		return identity.ForbiddenError{}
	}
	if err := requireProviderAdminSession(ctx, work, p, command, p.service.provider.config, p.admission, binding, true); err != nil {
		return err
	}
	rows, err := work.Query(ctx, providerRoleSourceAdoptionGuardSQL)
	if err != nil {
		return err
	}
	defer rows.Close()
	var installed bool
	if !rows.Next() || rows.Scan(&installed) != nil || !installed || rows.Next() || rows.Err() != nil {
		return sso.ErrUnavailable
	}
	return nil
}

func (p *providerRoleSourceAdoptionPhase) AdmitFeaturePreparation(ctx context.Context, work kernel.Work, command identity.Command) error {
	return p.requireAuthority(ctx, work, command)
}

func (p *providerRoleSourceAdoptionPhase) requireProvider(ctx context.Context, work kernel.Work) error {
	version, mapping := providerRoleSourceAdoptionVersions(p.request)
	rows, err := work.Query(ctx, providerRoleSourceAdoptionProviderSQL,
		string(p.binding.TenantID), p.service.provider.updateOrganization, p.request.ProviderID, version, mapping)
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
	var one int
	if err := rows.Scan(&one); err != nil {
		return err
	}
	if one != 1 || rows.Next() || rows.Err() != nil {
		return sso.ErrUnavailable
	}
	return nil
}

// The provider lock serializes native provider/source transitions. Existing
// organization source state is never repaired or advanced by adoption. An exact
// active source is accepted only by the final check after this command creates
// it; a new request must fence actual absence before calling the projector.
func (p *providerRoleSourceAdoptionPhase) sourceExists(ctx context.Context, work kernel.Work) (bool, error) {
	rows, err := work.Query(ctx, providerRoleSourceAdoptionSourceSQL, string(p.binding.TenantID), p.service.provider.updateOrganization, p.request.ProviderID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return false, rows.Err()
	}
	var version, mapping string
	var active, unmarked bool
	if err := rows.Scan(&version, &mapping, &active, &unmarked); err != nil {
		return false, err
	}
	if rows.Next() || rows.Err() != nil {
		return false, sso.ErrUnavailable
	}
	wantVersion, wantMapping := providerRoleSourceAdoptionVersions(p.request)
	if version != wantVersion || mapping != wantMapping || !active || !unmarked {
		return false, identity.ConflictError{}
	}
	return true, nil
}

func (p *providerRoleSourceAdoptionPhase) ApplyFeature(ctx context.Context, work kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := work.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireAuthority(ctx, work, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	wire, generation, err := work.FeaturePreparationOutput(p)
	defer clear(wire)
	if err != nil || generation != p.generation || p.outputHash == ([32]byte{}) || sha256.Sum256(wire) != p.outputHash {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := p.requireProvider(ctx, work); err != nil {
		return identity.FeatureReceipt{}, err
	}
	exists, err := p.sourceExists(ctx, work)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if exists {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	version, mapping := providerRoleSourceAdoptionVersions(p.request)
	count, err := work.Exec(ctx, providerRoleSourceAdoptionProjectSQL, string(p.binding.TenantID), p.service.provider.updateOrganization, p.request.ProviderID, version, mapping)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, sso.ErrUnavailable
	}
	binding, fingerprint, executionGeneration, err := work.FeatureCommandIdentity(p)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	encoded, err := json.Marshal(providerStoredBinding(binding))
	if err != nil {
		return identity.FeatureReceipt{}, sso.ErrUnavailable
	}
	count, err = work.Exec(ctx, `INSERT INTO sso_providers.command_effects(command_id,tenant_id,organization_id,provider_id,binding,fingerprint,generation)
 VALUES($1,$2,$3,$4,$5,$6,$7::numeric)`, string(binding.CommandID), string(binding.TenantID), p.service.provider.updateOrganization, binding.RecordID, encoded, fingerprint[:], strconv.FormatUint(executionGeneration, 10))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, sso.ErrUnavailable
	}
	return identity.FeatureReceipt{Operation: providerRoleSourceAdoptionOperation(), BeforeVersion: 0, AfterVersion: p.request.ExpectedVersion}, nil
}

func (p *providerRoleSourceAdoptionPhase) CheckFeatureCommit(ctx context.Context, work kernel.Work, command identity.Command) error {
	if err := p.requireAuthority(ctx, work, command); err != nil {
		return err
	}
	if err := p.requireProvider(ctx, work); err != nil {
		return err
	}
	exists, err := p.sourceExists(ctx, work)
	if err != nil {
		return err
	}
	if !exists {
		return sso.ErrUnavailable
	}
	return nil
}

func (p *providerRoleSourceAdoptionPhase) RecoverParticipant(ctx context.Context, work kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, feature, lifecycle, err := work.FeatureScope(p)
	if err != nil || feature != p.registration() || lifecycle != p.lifecycle() || binding.RecordID != p.request.ProviderID {
		return kernel.RecoveryUnknown, sso.ErrUnavailable
	}
	rows, err := work.Query(ctx, `SELECT binding,organization_id,provider_id FROM sso_providers.command_effects WHERE command_id=$1 AND tenant_id=$2`, string(binding.CommandID), string(binding.TenantID))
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
	var encoded []byte
	var organization, provider string
	if err := rows.Scan(&encoded, &organization, &provider); err != nil {
		return kernel.RecoveryUnknown, err
	}
	want, _ := json.Marshal(providerStoredBinding(binding))
	if rows.Next() || rows.Err() != nil || !bytes.Equal(encoded, want) || organization != p.service.provider.updateOrganization || provider != p.request.ProviderID {
		return kernel.RecoveryUnknown, sso.ErrUnavailable
	}
	return kernel.RecoveryCommitted, nil
}
