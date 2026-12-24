package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// RetireProviderOIDCCredential erases the initial installed credential of a
// deleted, never-enabled static OIDC provider. Rotation is the committed native
// rotation command ID, not its external request identity. The protected work
// requires the original disabled registration/rotation/deletion versions and
// both legal holds to permit erasure. It keeps rotation history, the provider
// denial and all consumer states. Retry an unknown commit with identical
// arguments; failed only selects a proved noncommit of that exact target.
func (s *ProviderService) RetireProviderOIDCCredential(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, rotation, failed identity.CommandID,
) (identity.CommandResult, error) {
	var zero identity.CommandResult
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, 0, failed)
	if err != nil {
		return zero, err
	}
	if _, err := identity.ParseCommandID(string(rotation)); err != nil || rotation == failed {
		return zero, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return zero, err
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(parsed))
	work := &providerDeletionOIDCCredentialWork{rotation: rotation}
	p := &providerDeletionSessionAckPhase{service: s, admission: admission, raw: raw, failed: failed,
		scope: sessionpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: s.updateOrganization,
			ProviderID: string(provider), CascadeID: parsed, Generation: generation}, oidcCredential: work}
	if err := s.pool.Raw().QueryRow(ctx, selectProviderOIDCCredentialRetirementSQL, p.oidcCredentialScopeArgs()...).Scan(&work.event); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return zero, sso.ErrForbidden
		}
		return zero, providerError(ctx, err)
	}
	result, err := p.execute(ctx)
	if err != nil {
		return result, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return result, nil
}

type providerDeletionOIDCCredentialWork struct {
	rotation   identity.CommandID
	retirement identity.CommandID
	event      string
}

func (p *providerDeletionSessionAckPhase) acknowledgesSSOOIDC() bool {
	return p.oidcCredential != nil && p.oidcCredential.retirement != ""
}

func (p *providerDeletionSessionAckPhase) oidcCredentialScopeArgs() []any {
	selected := p.service.deletion.ConsumerContracts["sso"]
	rotation := p.oidcCredential.rotation
	rawRotation, _ := base64.RawURLEncoding.Strict().DecodeString(string(rotation))
	return []any{string(p.service.authentication.TenantID), p.scope.OrganizationID, p.scope.ProviderID, p.raw,
		strconv.FormatUint(p.scope.Generation, 10), providerDeletionRequested, int64(selected.Version), selected.Fingerprint[:],
		rawRotation, string(rotation)}
}

// Native enablement advances the version, so creation at 1, first rotation at
// 2, and the permanent deletion at 3 exclude that path. The initial rotation's
// credential effect and command are durably anchored to the exact provider.
// providerNeverEnabledOIDCRetirementProfileSQL selects the deleted,
// never-enabled static OIDC provider (registered v1, first rotation v2,
// deletion v3) whose initial credential only RetireProviderOIDCCredential may
// erase. EraseDeletedProviderCredential refuses the same profile through this
// predicate, so the two cannot drift apart.
const providerNeverEnabledOIDCRetirementProfileSQL = `p.protocol='oidc' AND c.aggregate_version=3 AND p.enablement_credential_generation IS NULL`

const providerOIDCCredentialDeletionScopeSQL = providerDeletionOriginalSourceSQL + `
 AND ` + providerNeverEnabledOIDCRetirementProfileSQL + `
 AND NOT p.deletion_legal_hold AND NOT c.legal_hold AND p.deletion_legal_hold_version>=c.legal_hold_version
 AND u.consumer_id='sso' AND u.contract_version=$7 AND u.contract_fingerprint=$8
 AND EXISTS (SELECT 1 FROM sso_providers.credential_effects r JOIN identity.commands j
 ON j.command_id=$9 AND j.tenant_id=r.tenant_id AND j.purpose='identity.sso.provider.credentials-rotate' AND j.state='committed'
 WHERE r.command_id=$10 AND (r.tenant_id,r.organization_id,r.provider_id)=(p.tenant_id,p.organization_id,p.provider_id) AND r.generation=1)`

const selectProviderOIDCCredentialRetirementSQL = `SELECT c.trigger_event_id` + providerOIDCCredentialDeletionScopeSQL + ` AND u.state='pending'`

const lockProviderOIDCCredentialRetirementSQL = selectProviderOIDCCredentialRetirementSQL + ` FOR UPDATE OF p FOR SHARE OF c,e,u`

const lockInstalledProviderOIDCCredentialSQL = `SELECT sha256(envelope) FROM sso_providers.credentials
 WHERE (tenant_id,organization_id,provider_id)=($1,$2,$3) AND generation=1 AND provider_version=2 FOR UPDATE`

const retireInstalledProviderOIDCCredentialSQL = `DELETE FROM sso_providers.credentials
 WHERE (tenant_id,organization_id,provider_id)=($1,$2,$3) AND generation=1 AND provider_version=2 AND sha256(envelope)=$4`

const selectAnyInstalledProviderOIDCCredentialSQL = `SELECT EXISTS(SELECT 1 FROM sso_providers.credentials
 WHERE (tenant_id,organization_id,provider_id)=($1,$2,$3))`

func (p *providerDeletionSessionAckPhase) requireOIDCCredentialScope(ctx context.Context, w kernel.Work) error {
	rows, err := w.Query(ctx, lockProviderOIDCCredentialRetirementSQL, p.oidcCredentialScopeArgs()...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var event string
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	if rows.Scan(&event) != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	if event != p.oidcCredential.event {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *providerDeletionSessionAckPhase) applyOIDCCredentialRetirement(ctx context.Context, w kernel.Work) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := p.requireOIDCCredentialScope(ctx, w); err != nil {
		return zero, err
	}
	args := p.oidcCredentialScopeArgs()[:3]
	rows, err := w.Query(ctx, lockInstalledProviderOIDCCredentialSQL, args...)
	if err != nil {
		return zero, err
	}
	defer rows.Close()
	var digest []byte
	defer func() { clear(digest) }()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return zero, err
		}
		return zero, identity.ConflictError{}
	}
	if rows.Scan(&digest) != nil || rows.Next() || rows.Err() != nil || len(digest) != 32 {
		return zero, identity.UnavailableError{}
	}
	rows.Close()
	count, err := w.Exec(ctx, retireInstalledProviderOIDCCredentialSQL, append(args, digest)...)
	if err != nil {
		return zero, err
	}
	if count != 1 {
		return zero, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: p.operation(), AfterVersion: p.transition().AfterVersion}, nil
}

func (p *providerDeletionSessionAckPhase) checkOIDCCredentialRetirement(ctx context.Context, w kernel.Work) error {
	if err := p.requireOIDCCredentialScope(ctx, w); err != nil {
		return err
	}
	rows, err := w.Query(ctx, selectAnyInstalledProviderOIDCCredentialSQL, p.oidcCredentialScopeArgs()[:3]...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var present bool
	if !rows.Next() || rows.Scan(&present) != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	if present {
		return identity.ConflictError{}
	}
	return nil
}
