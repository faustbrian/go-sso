package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// ProviderDeletionTokenErasure reports one deleted provider's token erasure.
// Held means the cascade or provider is under a legal hold and nothing was
// erased. Erased counts the token sets erased by this call; zero on a repeat.
type ProviderDeletionTokenErasure struct {
	Held   bool
	Erased int64
}

// Lock the provider tombstone and its exact pending cascade, so a concurrent
// hold change waits; then read both holds.
const lockDeletedProviderTokenScopeSQL = `SELECT c.legal_hold OR p.deletion_legal_hold
 FROM sso_providers.providers p
 JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=p.deletion_cascade_id
 WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.provider_id=$3 AND p.deletion_cascade_id=$4
 AND c.generation=$5::numeric AND c.state='pending' AND NOT p.enabled
 FOR UPDATE OF p FOR SHARE OF c`

// EraseDeletedProviderTokens crypto-erases every retained OIDC and OAuth 2.0
// token set of a provider whose deletion is admitted (reason
// provider-deleted, the cascade as source), keeping each row's linkage. It
// requires current provider-delete authority, refuses a provider without
// that exact pending cascade, and erases nothing under a legal hold. It does
// not acknowledge the SSO deletion consumer or call the provider. Install
// ProviderTokenErasureMigrationSource first.
func (s *ProviderService) EraseDeletedProviderTokens(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID, generation uint64) (ProviderDeletionTokenErasure, error) {
	var zero ProviderDeletionTokenErasure
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, 0, "")
	if err != nil {
		return zero, err
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(parsed))
	if err != nil || len(raw) != 16 {
		return zero, sso.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return zero, err
	}
	bound, err := admission.session.Session.Bindings()
	if err != nil {
		return zero, sso.ErrForbidden
	}
	tx, err := s.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, storeError(ctx, err)
	}
	defer func() {
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	var held bool
	err = tx.QueryRow(ctx, lockDeletedProviderTokenScopeSQL, string(bound.TenantID), s.updateOrganization, string(provider), raw, strconv.FormatUint(generation, 10)).Scan(&held)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, sso.ErrForbidden
	}
	if err != nil {
		return zero, storeError(ctx, err)
	}
	if held {
		return ProviderDeletionTokenErasure{Held: true}, nil
	}
	erased, err := eraseProviderTokenSets(ctx, func(ctx context.Context, sql string, args ...any) (int64, error) {
		tag, err := tx.Exec(ctx, sql, args...)
		return tag.RowsAffected(), err
	}, providerTokenErasureProviderDelete, raw, providerTokenErasureScope{tenant: bound.TenantID, organization: s.updateOrganization, provider: string(provider)})
	if err != nil {
		return zero, storeError(ctx, err)
	}
	if err := tx.Commit(ctx); err != nil || ctx.Err() != nil {
		return zero, sso.ErrUnavailable
	}
	return ProviderDeletionTokenErasure{Erased: erased}, nil
}
