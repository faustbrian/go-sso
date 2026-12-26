package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

const lockOIDCLocalDispositionScopeSQL = oidcLocalDispositionScopeSQL + `
 FOR SHARE OF p,c,u,r,en,er,di,d,de,l,jr,je,jd,jc,jdel FOR UPDATE OF v`

func (p *oidcLocalDispositionPhase) requireLockedScope(ctx context.Context, w kernel.Work) error {
	rows, err := w.Query(ctx, lockOIDCLocalDispositionScopeSQL, p.args()...)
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
	current, err := readOIDCLocalDispositionProof(rows)
	defer clear(current.wire)
	if err != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	original := p.original
	current.login.Row.TenantID = p.service.authentication.TenantID
	current.login.Row.OrganizationID = p.scope.OrganizationID
	current.login.Row.ProviderID = p.scope.ProviderID
	if current.event != original.event || !current.deadline.Equal(original.deadline) ||
		current.originalHold != original.originalHold || current.currentHold != original.currentHold ||
		current.digest != original.digest || current.bindings != original.bindings || current.journal != original.journal ||
		current.callback != p.request.Callback || current.callbackGeneration != original.callbackGeneration ||
		current.login.Row != original.login.Row ||
		!current.login.CompletedAt.Equal(*original.login.CompletedAt) ||
		current.stateKey != original.stateKey || current.pkceKey != original.pkceKey ||
		current.stateDigest != original.stateDigest || current.pkceCommitment != original.pkceCommitment ||
		sha256.Sum256(current.wire) != sha256.Sum256(original.wire) {
		return identity.ForbiddenError{}
	}
	if !p.applied {
		if current.state != "retained" || len(current.disposition) != 0 {
			return identity.ConflictError{}
		}
		return nil
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	if current.state != "erased-local" || !bytes.Equal(current.disposition, raw) {
		return identity.ConflictError{}
	}
	return nil
}

func (p *oidcLocalDispositionPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	binding, registration, transition, err := w.FeatureScope(p)
	if err != nil || c != p.command || binding != p.binding || registration != p.registration() || transition != p.transition() {
		return identity.ForbiddenError{}
	}
	// This retains the existing session/directory/organization lock order before
	// taking provider and vault locks. The source query then checks the exact
	// current hold version and original database deadline again at commit.
	if err := requireProviderAdminSession(ctx, w, p, c, p.service.config, p.admission, binding, true); err != nil {
		return err
	}
	// A standalone tombstone without its cascade key must not record a
	// deletion disposition; readiness checks the same key at startup.
	if err := requireOIDCLocalDispositionCascadeKey(ctx, workRows{w}); errors.Is(err, sso.ErrUnavailable) {
		return identity.UnavailableError{}
	} else if err != nil {
		return err
	}
	if err := p.requireLockedScope(ctx, w); err != nil {
		return err
	}
	// This native read preserves historical actors and proves their retained
	// keyed effects/participant plans inside this exact current-admin command.
	return w.RequireSSOOIDCLocalDispositionOrigins(ctx, p, c, kernel.SSOOIDCLocalDispositionOrigins{
		OrganizationID: p.scope.OrganizationID, ProviderID: p.scope.ProviderID,
		CascadeID: p.scope.CascadeID, Generation: p.scope.Generation,
		Rotation: p.original.bindings[0], Enable: p.original.bindings[1],
		Disable: p.original.bindings[2], Deletion: p.original.bindings[3],
		Callback: p.original.callbackBinding, CallbackGeneration: p.original.callbackGeneration,
		Start:          p.original.startBinding,
		JournalDigests: p.original.journal,
	})
}

const eraseOIDCLocalCiphertextSQL = `UPDATE sso_providers.provider_login_token_sets
 SET token_ciphertext=NULL,local_disposition='erased-local',local_disposition_cascade_id=$3,
 local_disposition_generation=1,local_disposition_command_id=$4,
 local_disposition_at=clock_timestamp(),local_disposition_ciphertext_digest=$5
 WHERE tenant_id=$1 AND callback_command_id=$2 AND local_disposition='retained'
 AND origin_operation='identity.sso.oidc-callback' AND provider_version=3
 AND credential_generation=1 AND token_version=1 AND sha256(token_ciphertext)=$5`

func (p *oidcLocalDispositionPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return zero, err
	}
	if err := p.CheckFeatureCommit(ctx, w, c); err != nil {
		return zero, err
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(p.binding.CommandID))
	if err != nil || len(raw) != 16 {
		return zero, sso.ErrInvalidInput
	}
	count, err := w.Exec(ctx, eraseOIDCLocalCiphertextSQL, string(p.binding.TenantID), string(p.request.Callback), p.raw, raw, p.original.digest[:])
	if err != nil {
		return zero, err
	}
	if count != 1 {
		return zero, identity.ConflictError{}
	}
	p.applied = true
	return identity.FeatureReceipt{Operation: p.operation(), AfterVersion: 1}, nil
}

func (p *oidcLocalDispositionPhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, registration, transition, err := w.FeatureScope(p)
	if err != nil || b != p.binding || registration != p.registration() || transition != p.transition() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// The native journal, not a local tombstone, attributes a commit to this
	// exact command. An unfinished journal stays unknown rather than being
	// replaced by an inferred success or a second local receipt owner.
	return kernel.RecoveryUnknown, nil
}
