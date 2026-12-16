package postgres

import (
	"context"
	"crypto/sha256"
	"time"

	identity "github.com/faustbrian/go-identity"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// The selected original owner supplies the exact held input and a result built
// from its native recovered child receipts. This carrier is not child evidence
// on its own and cannot replace that owner's receipt authentication.
type directorySourcePassAdvanceEffects struct {
	original directorySourcePassAdvanceHeldOriginal
	result   sso.DirectoryApplyResult
}

// prepareSelectedEffects joins the verified original with separately verified
// SCIM successor custody. The caller has already matched that custody to next,
// including any native Organization-owner rewrap, without renewing the epoch.
// Both source and SSO authority are fenced again in the existing Advance Work.
func (s *DirectoryGroupSyncService) prepareSelectedEffects(ctx context.Context, attempt directorySourcePassAdvanceAttempt,
	original directorySourcePassAdvanceHeldOriginal, result sso.DirectoryApplyResult,
	custody scimpostgres.DirectorySourcePassAdvanceCustody) (*directorySourcePassAdvancePhase, error) {
	if s == nil || s.config.Source == nil || ctx == nil || original.key.scope != attempt.scope {
		return nil, sso.ErrForbidden
	}
	fields, err := custody.Fields()
	if err != nil {
		return nil, providerError(ctx, err)
	}
	p := &directorySourcePassAdvancePhase{
		service: s, key: original.key, before: original.before, next: original.next,
		custody: custody, fields: fields, admission: attempt.admission, binding: attempt.binding,
		ordinal: attempt.ordinal,
		effects: &directorySourcePassAdvanceEffects{original: original, result: result},
	}
	if _, err := p.commandFields(); err != nil {
		return nil, providerError(ctx, err)
	}
	id, err := directorySourcePassAdvanceAttemptCommandID(p.key.scope, p.key.generation.ID, p.originalRequestVersion(), p.ordinal)
	if err != nil || id != p.binding.CommandID || p.binding.RecordID != string(p.key.generation.ID) ||
		p.binding.TenantID != p.key.scope.TenantID || !validDirectorySourcePassAdvanceRetainedBinding(p.binding, p.binding) {
		return nil, sso.ErrForbidden
	}
	p.recoveryExpectedVersion = p.originalRequestVersion()
	return p, nil
}

func (p *directorySourcePassAdvancePhase) originalRequestVersion() uint64 {
	version := p.key.generation.Version
	if p.effects != nil && version >= 2 {
		return version - 1
	}
	return version
}

func (p *directorySourcePassAdvancePhase) validAdvance(now time.Time) bool {
	if p.effects != nil {
		return validDirectorySourcePassEffectfulAdvance(p.before, p.next, now)
	}
	return validDirectorySourcePassAdvance(&p.before, p.next, now)
}

func (p *directorySourcePassAdvancePhase) effectfulCommandFields() ([]identity.FeatureField, error) {
	e := p.effects
	if e == nil || e.original.key != p.key ||
		directorySourcePassAdvanceFrontierCommitment(e.original.before) != directorySourcePassAdvanceFrontierCommitment(p.before) ||
		directorySourcePassAdvanceFrontierCommitment(e.original.next) != directorySourcePassAdvanceFrontierCommitment(p.next) {
		return nil, identity.ForbiddenError{}
	}
	successor, _, err := directorySourcePassAdvanceEffectsProjection(e.original, e.result, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	ciphertext := sha256.Sum256(e.original.ciphertext)
	return []identity.FeatureField{
		{Name: "sso.directory-advance-pending", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: e.original.commitment[:]}},
		{Name: "sso.directory-advance-original", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: ciphertext[:]}},
		{Name: "sso.directory-advance-checkpoint", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: successor.Checkpoint[:]}},
	}, nil
}
