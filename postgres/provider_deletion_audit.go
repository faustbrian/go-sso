package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// ProviderDeletionAuditAcknowledgementResult exposes the original, verified
// receipt only after the audit-owned command is known committed.
type ProviderDeletionAuditAcknowledgementResult struct {
	// Command is the native acknowledgement command's outcome.
	Command identity.CommandResult
	// Acknowledgement is absent until the original committed proof is verified.
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// ProviderDeletionAuditConsumerApplicationResult identifies the verified
// receipt applied to the provider's audit consumer by this native command.
type ProviderDeletionAuditConsumerApplicationResult struct {
	// Command is the native owner application command's outcome.
	Command identity.CommandResult
	// AcknowledgementCommandID identifies the signed audit receipt applied.
	AcknowledgementCommandID identity.CommandID
	// AppliedAt is the stored PostgreSQL time of the original application.
	AppliedAt time.Time
}

// AcknowledgeProviderDeletionAudit records audit's receipt for the original
// admitted delete command, without another provider call or cache dependency.
// It never marks the provider or any owner-ledger consumer applied. Failed is
// accepted only for an exact proved noncommit by the same operator.
func (s *ProviderService) AcknowledgeProviderDeletionAudit(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, failed identity.CommandID,
) (ProviderDeletionAuditAcknowledgementResult, error) {
	var out ProviderDeletionAuditAcknowledgementResult
	parsed, err := s.parseProviderDeletionAuditInput(ctx, provider, cascade, generation, failed, false)
	if err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	phase, store, err := s.openProviderDeletionAudit(ctx, provider, parsed, generation, failed, false)
	if err != nil {
		return out, err
	}
	out.Command, err = phase.execute(ctx)
	if err != nil {
		return out, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionAuditAcknowledgementResult{}, err
	}
	receipt, err := phase.observeProviderDeletionAudit(ctx, store)
	if errors.Is(err, auditpg.ErrSSOProviderDeletionAcknowledgementAbsent) {
		return out, identity.UnknownCommitError{CommandID: out.Command.Binding.CommandID}
	}
	if err != nil {
		return out, providerError(ctx, err)
	}
	if receipt.CommandID != out.Command.Binding.CommandID {
		return out, sso.ErrUnavailable
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionAuditAcknowledgementResult{}, err
	}
	out.Acknowledgement = receipt.Acknowledgement
	return out, nil
}

// ApplyProviderDeletionAuditAcknowledgement verifies the audit owner's
// original signed receipt and closes only the exact audit consumer. It never
// accepts receipt bytes from the caller. A missing receipt does not reserve
// a command. Failed selects only an exact proved noncommit by this operator.
func (s *ProviderService) ApplyProviderDeletionAuditAcknowledgement(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, failed identity.CommandID,
) (ProviderDeletionAuditConsumerApplicationResult, error) {
	var out ProviderDeletionAuditConsumerApplicationResult
	parsed, err := s.parseProviderDeletionAuditInput(ctx, provider, cascade, generation, failed, true)
	if err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	phase, store, err := s.openProviderDeletionAudit(ctx, provider, parsed, generation, failed, true)
	if err != nil {
		return out, err
	}
	observed, err := phase.observeProviderDeletionAudit(ctx, store)
	if errors.Is(err, auditpg.ErrSSOProviderDeletionAcknowledgementAbsent) {
		return out, sso.ErrConflict
	}
	if err != nil {
		return out, providerError(ctx, err)
	}
	phase.audit.receipt = observed
	out.Command, err = phase.execute(ctx)
	if err != nil {
		return out, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionAuditConsumerApplicationResult{}, err
	}
	var stored storedProviderDeletionSessionApplication
	err = stored.scan(s.pool.Raw().QueryRow(ctx, selectProviderDeletionAuditApplicationSQL, phase.auditArgs()...))
	command, receiptID, digest, at, ok := stored.metadata()
	if err != nil || !ok || command != out.Command.Binding.CommandID || receiptID != observed.CommandID || digest != observed.Acknowledgement.Record().Digest {
		return out, sso.ErrUnavailable
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionAuditConsumerApplicationResult{}, err
	}
	out.AcknowledgementCommandID, out.AppliedAt = receiptID, at
	return out, nil
}

func (s *ProviderService) parseProviderDeletionAuditInput(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID,
	generation uint64, failed identity.CommandID, apply bool,
) (identity.CascadeID, error) {
	if ctx == nil || s == nil || s.pool == nil || !providerID(string(provider)) || generation == 0 {
		return "", sso.ErrInvalidInput
	}
	parsed, err := identity.ParseCascadeID(string(cascade))
	if err != nil {
		return "", sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(failed)); failed != "" && err != nil {
		return "", sso.ErrInvalidInput
	}
	if s.deletionAuditAck == nil || apply && !s.applyDeletionAuditAck {
		return "", sso.ErrForbidden
	}
	return parsed, nil
}

func (s *ProviderService) openProviderDeletionAudit(ctx context.Context, provider sso.ProviderID, cascade identity.CascadeID,
	generation uint64, failed identity.CommandID, apply bool,
) (*providerDeletionSessionAckPhase, *auditpg.Store, error) {
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return nil, nil, err
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	phase := &providerDeletionSessionAckPhase{
		service: s, admission: admission, raw: raw, failed: failed,
		scope: sessionpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: s.updateOrganization,
			ProviderID: string(provider), CascadeID: cascade, Generation: generation},
		audit: &providerDeletionAuditWork{apply: apply},
	}
	phase.audit.original, err = readProviderDeletionAuditOriginal(s.pool.Raw().QueryRow(ctx, selectProviderDeletionAuditOriginalSQL, phase.auditArgs()...),
		s.authentication.TenantID, provider)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, sso.ErrForbidden
	}
	if err != nil {
		return nil, nil, providerError(ctx, err)
	}
	phase.audit.owner, err = auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, providerError(ctx, err)
	}
	store, err := auditpg.New(s.pool.Raw(), auditpg.Config{})
	if err != nil {
		return nil, nil, providerError(ctx, err)
	}
	return phase, store, nil
}

func (p *providerDeletionSessionAckPhase) auditArgs() []any {
	contract := p.service.deletion.ConsumerContracts["audit"]
	return []any{string(p.service.authentication.TenantID), p.scope.OrganizationID, p.scope.ProviderID, p.raw,
		strconv.FormatUint(p.scope.Generation, 10), providerDeletionRequested, int64(contract.Version), contract.Fingerprint[:]}
}

func (p *providerDeletionSessionAckPhase) observeProviderDeletionAudit(ctx context.Context, store *auditpg.Store) (auditpg.SSOProviderDeletionAcknowledgementReceipt, error) {
	receipt, err := store.ObserveSSOProviderDeletionAcknowledgement(ctx, p.service.authentication.TenantID, p.auditScope(), p.service.deletionAuditAck.Keys)
	if err != nil {
		return auditpg.SSOProviderDeletionAcknowledgementReceipt{}, err
	}
	if !p.matchesProviderDeletionAudit(receipt) {
		return auditpg.SSOProviderDeletionAcknowledgementReceipt{}, identity.UnavailableError{}
	}
	return receipt, nil
}
