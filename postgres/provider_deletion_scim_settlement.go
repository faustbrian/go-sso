package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"math"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// ProviderDeletionSCIMSettlementQuery selects at most one bounded page, from
// the stored revision rather than a caller-supplied cursor.
type ProviderDeletionSCIMSettlementQuery struct {
	ExpectedRevision uint64
	Limit            uint16
	// FailedCheckpoint selects a proved noncommit for the same page parameters.
	FailedCheckpoint identity.CommandID
	// RecoverCheckpoint reconciles only this original command. Supply its
	// original revision, limit, and failed predecessor, if any.
	RecoverCheckpoint identity.CommandID
}

// ProviderDeletionSCIMSettlementResult reports only committed cursor progress.
// Blocked identifies the first unresolved connection. For a failed or
// ambiguous managed retirement, use its exact ID and version with
// RetireProviderSCIMConnection to reconcile the Retirement command before
// resuming the batch. Exhausted is not a signed consumer acknowledgement.
type ProviderDeletionSCIMSettlementResult struct {
	Progress   scimpg.SSOProviderConnectionSettlementProgress
	Blocked    scimpg.SSOProviderConnectionInventoryTarget
	Retirement identity.CommandResult
	Checkpoint identity.CommandResult
	// Acknowledgement is the original signed proof of a committed terminal batch.
	Acknowledgement identity.LifecycleAcknowledgementV1
}

// SettleProviderDeletionSCIMBatch retires the exact active managed connections
// in one bounded page and records only its contiguous retired prefix. Active
// configured connections block without being mutated or skipped. The service
// requires the selected SCIM adapter and its physical admission and settlement
// migrations. An authorized recovery never executes another batch.
func (s *ProviderService) SettleProviderDeletionSCIMBatch(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID,
	generation uint64, query ProviderDeletionSCIMSettlementQuery) (ProviderDeletionSCIMSettlementResult, error) {
	var zero ProviderDeletionSCIMSettlementResult
	parsed, err := s.parseProviderDeletionOrganizationInput(ctx, provider, cascade, generation, query.ExpectedRevision, query.FailedCheckpoint)
	if err != nil || query.Limit == 0 || query.Limit > 64 || query.ExpectedRevision >= math.MaxInt64 {
		return zero, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(query.RecoverCheckpoint)); query.RecoverCheckpoint != "" && err != nil {
		return zero, sso.ErrInvalidInput
	}
	if s.deletionSCIM == nil || s.deletionSCIMAck == nil {
		return zero, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return zero, err
	}
	target := scimpg.SSOProviderConnectionSettlementScope{
		Inventory: scimpg.SSOProviderConnectionInventoryScope{TenantID: s.authentication.TenantID,
			OrganizationID: organization.ID(s.updateOrganization), ProviderID: scim.ProviderID(provider)},
		CascadeID: parsed, Generation: generation, ExpectedRevision: query.ExpectedRevision, Limit: query.Limit,
	}
	fields, err := target.Fields()
	if err != nil {
		return zero, sso.ErrInvalidInput
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(parsed))
	phase := &providerDeletionSessionAckPhase{service: s, admission: admission, raw: raw,
		failed: query.FailedCheckpoint, resume: query.RecoverCheckpoint,
		scope: sessionpg.SSOProviderDeletionAcknowledgementScope{OrganizationID: s.updateOrganization,
			ProviderID: string(provider), CascadeID: parsed, Generation: generation}}
	stored, err := readProviderDeletionSCIMConsumer(s.pool.Raw().QueryRow(ctx, selectProviderDeletionSCIMConsumerSQL, phase.scimRetirementArgs()...))
	defer clear(stored.wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, sso.ErrForbidden
	}
	if err != nil {
		return zero, providerError(ctx, err)
	}
	var guarded bool
	if err := s.pool.Raw().QueryRow(ctx, providerDeletionSCIMProofGuardSQL).Scan(&guarded); err != nil || !guarded {
		return zero, sso.ErrUnavailable
	}
	fields = append(fields,
		identity.FeatureField{Name: "provider.scim-settlement-source-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: stored.sourceVersion}},
		identity.FeatureField{Name: "provider.scim-settlement-trigger-event", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: stored.event}},
	)
	phase.scimSettlement = &providerDeletionSCIMSettlementWork{scope: target, fields: fields, sourceVersion: stored.sourceVersion, event: stored.event}
	var out ProviderDeletionSCIMSettlementResult
	if query.RecoverCheckpoint == "" {
		observed, err := s.deletionSCIM.ObserveSSOProviderConnectionSettlement(ctx, target)
		out.Progress = observed.Progress
		if err != nil || observed.Progress.Exhausted {
			return out, providerError(ctx, err)
		}
		for i, candidate := range observed.Targets {
			// A successor retries only the checkpoint; an invalid predecessor
			// must not cause any new connection retirement before validation.
			if query.FailedCheckpoint != "" {
				break
			}
			if !candidate.Active {
				continue
			}
			if !candidate.Managed {
				out.Blocked = candidate
				if i == 0 {
					return out, nil
				}
				break
			}
			retirement, err := s.RetireProviderSCIMConnection(ctx, provider, cascade, generation,
				scim.ConnectionID(candidate.ConnectionID), candidate.Version, "")
			if err != nil {
				out.Blocked, out.Retirement = candidate, retirement
				return out, err
			}
		}
		// Individual retirements may consume time. The checkpoint borrows a new
		// observation from the same currently authorized session.
		phase.admission, err = s.admitDelete(ctx)
		if err != nil {
			return zero, err
		}
	}
	out.Checkpoint, err = phase.execute(ctx)
	if err != nil {
		return out, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	progress, err := s.deletionSCIM.ObserveSSOProviderConnectionSettlementResult(ctx, target, out.Checkpoint.Binding.CommandID)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if progress.Exhausted {
		retained, err := readProviderDeletionSCIMConsumer(s.pool.Raw().QueryRow(ctx, selectProviderDeletionSCIMConsumerSQL, phase.scimRetirementArgs()...))
		defer clear(retained.wire)
		if err != nil {
			return out, providerError(ctx, err)
		}
		ack, err := phase.verifySCIMConsumer(retained, progress)
		if err != nil {
			return out, providerError(ctx, err)
		}
		if _, err := s.admitDelete(ctx); err != nil {
			return zero, err
		}
		out.Acknowledgement = ack
	}
	out.Progress = progress
	return out, nil
}

type providerDeletionSCIMSettlementWork struct {
	scope         scimpg.SSOProviderConnectionSettlementScope
	fields        []identity.FeatureField
	sourceVersion uint64
	event         string
	progress      scimpg.SSOProviderConnectionSettlementProgress
}

func (p *providerDeletionSessionAckPhase) applySCIMSettlement(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	work := p.scimSettlement
	progress, err := p.service.deletionSCIM.AdvanceSSOProviderConnectionSettlement(ctx, w, p, c, work.scope, p.admission.organization)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	transition := work.scope.Transition()
	if progress.Revision != transition.AfterVersion || progress.CommandID != p.binding.CommandID {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	work.progress = progress
	if progress.Exhausted {
		if err := p.applySCIMConsumer(ctx, w, progress); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	return identity.FeatureReceipt{Operation: p.operation(), BeforeVersion: transition.BeforeVersion, AfterVersion: transition.AfterVersion}, nil
}
