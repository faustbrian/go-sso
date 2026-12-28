package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// WithProviderDeletionSessionSettlement returns a detached service with the
// opt-in settlement profile. Install the settlement and selected inventory
// migrations before invoking it. Legacy deletion services do not write links.
func (s *ProviderService) WithProviderDeletionSessionSettlement() (*ProviderService, error) {
	if s == nil || s.pool == nil || s.deletion == nil {
		return nil, sso.ErrInvalidInput
	}
	bound := *s
	bound.deletionSessionSettlement = true
	return &bound, nil
}

// ProviderDeletionSessionSettlementQuery selects a bounded prefix from the
// service-owned source checkpoint. ExpectedRevision is zero before the first
// batch; it is a concurrency precondition and cannot select another cursor.
// Login is the original tenant's login owner for SP and nil for IdP.
// FailedRevocation optionally selects an exact proved rolled-back revocation
// for the first source. It is not an idempotency key or an authority proof.
// FailedCheckpoint selects a proved noncommit of this exact prefix under the
// same operator. Its retry observes existing source proof; it cannot start a
// new session revocation or be combined with FailedRevocation.
type ProviderDeletionSessionSettlementQuery struct {
	Source           ProviderDeletionSessionSource
	Limit            uint16
	ExpectedRevision uint64
	Login            *ProviderLoginService
	FailedRevocation identity.CommandID
	FailedCheckpoint identity.CommandID
}

func (ProviderDeletionSessionSettlementQuery) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.ProviderDeletionSessionSettlementQuery(redacted)"))
}
func (ProviderDeletionSessionSettlementQuery) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.ProviderDeletionSessionSettlementQuery(redacted)")
}
func (ProviderDeletionSessionSettlementQuery) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDeletionSessionSettlementQuery) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderDeletionSessionSettlementProgress is the durable progress of one
// source stream. Exhausted covers this stream only; it is not an acknowledgement
// of the session consumer or of the provider deletion cascade.
type ProviderDeletionSessionSettlementProgress struct {
	Revision     uint64
	SettledCount uint64
	After        identity.CommandID
	Exhausted    bool
}

// ProviderDeletionSessionSettlementResult reports a durably settled prefix or
// the first source that still requires proof. Revocation preserves the exact
// native retry/recovery result when an issued source could not be settled.
// Checkpoint is the exact native command result when a prefix write was attempted.
type ProviderDeletionSessionSettlementResult struct {
	Progress         ProviderDeletionSessionSettlementProgress
	UnresolvedSource identity.CommandID
	Revocation       identity.CommandResult
	Checkpoint       identity.CommandResult
}

const readProviderDeletionSessionSettlementSQL = `SELECT revision,after_source,settled_count,exhausted
 FROM sso_providers.provider_deletion_session_progress
 WHERE cascade_id=$1 AND generation=$2::numeric AND stream=$3 AND consumer_id='identity/session'`

const providerDeletionSessionSettlementRetentionSQL = `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger
 WHERE tgrelid=pg_catalog.to_regclass($1) AND tgname=$2 AND tgenabled IN ('O','A') AND NOT tgisinternal)`

// SettleProviderDeletionSessionBatch processes at most 64 original sources in
// native order. The service reads its own cursor and checks ExpectedRevision
// before any effects. It stops at the first unproved source and persists only
// the preceding settled prefix. Exact revocations use the existing session
// command owner; this phase does not issue a completion acknowledgement.
// A stale revision returns ErrConflict with the current progress and makes no
// new effects. This lets a restarted client learn the durable revision even
// when the prior checkpoint acknowledgement was lost.
func (s *ProviderService) SettleProviderDeletionSessionBatch(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, query ProviderDeletionSessionSettlementQuery,
) (ProviderDeletionSessionSettlementResult, error) {
	var out ProviderDeletionSessionSettlementResult
	if ctx == nil || s == nil || s.pool == nil || !providerID(s.updateOrganization) || !providerID(string(provider)) ||
		generation == 0 || query.Limit == 0 || query.Limit > 64 || query.ExpectedRevision > math.MaxInt64 || query.Source.index() == "" {
		return out, sso.ErrInvalidInput
	}
	if !s.deletionSessionSettlement {
		return out, sso.ErrForbidden
	}
	if query.Source == ProviderDeletionSessionSP {
		login := query.Login
		if login == nil || login.router == nil || login.router.pool != s.pool || login.config.TenantID != s.authentication.TenantID {
			return out, sso.ErrInvalidInput
		}
	} else if query.Login != nil {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return out, sso.ErrInvalidInput
	}
	if query.FailedRevocation != "" && query.FailedCheckpoint != "" {
		return out, sso.ErrInvalidInput
	}
	for _, failed := range []identity.CommandID{query.FailedRevocation, query.FailedCheckpoint} {
		if _, err := identity.ParseCommandID(string(failed)); failed != "" && err != nil {
			return out, sso.ErrInvalidInput
		}
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if _, err := s.admitDelete(ctx); err != nil {
		return out, err
	}
	if _, err := s.providerDeletionInventoryScope(ctx, provider, raw, generation, query.Source, query.Source.index()); err != nil {
		return out, providerError(ctx, err)
	}
	before, err := s.readProviderDeletionSessionSettlement(ctx, raw, generation, query.Source)
	if err != nil {
		return out, providerError(ctx, err)
	}
	if err := s.requireProviderDeletionSessionSourceRetention(ctx, query.Source); err != nil {
		return out, providerError(ctx, err)
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return out, err
	}
	out.Progress = before
	if before.Revision != query.ExpectedRevision || before.Revision == math.MaxInt64 || before.SettledCount > math.MaxInt64-uint64(query.Limit) {
		return out, sso.ErrConflict
	}
	if before.Exhausted {
		if query.FailedRevocation != "" || query.FailedCheckpoint != "" {
			return out, sso.ErrConflict
		}
		return out, nil
	}
	page, err := s.ListProviderDeletionSessionCandidates(ctx, provider, cascade, generation,
		ProviderDeletionSessionCandidateQuery{Source: query.Source, After: before.After, Limit: query.Limit})
	if err != nil {
		return out, err
	}
	if len(page.Candidates) == 0 && query.FailedRevocation != "" {
		return out, sso.ErrConflict
	}
	settled := make([]providerDeletionSessionSettlementProof, 0, len(page.Candidates))
	after := before
	var unsettledErr error
	for i, candidate := range page.Candidates {
		var failed identity.CommandID
		if i == 0 {
			failed = query.FailedRevocation
		}
		proof, revocation, err := s.settleProviderDeletionSessionSource(ctx, provider, cascade, raw, generation, query, candidate, failed)
		if err != nil || proof.Source == "" {
			out.UnresolvedSource, out.Revocation, unsettledErr = candidate.SourceCommandID, revocation, err
			break
		}
		settled = append(settled, proof)
		after.After = candidate.SourceCommandID
		after.SettledCount++
	}
	after.Exhausted = len(settled) == len(page.Candidates) && page.NextAfter == ""
	if len(settled) == 0 && !after.Exhausted {
		if ctx.Err() != nil {
			return ProviderDeletionSessionSettlementResult{Revocation: out.Revocation}, ctx.Err()
		}
		if _, err := s.admitDelete(ctx); err != nil {
			return ProviderDeletionSessionSettlementResult{}, err
		}
		if query.FailedCheckpoint != "" && unsettledErr == nil {
			return out, sso.ErrConflict
		}
		return out, unsettledErr
	}
	if err := ctx.Err(); err != nil {
		return ProviderDeletionSessionSettlementResult{Revocation: out.Revocation}, err
	}
	after.Revision++
	encoded, err := json.Marshal(settled)
	if err != nil {
		return out, sso.ErrUnavailable
	}
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return ProviderDeletionSessionSettlementResult{}, err
	}
	phase := &providerDeletionSessionCheckpointPhase{service: s, admission: admission, provider: provider, cascade: cascade,
		rawCascade: raw, generation: generation, source: query.Source, before: before, after: after, proof: sha256.Sum256(encoded), failed: query.FailedCheckpoint}
	out.Checkpoint, err = phase.execute(ctx)
	if err != nil {
		return ProviderDeletionSessionSettlementResult{Checkpoint: out.Checkpoint, Revocation: out.Revocation}, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionSessionSettlementResult{}, err
	}
	out.Progress = after
	return out, unsettledErr
}

func (s *ProviderService) readProviderDeletionSessionSettlement(ctx context.Context, cascade []byte, generation uint64,
	source ProviderDeletionSessionSource,
) (ProviderDeletionSessionSettlementProgress, error) {
	var progress ProviderDeletionSessionSettlementProgress
	var revision, settled int64
	var cursor string
	err := s.pool.Raw().QueryRow(ctx, readProviderDeletionSessionSettlementSQL,
		cascade, strconv.FormatUint(generation, 10), int16(source)).Scan(&revision, &cursor, &settled, &progress.Exhausted)
	if errors.Is(err, pgx.ErrNoRows) {
		return progress, nil
	}
	if err != nil {
		return ProviderDeletionSessionSettlementProgress{}, err
	}
	if cursor != "" {
		if _, err := identity.ParseCommandID(cursor); err != nil || settled <= 0 {
			return ProviderDeletionSessionSettlementProgress{}, sso.ErrUnavailable
		}
	} else if !progress.Exhausted || settled != 0 {
		return ProviderDeletionSessionSettlementProgress{}, sso.ErrUnavailable
	}
	if revision <= 0 {
		return ProviderDeletionSessionSettlementProgress{}, sso.ErrUnavailable
	}
	progress.Revision, progress.SettledCount, progress.After = uint64(revision), uint64(settled), identity.CommandID(cursor)
	return progress, nil
}

func (s *ProviderService) requireProviderDeletionSessionSourceRetention(ctx context.Context, source ProviderDeletionSessionSource) error {
	table, trigger := "sso_providers.login_transactions", "login_transactions_deletion_session_source_guard"
	if source == ProviderDeletionSessionIDP {
		table, trigger = "sso_providers.saml_idp_confirmations", "saml_idp_confirmations_deletion_session_source_guard"
	}
	var installed bool
	if err := s.pool.Raw().QueryRow(ctx, providerDeletionSessionSettlementRetentionSQL, table, trigger).Scan(&installed); err != nil {
		return err
	}
	if !installed {
		return sso.ErrUnavailable
	}
	return nil
}

type providerDeletionSessionSettlementProof struct {
	Source     identity.CommandID
	Issuance   identity.CommandID
	Revocation identity.CommandID
}

func (s *ProviderService) settleProviderDeletionSessionSource(ctx context.Context, provider sso.ProviderID, cascade organization.CascadeID,
	raw []byte, generation uint64, query ProviderDeletionSessionSettlementQuery, candidate ProviderDeletionSessionCandidate,
	failed identity.CommandID,
) (providerDeletionSessionSettlementProof, identity.CommandResult, error) {
	var empty providerDeletionSessionSettlementProof
	var noRevocation identity.CommandResult
	if candidate.State == ProviderDeletionSessionUnresolved {
		if failed != "" {
			return empty, noRevocation, sso.ErrConflict
		}
		proven, err := s.ObserveProviderDeletionSessionNonIssuance(ctx, provider, cascade, generation,
			ProviderDeletionSessionNonIssuanceQuery{Source: query.Source, SourceCommandID: candidate.SourceCommandID, Login: query.Login})
		if err != nil || !proven {
			return empty, noRevocation, err
		}
		return providerDeletionSessionSettlementProof{Source: candidate.SourceCommandID}, noRevocation, nil
	}
	if candidate.State != ProviderDeletionSessionIssued {
		return empty, noRevocation, sso.ErrUnavailable
	}
	issuance := candidate.IssuanceCommandID
	command, err := s.readProviderDeletionSessionRevocationLink(ctx, raw, generation, issuance)
	if err != nil {
		return empty, noRevocation, providerError(ctx, err)
	}
	if command != "" {
		if failed != "" {
			return empty, noRevocation, sso.ErrConflict
		}
		// Inventory already proved the native issuance. The immutable scoped
		// link commits only with the exact revocation in the session owner's
		// Work. It remains proof after ordinary expiry removes the live row;
		// neither an absent row nor a revoked flag alone can take this branch.
		return providerDeletionSessionSettlementProof{Source: candidate.SourceCommandID, Issuance: issuance, Revocation: command}, noRevocation, nil
	}
	if query.FailedCheckpoint != "" {
		return empty, noRevocation, sso.ErrConflict
	}
	var result identity.CommandResult
	if failed != "" {
		result, err = s.RetryProviderDeletionSession(ctx, provider, cascade, generation, issuance, failed)
	} else {
		result, err = s.ApplyProviderDeletionSession(ctx, provider, cascade, generation, issuance)
	}
	if err != nil {
		return empty, result, err
	}
	if result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
		result.Feature.Operation != sessionpg.SSOProviderDeletionSessionOperation() {
		return empty, result, sso.ErrUnavailable
	}
	return providerDeletionSessionSettlementProof{Source: candidate.SourceCommandID, Issuance: issuance, Revocation: result.Binding.CommandID}, noRevocation, nil
}
