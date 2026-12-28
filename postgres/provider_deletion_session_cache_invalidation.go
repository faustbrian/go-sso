package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// ProviderDeletionSessionCacheInvalidator is a trusted composition dependency
// for the selected positive-cache projection. Invalidate succeeds only after
// exact-session invalidation is confirmed. Repeating it after an unknown
// reply can only discard additional stale evidence. LifecycleProjectionDigest
// is the stable, local-only identity of that actual configured projection.
type ProviderDeletionSessionCacheInvalidator interface {
	Invalidate(context.Context, identity.TenantID, string) error
	LifecycleProjectionDigest() ([32]byte, error)
}

type providerDeletionSessionCacheBinding struct {
	invalidator ProviderDeletionSessionCacheInvalidator
	digest      [32]byte
}

// WithProviderDeletionSessionCacheInvalidation selects one exact configured
// cache projection. Install its separate cache progress history before use.
// This option does not change the session or cache consumer's acknowledgement.
func (s *ProviderService) WithProviderDeletionSessionCacheInvalidation(invalidator ProviderDeletionSessionCacheInvalidator) (*ProviderService, error) {
	if s == nil || s.pool == nil || !s.applyDeletionSessionAck || invalidator == nil {
		return nil, sso.ErrInvalidInput
	}
	digest, err := invalidator.LifecycleProjectionDigest()
	if err != nil || digest == ([32]byte{}) {
		return nil, sso.ErrUnavailable
	}
	bound := *s
	bound.deletionSessionCache = &providerDeletionSessionCacheBinding{invalidator: invalidator, digest: digest}
	return &bound, nil
}

// ProviderDeletionSessionCacheInvalidationQuery selects the next bounded
// batch from the durable cursor. ExpectedRevision is a compare-and-set
// precondition, not a caller-chosen cursor. FailedCheckpoint is an exact
// proved noncommit of the same native checkpoint, not a lost cache reply.
// RecoverCheckpoint reconciles the exact original native command, without
// retrying cache effects. Only one checkpoint selector may be supplied.
type ProviderDeletionSessionCacheInvalidationQuery struct {
	Limit             uint16
	ExpectedRevision  uint64
	FailedCheckpoint  identity.CommandID
	RecoverCheckpoint identity.CommandID
}

// ProviderDeletionSessionCacheProgress reports a proved prefix for one
// selected projection and generation. Exhausted does not acknowledge it.
type ProviderDeletionSessionCacheProgress struct {
	Revision         uint64
	InvalidatedCount uint64
	After            identity.CommandID
	Exhausted        bool
}

// ProviderDeletionSessionCacheInvalidationResult reports durable progress and
// the first unconfirmed target. A failed cache reply is not rollback proof.
type ProviderDeletionSessionCacheInvalidationResult struct {
	Progress           ProviderDeletionSessionCacheProgress
	UnresolvedIssuance identity.CommandID
	Checkpoint         identity.CommandResult
}

type providerDeletionSessionCacheCheckpointEvidence struct {
	projection [32]byte
	sessionAck [32]byte
}

// SettleProviderDeletionSessionCacheBatch invalidates exact positive-cache
// entries, starting only from the owner's retained cursor. Confirmed effects
// advance an audited checkpoint; a failed/unknown reply never skips its
// target. Cache IO is outside PostgreSQL Work and may be retried on the same
// target after a response outage. This operation does not close any consumer.
func (s *ProviderService) SettleProviderDeletionSessionCacheBatch(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, query ProviderDeletionSessionCacheInvalidationQuery,
) (ProviderDeletionSessionCacheInvalidationResult, error) {
	var out ProviderDeletionSessionCacheInvalidationResult
	if ctx == nil || s == nil || s.pool == nil || !providerID(string(provider)) || generation == 0 || query.Limit == 0 ||
		query.Limit > 64 || query.ExpectedRevision > math.MaxInt64 {
		return out, sso.ErrInvalidInput
	}
	parsed, err := identity.ParseCascadeID(string(cascade))
	if err != nil {
		return out, sso.ErrInvalidInput
	}
	if query.FailedCheckpoint != "" && query.RecoverCheckpoint != "" {
		return out, sso.ErrInvalidInput
	}
	for _, id := range []identity.CommandID{query.FailedCheckpoint, query.RecoverCheckpoint} {
		if _, err := identity.ParseCommandID(string(id)); id != "" && err != nil {
			return out, sso.ErrInvalidInput
		}
	}
	cache := s.deletionSessionCache
	if cache == nil {
		return out, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	scope, err := s.openProviderDeletionSessionCacheTargetScope(ctx, provider, cascade, parsed, generation)
	if err != nil {
		return out, err
	}
	projection, err := cache.invalidator.LifecycleProjectionDigest()
	if err != nil || projection != cache.digest {
		return out, sso.ErrUnavailable
	}
	evidence := providerDeletionSessionCacheCheckpointEvidence{projection: projection, sessionAck: scope.sessionDigest}
	before, err := s.readProviderDeletionSessionCacheProgress(ctx, scope.raw, generation, evidence)
	if err != nil {
		return out, providerError(ctx, err)
	}
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return out, err
	}
	out.Progress = publicProviderDeletionSessionCacheProgress(before)
	if query.FailedCheckpoint != "" || query.RecoverCheckpoint != "" {
		phase := providerDeletionSessionCheckpointPhase{service: s, admission: admission, provider: provider, cascade: cascade,
			rawCascade: scope.raw, generation: generation, cache: &evidence}
		return phase.resumeCacheCheckpoint(ctx, before, query)
	}
	if before.Revision != query.ExpectedRevision || before.Revision == math.MaxInt64 || before.SettledCount > math.MaxInt64-uint64(query.Limit) {
		return out, sso.ErrConflict
	}
	if before.Exhausted {
		return out, nil
	}
	page, err := s.readProviderDeletionSessionCacheTargets(ctx, scope, generation, ProviderDeletionSessionCacheTargetQuery{After: before.After, Limit: query.Limit})
	if err != nil {
		return out, err
	}
	after := before
	confirmed := 0
	var unfinished error
	for _, target := range page.Targets {
		if _, err := s.admitDelete(ctx); err != nil {
			return ProviderDeletionSessionCacheInvalidationResult{}, err
		}
		if err := cache.invalidator.Invalidate(ctx, s.authentication.TenantID, target.SessionID); err != nil {
			out.UnresolvedIssuance = target.IssuanceCommandID
			unfinished = sso.ErrUnavailable
			break
		}
		confirmed++
		after.After, after.SettledCount = target.IssuanceCommandID, after.SettledCount+1
	}
	if err := ctx.Err(); err != nil {
		return ProviderDeletionSessionCacheInvalidationResult{}, err
	}
	admission, err = s.admitDelete(ctx)
	if err != nil {
		return ProviderDeletionSessionCacheInvalidationResult{}, err
	}
	after.Exhausted = confirmed == len(page.Targets) && page.Next == ""
	if confirmed == 0 && !after.Exhausted {
		return out, unfinished
	}
	after.Revision++
	// Native intent keeps only a commitment to the exact confirmed prefix.
	// Raw session identifiers are not retained by the SSO command journal.
	proof, err := providerDeletionSessionCacheCommitment(page.Targets[:confirmed])
	if err != nil {
		return out, sso.ErrUnavailable
	}
	phase := providerDeletionSessionCheckpointPhase{
		service: s, admission: admission, provider: provider, cascade: cascade, rawCascade: scope.raw,
		generation: generation, before: before, after: after, proof: proof,
		cache: &evidence, unresolved: out.UnresolvedIssuance,
	}
	out.Checkpoint, err = phase.execute(ctx)
	if err != nil {
		return ProviderDeletionSessionCacheInvalidationResult{Checkpoint: out.Checkpoint}, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionSessionCacheInvalidationResult{}, err
	}
	out.Progress = publicProviderDeletionSessionCacheProgress(after)
	return out, unfinished
}

func publicProviderDeletionSessionCacheProgress(p ProviderDeletionSessionSettlementProgress) ProviderDeletionSessionCacheProgress {
	return ProviderDeletionSessionCacheProgress{Revision: p.Revision, InvalidatedCount: p.SettledCount, After: p.After, Exhausted: p.Exhausted}
}

const selectProviderDeletionSessionCacheProgressSQL = `SELECT projection_digest,session_ack_digest,revision,after_issuance,invalidated_count,exhausted,last_command_id
 FROM sso_providers.provider_deletion_session_cache_progress
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session/valkey'`

type storedProviderDeletionSessionCacheProgress struct {
	projection, ack, cursor, command []byte
	revision, count                  int64
	exhausted                        bool
}

func (s *storedProviderDeletionSessionCacheProgress) scan(row pgx.Row) error {
	return row.Scan(&s.projection, &s.ack, &s.revision, &s.cursor, &s.count, &s.exhausted, &s.command)
}

func (s storedProviderDeletionSessionCacheProgress) progress(evidence providerDeletionSessionCacheCheckpointEvidence) (ProviderDeletionSessionSettlementProgress, error) {
	var zero ProviderDeletionSessionSettlementProgress
	if len(s.projection) != 32 || len(s.ack) != 32 || [32]byte(s.projection) != evidence.projection || [32]byte(s.ack) != evidence.sessionAck {
		return zero, identity.ConflictError{}
	}
	if s.revision <= 0 || s.count < 0 || len(s.command) != 16 {
		return zero, identity.UnavailableError{}
	}
	if _, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(s.command)); err != nil {
		return zero, identity.UnavailableError{}
	}
	var cursor identity.CommandID
	if s.cursor != nil {
		if len(s.cursor) != 16 || s.count == 0 {
			return zero, identity.UnavailableError{}
		}
		var err error
		cursor, err = identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(s.cursor))
		if err != nil {
			return zero, identity.UnavailableError{}
		}
	} else if s.count != 0 || !s.exhausted {
		return zero, identity.UnavailableError{}
	}
	return ProviderDeletionSessionSettlementProgress{Revision: uint64(s.revision), SettledCount: uint64(s.count), After: cursor, Exhausted: s.exhausted}, nil
}

func (s *ProviderService) readProviderDeletionSessionCacheProgress(ctx context.Context, raw []byte, generation uint64,
	evidence providerDeletionSessionCacheCheckpointEvidence,
) (ProviderDeletionSessionSettlementProgress, error) {
	var stored storedProviderDeletionSessionCacheProgress
	err := stored.scan(s.pool.Raw().QueryRow(ctx, selectProviderDeletionSessionCacheProgressSQL, raw, strconv.FormatUint(generation, 10)))
	if errors.Is(err, pgx.ErrNoRows) {
		return ProviderDeletionSessionSettlementProgress{}, nil
	}
	if err != nil {
		return ProviderDeletionSessionSettlementProgress{}, err
	}
	return stored.progress(evidence)
}

// providerDeletionSessionCacheTargetWire is the JSON shape the command
// journal has always committed to. The public target refuses serialization,
// so the commitment encodes this private copy, nil-ness included.
type providerDeletionSessionCacheTargetWire struct {
	IssuanceCommandID   identity.CommandID
	RevocationCommandID identity.CommandID
	SessionID           string
}

// providerDeletionSessionCacheCommitment hashes the confirmed prefix.
func providerDeletionSessionCacheCommitment(targets []ProviderDeletionSessionCacheTarget) ([32]byte, error) {
	var wire []providerDeletionSessionCacheTargetWire
	if targets != nil {
		wire = make([]providerDeletionSessionCacheTargetWire, len(targets))
		for i, target := range targets {
			wire[i] = providerDeletionSessionCacheTargetWire(target)
		}
	}
	encoded, err := json.Marshal(wire)
	if err != nil {
		return [32]byte{}, err
	}
	defer clear(encoded)
	return sha256.Sum256(encoded), nil
}
