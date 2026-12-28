package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	"github.com/jackc/pgx/v5"
)

// ProviderDeletionSessionCacheTargetQuery pages the frozen revocation links
// in original issuance command byte order. After is an exclusive retained
// issuance cursor from this exact generation, not a durable cache checkpoint.
type ProviderDeletionSessionCacheTargetQuery struct {
	After identity.CommandID
	Limit uint16
}

// ProviderDeletionSessionCacheTarget binds the exact originally revoked
// session to its two native commands. It contains no session payload or token.
type ProviderDeletionSessionCacheTarget struct {
	IssuanceCommandID   identity.CommandID
	RevocationCommandID identity.CommandID
	SessionID           string
}

func (ProviderDeletionSessionCacheTarget) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.ProviderDeletionSessionCacheTarget(redacted)"))
}
func (ProviderDeletionSessionCacheTarget) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.ProviderDeletionSessionCacheTarget(redacted)")
}
func (ProviderDeletionSessionCacheTarget) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDeletionSessionCacheTarget) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// ProviderDeletionSessionCacheTargetPage reports positive targets only. Next
// is empty at the end of navigation, not proof of cache work or closure.
type ProviderDeletionSessionCacheTargetPage struct {
	Targets []ProviderDeletionSessionCacheTarget
	Next    identity.CommandID
}

func (ProviderDeletionSessionCacheTargetPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.ProviderDeletionSessionCacheTargetPage(redacted)"))
}
func (ProviderDeletionSessionCacheTargetPage) LogValue() slog.Value {
	return slog.StringValue("sso.postgres.ProviderDeletionSessionCacheTargetPage(redacted)")
}
func (ProviderDeletionSessionCacheTargetPage) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDeletionSessionCacheTargetPage) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

const selectPendingProviderDeletionSessionCacheConsumerSQL = `SELECT true
 FROM sso_providers.provider_deletion_consumers
 WHERE cascade_id=$1 AND generation=$2::numeric AND consumer_id='identity/session/valkey'
 AND state='pending' AND contract_version=$3 AND contract_fingerprint=$4`

type providerDeletionSessionCacheTargetScope struct {
	store         *sessionpg.Repository
	raw           []byte
	sessionDigest [32]byte
}

// ListProviderDeletionSessionCacheTargets reads at most 64 exact targets
// after the signed session receipt was applied by the provider owner. It
// requires current ordinary deletion authority and the admitted pending cache
// consumer. Missing journal proof fails the whole page; expired session
// payloads are not read. This method never applies or acknowledges cache work.
func (s *ProviderService) ListProviderDeletionSessionCacheTargets(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, query ProviderDeletionSessionCacheTargetQuery,
) (ProviderDeletionSessionCacheTargetPage, error) {
	var zero ProviderDeletionSessionCacheTargetPage
	if ctx == nil || s == nil || s.pool == nil || !providerID(string(provider)) || generation == 0 || query.Limit == 0 || query.Limit > 64 {
		return zero, sso.ErrInvalidInput
	}
	parsed, err := identity.ParseCascadeID(string(cascade))
	if err != nil {
		return zero, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(query.After)); query.After != "" && err != nil {
		return zero, sso.ErrInvalidInput
	}
	if !s.applyDeletionSessionAck || s.deletionSessionAck == nil {
		return zero, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	scope, err := s.openProviderDeletionSessionCacheTargetScope(ctx, provider, cascade, parsed, generation)
	if err != nil {
		return zero, err
	}
	page, err := s.readProviderDeletionSessionCacheTargets(ctx, scope, generation, query)
	if err != nil {
		return zero, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return zero, err
	}
	return page, nil
}

func (s *ProviderService) openProviderDeletionSessionCacheTargetScope(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, parsed identity.CascadeID, generation uint64,
) (providerDeletionSessionCacheTargetScope, error) {
	return s.openProviderDeletionSessionCacheScope(ctx, provider, cascade, parsed, generation, true)
}

func (s *ProviderService) openProviderDeletionSessionCacheScope(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, parsed identity.CascadeID, generation uint64, requirePending bool,
) (providerDeletionSessionCacheTargetScope, error) {
	var zero providerDeletionSessionCacheTargetScope
	manifest, err := s.ObserveProviderDeletionSessionSourceManifest(ctx, provider, cascade, generation)
	if err != nil {
		return zero, err
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(parsed))
	scope := sessionpg.SSOProviderDeletionAcknowledgementScope{
		OrganizationID: s.updateOrganization, ProviderID: string(provider), CascadeID: parsed, Generation: generation,
	}
	var applied storedProviderDeletionSessionApplication
	err = applied.scan(s.pool.Raw().QueryRow(ctx, selectProviderDeletionSessionApplicationSQL, s.sessionApplicationScopeArgs(scope, raw)...))
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if applied.state == "pending" {
		return zero, sso.ErrConflict
	}
	_, ackID, digest, _, valid := applied.metadata()
	if !valid {
		return zero, sso.ErrUnavailable
	}
	if requirePending {
		cache := s.deletion.ConsumerContracts["identity/session/valkey"]
		var pending bool
		err = s.pool.Raw().QueryRow(ctx, selectPendingProviderDeletionSessionCacheConsumerSQL, raw,
			strconv.FormatUint(generation, 10), int64(cache.Version), cache.Fingerprint[:]).Scan(&pending)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !pending {
			return zero, sso.ErrForbidden
		}
		if err != nil {
			return zero, providerError(ctx, err)
		}
	}
	store, err := sessionpg.NewRepository(s.pool, s.config.Session)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	receipt, err := store.ObserveSSOProviderDeletionAcknowledgement(ctx, s.authentication.TenantID, scope, s.deletionSessionAck.Keys)
	if errors.Is(err, sessionpg.ErrRecordAbsent) {
		return zero, sso.ErrUnavailable
	}
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if receipt.CommandID != ackID || receipt.Acknowledgement.Record().Digest != digest ||
		!manifest.Requires(ProviderDeletionSessionSP) || receipt.SPRevision == 0 || (receipt.IDPRevision > 0) != manifest.Requires(ProviderDeletionSessionIDP) {
		return zero, sso.ErrUnavailable
	}
	return providerDeletionSessionCacheTargetScope{store: store, raw: raw, sessionDigest: digest}, nil
}

func (s *ProviderService) readProviderDeletionSessionCacheTargets(ctx context.Context, scope providerDeletionSessionCacheTargetScope,
	generation uint64, query ProviderDeletionSessionCacheTargetQuery,
) (ProviderDeletionSessionCacheTargetPage, error) {
	var zero ProviderDeletionSessionCacheTargetPage
	// The original revocation writer locks identity/session as pending. Owner
	// application waited for that lock before closing it, so no writer can
	// extend the exact generation's linked set after the applied gate.
	links, next, err := s.readProviderDeletionSessionCacheRevocationPage(ctx, scope.raw, generation, query.After, query.Limit)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	commands := make([]identity.CommandID, len(links))
	for i, link := range links {
		commands[i] = link.RevocationCommandID
	}
	retained, err := scope.store.ObserveSSOProviderDeletionRevocations(ctx, s.authentication.TenantID, commands)
	if err != nil {
		return zero, providerError(ctx, err)
	}
	if len(retained) != len(links) {
		return zero, sso.ErrUnavailable
	}
	page := ProviderDeletionSessionCacheTargetPage{Next: next}
	for i, link := range links {
		if retained[i].RevocationCommandID != link.RevocationCommandID {
			return zero, sso.ErrUnavailable
		}
		page.Targets = append(page.Targets, ProviderDeletionSessionCacheTarget{
			IssuanceCommandID: link.IssuanceCommandID, RevocationCommandID: link.RevocationCommandID, SessionID: retained[i].SessionID,
		})
	}
	return page, nil
}
