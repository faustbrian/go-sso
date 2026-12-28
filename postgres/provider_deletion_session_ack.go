package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// ProviderDeletionSessionAcknowledgementConfig selects the current signer and
// retained verification keys. A retained key must remain available throughout
// the receipt retention period. No key is accepted from an operator request.
type ProviderDeletionSessionAcknowledgementConfig struct {
	CurrentKeyVersion uint32
	Keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

func (ProviderDeletionSessionAcknowledgementConfig) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("sso.postgres.ProviderDeletionSessionAcknowledgementConfig(redacted)"))
}

func (ProviderDeletionSessionAcknowledgementConfig) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (ProviderDeletionSessionAcknowledgementConfig) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// WithProviderDeletionSessionAcknowledgement opts into native acknowledgement
// after the source manifest, settlement and session-owner migrations have
// been installed. It copies the supplied keyring and creates no HTTP route.
func (s *ProviderService) WithProviderDeletionSessionAcknowledgement(c ProviderDeletionSessionAcknowledgementConfig) (*ProviderService, error) {
	var missing identity.LifecycleAcknowledgementEvidenceKey
	if s == nil || s.pool == nil || !s.deletionSessionSources || !s.deletionSessionSettlement ||
		c.CurrentKeyVersion == 0 || c.Keys[c.CurrentKeyVersion] == missing || len(c.Keys) > 64 {
		return nil, sso.ErrInvalidInput
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(c.Keys))
	for version, key := range c.Keys {
		if version == 0 || key == missing {
			return nil, sso.ErrInvalidInput
		}
		keys[version] = key
	}
	c.Keys = keys
	bound := *s
	bound.deletionSessionAck = &c
	return &bound, nil
}

// ProviderDeletionSessionAcknowledgementResult separates the native command
// outcome from its verified durable receipt. Unknown and NotCommitted never
// expose a provisional acknowledgement.
type ProviderDeletionSessionAcknowledgementResult struct {
	Command identity.CommandResult
	Receipt sessionpg.SSOProviderDeletionAcknowledgementReceipt
}

const selectProviderDeletionSessionAcknowledgementOwnerSQL = `SELECT c.trigger_event_id,u.contract_version
 FROM sso_providers.provider_deletion_cascades c
 JOIN sso_providers.provider_deletion_consumers u USING (cascade_id,generation)
 WHERE c.cascade_id=$1 AND c.generation=$2::numeric AND c.state='pending'
 AND c.trigger_event_type=$3 AND c.trigger_schema_version=1 AND u.consumer_id='identity/session'`

// AcknowledgeProviderDeletionSession checkpoints the already settled, exact
// session consumer in the session store. Failed selects a proved previous
// noncommit by the same actor. This operation neither finalizes the provider
// nor updates other consumers, and does not contact a provider.
func (s *ProviderService) AcknowledgeProviderDeletionSession(ctx context.Context, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, failed identity.CommandID,
) (ProviderDeletionSessionAcknowledgementResult, error) {
	var out ProviderDeletionSessionAcknowledgementResult
	if ctx == nil || s == nil || s.pool == nil || !providerID(string(provider)) || generation == 0 {
		return out, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCascadeID(string(cascade)); err != nil {
		return out, sso.ErrInvalidInput
	}
	if failed != "" {
		if _, err := identity.ParseCommandID(string(failed)); err != nil {
			return out, sso.ErrInvalidInput
		}
	}
	if s.deletionSessionAck == nil {
		return out, sso.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	admission, err := s.admitDelete(ctx)
	if err != nil {
		return out, err
	}
	manifest, err := s.ObserveProviderDeletionSessionSourceManifest(ctx, provider, cascade, generation)
	if err != nil {
		return out, err
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	var sp, idp uint64
	for _, source := range []ProviderDeletionSessionSource{ProviderDeletionSessionSP, ProviderDeletionSessionIDP} {
		if !manifest.Requires(source) {
			continue
		}
		progress, err := s.readProviderDeletionSessionSettlement(ctx, raw, generation, source)
		if err != nil {
			return out, providerError(ctx, err)
		}
		if !progress.Exhausted || progress.Revision == 0 {
			return out, sso.ErrConflict
		}
		if source == ProviderDeletionSessionSP {
			sp = progress.Revision
		} else {
			idp = progress.Revision
		}
	}
	store, err := sessionpg.NewRepository(s.pool, s.config.Session)
	if err != nil {
		return out, providerError(ctx, err)
	}
	p := providerDeletionSessionAckPhase{
		service: s, store: store, admission: admission, raw: raw, failed: failed,
		scope: sessionpg.SSOProviderDeletionAcknowledgementScope{
			OrganizationID: s.updateOrganization, ProviderID: string(provider), CascadeID: identity.CascadeID(cascade), Generation: generation,
		},
	}
	out.Command, err = p.execute(ctx)
	if err != nil {
		return out, err
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionSessionAcknowledgementResult{}, err
	}
	read, err := store.ObserveSSOProviderDeletionAcknowledgement(ctx, s.authentication.TenantID, p.scope, s.deletionSessionAck.Keys)
	if errors.Is(err, sessionpg.ErrRecordAbsent) {
		return out, identity.UnknownCommitError{CommandID: out.Command.Binding.CommandID}
	}
	if err != nil {
		return out, providerError(ctx, err)
	}
	var event string
	var version int64
	if err := s.pool.Raw().QueryRow(ctx, selectProviderDeletionSessionAcknowledgementOwnerSQL, raw,
		strconv.FormatUint(generation, 10), providerDeletionRequested).Scan(&event, &version); err != nil {
		return out, providerError(ctx, err)
	}
	if r := read.Acknowledgement.Record(); read.CommandID != out.Command.Binding.CommandID || r.EventID != event ||
		int64(r.ContractVersion) != version || read.SPRevision != sp || read.IDPRevision != idp {
		return out, sso.ErrUnavailable
	}
	if _, err := s.admitDelete(ctx); err != nil {
		return ProviderDeletionSessionAcknowledgementResult{}, err
	}
	out.Receipt = read
	return out, nil
}
