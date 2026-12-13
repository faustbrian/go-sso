package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-sso"
)

// SCIM's closed native cursor is at most 8 KiB. Its base64 JSON projection
// plus the bounded SSO generation and authority scalars fit within 16 KiB;
// the existing envelope allowance bounds the encrypted transport separately.
const directoryUserInventoryCursorPlainMaximum = 16 << 10
const directoryUserInventoryCursorWireMaximum = directoryUserInventoryCursorPlainMaximum + credentialEnvelopeOverheadMaximumBytes
const directoryUserInventoryNativeCursorMaximum = 8192

// DirectoryUserInventoryDriftPageCustody explicitly retains only User-preview
// continuation. It borrows the original User service and envelope owner; keep
// both and their dependencies alive while using it. Identical scope, policy,
// source configuration and retained envelope keys are needed after restart.
// It adds no storage, admission, Apply, cancellation or generation authority.
// It is safe for concurrent calls when the borrowed owners are concurrent-safe.
type DirectoryUserInventoryDriftPageCustody struct {
	service *DirectoryUserSyncService
	payload providerLoginPayloadConfig
}

// NewDirectoryUserInventoryDriftPageCustody selects explicit encrypted,
// server-internal retention of an existing User preview. Construction performs
// no I/O, key lookup or permission observation and starts no workers. The key
// reference follows the existing provider envelope rules. This does not change
// the service's ordinary owner-bound in-process cursors or enable Apply.
func NewDirectoryUserInventoryDriftPageCustody(service *DirectoryUserSyncService, crypto *envelope.Service, keyReference string) (*DirectoryUserInventoryDriftPageCustody, error) {
	if service == nil || service.core == nil || crypto == nil || !providerID(keyReference) {
		return nil, sso.ErrInvalidInput
	}
	return &DirectoryUserInventoryDriftPageCustody{service: service, payload: providerLoginPayloadConfig{Envelope: crypto, KeyReference: keyReference}}, nil
}

// Private projections are serialized only inside the authenticated envelope.
// No private SCIM observation or invocation is reconstructed by this owner.
type directoryUserInventoryStoredGeneration DirectorySyncGeneration
type directoryUserInventoryAuthority authoritypg.AuthorityScope

type directoryUserInventoryCursorInput struct {
	Schema     uint8
	Generation directoryUserInventoryStoredGeneration
	Initial    [32]byte
	Bindings   scimpostgres.DirectorySourceBindings
	Authority  directoryUserInventoryAuthority
	Epoch      uint64
	ValidUntil time.Time
	Source     []byte
}

// SealCursor exports encrypted, authenticated internal custody bounded to
// 16 KiB plus the existing envelope framing/key allowance. The caller owns
// the returned bytes and may retain them across process
// restarts; they are not a client token, checkpoint or permission. Original
// generation, provider, authorization epoch and earliest deadline are retained,
// never renewed. Zero, foreign, changed or expired custody returns no bytes.
func (s *DirectoryUserInventoryDriftPageCustody) SealCursor(ctx context.Context, cursor DirectoryUserInventoryDriftPageCursor) (wire []byte, err error) {
	defer func() {
		if recover() != nil {
			clear(wire)
			wire, err = nil, sso.ErrUnavailable
		}
	}()
	if !s.ready() || ctx == nil {
		return nil, sso.ErrInvalidInput
	}
	if cursor.custody == nil || cursor.custody.owner != s.service.core || cursor.source == (scimpostgres.DirectoryUserInventoryPageCursor{}) {
		return nil, sso.ErrForbidden
	}
	inspector := *s.service.core
	inspector.applyAction = directoryUserInventoryDriftAction
	custody := *cursor.custody
	ctx, cancel := context.WithTimeout(ctx, inspector.scope.MaximumDuration)
	defer cancel()
	ctx, finish := context.WithDeadline(ctx, custody.resolved.admission.validUntil)
	defer finish()
	if err := inspector.recheckDirectoryUserInventoryPagePermission(ctx, &custody); err != nil {
		return nil, err
	}
	source, err := inspector.config.Source.SealDirectoryUserInventoryPageCursor(ctx, cursor.source)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	defer clear(source)
	admission := custody.resolved.admission
	input := directoryUserInventoryCursorInput{Schema: 1, Generation: directoryUserInventoryStoredGeneration(custody.resolved.stored.current),
		Initial: custody.resolved.stored.initial, Bindings: admission.bindings, Authority: directoryUserInventoryAuthority(admission.scope),
		Epoch: admission.epoch, ValidUntil: admission.validUntil, Source: source}
	plain, err := providerLoginPayloadEncode(input)
	defer clear(plain)
	if err != nil || len(plain) > directoryUserInventoryCursorPlainMaximum {
		return nil, sso.ErrUnavailable
	}
	aad, err := s.context()
	if err != nil {
		return nil, err
	}
	wire, err = s.payload.seal(ctx, aad, plain, directoryUserInventoryCursorWireMaximum)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	if err := inspector.recheckDirectoryUserInventoryPagePermission(ctx, &custody); err != nil {
		clear(wire)
		return nil, err
	}
	if custody.resolved.admission.validUntil.Before(input.ValidUntil) {
		clear(wire)
		return nil, sso.ErrForbidden
	}
	return wire, nil
}

// Continue reads the successor of retained User-preview custody with its exact
// original generation/checkpoint, provider and authority epoch/deadline. It
// does not observe a new source admission or invoke ResumeGeneration. SCIM's
// native sealed reader owns restoration and original/current source fencing.
// Current inspection permission and local attribution are independently checked
// before disclosure. Every error returns a zero page. Retrying consumes nothing.
func (s *DirectoryUserInventoryDriftPageCustody) Continue(ctx context.Context, retained []byte, budget scim.SnapshotBudget) (out DirectoryUserInventoryDriftPage, err error) {
	defer func() {
		if recover() != nil {
			out, err = DirectoryUserInventoryDriftPage{}, sso.ErrUnavailable
		}
	}()
	if !s.ready() || ctx == nil || !validDirectoryUserInventoryPageBudget(budget) {
		return out, sso.ErrInvalidInput
	}
	inspector := *s.service.core
	inspector.applyAction = directoryUserInventoryDriftAction
	ctx, cancel := context.WithTimeout(ctx, inspector.scope.MaximumDuration)
	defer cancel()
	custody, source, err := s.open(ctx, retained)
	if err != nil {
		return out, err
	}
	defer clear(source)
	ctx, finish := context.WithDeadline(ctx, custody.resolved.admission.validUntil)
	defer finish()
	if err := inspector.recheckDirectoryUserInventoryPagePermission(ctx, &custody); err != nil {
		return out, err
	}
	return inspector.observeDirectoryUserInventoryPageSelection(ctx, custody, func(ctx context.Context) (scimpostgres.DirectoryUserInventoryPage, error) {
		return inspector.config.Source.ContinueSealedDirectoryUserInventoryPage(ctx, source, budget)
	})
}

func (s *DirectoryUserInventoryDriftPageCustody) ready() bool {
	return s != nil && s.service != nil && s.service.core != nil && s.payload.Envelope != nil && providerID(s.payload.KeyReference)
}

func (s *DirectoryUserInventoryDriftPageCustody) context() (envelope.Context, error) {
	core := s.service.core
	return envelope.NewContext(map[string]string{"owner": "sso/directory-user-inventory-preview-v1", "tenant": string(core.scope.TenantID),
		"organization": string(core.scope.OrganizationID), "connection": core.scope.ConnectionID, "policy": core.scope.PolicyID,
		"policy-version": strconv.FormatUint(core.scope.PolicyVersion, 10), "authority-namespace": core.config.AuthorityNamespace,
		"maximum-duration": strconv.FormatInt(int64(core.scope.MaximumDuration), 10)})
}

func (s *DirectoryUserInventoryDriftPageCustody) open(ctx context.Context, retained []byte) (directoryUserInventoryPageCustody, []byte, error) {
	var zero directoryUserInventoryPageCustody
	aad, err := s.context()
	if err != nil {
		return zero, nil, err
	}
	plain, err := s.payload.open(ctx, aad, retained, directoryUserInventoryCursorWireMaximum, directoryUserInventoryCursorPlainMaximum)
	defer clear(plain)
	if err != nil {
		return zero, nil, providerError(ctx, err)
	}
	var input directoryUserInventoryCursorInput
	if json.Unmarshal(plain, &input) != nil {
		return zero, nil, sso.ErrForbidden
	}
	core := s.service.core
	generation := DirectorySyncGeneration(input.Generation)
	bindings := input.Bindings
	wantScope := scim.Scope{TenantID: core.scope.TenantID, OrganizationID: core.scope.OrganizationID,
		ProviderID: string(generation.Provider), ConnectionID: core.scope.ConnectionID}
	wantAuthority := authoritypg.AuthorityScope{TenantID: authorization.TenantID(core.scope.TenantID),
		PolicyNamespace: core.config.AuthorityNamespace, SubjectID: authorization.SubjectID(bindings.ActorID)}
	_, commandErr := identity.ParseCommandID(string(generation.ID))
	validGeneration := commandErr == nil && providerID(string(generation.Provider)) && generation.Number > 0 && generation.Version > 0 &&
		generation.ProviderVersion > 0 && generation.MappingVersion > 0 && generation.State == DirectorySyncRunning &&
		(generation.Mode == DirectorySyncApply || generation.Mode == DirectorySyncDryRun) && generation.Checkpoint != ([32]byte{}) && input.Initial != ([32]byte{})
	validAdmission := bindings.Scope == wantScope && providerID(string(bindings.ActorID)) && bindings.ConnectionVersion > 0 &&
		authoritypg.AuthorityScope(input.Authority) == wantAuthority && input.Epoch > 0 && !bindings.ReadStartedAt.IsZero() && bindings.ReadStartedAt.Before(input.ValidUntil) &&
		!bindings.ValidUntil.Before(input.ValidUntil) && core.scope.Clock.Now().Before(input.ValidUntil)
	if input.Schema != 1 || !validGeneration || !validAdmission || len(input.Source) == 0 || len(input.Source) > directoryUserInventoryNativeCursorMaximum {
		clear(input.Source)
		return zero, nil, sso.ErrForbidden
	}
	batch := sso.DirectoryDeltaBatch{TenantID: core.scope.TenantID, OrganizationID: core.scope.OrganizationID, ConnectionID: core.scope.ConnectionID,
		ProviderID: generation.Provider, Generation: generation.Number, MappingVersion: generation.MappingVersion, PredecessorCheckpoint: generation.Checkpoint}
	custody := directoryUserInventoryPageCustody{owner: core, batch: batch,
		resolved: directoryGroupResolution{stored: storedDirectoryGeneration{current: generation, initial: input.Initial},
			admission: directoryEdgeAdmission{bindings: bindings, scope: authoritypg.AuthorityScope(input.Authority), epoch: input.Epoch, validUntil: input.ValidUntil}},
		provider: directoryRoleProviderAuthority{present: true, enabled: true, version: generation.ProviderVersion, mapping: generation.MappingVersion}}
	return custody, input.Source, nil
}

func (DirectoryUserInventoryDriftPageCustody) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryUserInventoryDriftPageCustody(redacted)")
}

func (DirectoryUserInventoryDriftPageCustody) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryUserInventoryDriftPageCustody) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
