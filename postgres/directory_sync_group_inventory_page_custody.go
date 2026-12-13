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

// Native Group custody is at most 8 KiB. Base64 JSON framing and the bounded
// SSO generation/authority scalars fit the existing 16 KiB User-preview budget.
const directoryGroupInventoryCursorPlainMaximum = 16 << 10
const directoryGroupInventoryCursorWireMaximum = directoryGroupInventoryCursorPlainMaximum + credentialEnvelopeOverheadMaximumBytes
const directoryGroupInventoryNativeCursorMaximum = 8192

// DirectoryGroupInventoryDriftPageCustody borrows the Group preview and existing
// envelope owner for encrypted server-internal continuation across process
// restart. Keep identical scope, mapping, policy, source configuration and
// retained envelope keys. It owns no storage, admission or Apply authority and
// is safe for concurrent calls when the borrowed owners are concurrent-safe.
type DirectoryGroupInventoryDriftPageCustody struct {
	service *DirectoryGroupSyncService
	payload providerLoginPayloadConfig
}

// NewDirectoryGroupInventoryDriftPageCustody explicitly selects retention of
// Group-only read-only preview custody. Construction performs no I/O, key lookup,
// permission observation or worker startup. Ordinary in-process cursor ownership
// is unchanged, and the existing direct-edge cap is not extended.
func NewDirectoryGroupInventoryDriftPageCustody(service *DirectoryGroupSyncService, crypto *envelope.Service, keyReference string) (*DirectoryGroupInventoryDriftPageCustody, error) {
	if service == nil || service.pool == nil || crypto == nil || !providerID(keyReference) {
		return nil, sso.ErrInvalidInput
	}
	return &DirectoryGroupInventoryDriftPageCustody{service: service, payload: providerLoginPayloadConfig{Envelope: crypto, KeyReference: keyReference}}, nil
}

type directoryGroupInventoryStoredGeneration DirectorySyncGeneration
type directoryGroupInventoryAuthority authoritypg.AuthorityScope

type directoryGroupInventoryCursorInput struct {
	Schema     uint8
	Generation directoryGroupInventoryStoredGeneration
	Initial    [32]byte
	Bindings   scimpostgres.DirectorySourceBindings
	Authority  directoryGroupInventoryAuthority
	Epoch      uint64
	ValidUntil time.Time
	Source     []byte
}

// SealCursor retains at most 16 KiB plaintext plus the existing envelope framing
// allowance. Returned bytes belong to the caller; they are not a client token,
// checkpoint or permission. Original generation, mapping, principal, authority
// epoch and earliest deadline are retained, never refreshed. Zero, foreign,
// changed SSO authority or expired custody returns no bytes; Continue checks
// live source authority and epoch before disclosure. No native records change.
func (s *DirectoryGroupInventoryDriftPageCustody) SealCursor(ctx context.Context, cursor DirectoryGroupInventoryDriftPageCursor) (wire []byte, err error) {
	defer func() {
		if recover() != nil {
			clear(wire)
			wire, err = nil, sso.ErrUnavailable
		}
	}()
	if !s.ready() || ctx == nil {
		return nil, sso.ErrInvalidInput
	}
	if cursor.custody == nil || cursor.custody.owner != s.service || cursor.source == (scimpostgres.DirectoryGroupInventoryPageCursor{}) {
		return nil, sso.ErrForbidden
	}
	inspector := *s.service
	inspector.applyAction = directoryGroupInventoryDriftAction
	custody := *cursor.custody
	ctx, cancel := context.WithTimeout(ctx, inspector.scope.MaximumDuration)
	defer cancel()
	ctx, finish := context.WithDeadline(ctx, custody.resolved.admission.validUntil)
	defer finish()
	if err := inspector.recheckDirectoryGroupInventoryPagePermission(ctx, &custody); err != nil {
		return nil, err
	}
	source, err := inspector.config.Source.SealDirectoryGroupInventoryPageCursor(ctx, cursor.source)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	defer clear(source)
	admission := custody.resolved.admission
	input := directoryGroupInventoryCursorInput{Schema: 1, Generation: directoryGroupInventoryStoredGeneration(custody.resolved.stored.current),
		Initial: custody.resolved.stored.initial, Bindings: admission.bindings, Authority: directoryGroupInventoryAuthority(admission.scope), Epoch: admission.epoch, ValidUntil: admission.validUntil, Source: source}
	plain, err := providerLoginPayloadEncode(input)
	defer clear(plain)
	if err != nil || len(plain) > directoryGroupInventoryCursorPlainMaximum {
		return nil, sso.ErrUnavailable
	}
	aad, err := s.context()
	if err != nil {
		return nil, err
	}
	wire, err = s.payload.seal(ctx, aad, plain, directoryGroupInventoryCursorWireMaximum)
	if err != nil {
		return nil, providerError(ctx, err)
	}
	if err := inspector.recheckDirectoryGroupInventoryPagePermission(ctx, &custody); err != nil {
		clear(wire)
		return nil, err
	}
	if custody.resolved.admission.validUntil.Before(input.ValidUntil) {
		clear(wire)
		return nil, sso.ErrForbidden
	}
	return wire, nil
}

// Continue previews the retained Group successor using original generation,
// mapping, source, permission epoch and deadline. It captures no fresh source
// admission. SCIM restores its private original only into a closed read-only
// Group lens; this owner never receives an observation accepted by mutation Work.
// Existing bounded User lookup, direct-edge mapping and local attribution remain
// required. Errors and budget overflow expose no report or successor; retrying
// consumes nothing. No Apply, checkpoint progress or native mutation occurs.
func (s *DirectoryGroupInventoryDriftPageCustody) Continue(ctx context.Context, retained []byte, budget DirectoryGroupInventoryDriftPageBudget) (out DirectoryGroupInventoryDriftPage, err error) {
	defer func() {
		if recover() != nil {
			out, err = DirectoryGroupInventoryDriftPage{}, sso.ErrUnavailable
		}
	}()
	if !s.ready() || ctx == nil || !validDirectoryGroupInventoryPageBudget(budget) {
		return out, sso.ErrInvalidInput
	}
	inspector := *s.service
	inspector.applyAction = directoryGroupInventoryDriftAction
	ctx, cancel := context.WithTimeout(ctx, inspector.scope.MaximumDuration)
	defer cancel()
	custody, source, err := s.open(ctx, retained)
	if err != nil {
		return out, err
	}
	defer clear(source)
	ctx, finish := context.WithDeadline(ctx, custody.resolved.admission.validUntil)
	defer finish()
	if err := inspector.recheckDirectoryGroupInventoryPagePermission(ctx, &custody); err != nil {
		return out, err
	}
	return inspector.observeDirectoryGroupInventoryPageSelection(ctx, custody, budget, func(ctx context.Context) (directoryGroupInventoryPageSource, error) {
		page, reads, err := inspector.config.Source.ContinueSealedDirectoryGroupInventoryPageWithPreviewReads(ctx, source, budget.GroupBudget)
		if err != nil {
			return directoryGroupInventoryPageSource{}, providerError(ctx, err)
		}
		users, err := inspector.readDirectoryGroupInventoryPageUsers(ctx, page, reads, budget)
		if err != nil {
			return directoryGroupInventoryPageSource{}, providerError(ctx, err)
		}
		return directoryGroupInventoryPageSource{page: page, users: users, reads: reads}, nil
	})
}

func (s *DirectoryGroupInventoryDriftPageCustody) ready() bool {
	return s != nil && s.service != nil && s.service.pool != nil && s.payload.Envelope != nil && providerID(s.payload.KeyReference)
}

func (s *DirectoryGroupInventoryDriftPageCustody) context() (envelope.Context, error) {
	core := s.service
	purpose := "sso/directory-group-inventory-preview-v1"
	if core.targetedGroupPreview {
		purpose = "sso/directory-group-targeted-preview-v1"
	}
	return envelope.NewContext(map[string]string{"owner": purpose, "tenant": string(core.scope.TenantID),
		"organization": string(core.scope.OrganizationID), "connection": core.scope.ConnectionID, "policy": core.scope.PolicyID,
		"policy-version": strconv.FormatUint(core.scope.PolicyVersion, 10), "authority-namespace": core.config.AuthorityNamespace,
		"maximum-duration": strconv.FormatInt(int64(core.scope.MaximumDuration), 10)})
}

func (s *DirectoryGroupInventoryDriftPageCustody) open(ctx context.Context, retained []byte) (directoryGroupInventoryPageCustody, []byte, error) {
	var zero directoryGroupInventoryPageCustody
	aad, err := s.context()
	if err != nil {
		return zero, nil, err
	}
	plain, err := s.payload.open(ctx, aad, retained, directoryGroupInventoryCursorWireMaximum, directoryGroupInventoryCursorPlainMaximum)
	defer clear(plain)
	if err != nil {
		return zero, nil, providerError(ctx, err)
	}
	var input directoryGroupInventoryCursorInput
	if json.Unmarshal(plain, &input) != nil {
		return zero, nil, sso.ErrForbidden
	}
	core := s.service
	generation := DirectorySyncGeneration(input.Generation)
	bindings := input.Bindings
	wantScope := scim.Scope{TenantID: core.scope.TenantID, OrganizationID: core.scope.OrganizationID, ProviderID: string(generation.Provider), ConnectionID: core.scope.ConnectionID}
	wantAuthority := authoritypg.AuthorityScope{TenantID: authorization.TenantID(core.scope.TenantID), PolicyNamespace: core.config.AuthorityNamespace, SubjectID: authorization.SubjectID(bindings.ActorID)}
	_, commandErr := identity.ParseCommandID(string(generation.ID))
	validGeneration := commandErr == nil && providerID(string(generation.Provider)) && generation.Number > 0 && generation.Version > 0 && generation.ProviderVersion > 0 && generation.MappingVersion > 0 &&
		generation.State == DirectorySyncRunning && (generation.Mode == DirectorySyncApply || generation.Mode == DirectorySyncDryRun) && generation.Checkpoint != ([32]byte{}) && input.Initial != ([32]byte{})
	validAdmission := bindings.Scope == wantScope && providerID(string(bindings.ActorID)) && bindings.ConnectionVersion > 0 && authoritypg.AuthorityScope(input.Authority) == wantAuthority && input.Epoch > 0 &&
		!bindings.ReadStartedAt.IsZero() && bindings.ReadStartedAt.Before(input.ValidUntil) && !bindings.ValidUntil.Before(input.ValidUntil) && core.scope.Clock.Now().Before(input.ValidUntil)
	if input.Schema != 1 || !validGeneration || !validAdmission || len(input.Source) == 0 || len(input.Source) > directoryGroupInventoryNativeCursorMaximum {
		clear(input.Source)
		return zero, nil, sso.ErrForbidden
	}
	batch := sso.DirectoryDeltaBatch{TenantID: core.scope.TenantID, OrganizationID: core.scope.OrganizationID, ConnectionID: core.scope.ConnectionID, ProviderID: generation.Provider, Generation: generation.Number, MappingVersion: generation.MappingVersion, PredecessorCheckpoint: generation.Checkpoint}
	custody := directoryGroupInventoryPageCustody{owner: core, batch: batch, resolved: directoryGroupResolution{
		stored: storedDirectoryGeneration{current: generation, initial: input.Initial}, admission: directoryEdgeAdmission{bindings: bindings, scope: authoritypg.AuthorityScope(input.Authority), epoch: input.Epoch, validUntil: input.ValidUntil}},
		provider: directoryRoleProviderAuthority{present: true, enabled: true, version: generation.ProviderVersion, mapping: generation.MappingVersion}}
	return custody, input.Source, nil
}

func (DirectoryGroupInventoryDriftPageCustody) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "sso.postgres.DirectoryGroupInventoryDriftPageCustody(redacted)")
}
func (DirectoryGroupInventoryDriftPageCustody) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (DirectoryGroupInventoryDriftPageCustody) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
