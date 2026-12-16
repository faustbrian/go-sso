package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

// This is an optional terminal-page settlement input, not a receipt or source
// permission. Only the original batch owner may install it after every required
// page effect succeeds. The existing pending_original envelope is its carrier.
// An absent predecessor payload has a zero commitment, not SHA-256(empty).
type directorySourcePassSettlementProposal struct {
	connectionVersion   uint64
	epoch               uint64
	validUntil          time.Time
	predecessorPhase    directorySourcePassPhase
	predecessorCursor   [32]byte
	predecessorTerminal [32]byte
	successorPhase      directorySourcePassPhase
	cursor              []byte
	terminal            []byte
}

func (directorySourcePassSettlementProposal) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("sso.postgres.directorySourcePassSettlementProposal(redacted)"))
}

func (directorySourcePassSettlementProposal) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (directorySourcePassSettlementProposal) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// Version 2 changes only selected originals. Legacy primitive original frames
// remain byte-identical and are not nested in a second encrypted envelope.
type directoryMixedSourcePassOriginal struct {
	Schema   uint8
	Binding  directorySourcePassOriginalBinding
	Original directoryMixedOriginal
	Proposal directorySourcePassStoredProposal
}

type directorySourcePassOriginalBinding struct {
	Tenant, Organization, Provider, Connection string
	GenerationID                               identity.CommandID
	Generation, ProviderVersion, Mapping       uint64
	Actor, AuthorityNamespace                  string
	Batch, Checkpoint                          [32]byte
}

// These fields are primitive projections only inside pending_original's sealed
// frame. Successor commitments detect a mismatched structural payload; native
// SCIM, not this codec, authenticates the cursor/terminal and its original epoch.
type directorySourcePassStoredProposal struct {
	ConnectionVersion, Epoch               uint64
	ValidUntil                             time.Time
	PredecessorPhase                       directorySourcePassPhase
	PredecessorCursor, PredecessorTerminal [32]byte
	SuccessorPhase                         directorySourcePassPhase
	Cursor, Terminal                       []byte
	CursorDigest, TerminalDigest           [32]byte
}

func encodeDirectoryMixedSourcePassOriginal(base *directorySyncChild, originalCutoff time.Time, request DirectoryMixedApplyRequest,
	proposal *directorySourcePassSettlementProposal) ([]byte, error) {
	if proposal == nil {
		return encodeDirectoryMixedOriginal(request)
	}
	binding, err := directorySourcePassOriginalBindingFor(base)
	if err != nil || !directorySourcePassRequestMatches(base, request) || !validDirectorySourcePassSettlementProposal(base, originalCutoff, *proposal) {
		return nil, sso.ErrInvalidInput
	}
	legacy, err := encodeDirectoryMixedOriginal(request)
	if err != nil {
		return nil, err
	}
	defer clear(legacy)
	var original directoryMixedOriginal
	if json.Unmarshal(legacy, &original) != nil {
		return nil, sso.ErrInvalidInput
	}
	frame := directoryMixedSourcePassOriginal{Schema: 2, Binding: binding, Original: original,
		Proposal: directorySourcePassStoredProposal{
			ConnectionVersion: proposal.connectionVersion, Epoch: proposal.epoch, ValidUntil: proposal.validUntil,
			PredecessorPhase: proposal.predecessorPhase, PredecessorCursor: proposal.predecessorCursor,
			PredecessorTerminal: proposal.predecessorTerminal, SuccessorPhase: proposal.successorPhase,
			Cursor: proposal.cursor, Terminal: proposal.terminal,
			CursorDigest: directorySourcePassPayloadCommitment(proposal.cursor), TerminalDigest: directorySourcePassPayloadCommitment(proposal.terminal),
		}}
	wire, err := providerLoginPayloadEncode(frame)
	if err != nil || len(wire) > directoryMixedOriginalMaximum {
		clear(wire)
		return nil, sso.ErrInvalidInput
	}
	return wire, nil
}

func decodeDirectoryMixedSourcePassOriginal(base *directorySyncChild, originalCutoff time.Time, wire []byte) (DirectoryMixedApplyRequest, *directorySourcePassSettlementProposal, error) {
	var zero DirectoryMixedApplyRequest
	if len(wire) == 0 || len(wire) > directoryMixedOriginalMaximum {
		return zero, nil, sso.ErrForbidden
	}
	var version struct{ Schema uint8 }
	if json.Unmarshal(wire, &version) != nil {
		return zero, nil, sso.ErrForbidden
	}
	if version.Schema == 0 {
		request, err := decodeDirectoryMixedOriginal(wire)
		return request, nil, err
	}
	if version.Schema != 2 {
		return zero, nil, sso.ErrForbidden
	}
	binding, err := directorySourcePassOriginalBindingFor(base)
	if err != nil {
		return zero, nil, sso.ErrForbidden
	}
	var frame directoryMixedSourcePassOriginal
	defer func() {
		clear(frame.Proposal.Cursor)
		clear(frame.Proposal.Terminal)
	}()
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&frame) != nil {
		return zero, nil, sso.ErrForbidden
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF || frame.Binding != binding {
		return zero, nil, sso.ErrForbidden
	}
	stored := frame.Proposal
	if stored.CursorDigest != directorySourcePassPayloadCommitment(stored.Cursor) ||
		stored.TerminalDigest != directorySourcePassPayloadCommitment(stored.Terminal) {
		return zero, nil, sso.ErrForbidden
	}
	proposal := directorySourcePassSettlementProposal{connectionVersion: stored.ConnectionVersion, epoch: stored.Epoch,
		validUntil: stored.ValidUntil, predecessorPhase: stored.PredecessorPhase, predecessorCursor: stored.PredecessorCursor,
		predecessorTerminal: stored.PredecessorTerminal, successorPhase: stored.SuccessorPhase, cursor: stored.Cursor, terminal: stored.Terminal}
	if !validDirectorySourcePassSettlementProposal(base, originalCutoff, proposal) {
		return zero, nil, sso.ErrForbidden
	}
	legacy, err := providerLoginPayloadEncode(frame.Original)
	if err != nil {
		clear(legacy)
		return zero, nil, sso.ErrForbidden
	}
	defer clear(legacy)
	request, err := decodeDirectoryMixedOriginal(legacy)
	if err != nil || !directorySourcePassRequestMatches(base, request) {
		return zero, nil, sso.ErrForbidden
	}
	canonical, err := encodeDirectoryMixedSourcePassOriginal(base, originalCutoff, request, &proposal)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, wire) {
		return zero, nil, sso.ErrForbidden
	}
	proposal.cursor, proposal.terminal = bytes.Clone(proposal.cursor), bytes.Clone(proposal.terminal)
	return request, &proposal, nil
}

func directorySourcePassOriginalBindingFor(base *directorySyncChild) (directorySourcePassOriginalBinding, error) {
	var zero directorySourcePassOriginalBinding
	if base == nil {
		return zero, sso.ErrInvalidInput
	}
	b, g, admission := base.batch, base.generation, base.admission
	if !providerID(string(b.TenantID)) || !providerID(string(b.OrganizationID)) || !providerID(string(b.ProviderID)) || !providerID(b.ConnectionID) ||
		b.Generation == 0 || b.MappingVersion == 0 || b.PredecessorCheckpoint == ([32]byte{}) || g.ID == "" || g.Number != b.Generation || g.Provider != b.ProviderID ||
		g.ProviderVersion == 0 || g.MappingVersion != b.MappingVersion || g.Checkpoint != b.PredecessorCheckpoint ||
		base.commitment == ([32]byte{}) || !providerID(string(admission.bindings.ActorID)) || !providerID(admission.scope.PolicyNamespace) {
		return zero, sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(g.ID)); err != nil {
		return zero, sso.ErrInvalidInput
	}
	expected := scim.Scope{TenantID: b.TenantID, OrganizationID: b.OrganizationID, ProviderID: string(b.ProviderID), ConnectionID: b.ConnectionID}
	bindings := admission.bindings
	if bindings.Scope != expected || bindings.ConnectionVersion == 0 || bindings.ReadStartedAt.IsZero() ||
		admission.validUntil.IsZero() || !bindings.ReadStartedAt.Before(admission.validUntil) || admission.validUntil.After(bindings.ValidUntil) {
		return zero, sso.ErrInvalidInput
	}
	// Generation Version is deliberately absent: the original hold increments it
	// before Resume restores this immutable binding. Settlement owns version CAS.
	return directorySourcePassOriginalBinding{Tenant: string(b.TenantID), Organization: string(b.OrganizationID),
		Provider: string(b.ProviderID), Connection: b.ConnectionID, GenerationID: g.ID, Generation: b.Generation,
		ProviderVersion: g.ProviderVersion, Mapping: b.MappingVersion, Actor: string(bindings.ActorID),
		AuthorityNamespace: admission.scope.PolicyNamespace, Batch: base.commitment, Checkpoint: b.PredecessorCheckpoint}, nil
}

func directorySourcePassRequestMatches(base *directorySyncChild, request DirectoryMixedApplyRequest) bool {
	if base == nil || request.GenerationID != base.generation.ID || request.ProviderID != base.batch.ProviderID ||
		request.MappingVersion != base.batch.MappingVersion || request.PredecessorCheckpoint != base.batch.PredecessorCheckpoint {
		return false
	}
	requested := base.batch
	requested.Deltas = request.Deltas
	left, leftErr := requested.Commitment()
	if leftErr != nil {
		return false
	}
	// Resume reads the authenticated original before its child list is known.
	// Its immutable mapped-batch commitment remains in the binding and AAD; the
	// existing mixed owner remaps and verifies that original before new effects.
	if len(base.batch.Deltas) == 0 {
		return true
	}
	right, rightErr := base.batch.Commitment()
	return rightErr == nil && left == right
}

// originalCutoff comes from the same exact stored generation/frontier. It is
// independent of fresh attempt admission: an earlier current policy deadline
// must not rewrite retained source custody. The caller owns PostgreSQL timestamp
// projection and must not substitute a newly observed, later cutoff.
func validDirectorySourcePassSettlementProposal(base *directorySyncChild, originalCutoff time.Time, p directorySourcePassSettlementProposal) bool {
	if base == nil || p.connectionVersion == 0 || p.connectionVersion != base.admission.bindings.ConnectionVersion ||
		p.epoch == 0 || originalCutoff.IsZero() || p.validUntil.IsZero() || !p.validUntil.Equal(originalCutoff) ||
		len(p.cursor) > 8192 || len(p.terminal) > 8192 {
		return false
	}
	cursor, terminal := directorySourcePassPayloadCommitment(p.cursor), directorySourcePassPayloadCommitment(p.terminal)
	zero := [32]byte{}
	if !validDirectorySourcePassProfileAdvance(p.predecessorPhase, p.successorPhase) {
		return false
	}
	if p.predecessorPhase == directorySourcePassRetainedGroupsStart || p.predecessorPhase == directorySourcePassRetainedGroups {
		if p.predecessorTerminal == zero || terminal != p.predecessorTerminal {
			return false
		}
		if p.predecessorPhase == directorySourcePassRetainedGroupsStart && p.predecessorCursor != zero ||
			p.predecessorPhase == directorySourcePassRetainedGroups && p.predecessorCursor == zero {
			return false
		}
		return p.successorPhase == directorySourcePassRetainedGroups && cursor != zero && cursor != p.predecessorCursor ||
			p.successorPhase == directorySourcePassInventoryExhausted && cursor == zero
	}
	p.predecessorPhase, p.successorPhase = p.predecessorPhase.nativeLane(), p.successorPhase.nativeLane()
	if p.successorPhase == directorySourcePassRetainedGroupsStart {
		p.successorPhase = directorySourcePassInventoryExhausted
	}
	switch p.predecessorPhase {
	case directorySourcePassUsersStart:
		if p.predecessorCursor == zero {
			return false
		}
		fallthrough
	case directorySourcePassUsers:
		if p.predecessorTerminal != zero {
			return false
		}
		return p.successorPhase == directorySourcePassUsers && cursor != zero && cursor != p.predecessorCursor && terminal == zero ||
			p.successorPhase == directorySourcePassGroupsStart && cursor == zero && terminal != zero
	case directorySourcePassGroupsStart:
		if p.predecessorCursor != zero || p.predecessorTerminal == zero || terminal != p.predecessorTerminal {
			return false
		}
		return p.successorPhase == directorySourcePassGroups && cursor != zero || p.successorPhase == directorySourcePassInventoryExhausted && cursor == zero
	case directorySourcePassGroups:
		if p.predecessorCursor == zero || p.predecessorTerminal == zero || terminal != p.predecessorTerminal {
			return false
		}
		return p.successorPhase == directorySourcePassGroups && cursor != zero && cursor != p.predecessorCursor ||
			p.successorPhase == directorySourcePassInventoryExhausted && cursor == zero
	default:
		return false
	}
}

func directorySourcePassPayloadCommitment(payload []byte) [32]byte {
	if len(payload) == 0 {
		return [32]byte{}
	}
	return sha256.Sum256(payload)
}
