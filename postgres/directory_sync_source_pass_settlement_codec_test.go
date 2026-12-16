package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// These tests select a missing private codec, not a native authorization or
// settlement API. Opaque bytes exercise framing only; they are never presented
// as SCIM evidence or sent to a runtime. Production must remain untouched until
// an authorized runner observes RED and the implementation is separately granted.
func TestDirectorySourcePassSettlementCodecRetainsExactOriginalProposal(t *testing.T) {
	base, request, proposal := directorySourcePassSettlementCodecCase(t)
	plain, err := encodeDirectoryMixedSourcePassOriginal(base, proposal.validUntil, request, &proposal)
	if err != nil || len(plain) == 0 || len(plain) > directoryMixedOriginalMaximum {
		t.Fatal("encode bounded v2 original", err)
	}
	defer clear(plain)
	legacy, err := encodeDirectoryMixedOriginal(request)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(legacy)
	if bytes.Equal(plain, legacy) {
		t.Fatal("selected v2 proposal disappeared into legacy original")
	}
	payload, _, _, _ := providerLoginPayloadFixture(t)
	aad, err := directoryMixedOriginalContext(base)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := payload.seal(t.Context(), aad, plain, directoryMixedOriginalWireMaximum)
	if err != nil || len(wire) == 0 || len(wire) > directoryMixedOriginalWireMaximum {
		t.Fatal("seal v2 through existing pending_original carrier", err)
	}
	defer clear(wire)
	if bytes.Contains(wire, proposal.terminal) || bytes.Contains(wire, []byte("source-pass-codec-user")) {
		t.Fatal("pending original exposed structural input")
	}
	opened, err := payload.open(t.Context(), aad, wire, directoryMixedOriginalWireMaximum, directoryMixedOriginalMaximum)
	if err != nil {
		t.Fatal("open existing pending_original carrier", err)
	}
	defer clear(opened)
	restored, successor, err := decodeDirectoryMixedSourcePassOriginal(base, proposal.validUntil, opened)
	if err != nil || !reflect.DeepEqual(restored, request) || successor == nil || !reflect.DeepEqual(*successor, proposal) {
		t.Fatal("v2 original changed ordered children, original source, predecessor commitments or exact successor", err)
	}
	if successor.validUntil != proposal.validUntil || successor.connectionVersion != proposal.connectionVersion || successor.epoch != proposal.epoch {
		t.Fatal("decoding renewed original source authority")
	}
	recovery := *base
	recovery.batch.Deltas = nil
	recovery.generation.Version++
	recovery.admission.validUntil = proposal.validUntil.Add(-20 * time.Second)
	freshCutoff := recovery.admission.validUntil
	recovered, recoveredProposal, err := decodeDirectoryMixedSourcePassOriginal(&recovery, proposal.validUntil, opened)
	if err != nil || !reflect.DeepEqual(recovered, request) || recoveredProposal == nil || !reflect.DeepEqual(*recoveredProposal, proposal) {
		t.Fatal("native recovery could not restore original children before their deltas are known", err)
	}
	if recovery.admission.validUntil != freshCutoff || !recoveredProposal.validUntil.Equal(proposal.validUntil) {
		t.Fatal("recovery replaced fresh authorization timing or rewrote the original cutoff")
	}
}

func TestDirectorySourcePassSettlementCodecKeepsLegacyByteShape(t *testing.T) {
	base, request, _ := directorySourcePassSettlementCodecCase(t)
	legacy, err := encodeDirectoryMixedOriginal(request)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(legacy)
	wire, err := encodeDirectoryMixedSourcePassOriginal(base, time.Time{}, request, nil)
	if err != nil || !bytes.Equal(wire, legacy) {
		t.Fatal("unselected legacy profile changed its original bytes", err)
	}
	defer clear(wire)
	oldRequest, err := decodeDirectoryMixedOriginal(wire)
	if err != nil || !reflect.DeepEqual(oldRequest, request) {
		t.Fatal("legacy reader lost unchanged original", err)
	}
	newRequest, proposal, err := decodeDirectoryMixedSourcePassOriginal(base, time.Time{}, legacy)
	if err != nil || proposal != nil || !reflect.DeepEqual(newRequest, request) {
		t.Fatal("new reader synthesized a proposal for legacy custody", err)
	}
}

func TestDirectorySourcePassSettlementCodecRejectsSubstitutedOriginalCutoff(t *testing.T) {
	base, request, proposal := directorySourcePassSettlementCodecCase(t)
	// This is the caller's already projected PostgreSQL cutoff. The codec must
	// preserve it exactly rather than round it or clip it to a new admission.
	originalCutoff := proposal.validUntil.Add(123456 * time.Microsecond)
	proposal.validUntil = originalCutoff
	base.admission.validUntil, base.admission.bindings.ValidUntil = originalCutoff, originalCutoff
	wire, err := encodeDirectoryMixedSourcePassOriginal(base, originalCutoff, request, &proposal)
	if err != nil {
		t.Fatal("encode exact stored cutoff", err)
	}
	defer clear(wire)
	decoded, retained, err := decodeDirectoryMixedSourcePassOriginal(base, originalCutoff, wire)
	if err != nil || !reflect.DeepEqual(decoded, request) || retained == nil || !retained.validUntil.Equal(originalCutoff) {
		t.Fatal("codec changed the stored timestamp projection", err)
	}
	for _, replacement := range []time.Time{time.Time{}, originalCutoff.Add(-time.Microsecond), originalCutoff.Add(time.Microsecond), originalCutoff.Add(time.Nanosecond)} {
		decoded, retained, err := decodeDirectoryMixedSourcePassOriginal(base, replacement, wire)
		if err == nil || retained != nil || !reflect.DeepEqual(decoded, DirectoryMixedApplyRequest{}) {
			t.Fatal("substituted original cutoff disclosed retained input")
		}
		encoded, err := encodeDirectoryMixedSourcePassOriginal(base, replacement, request, &proposal)
		clear(encoded)
		if err == nil || len(encoded) != 0 {
			t.Fatal("substituted cutoff encoded a different original validity")
		}
	}
}

func TestDirectorySourcePassSettlementCodecRejectsForeignOriginalBinding(t *testing.T) {
	base, request, proposal := directorySourcePassSettlementCodecCase(t)
	wire, err := encodeDirectoryMixedSourcePassOriginal(base, proposal.validUntil, request, &proposal)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	for name, change := range map[string]func(*directorySyncChild){
		"tenant":                 func(b *directorySyncChild) { b.batch.TenantID = "other-tenant" },
		"organization":           func(b *directorySyncChild) { b.batch.OrganizationID = "other-organization" },
		"provider":               func(b *directorySyncChild) { b.batch.ProviderID = "other-provider" },
		"connection":             func(b *directorySyncChild) { b.batch.ConnectionID = "other-connection" },
		"generation identity":    func(b *directorySyncChild) { b.generation.ID = "AgICAgICAgICAgICAgICAg" },
		"generation number":      func(b *directorySyncChild) { b.batch.Generation++ },
		"provider version":       func(b *directorySyncChild) { b.generation.ProviderVersion++ },
		"mapping version":        func(b *directorySyncChild) { b.batch.MappingVersion++ },
		"actor":                  func(b *directorySyncChild) { b.admission.bindings.ActorID = "other-actor" },
		"authority namespace":    func(b *directorySyncChild) { b.admission.scope.PolicyNamespace = "other-namespace" },
		"batch":                  func(b *directorySyncChild) { b.commitment = [32]byte{9} },
		"predecessor checkpoint": func(b *directorySyncChild) { b.batch.PredecessorCheckpoint = [32]byte{9} },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := *base
			change(&foreign)
			decoded, retained, err := decodeDirectoryMixedSourcePassOriginal(&foreign, proposal.validUntil, wire)
			if err == nil || retained != nil || !reflect.DeepEqual(decoded, DirectoryMixedApplyRequest{}) {
				t.Fatal("foreign original context disclosed a request or successor")
			}
		})
	}
}

func TestDirectorySourcePassSettlementCodecRejectsMalformedProposalWithoutPrefix(t *testing.T) {
	base, request, original := directorySourcePassSettlementCodecCase(t)
	for name, change := range map[string]func(*directorySourcePassSettlementProposal){
		"zero connection version":         func(p *directorySourcePassSettlementProposal) { p.connectionVersion = 0 },
		"zero epoch":                      func(p *directorySourcePassSettlementProposal) { p.epoch = 0 },
		"missing original deadline":       func(p *directorySourcePassSettlementProposal) { p.validUntil = time.Time{} },
		"renewed original deadline":       func(p *directorySourcePassSettlementProposal) { p.validUntil = p.validUntil.Add(time.Second) },
		"foreign connection version":      func(p *directorySourcePassSettlementProposal) { p.connectionVersion++ },
		"unknown predecessor phase":       func(p *directorySourcePassSettlementProposal) { p.predecessorPhase = "unselected" },
		"Users predecessor with terminal": func(p *directorySourcePassSettlementProposal) { p.predecessorTerminal = [32]byte{1} },
		"phase skips Groups-start": func(p *directorySourcePassSettlementProposal) {
			p.successorPhase = directorySourcePassInventoryExhausted
		},
		"missing terminal":          func(p *directorySourcePassSettlementProposal) { p.terminal = nil },
		"unneeded successor cursor": func(p *directorySourcePassSettlementProposal) { p.cursor = []byte("unused cursor") },
		"oversized terminal":        func(p *directorySourcePassSettlementProposal) { p.terminal = bytes.Repeat([]byte{1}, 8193) },
	} {
		t.Run(name, func(t *testing.T) {
			proposal := original
			change(&proposal)
			wire, err := encodeDirectoryMixedSourcePassOriginal(base, original.validUntil, request, &proposal)
			defer clear(wire)
			if err == nil || len(wire) != 0 {
				t.Fatal("malformed proposal exposed a partial original frame")
			}
		})
	}
}

func TestDirectorySourcePassSettlementCodecBoundsMaximumOriginalWithoutTruncation(t *testing.T) {
	base, request, proposal := directorySourcePassSettlementCodecCase(t)
	request.Deltas = nil
	for range 1000 {
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		delta, err := sso.NewDirectoryUserAdmissionDelta(command, strings.Repeat("&", 128), strings.Repeat("&", 128))
		if err != nil {
			t.Fatal(err)
		}
		request.Deltas = append(request.Deltas, delta)
	}
	base.batch.Deltas = request.Deltas
	proposal.predecessorPhase, proposal.successorPhase = directorySourcePassGroupsStart, directorySourcePassGroups
	proposal.cursor = bytes.Repeat([]byte{0x71}, 8192)
	proposal.terminal = bytes.Repeat([]byte{0x72}, 8192)
	proposal.predecessorCursor = [32]byte{}
	proposal.predecessorTerminal = sha256.Sum256(proposal.terminal)
	plain, err := encodeDirectoryMixedSourcePassOriginal(base, proposal.validUntil, request, &proposal)
	if err != nil || len(plain) == 0 || len(plain) > directoryMixedOriginalMaximum {
		t.Fatal("supported complete batch plus bounded native successor exceeds existing carrier", err)
	}
	defer clear(plain)
	payload, _, _, _ := providerLoginPayloadFixture(t)
	aad, err := directoryMixedOriginalContext(base)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := payload.seal(t.Context(), aad, plain, directoryMixedOriginalWireMaximum)
	if err != nil || len(sealed) == 0 || len(sealed) > directoryMixedOriginalWireMaximum {
		t.Fatal("maximum complete v2 input exceeds existing encrypted carrier", err)
	}
	defer clear(sealed)
	opened, err := payload.open(t.Context(), aad, sealed, directoryMixedOriginalWireMaximum, directoryMixedOriginalMaximum)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatal("maximum existing encrypted carrier lost original bytes", err)
	}
	defer clear(opened)
	decoded, retained, err := decodeDirectoryMixedSourcePassOriginal(base, proposal.validUntil, opened)
	if err != nil || !reflect.DeepEqual(decoded, request) || retained == nil || !reflect.DeepEqual(*retained, proposal) {
		t.Fatal("maximum complete original or native successor was truncated", err)
	}
	proposal.cursor = append(proposal.cursor, 1)
	if wire, err := encodeDirectoryMixedSourcePassOriginal(base, proposal.validUntil, request, &proposal); err == nil || len(wire) != 0 {
		clear(wire)
		t.Fatal("oversized successor cursor was silently truncated")
	}
}

func TestDirectorySourcePassSettlementCodecRetainsOriginalTerminalAtExhaustion(t *testing.T) {
	base, request, proposal := directorySourcePassSettlementCodecCase(t)
	proposal.predecessorPhase, proposal.successorPhase = directorySourcePassGroups, directorySourcePassInventoryExhausted
	proposal.predecessorCursor = sha256.Sum256([]byte("opaque last Group cursor framing fixture"))
	proposal.predecessorTerminal = sha256.Sum256(proposal.terminal)
	wire, err := encodeDirectoryMixedSourcePassOriginal(base, proposal.validUntil, request, &proposal)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	decoded, retained, err := decodeDirectoryMixedSourcePassOriginal(base, proposal.validUntil, wire)
	if err != nil || !reflect.DeepEqual(decoded, request) || retained == nil || !reflect.DeepEqual(*retained, proposal) {
		t.Fatal("exhaustion lost the one original terminal needed for restart fencing", err)
	}
	proposal.terminal = []byte("different bounded terminal framing fixture")
	if wire, err := encodeDirectoryMixedSourcePassOriginal(base, proposal.validUntil, request, &proposal); err == nil || len(wire) != 0 {
		clear(wire)
		t.Fatal("successor terminal no longer matches exact original predecessor commitment")
	}
}

func TestDirectorySourcePassSettlementProposalDiagnosticsNeverExposeCustody(t *testing.T) {
	_, _, proposal := directorySourcePassSettlementCodecCase(t)
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(verb, proposal); got != "sso.postgres.directorySourcePassSettlementProposal(redacted)" {
			t.Fatal("proposal formatting is not redacted")
		}
	}
	if wire, err := json.Marshal(proposal); !errors.Is(err, sso.ErrSensitiveSerialization) || len(wire) != 0 {
		clear(wire)
		t.Fatal("implicit proposal serialization exposed or silently dropped custody")
	}
}

func directorySourcePassSettlementCodecCase(t *testing.T) (*directorySyncChild, DirectoryMixedApplyRequest, directorySourcePassSettlementProposal) {
	t.Helper()
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	user, err := sso.NewDirectoryUserAdmissionDelta(newID(), "source-pass-codec-user", `"revision-1"`)
	if err != nil {
		t.Fatal(err)
	}
	group, err := sso.NewDirectoryGroupMembershipDelta(newID(), "source-pass-codec-group", "source-pass-codec-user", sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	request := DirectoryMixedApplyRequest{GenerationID: newID(), ProviderID: "provider-a", MappingVersion: 7,
		PredecessorCheckpoint: [32]byte{3}, Deltas: []sso.DirectoryDelta{user, group}}
	deadline := time.Date(2026, 12, 16, 12, 1, 0, 0, time.UTC)
	base := &directorySyncChild{generation: DirectorySyncGeneration{ID: request.GenerationID, Provider: request.ProviderID, Number: 5, Version: 9,
		ProviderVersion: 3, MappingVersion: request.MappingVersion, Mode: DirectorySyncApply, State: DirectorySyncRunning, Checkpoint: request.PredecessorCheckpoint},
		batch: sso.DirectoryDeltaBatch{TenantID: "tenant-a", OrganizationID: "organization-a", ProviderID: request.ProviderID, ConnectionID: "connection-a",
			Generation: 5, MappingVersion: request.MappingVersion, PredecessorCheckpoint: request.PredecessorCheckpoint, Deltas: request.Deltas}, commitment: [32]byte{4}}
	base.admission.bindings = scimpostgres.DirectorySourceBindings{Scope: scim.Scope{TenantID: base.batch.TenantID, OrganizationID: base.batch.OrganizationID,
		ProviderID: string(base.batch.ProviderID), ConnectionID: base.batch.ConnectionID}, ActorID: "source-actor", ConnectionVersion: 11,
		ReadStartedAt: deadline.Add(-time.Minute), ValidUntil: deadline}
	base.admission.scope.PolicyNamespace, base.admission.validUntil = "directory-authority", deadline
	proposal := directorySourcePassSettlementProposal{connectionVersion: 11, epoch: 17, validUntil: deadline,
		predecessorPhase: directorySourcePassUsers, predecessorCursor: sha256.Sum256([]byte("opaque predecessor framing fixture")),
		successorPhase: directorySourcePassGroupsStart, terminal: []byte("opaque native terminal framing fixture")}
	return base, request, proposal
}
