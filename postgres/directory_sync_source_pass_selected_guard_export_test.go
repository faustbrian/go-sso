//go:build integration

package postgres

import (
	"testing"
	"time"

	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

// Test-only access keeps trigger storage evidence separate from the public
// Work/custody acceptance. Source cursor bytes here exercise storage shape;
// only pending_original is genuinely encoded and sealed through its owner.
func DirectorySourcePassSelectedGuardFixtureForTest(t *testing.T, held DirectorySyncGeneration, batch sso.DirectoryDeltaBatch,
	bindings scimpostgres.DirectorySourceBindings, epoch uint64, namespace string, result sso.DirectoryApplyResult) ([]byte, []byte, []any) {
	t.Helper()
	before := directorySourcePassFrontier{connectionVersion: bindings.ConnectionVersion, epoch: epoch, validUntil: bindings.ValidUntil,
		phase: directorySourcePassGroupsStart, terminal: []byte("trigger-only predecessor terminal")}
	next := before
	next.phase, next.terminal = directorySourcePassInventoryExhausted, []byte("trigger-only authorized successor rewrap")
	proposal := directorySourcePassSettlementProposal{connectionVersion: before.connectionVersion, epoch: before.epoch, validUntil: before.validUntil,
		predecessorPhase: before.phase, predecessorTerminal: directorySourcePassPayloadCommitment(before.terminal),
		successorPhase: next.phase, terminal: before.terminal}
	marker, err := batch.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	marker = bindDirectoryMixedSourcePass(marker, &proposal)
	base := &directorySyncChild{generation: held, batch: batch, commitment: marker}
	base.admission.bindings, base.admission.validUntil, base.admission.scope.PolicyNamespace = bindings, bindings.ValidUntil, namespace
	request := DirectoryMixedApplyRequest{GenerationID: held.ID, ProviderID: held.Provider, MappingVersion: held.MappingVersion,
		PredecessorCheckpoint: batch.PredecessorCheckpoint, Deltas: batch.Deltas}
	plain, err := encodeDirectoryMixedSourcePassOriginal(base, bindings.ValidUntil, request, &proposal)
	if err != nil {
		t.Fatal("encode actual selected v2 original", err)
	}
	defer clear(plain)
	payload, _, _, _ := providerLoginPayloadFixture(t)
	aad, err := directoryMixedOriginalContext(base)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := payload.seal(t.Context(), aad, plain, directoryMixedOriginalWireMaximum)
	if err != nil {
		t.Fatal("seal selected v2 original in native pending carrier", err)
	}
	opened, err := payload.open(t.Context(), aad, wire, directoryMixedOriginalWireMaximum, directoryMixedOriginalMaximum)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(opened)
	_, restored, err := decodeDirectoryMixedSourcePassOriginal(base, bindings.ValidUntil, opened)
	if err != nil || restored == nil {
		t.Fatal("genuine selected v2 original did not restore", err)
	}
	original := directorySourcePassAdvanceHeldOriginal{key: directorySourcePassGeneration{scope: bindings.Scope, generation: held}, batch: batch,
		commitment: marker, ciphertext: wire, before: before, next: next}
	_, args, err := directorySourcePassAdvanceEffectsProjection(original, result, time.Now().UTC())
	if err != nil {
		t.Fatal("derive exact native all-Committed settlement projection", err)
	}
	return marker[:], wire, args
}

const DirectorySourcePassAdvanceEffectsSQLForTest = directorySourcePassAdvanceEffectsSQL
