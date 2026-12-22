package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

func TestDirectoryGroupRetainedReplayRequiresOriginalRecoveredReceipt(t *testing.T) {
	p, result := directoryRetainedGroupReplayCase(t)
	if !p.canReplayRetainedGroupResult(result) {
		t.Fatal("exact recovered original result was replaced by the latest checkpoint")
	}
	p.generation.Checkpoint = [32]byte{17}
	if !p.canReplayRetainedGroupResult(result) {
		t.Fatal("latest checkpoint became the historical result authority")
	}
	for name, change := range map[string]func(*directorySyncChild){
		"default owner":             func(p *directorySyncChild) { p.service.retainedGroupReplay = false },
		"missing recovered receipt": func(p *directorySyncChild) { p.recoveredGroupReceipt = nil },
		"other generation":          func(p *directorySyncChild) { p.generation.ID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"other batch":               func(p *directorySyncChild) { p.commitment[0]++ },
		"other actor":               func(p *directorySyncChild) { p.admission.bindings.ActorID = "another-service" },
		"other mapping":             func(p *directorySyncChild) { p.generation.MappingVersion++ },
		"pending generation":        func(p *directorySyncChild) { p.generation.State = DirectorySyncReconciling },
		"canceled generation":       func(p *directorySyncChild) { p.generation.State = DirectorySyncCanceled },
		"unadvanced predecessor":    func(p *directorySyncChild) { p.generation.Checkpoint = p.batch.PredecessorCheckpoint },
	} {
		t.Run(name, func(t *testing.T) {
			changed, result := directoryRetainedGroupReplayCase(t)
			change(changed)
			if changed.canReplayRetainedGroupResult(result) {
				t.Fatal("unproved or inactive batch was disclosed as retained success")
			}
		})
	}
	result.Checkpoint[0]++
	if p.canReplayRetainedGroupResult(result) {
		t.Fatal("altered original result was accepted")
	}
}

func TestDirectoryGroupRetainedReplayRejectsUnboundOwner(t *testing.T) {
	for _, owner := range []*DirectoryGroupSyncService{nil, {}} {
		contributor, err := owner.ForGenerationWithRetainedGroupReplay("AQEBAQEBAQEBAQEBAQEBAQ")
		if !errors.Is(err, sso.ErrInvalidInput) || contributor != nil {
			t.Fatal("unbound service selected retained Group disclosure", err)
		}
	}
}

// This private fixture verifies receipt framing only, not persistence or Work.
// The integration test must obtain every receipt from the original Coordinator.
func directoryRetainedGroupReplayCase(t *testing.T) (*directorySyncChild, sso.DirectoryApplyResult) {
	t.Helper()
	delta, err := sso.NewDirectoryGroupMembershipDelta("AQEBAQEBAQEBAQEBAQEBAQ", "group", "member", sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	batch := sso.DirectoryDeltaBatch{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection",
		Generation: 1, MappingVersion: 1, PredecessorCheckpoint: [32]byte{1}, Deltas: []sso.DirectoryDelta{delta}}
	receipt := directorySourcePassAdvanceReplayReceiptCase()
	op := sso.DirectoryTeamMembershipOperation()
	receipt.Binding.OperationID, receipt.Binding.SchemaID, receipt.Binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	receipt.Binding.UserID, receipt.Feature.Operation = "member", op
	if err := receipt.Validate(); err != nil {
		t.Fatal(err)
	}
	result, err := sso.NewDirectoryApplyResult(batch, []sso.Completion{receipt})
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := batch.Commitment()
	if err != nil {
		t.Fatal(err)
	}
	generation := identity.CommandID("AgICAgICAgICAgICAgICAg")
	p := &directorySyncChild{service: &DirectoryGroupSyncService{retainedGroupReplay: true},
		generation: DirectorySyncGeneration{ID: generation, State: DirectorySyncRunning, Checkpoint: [32]byte{9},
			Provider: batch.ProviderID, Number: batch.Generation, MappingVersion: batch.MappingVersion},
		batch: batch, commitment: commitment,
		recoveredGroupReceipt: &directoryRecoveredGroupReceipt{generation: generation, commitment: commitment, receipt: receipt}}
	p.admission.bindings.ActorID = receipt.Binding.ActorID
	return p, result
}
