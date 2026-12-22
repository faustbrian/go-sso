package postgres

import (
	"reflect"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

// ForGenerationWithRetainedGroupReplay selects one original Group membership
// child per batch and permits its exact Coordinator-recovered committed result
// to replay after another batch has advanced the same running generation.
// The original successor is reconstructed from that receipt, never from the
// latest checkpoint, and historical replay does not advance the generation.
//
// Current source, service-account and receipt-query authority, the settlement
// authority epoch and the enabled provider version/mapping fence still gate
// disclosure; replay reads that fence in a rolled-back transaction. Pending, canceled and foreign generations do not gain
// historical replay. Multi-child, User and role batches are not selected.
// Ordinary ForGeneration and Apply retain their existing behavior.
//
// Construction performs no I/O, authorization, generation admission or work.
// The contributor borrows the original service's owners; keep them alive and
// do not mutate a batch concurrently with ApplyDirectoryDelta.
func (s *DirectoryGroupSyncService) ForGenerationWithRetainedGroupReplay(id identity.CommandID) (sso.DirectorySyncContributor, error) {
	if s == nil {
		return nil, sso.ErrInvalidInput
	}
	selected := *s
	selected.retainedGroupReplay = true
	return selected.ForGeneration(id)
}

func validateRetainedGroupReplayBatch(batch sso.DirectoryDeltaBatch) error {
	if len(batch.Deltas) != 1 || batch.Validate() != nil {
		return sso.ErrInvalidInput
	}
	if _, err := batch.Deltas[0].GroupMembership(); err != nil {
		return sso.ErrInvalidInput
	}
	return nil
}

// This call-local copy comes only from the original Coordinator's committed
// recovery path. It is not a journal, checkpoint observation or new receipt.
type directoryRecoveredGroupReceipt struct {
	generation identity.CommandID
	commitment [32]byte
	receipt    sso.Completion
}

func (p *directorySyncChild) retainRecoveredGroupReceipt(receipt sso.Completion) {
	if p == nil || p.service == nil || !p.service.retainedGroupReplay || p.user != nil || p.role != nil ||
		len(p.batch.Deltas) != 1 || receipt.Feature == nil {
		return
	}
	original, feature := receipt, *receipt.Feature
	original.Feature = &feature
	p.recoveredGroupReceipt = &directoryRecoveredGroupReceipt{
		generation: p.generation.ID, commitment: p.commitment, receipt: original,
	}
}

func (p *directorySyncChild) canReplayRetainedGroupResult(result sso.DirectoryApplyResult) bool {
	if p == nil || p.service == nil || !p.service.retainedGroupReplay || p.recoveredGroupReceipt == nil ||
		p.generation.State != DirectorySyncRunning || p.generation.Checkpoint == p.batch.PredecessorCheckpoint ||
		p.generation.Number != p.batch.Generation || p.generation.Provider != p.batch.ProviderID ||
		p.generation.MappingVersion != p.batch.MappingVersion || validateRetainedGroupReplayBatch(p.batch) != nil ||
		len(result.ChildOutcomes) != 1 {
		return false
	}
	proof := p.recoveredGroupReceipt
	commitment, err := p.batch.Commitment()
	if err != nil || proof.generation != p.generation.ID || proof.commitment != p.commitment || commitment != p.commitment ||
		proof.receipt.Validate() != nil || proof.receipt.Outcome != identity.CommitOutcomeCommitted ||
		proof.receipt.Feature == nil || proof.receipt.Feature.Operation != sso.DirectoryTeamMembershipOperation() ||
		proof.receipt.Binding.ActorID != p.admission.bindings.ActorID || !reflect.DeepEqual(proof.receipt, result.ChildOutcomes[0]) {
		return false
	}
	_, err = result.NextCheckpoint(p.batch)
	return err == nil
}
