package postgres

import (
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

// This fixture proves private command framing, not native child persistence or
// SCIM custody. It never supplies a fake Work or claims a committed operation.
func TestDirectorySourcePassAdvanceEffectfulCommandPinsHeldOriginal(t *testing.T) {
	p := directorySourcePassAdvanceNoEffectsStructuralCase(t)
	base, _, _ := directorySourcePassSettlementCodecCase(t)
	delta, err := sso.NewDirectoryGroupMembershipDelta("AQEBAQEBAQEBAQEBAQEBAQ", "group", "member", sso.DirectoryMembershipAdd)
	if err != nil {
		t.Fatal(err)
	}
	base.batch.Deltas = []sso.DirectoryDelta{delta}
	base.batch.TenantID, base.batch.OrganizationID = p.key.scope.TenantID, p.key.scope.OrganizationID
	base.batch.ProviderID, base.batch.ConnectionID = p.key.generation.Provider, p.key.scope.ConnectionID
	base.batch.Generation, base.batch.MappingVersion = p.key.generation.Number, p.key.generation.MappingVersion
	base.batch.PredecessorCheckpoint = p.key.generation.Checkpoint
	receipt := directorySourcePassAdvanceReplayReceiptCase()
	op := sso.DirectoryTeamMembershipOperation()
	receipt.Binding.OperationID, receipt.Binding.SchemaID, receipt.Binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	receipt.Binding.UserID = "mapped-member"
	receipt.Feature.Operation = op
	if err := receipt.Validate(); err != nil {
		t.Fatal("structural team-membership receipt", err)
	}
	result, err := sso.NewDirectoryApplyResult(base.batch, []sso.Completion{receipt})
	if err != nil {
		t.Fatal(err)
	}
	p.key.generation.State = DirectorySyncReconciling
	original := directorySourcePassAdvanceHeldOriginal{key: p.key, batch: base.batch, commitment: [32]byte{4},
		ciphertext: []byte("structural exact held ciphertext"), before: p.before, next: p.next}
	p.effects = &directorySourcePassAdvanceEffects{original: original, result: result}
	fields, err := p.commandFields()
	if err != nil || len(fields) != 8 {
		t.Fatal("resolved held original did not bind effectful command", err)
	}
	versionPinned := false
	for _, field := range fields {
		if field.Name == "sso.directory-advance-version" {
			versionPinned = field.Value.Uint64 == p.key.generation.Version-1
		}
	}
	lifecycle := p.lifecycle()
	if !versionPinned || lifecycle.BeforeVersion != p.key.generation.Version || lifecycle.AfterVersion != p.key.generation.Version+1 {
		t.Fatal("held settlement reminted the request version or advanced the lifecycle twice")
	}
	for name, change := range map[string]func(*directorySourcePassAdvanceEffects){
		"ciphertext":        func(e *directorySourcePassAdvanceEffects) { e.original.ciphertext = []byte("substituted ciphertext") },
		"pending marker":    func(e *directorySourcePassAdvanceEffects) { e.original.commitment[0]++ },
		"unresolved result": func(e *directorySourcePassAdvanceEffects) { e.result = sso.DirectoryApplyResult{} },
		"held version":      func(e *directorySourcePassAdvanceEffects) { e.original.key.generation.Version++ },
		"source epoch":      func(e *directorySourcePassAdvanceEffects) { e.original.before.epoch++ },
		"renewed cutoff": func(e *directorySourcePassAdvanceEffects) {
			e.original.next.validUntil = e.original.next.validUntil.Add(time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			foreign := *p.effects
			change(&foreign)
			copyPhase := *p
			copyPhase.effects = &foreign
			got, changedErr := copyPhase.commandFields()
			if changedErr == nil && reflect.DeepEqual(fields, got) {
				t.Fatal("changed original retained identical command pins")
			}
		})
	}
}
