package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

func TestDirectorySourcePassEffectfulProgressRetainsEpochDeadlineAcrossTerminalRewrap(t *testing.T) {
	before := directorySourcePassFrontier{connectionVersion: 3, epoch: 5,
		validUntil: time.Now().UTC().Truncate(time.Microsecond).Add(time.Minute),
		phase:      directorySourcePassGroupsStart, terminal: []byte("structural original terminal")}
	next := before
	next.phase, next.cursor, next.terminal = directorySourcePassGroups, []byte("structural group cursor"), []byte("structural authorized terminal rewrap")
	now := before.validUntil.Add(-time.Second)
	if !validDirectorySourcePassEffectfulAdvance(before, next, now) {
		t.Fatal("an independently authenticated successor cannot retain legal progress across terminal rewrap")
	}
	for name, change := range map[string]func(*directorySourcePassFrontier){
		"connection version": func(f *directorySourcePassFrontier) { f.connectionVersion++ },
		"epoch":              func(f *directorySourcePassFrontier) { f.epoch++ },
		"renewed deadline":   func(f *directorySourcePassFrontier) { f.validUntil = f.validUntil.Add(time.Microsecond) },
		"shortened deadline": func(f *directorySourcePassFrontier) { f.validUntil = f.validUntil.Add(-time.Microsecond) },
		"missing terminal":   func(f *directorySourcePassFrontier) { f.terminal = nil },
		"reopened Users":     func(f *directorySourcePassFrontier) { f.phase, f.terminal = directorySourcePassUsers, nil },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := next
			change(&foreign)
			if validDirectorySourcePassEffectfulAdvance(before, foreign, now) {
				t.Fatal("an unrelated or incomplete successor became structurally eligible")
			}
		})
	}
	if validDirectorySourcePassEffectfulAdvance(before, next, before.validUntil) {
		t.Fatal("original cutoff became renewable at expiry")
	}
}

func TestDirectorySourcePassEffectfulSettlementNeedsNativeWorkAndResolvedOriginal(t *testing.T) {
	phase := &directorySourcePassAdvancePhase{}
	got, err := settleDirectorySourcePassAdvanceEffects(context.Background(), kernel.Work{}, phase, identity.Command{},
		directorySourcePassAdvanceHeldOriginal{}, sso.DirectoryApplyResult{})
	if err == nil || got != (DirectorySyncGeneration{}) {
		t.Fatal("an absent original Work became a provisional settled generation")
	}

	base, _, _ := directorySourcePassSettlementCodecCase(t)
	held := base.generation
	held.State, held.Version = DirectorySyncReconciling, held.Version+1
	now := time.Now().UTC().Truncate(time.Microsecond)
	before := directorySourcePassFrontier{connectionVersion: 3, epoch: 5, validUntil: now.Add(time.Minute),
		phase: directorySourcePassUsers, cursor: []byte("structural predecessor")}
	next := before
	next.cursor = []byte("structural successor")
	original := directorySourcePassAdvanceHeldOriginal{
		key: directorySourcePassGeneration{scope: base.admission.bindings.Scope, generation: held}, batch: base.batch,
		commitment: base.commitment, ciphertext: []byte("structural exact original ciphertext"), before: before, next: next,
	}
	got, args, err := directorySourcePassAdvanceEffectsProjection(original, sso.DirectoryApplyResult{}, now)
	if err == nil || got != (DirectorySyncGeneration{}) || args != nil {
		t.Fatal("an unresolved original supplied checkpoint/counters or a settlement statement")
	}
}
