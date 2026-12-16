package postgres

import (
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-sso"
)

// Storage projection is not cancellation authority. The native owner must
// establish that no unresolved original child can later commit before passing
// nil (stop without a completed batch).
func TestDirectorySourcePassCanceledStopPreservesOriginalProgress(t *testing.T) {
	base, _, _ := directorySourcePassSettlementCodecCase(t)
	held := base.generation
	held.State, held.Version = DirectorySyncCanceling, held.Version+2
	now := time.Now().UTC().Truncate(time.Microsecond)
	before := directorySourcePassFrontier{connectionVersion: 3, epoch: 5, validUntil: now.Add(time.Minute),
		phase: directorySourcePassGroupsStart, terminal: []byte("exact original terminal")}
	original := directorySourcePassAdvanceHeldOriginal{
		key: directorySourcePassGeneration{scope: base.admission.bindings.Scope, generation: held}, batch: base.batch,
		commitment: base.commitment, ciphertext: []byte("exact held ciphertext"), before: before,
		next: directorySourcePassFrontier{phase: directorySourcePassInventoryExhausted, terminal: []byte("must not install rewrap")},
	}
	got, args, err := directorySourcePassAdvanceCanceledProjection(original, nil, now)
	want := held
	want.State, want.Version = DirectorySyncCanceled, held.Version+1
	if err != nil || got != want || len(args) != 25 {
		t.Fatal("stop changed checkpoint/counters or failed exact canceled close projection", err)
	}
	if !reflect.DeepEqual(args[19:], []any{strconv.FormatUint(before.connectionVersion, 10), strconv.FormatUint(before.epoch, 10), before.validUntil,
		string(before.phase), before.cursor, before.terminal}) {
		t.Fatal("cancellation replaced original frontier, epoch, cutoff or terminal")
	}
	for name, change := range map[string]func(*directorySourcePassAdvanceHeldOriginal){
		"not canceling":      func(o *directorySourcePassAdvanceHeldOriginal) { o.key.generation.State = DirectorySyncReconciling },
		"foreign generation": func(o *directorySourcePassAdvanceHeldOriginal) { o.key.generation.Number++ },
		"foreign checkpoint": func(o *directorySourcePassAdvanceHeldOriginal) { o.key.generation.Checkpoint[0]++ },
		"missing original":   func(o *directorySourcePassAdvanceHeldOriginal) { o.ciphertext = nil },
		"missing marker":     func(o *directorySourcePassAdvanceHeldOriginal) { o.commitment = [32]byte{} },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := original
			change(&foreign)
			got, args, err := directorySourcePassAdvanceCanceledProjection(foreign, nil, now)
			if err == nil || got != (DirectorySyncGeneration{}) || args != nil {
				t.Fatal("foreign close obtained projection")
			}
		})
	}
	if _, _, err := directorySourcePassAdvanceCanceledProjection(original, nil, before.validUntil); err == nil {
		t.Fatal("expired original renewed cancellation settlement authority")
	}
	if _, _, err := directorySourcePassAdvanceCanceledProjection(original, &sso.DirectoryApplyResult{}, now); err == nil {
		t.Fatal("unresolved outcomes supplied completed-prefix checkpoint/counters")
	}
}
