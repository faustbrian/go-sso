package postgres

import (
	"testing"
	"time"
)

func TestDirectorySourcePassGroupWithdrawalCannotBeAddedSkippedOrReopened(t *testing.T) {
	now := time.Now().UTC()
	before := directorySourcePassFrontier{connectionVersion: 1, epoch: 2, validUntil: now.Add(time.Minute),
		phase: directorySourcePassWithdrawalGroupsStart, terminal: []byte("structural original terminal")}
	next := before
	next.phase = directorySourcePassRetainedGroupsStart
	if !validDirectorySourcePassAdvance(&before, next, now) || !validDirectorySourcePassEffectfulAdvance(before, next, now) {
		t.Fatal("selected positive Groups cannot enter their mandatory retained phase")
	}
	ordinary := before
	ordinary.phase = directorySourcePassGroupsStart
	if validDirectorySourcePassAdvance(&ordinary, next, now) || validDirectorySourcePassEffectfulAdvance(ordinary, next, now) {
		t.Fatal("unselected generation acquired withdrawal after Start")
	}
	skipped := before
	skipped.phase = directorySourcePassInventoryExhausted
	if validDirectorySourcePassAdvance(&before, skipped, now) || validDirectorySourcePassEffectfulAdvance(before, skipped, now) {
		t.Fatal("selected positive Groups bypassed retained inventory")
	}
	retained := next
	next.phase, next.cursor = directorySourcePassRetainedGroups, []byte("structural sealed continuation")
	if !validDirectorySourcePassAdvance(&retained, next, now) {
		t.Fatal("bounded retained continuation was rejected")
	}
	finished := next
	finished.phase, finished.cursor = directorySourcePassInventoryExhausted, nil
	if !validDirectorySourcePassAdvance(&next, finished, now) {
		t.Fatal("settled last retained page cannot become eligible for Finish")
	}
	if validDirectorySourcePassAdvance(&finished, next, now) {
		t.Fatal("exhausted inventory reopened retained traversal")
	}
	for name, mutate := range map[string]func(*directorySourcePassFrontier){
		"renewed cutoff":   func(f *directorySourcePassFrontier) { f.validUntil = f.validUntil.Add(time.Second) },
		"changed epoch":    func(f *directorySourcePassFrontier) { f.epoch++ },
		"changed source":   func(f *directorySourcePassFrontier) { f.connectionVersion++ },
		"missing terminal": func(f *directorySourcePassFrontier) { f.terminal = nil },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := next
			mutate(&foreign)
			if validDirectorySourcePassAdvance(&retained, foreign, now) || validDirectorySourcePassEffectfulAdvance(retained, foreign, now) {
				t.Fatal("retained traversal accepted changed original custody")
			}
		})
	}
}
