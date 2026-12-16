package postgres

import (
	"bytes"
	"testing"
	"time"
)

func TestDirectoryMixedPassBindingPreservesLegacyAndSeparatesSettlements(t *testing.T) {
	base, _, proposal := directorySourcePassSettlementCodecCase(t)
	if got := bindDirectoryMixedSourcePass(base.commitment, nil); got != base.commitment {
		t.Fatal("an ordinary retained original changed its durable batch identity")
	}
	want := bindDirectoryMixedSourcePass(base.commitment, &proposal)
	if want == base.commitment || want == ([32]byte{}) {
		t.Fatal("a selected page is not distinguished from an ordinary original")
	}
	match := proposal
	match.validUntil = match.validUntil.In(time.FixedZone("same instant", 3600))
	match.terminal = bytes.Clone(proposal.terminal)
	if bindDirectoryMixedSourcePass(base.commitment, &match) != want {
		t.Fatal("an exact retained page changed its identity on recovery")
	}
	match.terminal[0] ^= 1
	if bindDirectoryMixedSourcePass(base.commitment, &match) == want {
		t.Fatal("a different page terminal reused the original batch identity")
	}
	match.terminal[0] ^= 1
	match.validUntil = match.validUntil.Add(-time.Microsecond)
	if bindDirectoryMixedSourcePass(base.commitment, &match) == want {
		t.Fatal("a changed retained deadline reused the original batch identity")
	}
	otherBatch := base.commitment
	otherBatch[0] ^= 1
	if bindDirectoryMixedSourcePass(otherBatch, &proposal) == want {
		t.Fatal("a different original batch reused the page identity")
	}
	match = proposal
	match.epoch++
	if bindDirectoryMixedSourcePass(base.commitment, &match) == want {
		t.Fatal("a different inventory epoch reused the original page identity")
	}
	match = proposal
	match.connectionVersion++
	if bindDirectoryMixedSourcePass(base.commitment, &match) == want {
		t.Fatal("a different connection version reused the original page identity")
	}
	match = proposal
	match.predecessorCursor = [32]byte{5}
	if bindDirectoryMixedSourcePass(base.commitment, &match) == want {
		t.Fatal("a different predecessor cursor reused the original page identity")
	}
}
