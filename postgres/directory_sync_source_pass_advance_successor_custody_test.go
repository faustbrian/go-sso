package postgres

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

// These tests prove purpose routing and ownership, not native authority. Opaque
// fixture bytes never enter the concrete SCIM service; integration owns that proof.
func TestDirectorySourcePassSuccessorRewrapPreservesOriginalSelection(t *testing.T) {
	for _, variant := range []struct {
		name         string
		before, next directorySourcePassPhase
		purposes     []scimpostgres.DirectorySourcePassCursorKind
	}{
		{"users continue", directorySourcePassUsers, directorySourcePassUsers, []scimpostgres.DirectorySourcePassCursorKind{scimpostgres.DirectorySourcePassUserCursor}},
		{"users terminal", directorySourcePassUsers, directorySourcePassGroupsStart, []scimpostgres.DirectorySourcePassCursorKind{scimpostgres.DirectorySourcePassUserTerminal}},
		{"first groups continue", directorySourcePassGroupsStart, directorySourcePassGroups, []scimpostgres.DirectorySourcePassCursorKind{scimpostgres.DirectorySourcePassGroupCursor, scimpostgres.DirectorySourcePassUserTerminal}},
		{"groups continue", directorySourcePassGroups, directorySourcePassGroups, []scimpostgres.DirectorySourcePassCursorKind{scimpostgres.DirectorySourcePassGroupCursor, scimpostgres.DirectorySourcePassUserTerminal}},
		{"first groups exhausted", directorySourcePassGroupsStart, directorySourcePassInventoryExhausted, []scimpostgres.DirectorySourcePassCursorKind{scimpostgres.DirectorySourcePassUserTerminal}},
		{"groups exhausted", directorySourcePassGroups, directorySourcePassInventoryExhausted, []scimpostgres.DirectorySourcePassCursorKind{scimpostgres.DirectorySourcePassUserTerminal}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			before, selected := successorCustodyStructuralFrontiers(variant.before, variant.next)
			originalBefore := directorySourcePassAdvanceFrontierCommitment(before)
			originalNext := directorySourcePassAdvanceFrontierCommitment(selected)
			children := make([]organizationpg.DirectorySourceCommittedChild, 1)
			source := &successorCustodyRewrapProbe{t: t, children: children}
			got, err := rewrapDirectorySourcePassSuccessor(t.Context(), source, before, selected, children)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(source.kinds, variant.purposes) {
				t.Fatal("wrong native custody purpose", source.kinds)
			}
			if got.epoch != before.epoch || got.connectionVersion != before.connectionVersion || !got.validUntil.Equal(before.validUntil) || got.phase != selected.phase {
				t.Fatal("rewrap changed source epoch, deadline or selected phase")
			}
			if selected.phase == directorySourcePassGroups || selected.phase == directorySourcePassInventoryExhausted {
				if !bytes.Equal(source.inputs[len(source.inputs)-1], before.terminal) {
					t.Fatal("did not rewrap the original carried User terminal")
				}
			}
			kind, sealed, err := directorySourcePassSuccessorPurpose(got)
			if err != nil || kind != variant.purposes[0] || len(sealed) == 0 {
				t.Fatal("wrong advance custody purpose", kind, err)
			}
			clear(got.cursor)
			clear(got.terminal)
			if originalBefore != directorySourcePassAdvanceFrontierCommitment(before) || originalNext != directorySourcePassAdvanceFrontierCommitment(selected) {
				t.Fatal("returned successor shared bytes with original held selection")
			}
		})
	}
}

func TestDirectorySourcePassSuccessorWithoutOwnerChildrenDoesNotRewrap(t *testing.T) {
	before, selected := successorCustodyStructuralFrontiers(directorySourcePassGroups, directorySourcePassGroups)
	source := &successorCustodyRewrapProbe{t: t}
	got, err := rewrapDirectorySourcePassSuccessor(t.Context(), source, before, selected, nil)
	if err != nil || len(source.kinds) != 0 || !bytes.Equal(got.cursor, selected.cursor) || !bytes.Equal(got.terminal, selected.terminal) {
		t.Fatal("ordinary Group effects manufactured an owner successor", err)
	}
	clear(got.cursor)
	clear(got.terminal)
	if len(selected.cursor) == 0 || selected.cursor[0] == 0 || selected.terminal[0] == 0 {
		t.Fatal("clone cleanup altered held selection")
	}
}

func TestDirectorySourcePassSuccessorRewrapFailureDisclosesNoPartialFrontier(t *testing.T) {
	for _, failAt := range []int{1, 2} {
		before, selected := successorCustodyStructuralFrontiers(directorySourcePassGroups, directorySourcePassGroups)
		original := directorySourcePassAdvanceFrontierCommitment(selected)
		source := &successorCustodyRewrapProbe{t: t, failAt: failAt, children: make([]organizationpg.DirectorySourceCommittedChild, 1)}
		got, err := rewrapDirectorySourcePassSuccessor(t.Context(), source, before, selected, source.children)
		if !errors.Is(err, errSuccessorCustodyProbe) || !reflect.DeepEqual(got, directorySourcePassFrontier{}) {
			t.Fatal("partial successor escaped failed native recovery", err)
		}
		for _, output := range source.outputs {
			if !bytes.Equal(output, make([]byte, len(output))) {
				t.Fatal("failed recovery retained successor bytes")
			}
		}
		if original != directorySourcePassAdvanceFrontierCommitment(selected) {
			t.Fatal("failure altered original selection")
		}
	}
}

func TestDirectorySourcePassSuccessorRejectsInvalidSelectionBeforeNativeRecovery(t *testing.T) {
	for _, variant := range []string{"expired", "changed epoch", "changed deadline", "substituted terminal", "too many children", "canceled"} {
		t.Run(variant, func(t *testing.T) {
			before, selected := successorCustodyStructuralFrontiers(directorySourcePassGroups, directorySourcePassGroups)
			children := make([]organizationpg.DirectorySourceCommittedChild, 1)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch variant {
			case "expired":
				before.validUntil = time.Now().Add(-time.Second)
				selected.validUntil = before.validUntil
			case "changed epoch":
				selected.epoch++
			case "changed deadline":
				selected.validUntil = selected.validUntil.Add(time.Second)
			case "substituted terminal":
				selected.terminal = []byte("foreign terminal")
			case "too many children":
				children = make([]organizationpg.DirectorySourceCommittedChild, 1001)
			case "canceled":
				cancel()
			}
			source := &successorCustodyRewrapProbe{t: t, children: children}
			got, err := rewrapDirectorySourcePassSuccessor(ctx, source, before, selected, children)
			if err == nil || !reflect.DeepEqual(got, directorySourcePassFrontier{}) || len(source.kinds) != 0 {
				t.Fatal("invalid selection reached native recovery", err)
			}
		})
	}
}

var errSuccessorCustodyProbe = errors.New("native successor denied")

type successorCustodyRewrapProbe struct {
	t               *testing.T
	children        []organizationpg.DirectorySourceCommittedChild
	kinds           []scimpostgres.DirectorySourcePassCursorKind
	inputs, outputs [][]byte
	failAt          int
}

func (p *successorCustodyRewrapProbe) RecoverSealedDirectorySourcePassCursor(_ context.Context, kind scimpostgres.DirectorySourcePassCursorKind, sealed []byte, children []organizationpg.DirectorySourceCommittedChild) ([]byte, error) {
	p.t.Helper()
	if !reflect.DeepEqual(children, p.children) {
		p.t.Fatal("replaced original authenticated owner chain")
	}
	p.kinds = append(p.kinds, kind)
	p.inputs = append(p.inputs, bytes.Clone(sealed))
	if len(p.kinds) == p.failAt {
		return nil, errSuccessorCustodyProbe
	}
	out := append(bytes.Clone(sealed), byte(kind))
	p.outputs = append(p.outputs, out)
	return out, nil
}

func successorCustodyStructuralFrontiers(beforePhase, nextPhase directorySourcePassPhase) (directorySourcePassFrontier, directorySourcePassFrontier) {
	before := directorySourcePassFrontier{connectionVersion: 3, epoch: 5, validUntil: time.Now().UTC().Add(time.Minute), phase: beforePhase}
	if beforePhase == directorySourcePassUsers || beforePhase == directorySourcePassGroups {
		before.cursor = []byte("original predecessor")
	}
	if beforePhase != directorySourcePassUsers {
		before.terminal = []byte("original User terminal")
	}
	next := before
	next.phase = nextPhase
	if nextPhase == directorySourcePassUsers || nextPhase == directorySourcePassGroups {
		next.cursor = []byte("selected successor")
	} else {
		next.cursor = nil
	}
	if nextPhase == directorySourcePassGroupsStart {
		next.terminal = []byte("new User terminal")
	}
	return before, next
}
