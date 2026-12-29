package sso_test

import (
	"errors"
	"fmt"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

// A directory batch accepts 1000 deltas and refuses 1001.
func TestDirectoryDeltaBatchDeltaBound(t *testing.T) {
	batch := directoryBatch(t)
	batch.Deltas = nil
	for i := range 1001 {
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		batch.Deltas = append(batch.Deltas, directoryMembership(t, id, fmt.Sprintf("group-%d", i), sso.DirectoryMembershipAdd))
	}
	full := batch
	full.Deltas = batch.Deltas[:1000]
	if err := full.Validate(); err != nil {
		t.Fatal("1000 deltas were refused", err)
	}
	if err := batch.Validate(); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("1001 deltas were accepted", err)
	}
}
