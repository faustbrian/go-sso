package postgres

import (
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

func TestDirectoryMixedCustodyRetainsExactTypedOrder(t *testing.T) {
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	admission, err := sso.NewDirectoryUserAdmissionDelta(newID(), "case-Exact-user", `"revision-1"`)
	if err != nil {
		t.Fatal(err)
	}
	group, err := sso.NewDirectoryGroupMembershipDelta(newID(), "case-Exact-group", "case-Exact-user", sso.DirectoryMembershipRemove)
	if err != nil {
		t.Fatal(err)
	}
	withdrawal, err := sso.NewDirectoryUserDeprovisionDelta(newID(), "case-Exact-user", `"revision-2"`, sso.DirectoryUserDeleted)
	if err != nil {
		t.Fatal(err)
	}
	request := DirectoryMixedApplyRequest{GenerationID: newID(), ProviderID: "provider-a", MappingVersion: 7,
		PredecessorCheckpoint: [32]byte{3}, Deltas: []sso.DirectoryDelta{admission, group, withdrawal}}
	wire, err := encodeDirectoryMixedOriginal(request)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	restored, err := decodeDirectoryMixedOriginal(wire)
	if err != nil || !reflect.DeepEqual(restored, request) {
		t.Fatal("retained original changed child IDs, case, revisions, types or order", err)
	}
}

func TestDirectoryMixedCustodyRetainsMaximumAcceptedBatch(t *testing.T) {
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	request := DirectoryMixedApplyRequest{GenerationID: newID(), ProviderID: "provider-a", MappingVersion: 1, PredecessorCheckpoint: [32]byte{1}}
	for range 1000 {
		delta, err := sso.NewDirectoryUserAdmissionDelta(newID(), strings.Repeat("&", 128), strings.Repeat("&", 128))
		if err != nil {
			t.Fatal(err)
		}
		request.Deltas = append(request.Deltas, delta)
	}
	wire, err := encodeDirectoryMixedOriginal(request)
	if err != nil {
		t.Fatal("supported maximal source input was rejected by custody", err)
	}
	defer clear(wire)
	restored, err := decodeDirectoryMixedOriginal(wire)
	if err != nil || !reflect.DeepEqual(restored, request) {
		t.Fatal("custody lost maximal accepted source input", err)
	}
}
