package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

func TestDirectoryUserInventoryPageCustodyRejectsMissingOwnersAndCursor(t *testing.T) {
	crypto, _, _, _ := providerLoginPayloadFixture(t)
	for _, service := range []*DirectoryUserSyncService{nil, {}} {
		if owner, err := NewDirectoryUserInventoryDriftPageCustody(service, crypto.Envelope, "login"); !errors.Is(err, sso.ErrInvalidInput) || owner != nil {
			t.Fatal("missing User preview service acquired retained custody", err)
		}
	}
	for _, owner := range []*DirectoryUserInventoryDriftPageCustody{nil, {}} {
		if wire, err := owner.SealCursor(t.Context(), DirectoryUserInventoryDriftPageCursor{}); err == nil || wire != nil {
			t.Fatal("missing custody owner retained a cursor", err)
		}
		page, err := owner.Continue(t.Context(), []byte("not-custody"), scim.SnapshotBudget{Resources: 1, Bytes: 1})
		if err == nil || !reflect.DeepEqual(page, DirectoryUserInventoryDriftPage{}) {
			t.Fatal("missing custody owner disclosed a successor", err)
		}
	}
}

func directoryUserInventoryCustodyUnitFixture(t *testing.T) (*DirectoryUserInventoryDriftPageCustody, directoryUserInventoryCursorInput) {
	t.Helper()
	crypto, _, _, _ := providerLoginPayloadFixture(t)
	core := &DirectoryGroupSyncService{scope: DirectoryGroupSyncConfig{TenantID: "tenant", OrganizationID: "organization", ConnectionID: "connection",
		Clock: clock.System{}, MaximumDuration: time.Second, PolicyID: "policy", PolicyVersion: 1},
		config: DirectorySyncGroupEdgesConfig{AuthorityNamespace: "directory"}}
	owner, err := NewDirectoryUserInventoryDriftPageCustody(&DirectoryUserSyncService{core: core}, crypto.Envelope, "login")
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	return owner, directoryUserInventoryCursorInput{Schema: 1,
		Generation: directoryUserInventoryStoredGeneration{ID: id, Provider: "provider", Number: 2, Version: 3, ProviderVersion: 4, MappingVersion: 5,
			State: DirectorySyncRunning, Mode: DirectorySyncDryRun, Checkpoint: [32]byte{6}}, Initial: [32]byte{7},
		Bindings: scimpostgres.DirectorySourceBindings{Scope: scim.Scope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection"},
			ActorID: "source-actor", ConnectionVersion: 8, ReadStartedAt: now, ValidUntil: now.Add(time.Minute)},
		Authority: directoryUserInventoryAuthority{TenantID: "tenant", PolicyNamespace: "directory", SubjectID: authorization.SubjectID("source-actor")},
		Epoch:     9, ValidUntil: now.Add(30 * time.Second), Source: []byte("native-authenticated-cursor")}
}

func TestDirectoryUserInventoryPageCustodyAuthenticatesOriginalScopeAndDeadline(t *testing.T) {
	owner, input := directoryUserInventoryCustodyUnitFixture(t)
	aad, err := owner.context()
	if err != nil {
		t.Fatal(err)
	}
	plain, err := providerLoginPayloadEncode(input)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	wire, err := owner.payload.seal(t.Context(), aad, plain, directoryUserInventoryCursorWireMaximum)
	if err != nil {
		t.Fatal(err)
	}
	custody, source, err := owner.open(t.Context(), wire)
	if err != nil || custody.resolved.stored.current != DirectorySyncGeneration(input.Generation) || custody.resolved.stored.initial != input.Initial ||
		custody.resolved.admission.epoch != input.Epoch || custody.resolved.admission.scope != authoritypg.AuthorityScope(input.Authority) ||
		!custody.resolved.admission.validUntil.Equal(input.ValidUntil) || !reflect.DeepEqual(source, input.Source) ||
		custody.resolved.admission.source != (scimpostgres.DirectorySourceObservation{}) {
		t.Fatal("retention changed original authority or reconstructed private SCIM observation", err)
	}
	defer clear(source)
	for _, change := range []func(*DirectoryGroupSyncService){
		func(core *DirectoryGroupSyncService) { core.scope.TenantID = "other" },
		func(core *DirectoryGroupSyncService) { core.scope.OrganizationID = "other" },
		func(core *DirectoryGroupSyncService) { core.scope.ConnectionID = "other" },
		func(core *DirectoryGroupSyncService) { core.scope.PolicyVersion++ },
		func(core *DirectoryGroupSyncService) { core.config.AuthorityNamespace = "other" },
	} {
		core := *owner.service.core
		change(&core)
		foreign := *owner
		foreign.service = &DirectoryUserSyncService{core: &core}
		if _, source, err := foreign.open(t.Context(), wire); err == nil || source != nil {
			t.Fatal("foreign deployment opened the original inspection custody", err)
		}
	}
	corrupt := append([]byte(nil), wire...)
	corrupt[len(corrupt)/2] ^= 1
	for _, rejected := range [][]byte{nil, corrupt, make([]byte, directoryUserInventoryCursorWireMaximum+1)} {
		if _, source, err := owner.open(context.Background(), rejected); err == nil || source != nil {
			t.Fatal("missing, corrupt or oversized retained custody was accepted", err)
		}
	}
}

func TestDirectoryUserInventoryPageCustodyRejectsInvalidOriginalInput(t *testing.T) {
	owner, original := directoryUserInventoryCustodyUnitFixture(t)
	aad, err := owner.context()
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*directoryUserInventoryCursorInput){
		"schema":       func(input *directoryUserInventoryCursorInput) { input.Schema++ },
		"generation":   func(input *directoryUserInventoryCursorInput) { input.Generation.ID = "invalid" },
		"checkpoint":   func(input *directoryUserInventoryCursorInput) { input.Generation.Checkpoint = [32]byte{} },
		"state":        func(input *directoryUserInventoryCursorInput) { input.Generation.State = DirectorySyncReconciling },
		"source scope": func(input *directoryUserInventoryCursorInput) { input.Bindings.Scope.ProviderID = "other" },
		"source actor": func(input *directoryUserInventoryCursorInput) { input.Bindings.ActorID = "other" },
		"epoch":        func(input *directoryUserInventoryCursorInput) { input.Epoch = 0 },
		"expired":      func(input *directoryUserInventoryCursorInput) { input.ValidUntil = time.Now().Add(-time.Second) },
		"extended": func(input *directoryUserInventoryCursorInput) {
			input.ValidUntil = input.Bindings.ValidUntil.Add(time.Second)
		},
		"empty source": func(input *directoryUserInventoryCursorInput) { input.Source = nil },
	} {
		t.Run(name, func(t *testing.T) {
			input := original
			change(&input)
			plain, err := providerLoginPayloadEncode(input)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(plain)
			wire, err := owner.payload.seal(t.Context(), aad, plain, directoryUserInventoryCursorWireMaximum)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wire)
			if custody, source, err := owner.open(t.Context(), wire); !errors.Is(err, sso.ErrForbidden) || source != nil || custody.owner != nil {
				t.Fatal("invalid original custody was not denied before any owner read", err)
			}
		})
	}
}

func TestDirectoryUserInventoryPageCustodyProtectsImplicitSerialization(t *testing.T) {
	owner, _ := directoryUserInventoryCustodyUnitFixture(t)
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if fmt.Sprintf(verb, owner) != "sso.postgres.DirectoryUserInventoryDriftPageCustody(redacted)" {
			t.Fatal("custody formatting disclosed borrowed owners")
		}
	}
	if _, err := json.Marshal(owner); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("custody owner was JSON serializable", err)
	}
	if _, err := owner.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("custody owner was text serializable", err)
	}
}
