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
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

func TestDirectoryGroupInventoryPageCustodyRejectsMissingOwners(t *testing.T) {
	crypto, _, _, _ := providerLoginPayloadFixture(t)
	for _, service := range []*DirectoryGroupSyncService{nil, {}} {
		if owner, err := NewDirectoryGroupInventoryDriftPageCustody(service, crypto.Envelope, "login"); !errors.Is(err, sso.ErrInvalidInput) || owner != nil {
			t.Fatal("missing Group service acquired retained custody", err)
		}
	}
	for _, owner := range []*DirectoryGroupInventoryDriftPageCustody{nil, {}} {
		if wire, err := owner.SealCursor(t.Context(), DirectoryGroupInventoryDriftPageCursor{}); err == nil || wire != nil {
			t.Fatal("missing Group custody owner retained cursor", err)
		}
		page, err := owner.Continue(t.Context(), []byte("not-custody"), DirectoryGroupInventoryDriftPageBudget{})
		if err == nil || !reflect.DeepEqual(page, DirectoryGroupInventoryDriftPage{}) {
			t.Fatal("missing Group custody owner disclosed preview", err)
		}
	}
}

func directoryGroupInventoryCustodyUnitFixture(t *testing.T) (*DirectoryGroupInventoryDriftPageCustody, directoryGroupInventoryCursorInput) {
	t.Helper()
	crypto, _, _, _ := providerLoginPayloadFixture(t)
	core := &DirectoryGroupSyncService{pool: &database.Pool{}, scope: DirectoryGroupSyncConfig{TenantID: "tenant", OrganizationID: "organization", ConnectionID: "connection", Clock: clock.System{}, MaximumDuration: time.Second, PolicyID: "policy", PolicyVersion: 1}, config: DirectorySyncGroupEdgesConfig{AuthorityNamespace: "directory"}}
	owner, err := NewDirectoryGroupInventoryDriftPageCustody(core, crypto.Envelope, "login")
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	return owner, directoryGroupInventoryCursorInput{Schema: 1, Generation: directoryGroupInventoryStoredGeneration{ID: id, Provider: "provider", Number: 2, Version: 3, ProviderVersion: 4, MappingVersion: 5, State: DirectorySyncRunning, Mode: DirectorySyncDryRun, Checkpoint: [32]byte{6}}, Initial: [32]byte{7},
		Bindings:  scimpostgres.DirectorySourceBindings{Scope: scim.Scope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection"}, ActorID: "source-actor", ConnectionVersion: 8, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)},
		Authority: directoryGroupInventoryAuthority{TenantID: "tenant", PolicyNamespace: "directory", SubjectID: authorization.SubjectID("source-actor")}, Epoch: 9, ValidUntil: now.Add(5 * time.Second), Source: []byte("closed-native-group-cursor")}
}

func TestDirectoryGroupInventoryPageCustodyAuthenticatesOriginalScopeAndDeadline(t *testing.T) {
	owner, input := directoryGroupInventoryCustodyUnitFixture(t)
	aad, err := owner.context()
	if err != nil {
		t.Fatal(err)
	}
	plain, err := providerLoginPayloadEncode(input)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	wire, err := owner.payload.seal(t.Context(), aad, plain, directoryGroupInventoryCursorWireMaximum)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	custody, source, err := owner.open(t.Context(), wire)
	if err != nil || custody.owner != owner.service || custody.resolved.stored.current != DirectorySyncGeneration(input.Generation) || custody.resolved.stored.initial != input.Initial || custody.resolved.admission.epoch != input.Epoch || custody.resolved.admission.scope != authoritypg.AuthorityScope(input.Authority) || !custody.resolved.admission.validUntil.Equal(input.ValidUntil) || !reflect.DeepEqual(source, input.Source) || custody.resolved.admission.source != (scimpostgres.DirectorySourceObservation{}) {
		t.Fatal("outer retention changed original identity/deadline or reconstructed mutation-capable source observation", err)
	}
	defer clear(source)
	for _, change := range []func(*DirectoryGroupSyncService){
		func(core *DirectoryGroupSyncService) { core.scope.TenantID = "other" },
		func(core *DirectoryGroupSyncService) { core.scope.OrganizationID = "other" },
		func(core *DirectoryGroupSyncService) { core.scope.ConnectionID = "other" },
		func(core *DirectoryGroupSyncService) { core.scope.PolicyVersion++ },
		func(core *DirectoryGroupSyncService) { core.config.AuthorityNamespace = "other" },
	} {
		core := *owner.service
		change(&core)
		foreign := *owner
		foreign.service = &core
		if _, source, err := foreign.open(t.Context(), wire); err == nil || source != nil {
			t.Fatal("foreign Group deployment opened original custody", err)
		}
	}
	userOwner, _ := directoryUserInventoryCustodyUnitFixture(t)
	if _, source, err := userOwner.open(t.Context(), wire); err == nil || source != nil {
		t.Fatal("Group-only retention selected User preview purpose", err)
	}
	corrupt := append([]byte(nil), wire...)
	corrupt[len(corrupt)/2] ^= 1
	for _, rejected := range [][]byte{nil, corrupt, make([]byte, directoryGroupInventoryCursorWireMaximum+1)} {
		if _, source, err := owner.open(context.Background(), rejected); err == nil || source != nil {
			t.Fatal("missing,corrupt or oversized Group custody opened", err)
		}
	}
}

func TestDirectoryGroupInventoryPageCustodySeparatesTargetedAndLegacyPurposes(t *testing.T) {
	legacy, input := directoryGroupInventoryCustodyUnitFixture(t)
	core := *legacy.service
	core.targetedGroupPreview = true
	targeted := *legacy
	targeted.service = &core
	for _, owner := range []*DirectoryGroupInventoryDriftPageCustody{legacy, &targeted} {
		aad, err := owner.context()
		if err != nil {
			t.Fatal(err)
		}
		plain, err := providerLoginPayloadEncode(input)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(plain)
		wire, err := owner.payload.seal(t.Context(), aad, plain, directoryGroupInventoryCursorWireMaximum)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(wire)
		if _, source, err := owner.open(t.Context(), wire); err != nil || len(source) == 0 {
			t.Fatal("same preview profile could not reopen original custody", err)
		} else {
			clear(source)
		}
		foreign := legacy
		if owner == legacy {
			foreign = &targeted
		}
		if _, source, err := foreign.open(t.Context(), wire); err == nil || source != nil {
			t.Fatal("sealed continuation crossed targeted/legacy preview profiles", err)
		}
	}
}

func TestDirectoryGroupInventoryPageCustodyRejectsInvalidOriginalInput(t *testing.T) {
	owner, original := directoryGroupInventoryCustodyUnitFixture(t)
	aad, err := owner.context()
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*directoryGroupInventoryCursorInput){
		"schema":       func(input *directoryGroupInventoryCursorInput) { input.Schema++ },
		"generation":   func(input *directoryGroupInventoryCursorInput) { input.Generation.ID = "invalid" },
		"checkpoint":   func(input *directoryGroupInventoryCursorInput) { input.Generation.Checkpoint = [32]byte{} },
		"state":        func(input *directoryGroupInventoryCursorInput) { input.Generation.State = DirectorySyncReconciling },
		"mapping":      func(input *directoryGroupInventoryCursorInput) { input.Generation.MappingVersion = 0 },
		"source scope": func(input *directoryGroupInventoryCursorInput) { input.Bindings.Scope.ProviderID = "other" },
		"source actor": func(input *directoryGroupInventoryCursorInput) { input.Bindings.ActorID = "other" },
		"epoch":        func(input *directoryGroupInventoryCursorInput) { input.Epoch = 0 },
		"expired":      func(input *directoryGroupInventoryCursorInput) { input.ValidUntil = time.Now().Add(-time.Second) },
		"extended": func(input *directoryGroupInventoryCursorInput) {
			input.ValidUntil = input.Bindings.ValidUntil.Add(time.Second)
		},
		"empty source": func(input *directoryGroupInventoryCursorInput) { input.Source = nil },
		"oversized source": func(input *directoryGroupInventoryCursorInput) {
			input.Source = make([]byte, directoryGroupInventoryNativeCursorMaximum+1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			input := original
			change(&input)
			plain, err := providerLoginPayloadEncode(input)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(plain)
			wire, err := owner.payload.seal(t.Context(), aad, plain, directoryGroupInventoryCursorWireMaximum)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(wire)
			if custody, source, err := owner.open(t.Context(), wire); !errors.Is(err, sso.ErrForbidden) || source != nil || custody.owner != nil {
				t.Fatal("invalid original Group custody passed before any source read", err)
			}
		})
	}
}

func TestDirectoryGroupInventoryPageCustodyProtectsImplicitSerialization(t *testing.T) {
	owner, _ := directoryGroupInventoryCustodyUnitFixture(t)
	for _, verb := range []string{"%v", "%+v", "%#v"} {
		if fmt.Sprintf(verb, owner) != "sso.postgres.DirectoryGroupInventoryDriftPageCustody(redacted)" {
			t.Fatal("Group custody disclosed borrowed owners")
		}
	}
	if _, err := json.Marshal(owner); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("Group owner JSON serialized", err)
	}
	if _, err := owner.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("Group owner text serialized", err)
	}
}
