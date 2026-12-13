package postgres

import (
	"bytes"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	"github.com/faustbrian/go-sso"
)

func directoryMemberSourceChild() (*directorySyncChild, organizationpg.DirectoryTeamGrantInput) {
	scope := organizationpg.DirectoryTeamGrantScope{TenantID: "tenant", OrganizationID: "org", ProviderID: "provider", ConnectionID: "connection", GroupID: "AQEBAQEBAQEBAQEBAQEBAQ", TeamID: "team", UserID: "stored-local-user"}
	input := organizationpg.DirectoryTeamGrantInput{Scope: scope, ActorID: "service", User: identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1},
		OrganizationVersion: 1, CredentialVersion: 1, MemberVersion: 1, MemberAuthorizationVersion: 1, TeamVersion: 1, Active: true}
	child := &directorySyncChild{
		service:    &DirectoryGroupSyncService{pool: &database.Pool{}, directory: &kernel.Repository{}, organizations: &organizationpg.Repository{}, config: DirectorySyncGroupEdgesConfig{Source: &scimpostgres.GroupsService{}}},
		generation: DirectorySyncGeneration{Provider: "provider", Number: 2, ProviderVersion: 3, MappingVersion: 5},
		batch:      sso.DirectoryDeltaBatch{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: "provider", ConnectionID: "connection", Generation: 2, MappingVersion: 5},
		admission:  directoryEdgeAdmission{bindings: scimpostgres.DirectorySourceBindings{Scope: scim.Scope{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, ProviderID: "provider", ConnectionID: "connection"}, ActorID: input.ActorID, ConnectionVersion: 7}},
		edge:       scimpostgres.DirectoryGroupEdge{GroupID: "AQEBAQEBAQEBAQEBAQEBAQ", UserID: "AgICAgICAgICAgICAgICAg", Present: true},
		teamScope:  scope, binding: identity.CommandBinding{UserID: scope.UserID},
	}
	return child, input
}

func TestDirectoryMemberSourceOptInClonesWithoutChangingOrdinaryProfiles(t *testing.T) {
	child, input := directoryMemberSourceChild()
	ordinary, err := child.prepareDirectoryTeamGrant(input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ordinary.MemberSourceField(); err == nil {
		t.Fatal("default profile added provenance")
	}
	selected, err := child.service.WithMemberSourceProvenance()
	if err != nil || selected == child.service || child.service.memberSourceProvenance || !selected.memberSourceProvenance || selected.organizations != child.service.organizations || selected.config.Source != child.service.config.Source {
		t.Fatal("selection changed borrowed owners or original service", err)
	}
	child.service = selected
	child.update, err = child.prepareDirectoryTeamGrant(input)
	if err != nil || child.requireMemberSourceProvenance() != nil {
		t.Fatal("exact admitted member did not match selected update", err)
	}
	before, _ := ordinary.Field()
	after, _ := child.update.Field()
	if !bytes.Equal(before.Value.Bytes, after.Value.Bytes) || ordinary.RecordID() != child.update.RecordID() {
		t.Fatal("new evidence changed existing grant encoding or identity")
	}
	want := organizationpg.DirectoryTeamMemberSource{Scope: input.Scope, MemberResourceID: "AgICAgICAgICAgICAgICAg", ProviderVersion: 3, MappingVersion: 5, ConnectionVersion: 7}
	if !child.update.MatchesMemberSource(want, true) {
		t.Fatal("resource or native local User was inferred from the wrong identity")
	}
	mixed := &DirectoryMixedSyncService{core: selected}
	cloned, err := mixed.WithMemberSourceProvenance()
	if err != nil || cloned == mixed || cloned.core == mixed.core || !cloned.core.memberSourceProvenance {
		t.Fatal("mixed selection did not clone shared child owner", err)
	}
	for _, candidate := range []*DirectoryGroupSyncService{nil, {}} {
		if _, err := candidate.WithMemberSourceProvenance(); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("unconfigured selector accepted", err)
		}
	}
	for _, candidate := range []*DirectoryMixedSyncService{nil, {}} {
		if _, err := candidate.WithMemberSourceProvenance(); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("unconfigured mixed selector accepted", err)
		}
	}
	child.user = &directorySyncUserChild{}
	if child.memberSourceProvenanceSelected() {
		t.Fatal("mixed User child entered Group member provenance")
	}
}

func TestDirectoryMemberSourceRejectsChangedEdgeTargetAndSourceVersions(t *testing.T) {
	for name, edit := range map[string]func(*directorySyncChild){
		"resource":               func(p *directorySyncChild) { p.edge.UserID = "AwMDAwMDAwMDAwMDAwMDAw" },
		"group":                  func(p *directorySyncChild) { p.edge.GroupID = "BAQEBAQEBAQEBAQEBAQEBA" },
		"local User":             func(p *directorySyncChild) { p.binding.UserID = "other-local" },
		"provider incarnation":   func(p *directorySyncChild) { p.generation.ProviderVersion++ },
		"mapping incarnation":    func(p *directorySyncChild) { p.batch.MappingVersion++; p.generation.MappingVersion++ },
		"connection incarnation": func(p *directorySyncChild) { p.admission.bindings.ConnectionVersion++ },
		"provider":               func(p *directorySyncChild) { p.admission.bindings.Scope.ProviderID = "other" },
		"presence":               func(p *directorySyncChild) { p.edge.Present = false },
	} {
		t.Run(name, func(t *testing.T) {
			child, input := directoryMemberSourceChild()
			child.service, _ = child.service.WithMemberSourceProvenance()
			child.update, _ = child.prepareDirectoryTeamGrant(input)
			edit(child)
			if err := child.requireMemberSourceProvenance(); err == nil {
				t.Fatal("changed exact admitted evidence retained attribution")
			}
		})
	}
	child, input := directoryMemberSourceChild()
	child.service, _ = child.service.WithMemberSourceProvenance()
	child.edge.UserID = ""
	if _, err := child.prepareDirectoryTeamGrant(input); err == nil {
		t.Fatal("missing member resource accepted")
	}
}
