package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

// Retained preparation for the real custody-backed participant, not a reason
// to add a placeholder participant before its native dependency is available.
func TestDirectorySourcePassAdvanceRecoveryWithoutNativeJournalIsUnknown(t *testing.T) {
	phase := &directorySourcePassAdvancePhase{}
	status, err := phase.RecoverParticipant(t.Context(), kernel.RecoveryWork{})
	if err == nil || status != kernel.RecoveryUnknown {
		t.Fatal("an absent native recovery capability cannot prove commit or noncommit", status, err)
	}
}

func TestDirectorySourcePassAdvanceNoEffectsSelectionBindsExactOriginal(t *testing.T) {
	phase := directorySourcePassAdvanceNoEffectsStructuralCase(t)
	if _, err := phase.commandFields(); err == nil {
		t.Fatal("an absent no-effects selection became an advance command")
	}
	source, err := directorySourcePassAdvanceSourceCommitment(phase.fields)
	if err != nil {
		t.Fatal(err)
	}
	selected := directorySourcePassNoEffects{key: phase.key, source: source,
		before: directorySourcePassAdvanceFrontierCommitment(phase.before), next: directorySourcePassAdvanceFrontierCommitment(phase.next)}
	phase.noEffects = &selected
	fields, err := phase.commandFields()
	if err != nil || len(fields) != 5 {
		t.Fatal("exact internal selection did not bind the structural command", err)
	}
	for name, change := range map[string]func(*directorySourcePassNoEffects){
		"zero selection": func(s *directorySourcePassNoEffects) { *s = directorySourcePassNoEffects{} },
		"generation":     func(s *directorySourcePassNoEffects) { s.key.generation.ID = "AgICAgICAgICAgICAgICAg" },
		"version":        func(s *directorySourcePassNoEffects) { s.key.generation.Version++ },
		"scope":          func(s *directorySourcePassNoEffects) { s.key.scope.ConnectionID = "other-connection" },
		"source custody": func(s *directorySourcePassNoEffects) { s.source[0] ^= 1 },
		"predecessor":    func(s *directorySourcePassNoEffects) { s.before[0] ^= 1 },
		"successor":      func(s *directorySourcePassNoEffects) { s.next[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := selected
			change(&foreign)
			phase.noEffects = &foreign
			if _, err := phase.commandFields(); err == nil {
				t.Fatal("a foreign selection became an advance command")
			}
		})
	}
}

func TestDirectorySourcePassAdvanceFrontierCommitmentPreservesExactOriginalDeadline(t *testing.T) {
	phase := directorySourcePassAdvanceNoEffectsStructuralCase(t)
	original := directorySourcePassAdvanceFrontierCommitment(phase.before)
	zoneOnly := phase.before
	zoneOnly.validUntil = zoneOnly.validUntil.In(time.FixedZone("same instant", 7200))
	if directorySourcePassAdvanceFrontierCommitment(zoneOnly) != original {
		t.Fatal("same original instant changed commitment")
	}
	for name, change := range map[string]func(*directorySourcePassFrontier){
		"deadline":           func(f *directorySourcePassFrontier) { f.validUntil = f.validUntil.Add(time.Microsecond) },
		"connection version": func(f *directorySourcePassFrontier) { f.connectionVersion++ },
		"epoch":              func(f *directorySourcePassFrontier) { f.epoch++ },
		"phase":              func(f *directorySourcePassFrontier) { f.phase = directorySourcePassGroups },
		"cursor":             func(f *directorySourcePassFrontier) { f.cursor = []byte("another retained cursor") },
		"terminal":           func(f *directorySourcePassFrontier) { f.terminal = []byte("another retained terminal") },
	} {
		t.Run(name, func(t *testing.T) {
			changed := phase.before
			change(&changed)
			if directorySourcePassAdvanceFrontierCommitment(changed) == original {
				t.Fatal("a changed original retained the page commitment")
			}
		})
	}
}

// Opaque bytes exercise private structural matching only. They are not SCIM
// authority and are never passed to a native fence or production callback.
func directorySourcePassAdvanceNoEffectsStructuralCase(t *testing.T) *directorySourcePassAdvancePhase {
	t.Helper()
	key := directorySourcePassGeneration{
		scope: scim.Scope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection"},
		generation: DirectorySyncGeneration{ID: "AQEBAQEBAQEBAQEBAQEBAQ", Provider: "provider", Number: 1, Version: 7,
			ProviderVersion: 1, MappingVersion: 1, Mode: DirectorySyncApply, State: DirectorySyncRunning, Checkpoint: [32]byte{1}},
	}
	before := directorySourcePassFrontier{connectionVersion: 3, epoch: 5, validUntil: time.Now().UTC().Truncate(time.Microsecond).Add(time.Minute),
		phase: directorySourcePassUsers, cursor: []byte("structural predecessor")}
	next := before
	next.cursor = []byte("structural successor")
	epoch, err := scimpostgres.DirectorySourcePassEpochField(scimpostgres.DirectorySourceEpoch{Scope: key.scope, ConnectionVersion: before.connectionVersion, Revision: before.epoch})
	if err != nil {
		t.Fatal(err)
	}
	structuralSource := [32]byte{1}
	return &directorySourcePassAdvancePhase{key: key, before: before, next: next,
		fields: []identity.FeatureField{{Name: "scim.directory-source", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: structuralSource[:]}}, epoch}}
}
