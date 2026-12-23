package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

func TestEnforcementDeactivationRequiresConfiguredOrdinaryAdministration(t *testing.T) {
	if _, err := NewEnforcementDeactivationService(nil, EnforcementDeactivationConfig{}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("missing primary admitted ordinary deactivation", err)
	}
	for _, service := range []*EnforcementDeactivationService{nil, {}} {
		if _, err := service.Deactivate(t.Context(), EnforcementDeactivationRequest{}); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("missing ordinary authentication owner admitted deactivation", err)
		}
		if _, err := service.Recover(t.Context(), identity.RecoveryQuery{}, authorization.DecisionContext{}); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("missing receipt owner admitted recovery", err)
		}
	}
}

func TestEnforcementDeactivationRejectsInvalidVersionsBeforeObservation(t *testing.T) {
	service := &EnforcementDeactivationService{admin: &EnforcementAdminAdmissionService{}}
	for _, version := range []uint64{0, ^uint64(0)} {
		request := EnforcementDeactivationRequest{CommandID: deactivationTestCommandID(t), ExpectedVersion: version}
		if _, err := service.Deactivate(t.Context(), request); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatal("invalid predecessor reached ordinary observation", err)
		}
	}
	if _, err := service.Deactivate(t.Context(), EnforcementDeactivationRequest{ExpectedVersion: 1}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("missing exact command identity reached ordinary observation", err)
	}
	if _, err := service.Deactivate(nil, EnforcementDeactivationRequest{}); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("nil context admitted deactivation", err)
	}
}

func TestEnforcementDeactivationIntentRetainsOriginalActorTOTPAndExactRevision(t *testing.T) {
	binding := deactivationTestBinding(t)
	owner := enforcementRecoveryOwner{user: binding.UserID, totp: string(deactivationTestCommandID(t)), enrollment: 4, authority: 7}
	command, err := newEnforcementDeactivationCommand(binding, owner, 9, []string{"a.example", "b.example"}, enforcementV1Declaration{})
	if err != nil {
		t.Fatal(err)
	}
	intent, ok := command.Feature()
	if !ok || intent.Binding != binding || intent.Operation != enforcementAdminUpdate {
		t.Fatal("deactivation substituted the ordinary operation or actor")
	}
	want := map[string]identity.FeatureValue{
		"sso.enforcement.mode":                              {Kind: identity.FeatureText, Text: "disabled"},
		"sso.enforcement.expected-version":                  {Kind: identity.FeatureUint64, Uint64: 9},
		"sso.enforcement.recovery.organization":             {Kind: identity.FeatureText, Text: binding.RecordID},
		"sso.enforcement.recovery.user":                     {Kind: identity.FeatureText, Text: string(binding.UserID)},
		"sso.enforcement.recovery.factor":                   {Kind: identity.FeatureText, Text: owner.totp},
		"sso.enforcement.recovery.enrollment-version":       {Kind: identity.FeatureUint64, Uint64: 4},
		"sso.enforcement.recovery.factor-authority-version": {Kind: identity.FeatureUint64, Uint64: 7},
		"sso.enforcement.verified-domains":                  {Kind: identity.FeatureText, Text: "a.example\nb.example"},
	}
	if len(intent.Fields) != len(want) {
		t.Fatal("deactivation omitted or added command intent")
	}
	for _, field := range intent.Fields {
		value, exists := want[field.Name]
		if !exists || field.Value.Kind != value.Kind || field.Value.Text != value.Text || field.Value.Uint64 != value.Uint64 {
			t.Fatal("deactivation changed an original actor or policy input")
		}
	}
	intent.Fields[0].Value = identity.FeatureValue{Kind: identity.FeatureText, Text: "changed"}
	retained, _ := command.Feature()
	if retained.Fields[0].Value.Text == "changed" {
		t.Fatal("caller projection rewrote retained deactivation intent")
	}
	owner.user = "foreign"
	if _, err := newEnforcementDeactivationCommand(binding, owner, 9, []string{"example.com"}, enforcementV1Declaration{}); err == nil {
		t.Fatal("foreign actor was substituted for the authenticated TOTP owner")
	}
}

func TestEnforcementDeactivationPhaseFencesOrdinaryOperationAndExactLifecycle(t *testing.T) {
	binding := deactivationTestBinding(t)
	owner := enforcementRecoveryOwner{user: binding.UserID, totp: string(deactivationTestCommandID(t)), enrollment: 4, authority: 7}
	command, err := newEnforcementDeactivationCommand(binding, owner, 9, []string{"example.com"}, enforcementV1Declaration{})
	if err != nil {
		t.Fatal(err)
	}
	phase := enforcementDeactivationPhase{command: command, admin: &EnforcementAdminAdmissionService{},
		admission: EnforcementAdminAdmission{state: &enforcementAdminEvidence{}},
		lifecycle: kernel.LifecyclePlan{EventType: enforcementActivationEvent, BeforeVersion: 9, AfterVersion: 10}}
	registration := kernel.FeatureRegistration{Contributor: enforcementAdminContributor, Operation: enforcementAdminUpdate}
	plan := kernel.CommandPlan{SubjectType: "organization", Feature: &registration, Lifecycle: &phase.lifecycle}
	if err := phase.ValidateFeatureCommand(command, plan); err != nil {
		t.Fatal("exact ordinary deactivation registration denied", err)
	}
	for name, change := range map[string]func(*enforcementDeactivationPhase, *kernel.CommandPlan){
		"missing admin": func(p *enforcementDeactivationPhase, _ *kernel.CommandPlan) { p.admin = nil },
		"missing observation": func(p *enforcementDeactivationPhase, _ *kernel.CommandPlan) {
			p.admission = EnforcementAdminAdmission{}
		},
		"different command":    func(p *enforcementDeactivationPhase, _ *kernel.CommandPlan) { p.command = identity.Command{} },
		"different subject":    func(_ *enforcementDeactivationPhase, p *kernel.CommandPlan) { p.SubjectType = "user" },
		"missing registration": func(_ *enforcementDeactivationPhase, p *kernel.CommandPlan) { p.Feature = nil },
		"emergency operation": func(_ *enforcementDeactivationPhase, p *kernel.CommandPlan) {
			p.Feature = &kernel.FeatureRegistration{Contributor: emergencyDisableContributor, Operation: emergencyDisableOperation}
		},
		"missing lifecycle": func(_ *enforcementDeactivationPhase, p *kernel.CommandPlan) { p.Lifecycle = nil },
		"changed successor": func(_ *enforcementDeactivationPhase, p *kernel.CommandPlan) {
			p.Lifecycle = &kernel.LifecyclePlan{EventType: enforcementActivationEvent, BeforeVersion: 9, AfterVersion: 11}
		},
		"zero predecessor": func(p *enforcementDeactivationPhase, plan *kernel.CommandPlan) {
			p.lifecycle.BeforeVersion, p.lifecycle.AfterVersion = 0, 1
			plan.Lifecycle = &p.lifecycle
		},
		"overflow": func(p *enforcementDeactivationPhase, plan *kernel.CommandPlan) {
			p.lifecycle.BeforeVersion, p.lifecycle.AfterVersion = ^uint64(0), 0
			plan.Lifecycle = &p.lifecycle
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate, candidatePlan := phase, plan
			change(&candidate, &candidatePlan)
			if err := candidate.ValidateFeatureCommand(command, candidatePlan); !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("substituted ordinary deactivation plan admitted", err)
			}
		})
	}
	if _, err := phase.ApplyFeature(t.Context(), kernel.Work{}, command); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("unbound original ordinary authority reached policy mutation", err)
	}
	if err := phase.CheckFeatureCommit(t.Context(), kernel.Work{}, command); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("unbound original ordinary authority reached final commit", err)
	}
}

func TestEnforcementDeactivationRecoveryRejectsForeignOperationAndActor(t *testing.T) {
	service := &EnforcementDeactivationService{admin: &EnforcementAdminAdmissionService{}}
	for name, query := range map[string]identity.RecoveryQuery{
		"emergency operation":  {OperationID: emergencyDisableOperation.OperationID, ActorKind: authorization.SubjectUser, ActorID: "actor", UserID: "actor", RecordID: "organization"},
		"foreign actor":        {OperationID: enforcementAdminUpdate.OperationID, ActorKind: authorization.SubjectUser, ActorID: "foreign", UserID: "actor", RecordID: "organization"},
		"missing organization": {OperationID: enforcementAdminUpdate.OperationID, ActorKind: authorization.SubjectUser, ActorID: "actor", UserID: "actor"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := service.Recover(t.Context(), query, authorization.DecisionContext{}); !errors.Is(err, sso.ErrForbidden) {
				t.Fatal("foreign receipt query reached recovery owner", err)
			}
		})
	}
}

func TestEnforcementDeactivationConfigurationPreservesCustody(t *testing.T) {
	config := EnforcementDeactivationConfig{PolicyID: "private-policy"}
	if strings.Contains(fmt.Sprintf("%+v", config), config.PolicyID) {
		t.Fatal("deactivation configuration escaped diagnostic redaction")
	}
	if _, err := json.Marshal(config); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("deactivation configuration serialized", err)
	}
	if _, err := config.MarshalText(); !errors.Is(err, sso.ErrSensitiveSerialization) {
		t.Fatal("deactivation configuration text serialized", err)
	}
}

func deactivationTestCommandID(t *testing.T) identity.CommandID {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func deactivationTestBinding(t *testing.T) identity.CommandBinding {
	t.Helper()
	id := deactivationTestCommandID(t)
	return identity.CommandBinding{CommandID: id, TenantID: "tenant", UserID: "actor", ActorID: "actor", ActorKind: authorization.SubjectUser,
		RecordID: "organization", OperationID: enforcementAdminUpdate.OperationID, SchemaID: enforcementAdminUpdate.SchemaID,
		SchemaVersion: enforcementAdminUpdate.SchemaVersion, PolicyID: "policy", PolicyVersion: 1, CorrelationID: string(id)}
}
