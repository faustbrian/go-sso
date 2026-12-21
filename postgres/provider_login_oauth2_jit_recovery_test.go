package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

type oauth2JITReceiptReader func(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (identity.CommandResult, error)

func (read oauth2JITReceiptReader) RecoverFeatureCommand(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	return read(ctx, q, caller)
}

func oauth2JITReplayFixture(t *testing.T) (*providerLoginCallbackPhase, identity.CommandResult) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	start, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	flow, err := identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	op := kernel.SSOOAuth2SigninOperation()
	binding := identity.CommandBinding{CommandID: id, TenantID: "tenant", ActorID: "enterprise-login", ActorKind: authorization.SubjectServiceAccount,
		AnonymousFlowID: string(flow), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: "policy", PolicyVersion: 1, CorrelationID: string(id), RecordID: string(start)}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Operation: op, Binding: binding,
		Fields: []identity.FeatureField{{Name: "sso.oauth2.callback-input", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: make([]byte, 32)}}}})
	if err != nil {
		t.Fatal("construct original synthetic callback command", err)
	}
	result := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeNotCommitted, Feature: &identity.FeatureReceipt{Operation: op}}
	if result.Validate() != nil {
		t.Fatal("invalid original synthetic terminal receipt")
	}
	phase := &providerLoginCallbackPhase{providerLoginCallbackInvocation: providerLoginCallbackInvocation{
		service: &ProviderLoginService{config: ProviderLoginConfig{TenantID: binding.TenantID, ActorID: binding.ActorID}, policyVersion: 1}, command: command,
		found: providerLoginCallbackLookup{Row: providerLoginRowIdentity{Protocol: providerProtocolOAuth2}}},
		oauth2: &StaticOAuth2CompletionProfile{}, oauthJITPolicy: &providerOAuth2JITPolicy{}}
	return phase, result
}

func TestOAuth2JITReplayRecoversOnlyExactAuthoritativeTerminalFailure(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		change    func(*identity.CommandResult)
		forbidden bool
	}{
		{name: "retained mailbox conflict", err: identity.ConflictError{}, forbidden: true},
		{name: "retained denial", err: identity.ForbiddenError{}, forbidden: true},
		{name: "dependency failure", err: identity.UnavailableError{}},
		{name: "unclassified rollback"},
		{name: "query denied without receipt", err: identity.ForbiddenError{}, change: func(r *identity.CommandResult) { *r = identity.CommandResult{} }},
		{name: "foreign command conflict", err: identity.ConflictError{}, change: func(r *identity.CommandResult) { r.Binding.RecordID = "other-start" }},
		{name: "unknown receipt", err: identity.UnknownCommitError{}, change: func(r *identity.CommandResult) { r.Outcome = identity.CommitOutcomeUnknown }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			phase, original := oauth2JITReplayFixture(t)
			recovered := original
			if tc.change != nil {
				tc.change(&recovered)
			}
			called := false
			reader := oauth2JITReceiptReader(func(_ context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
				called = true
				b := original.Binding
				want := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, ActorID: b.ActorID, ActorKind: b.ActorKind,
					AnonymousFlowID: b.AnonymousFlowID, OperationID: b.OperationID, RecordID: b.RecordID}
				if q != want || caller.PolicyRevision != 1 || caller.Request.Tenant != authorization.TenantID(b.TenantID) ||
					caller.Request.Subject.Kind != b.ActorKind || caller.Request.Subject.ID != authorization.SubjectID(b.ActorID) ||
					caller.Request.Action != authorization.Action(b.OperationID) || caller.Request.Resource.Type != "identity.anonymous-flow" ||
					caller.Request.Resource.ID != authorization.ResourceID(b.AnonymousFlowID) {
					t.Fatal("recovery substituted original callback scope or configured current policy caller")
				}
				return recovered, tc.err
			})
			got := phase.recoverOAuth2JITReplayFailure(t.Context(), reader, original)
			want := sso.ErrUnavailable
			if tc.forbidden {
				want = sso.ErrForbidden
			}
			if !called || !errors.Is(got, want) {
				t.Fatalf("terminal replay classification: called=%t, got=%v, want=%v", called, got, want)
			}
			if !reflect.DeepEqual(original.Feature, &identity.FeatureReceipt{Operation: kernel.SSOOAuth2SigninOperation()}) {
				t.Fatal("recovery mutated the original terminal receipt")
			}
		})
	}
}

func TestOAuth2JITReplayDoesNotRecoverUnselectedLiveOrUnknownCommands(t *testing.T) {
	for name, change := range map[string]func(*providerLoginCallbackPhase, *identity.CommandResult){
		"default linked-only": func(p *providerLoginCallbackPhase, _ *identity.CommandResult) { p.oauthJITPolicy = nil },
		"OIDC": func(p *providerLoginCallbackPhase, _ *identity.CommandResult) {
			p.oauth2 = nil
			p.found.Row.Protocol = providerProtocolOIDC
		},
		"live execution": func(p *providerLoginCallbackPhase, _ *identity.CommandResult) {
			p.execution = &providerLoginCallbackExecution{}
		},
		"unknown": func(_ *providerLoginCallbackPhase, r *identity.CommandResult) {
			r.Outcome = identity.CommitOutcomeUnknown
		},
		"in progress": func(_ *providerLoginCallbackPhase, r *identity.CommandResult) {
			r.Outcome = identity.CommitOutcomeInProgress
		},
		"mismatched command": func(_ *providerLoginCallbackPhase, r *identity.CommandResult) { r.Binding.RecordID = "other-start" },
	} {
		t.Run(name, func(t *testing.T) {
			phase, original := oauth2JITReplayFixture(t)
			change(phase, &original)
			reader := oauth2JITReceiptReader(func(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (identity.CommandResult, error) {
				t.Fatal("nonterminal, live or unselected command reached historical recovery")
				return identity.CommandResult{}, nil
			})
			if err := phase.recoverOAuth2JITReplayFailure(t.Context(), reader, original); !errors.Is(err, sso.ErrUnavailable) {
				t.Fatal("nonterminal or unselected command became a retained denial", err)
			}
		})
	}
}
