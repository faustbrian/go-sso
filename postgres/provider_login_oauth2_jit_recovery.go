package postgres

import (
	"context"
	"errors"
	"reflect"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-sso"
)

type providerOAuth2JITReceiptReader interface {
	RecoverFeatureCommand(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (identity.CommandResult, error)
}

func (p *providerLoginCallbackPhase) recoverOAuth2JITReplayFailure(ctx context.Context, reader providerOAuth2JITReceiptReader, result identity.CommandResult) error {
	if p == nil || p.service == nil || ctx == nil || ctx.Err() != nil || reader == nil ||
		p.oauth2 == nil || p.oauthJITPolicy == nil || p.found.Row.Protocol != providerProtocolOAuth2 || p.execution != nil ||
		result.Validate() != nil || result.Outcome != identity.CommitOutcomeNotCommitted {
		return sso.ErrUnavailable
	}
	original, ok := p.command.Feature()
	if !ok || original.Operation != kernel.SSOOAuth2SigninOperation() || result.Binding != original.Binding ||
		result.Feature == nil || result.Feature.Operation != original.Operation {
		return sso.ErrUnavailable
	}
	binding := original.Binding
	query := identity.RecoveryQuery{CommandID: binding.CommandID, TenantID: binding.TenantID, ActorID: binding.ActorID, ActorKind: binding.ActorKind,
		UserID: binding.UserID, AnonymousFlowID: binding.AnonymousFlowID, OperationID: binding.OperationID, RecordID: binding.RecordID}
	caller := p.service.caller()
	caller.Request.Action = authorization.Action(binding.OperationID)
	caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(binding.AnonymousFlowID)}
	// Legacy JIT aborts retain the terminal class but no FeatureFailureCode.
	// The prepared-command terminal shortcut does not restore execution. Read
	// that same receipt through current-policy recovery, not outcome inference.
	recovered, err := reader.RecoverFeatureCommand(ctx, query, caller)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if recovered.Validate() != nil || !reflect.DeepEqual(recovered, result) {
		return sso.ErrUnavailable
	}
	var conflict identity.ConflictError
	var denied identity.ForbiddenError
	if errors.As(err, &conflict) || errors.As(err, &denied) {
		return sso.ErrForbidden
	}
	return sso.ErrUnavailable
}
