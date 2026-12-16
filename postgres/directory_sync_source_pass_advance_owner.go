package postgres

import (
	"crypto/sha256"
	"encoding/base64"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

func directorySourcePassAdvanceCommandID(scope scim.Scope, generation identity.CommandID, expectedVersion uint64) (identity.CommandID, error) {
	if expectedVersion == 0 || !providerID(string(scope.TenantID)) || !providerID(string(scope.OrganizationID)) ||
		!providerID(scope.ProviderID) || !providerID(scope.ConnectionID) {
		return "", sso.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(generation)); err != nil {
		return "", sso.ErrInvalidInput
	}
	// Like Finish, canonical bounded IDs contain no NUL. The caller's original
	// expected version identifies this page attempt even after a pending hold or
	// committed successor changes the generation. Budgets, actor, policy and
	// deadlines cannot turn a retry into permission to select another page.
	framed := "sso/directory-sync-source-pass-advance/v1\x00" + string(scope.TenantID) + "\x00" +
		string(scope.OrganizationID) + "\x00" + scope.ProviderID + "\x00" + scope.ConnectionID + "\x00" +
		string(generation) + "\x00" + strconv.FormatUint(expectedVersion, 10)
	digest := sha256.Sum256([]byte(framed))
	commandID, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(digest[:16]))
	if err != nil || commandID == generation {
		return "", sso.ErrInvalidInput
	}
	return commandID, nil
}

// current must be built from the exact configured source actor and immutable
// scope, then independently authorized for this operation. This guard only
// selects the original binding for native kernel recovery; it grants no access
// and does not replace retained command policy with current authorization.
func validDirectorySourcePassAdvanceRetainedBinding(current, retained identity.CommandBinding) bool {
	op := identity.SSODirectorySyncSourcePassAdvanceOperation()
	if current.ActorID == "" || current.TenantID == "" || current.RecordID == "" || current.CommandID == "" ||
		current.ActorKind != authorization.SubjectServiceAccount || current.UserID != "" || current.AnonymousFlowID != "" ||
		current.OperationID != op.OperationID || current.SchemaID != op.SchemaID || current.SchemaVersion != op.SchemaVersion ||
		current.LinkMode != 0 || current.CorrelationID != string(current.CommandID) {
		return false
	}
	return providerRecovery(retained) == providerRecovery(current) && retained.AnonymousFlowID == "" && retained.LinkMode == 0 &&
		retained.SchemaID == op.SchemaID && retained.SchemaVersion == op.SchemaVersion && retained.CorrelationID == string(retained.CommandID)
}
