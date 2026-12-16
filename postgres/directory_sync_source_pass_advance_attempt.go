package postgres

import (
	"crypto/sha256"
	"encoding/base64"
	"math"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

const directorySourcePassAdvanceMaximumAttempts uint8 = 3

// Attempt zero preserves the original public page identity. Only settlement of
// an already held page can use later ordinals after native terminal rollback.
// Changing policy, custody bytes, budgets or deadlines cannot choose another ID.
func directorySourcePassAdvanceAttemptCommandID(scope scim.Scope, generation identity.CommandID,
	expectedVersion uint64, ordinal uint8) (identity.CommandID, error) {
	if ordinal >= directorySourcePassAdvanceMaximumAttempts {
		return "", sso.ErrInvalidInput
	}
	original, err := directorySourcePassAdvanceCommandID(scope, generation, expectedVersion)
	if err != nil {
		return "", err
	}
	if ordinal == 0 {
		return original, nil
	}
	// The underlying page identity validates canonical bounded IDs without NUL.
	// Frame the same complete logical scope and original version, plus only the
	// internal ordinal. Never derive an ordinal from the mutable generation row.
	framed := "sso/directory-sync-source-pass-advance-attempt/v1\x00" + string(scope.TenantID) + "\x00" +
		string(scope.OrganizationID) + "\x00" + scope.ProviderID + "\x00" + scope.ConnectionID + "\x00" +
		string(generation) + "\x00" + strconv.FormatUint(expectedVersion, 10) + "\x00" + strconv.FormatUint(uint64(ordinal), 10)
	digest := sha256.Sum256([]byte(framed))
	commandID, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(digest[:16]))
	if err != nil || commandID == generation || commandID == original {
		return "", sso.ErrInvalidInput
	}
	return commandID, nil
}

// This pure eligibility check grants no source, custody or execution authority.
// The caller obtains receipt and raw failure together from RecoverFeatureCommand,
// then opens the exact original held frame and fences its marker, predecessor,
// current authority, source epoch and original cutoff before another admission.
// A public error translation or an arbitrary noncommit is not rollback evidence.
func directorySourcePassAdvanceNextAttemptOrdinal(scope scim.Scope, current identity.CommandBinding,
	expectedVersion, heldVersion uint64, ordinal uint8, receipt sso.Completion, failure error) (uint8, error) {
	operation := identity.SSODirectorySyncSourcePassAdvanceOperation()
	if ordinal >= directorySourcePassAdvanceMaximumAttempts || expectedVersion == 0 || expectedVersion >= math.MaxUint64-1 ||
		heldVersion != expectedVersion+1 || current.TenantID != scope.TenantID || current.ValidateFor(operation) != nil {
		return 0, sso.ErrForbidden
	}
	commandID, err := directorySourcePassAdvanceAttemptCommandID(scope, identity.CommandID(current.RecordID), expectedVersion, ordinal)
	if err != nil || current.CommandID != commandID || !validDirectorySourcePassAdvanceRetainedBinding(current, receipt.Binding) ||
		receipt.Validate() != nil || receipt.Feature == nil || receipt.Feature.Operation != operation {
		return 0, sso.ErrForbidden
	}
	if receipt.Outcome != identity.CommitOutcomeNotCommitted {
		if failure != nil {
			return 0, failure
		}
		return 0, sso.ErrDirectoryReconciliation
	}
	// Native dependency-failure terminal history and successful expired-pending
	// rollback recovery return this exact raw type. Do not infer the class from
	// nil, text, context cancellation, wrapped or translated availability errors.
	if _, availableRollback := failure.(identity.UnavailableError); !availableRollback {
		if failure != nil {
			return 0, failure
		}
		return 0, sso.ErrDirectoryReconciliation
	}
	if ordinal == directorySourcePassAdvanceMaximumAttempts-1 {
		return 0, sso.ErrDirectoryReconciliation
	}
	return ordinal + 1, nil
}
