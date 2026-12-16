package postgres

import (
	"math"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// Structural receipt tests do not establish native storage or authorization.
// The public recovery path must obtain each receipt from the coordinator.
func TestDirectorySourcePassAdvanceReplayReceiptKeepsOriginalPageVersions(t *testing.T) {
	for _, test := range []struct {
		name                    string
		expected, before, after uint64
		allowed                 bool
	}{
		{"direct page", 7, 7, 8, true},
		{"effectful held page", 7, 8, 9, true},
		{"earlier page", 7, 6, 7, false},
		{"later page", 7, 9, 10, false},
		{"zero original", 0, 1, 2, false},
		{"direct maximum successor", math.MaxUint64 - 1, math.MaxUint64 - 1, math.MaxUint64, true},
		{"held maximum successor", math.MaxUint64 - 2, math.MaxUint64 - 1, math.MaxUint64, true},
		{"held overflow", math.MaxUint64 - 1, math.MaxUint64, 0, false},
		{"original overflow", math.MaxUint64, 1, 2, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			receipt := directorySourcePassAdvanceReplayReceiptCase()
			receipt.Feature.BeforeVersion, receipt.Feature.AfterVersion = test.before, test.after
			err := validateDirectorySourcePassAdvanceReplayReceipt(receipt, receipt.Binding, test.expected)
			if (err == nil) != test.allowed {
				t.Fatal("original request version did not fence the retained page", err)
			}
		})
	}
}

func TestDirectorySourcePassAdvanceReplayReceiptRejectsSubstitutedHistory(t *testing.T) {
	original := directorySourcePassAdvanceReplayReceiptCase()
	if err := original.Validate(); err != nil {
		t.Fatal("structural original must be valid", err)
	}
	for name, change := range map[string]func(*identity.CommandResult){
		"binding": func(r *identity.CommandResult) { r.Binding.PolicyVersion++ },
		"operation": func(r *identity.CommandResult) {
			r.Feature.Operation = identity.SSODirectorySyncSourcePassFinishOperation()
		},
		"missing feature": func(r *identity.CommandResult) { r.Feature = nil },
		"missing audit":   func(r *identity.CommandResult) { r.AuditEventID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			receipt := directorySourcePassAdvanceReplayReceiptCase()
			change(&receipt)
			if err := validateDirectorySourcePassAdvanceReplayReceipt(receipt, original.Binding, 7); err == nil {
				t.Fatal("substituted history passed original replay validation")
			}
		})
	}
}

func TestDirectorySourcePassAdvanceReplayReceiptPreservesNoncommittedOutcomes(t *testing.T) {
	for _, outcome := range []identity.CommitOutcome{
		identity.CommitOutcomeUnknown, identity.CommitOutcomeInProgress, identity.CommitOutcomeNotCommitted,
	} {
		receipt := directorySourcePassAdvanceReplayReceiptCase()
		receipt.Outcome, receipt.AuditEventID = outcome, ""
		receipt.Feature.BeforeVersion, receipt.Feature.AfterVersion = 0, 0
		if outcome == identity.CommitOutcomeInProgress {
			receipt.RetryAfter = time.Second
		}
		if err := validateDirectorySourcePassAdvanceReplayReceipt(receipt, receipt.Binding, 7); err != nil {
			t.Fatal("native noncommit outcome was replaced instead of preserved", err)
		}
	}
}

func directorySourcePassAdvanceReplayReceiptCase() identity.CommandResult {
	operation := identity.SSODirectorySyncSourcePassAdvanceOperation()
	return identity.CommandResult{
		Binding: identity.CommandBinding{
			TenantID: "tenant", ActorID: "directory-actor", ActorKind: authorization.SubjectServiceAccount,
			CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", RecordID: "AgICAgICAgICAgICAgICAg", CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ",
			PolicyID: "original-policy", PolicyVersion: 2, OperationID: operation.OperationID,
			SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		},
		Outcome: identity.CommitOutcomeCommitted, AuditEventID: "advance-audit",
		Feature: &identity.FeatureReceipt{Operation: operation, BeforeVersion: 7, AfterVersion: 8},
	}
}
