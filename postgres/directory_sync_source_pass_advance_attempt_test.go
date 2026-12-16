package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
)

// Frozen structural tests for one held page's bounded internal command attempts.
// These scalar receipts are not native outcome or custody authority. Integration
// must obtain the receipt/raw classification from RecoverFeatureCommand, then
// open the same held frame and fence current authority, source epoch and cutoff
// before admitting a successor. No direct unheld page receives another attempt.
func TestDirectorySourcePassAdvanceAttemptIdentityIsStableAndBounded(t *testing.T) {
	scope, current, _ := directorySourcePassAdvanceAttemptCase(t, 0)
	generation := identity.CommandID(current.RecordID)
	first, err := directorySourcePassAdvanceAttemptCommandID(scope, generation, 7, 0)
	if err != nil || first != current.CommandID {
		t.Fatal("ordinal zero must preserve the already selected public page command", err)
	}
	seen := map[identity.CommandID]bool{}
	for ordinal := uint8(0); ordinal < 3; ordinal++ {
		id, err := directorySourcePassAdvanceAttemptCommandID(scope, generation, 7, ordinal)
		if err != nil || id == generation || seen[id] {
			t.Fatal("each bounded attempt must have one distinct native command ID", ordinal, err)
		}
		if _, err := identity.ParseCommandID(string(id)); err != nil {
			t.Fatal("attempt identity must use native command syntax", err)
		}
		repeated, err := directorySourcePassAdvanceAttemptCommandID(scope, generation, 7, ordinal)
		if err != nil || repeated != id {
			t.Fatal("restart changed the same page ordinal identity", ordinal, err)
		}
		seen[id] = true
	}
	for _, ordinal := range []uint8{3, 4, 255} {
		if id, err := directorySourcePassAdvanceAttemptCommandID(scope, generation, 7, ordinal); err == nil || id != "" {
			t.Fatal("a fourth or out-of-range command attempt was addressable", ordinal)
		}
	}
}

func TestDirectorySourcePassAdvanceAttemptIdentityIncludesExactPageScope(t *testing.T) {
	scope, current, _ := directorySourcePassAdvanceAttemptCase(t, 0)
	generation := identity.CommandID(current.RecordID)
	for name, change := range map[string]func(*scim.Scope, *identity.CommandID, *uint64){
		"tenant":           func(s *scim.Scope, _ *identity.CommandID, _ *uint64) { s.TenantID = "other-tenant" },
		"organization":     func(s *scim.Scope, _ *identity.CommandID, _ *uint64) { s.OrganizationID = "other-organization" },
		"provider":         func(s *scim.Scope, _ *identity.CommandID, _ *uint64) { s.ProviderID = "other-provider" },
		"connection":       func(s *scim.Scope, _ *identity.CommandID, _ *uint64) { s.ConnectionID = "other-connection" },
		"generation":       func(_ *scim.Scope, g *identity.CommandID, _ *uint64) { *g = "AwMDAwMDAwMDAwMDAwMDAw" },
		"original version": func(_ *scim.Scope, _ *identity.CommandID, v *uint64) { *v = 8 },
	} {
		t.Run(name, func(t *testing.T) {
			foreignScope, foreignGeneration, version := scope, generation, uint64(7)
			change(&foreignScope, &foreignGeneration, &version)
			for ordinal := uint8(0); ordinal < 3; ordinal++ {
				original, err := directorySourcePassAdvanceAttemptCommandID(scope, generation, 7, ordinal)
				if err != nil {
					t.Fatal(err)
				}
				foreign, err := directorySourcePassAdvanceAttemptCommandID(foreignScope, foreignGeneration, version, ordinal)
				if err != nil || foreign == original {
					t.Fatal("a foreign immutable page reused an attempt identity", ordinal, err)
				}
			}
		})
	}
}

func TestDirectorySourcePassAdvanceAttemptRequiresOrderedNativeRollback(t *testing.T) {
	for ordinal := uint8(0); ordinal < 2; ordinal++ {
		scope, current, receipt := directorySourcePassAdvanceAttemptCase(t, ordinal)
		next, err := directorySourcePassAdvanceNextAttemptOrdinal(scope, current, 7, 8, ordinal, receipt, identity.UnavailableError{})
		if err != nil || next != ordinal+1 {
			t.Fatal("exact native availability rollback did not select only the immediate next ordinal", ordinal, err)
		}
		// Fresh policy is independent of the historical command policy.
		current.PolicyID, current.PolicyVersion = "current-policy", 9
		if got, err := directorySourcePassAdvanceNextAttemptOrdinal(scope, current, 7, 8, ordinal, receipt, identity.UnavailableError{}); err != nil || got != next {
			t.Fatal("current policy replaced original command history", err)
		}
	}
	// Classification must be the raw native error, not merely an unavailability
	// message, a public translation, cancellation or an unclassified noncommit.
	for name, failure := range map[string]error{
		"nil":                nil,
		"message only":       errors.New("identity: unavailable"),
		"public translation": sso.ErrUnavailable,
		"context canceled":   context.Canceled,
		"context deadline":   context.DeadlineExceeded,
		"denied":             identity.ForbiddenError{},
		"conflict":           identity.ConflictError{},
		"unknown":            identity.UnknownCommitError{},
	} {
		t.Run(name, func(t *testing.T) {
			scope, current, receipt := directorySourcePassAdvanceAttemptCase(t, 0)
			if next, err := directorySourcePassAdvanceNextAttemptOrdinal(scope, current, 7, 8, 0, receipt, failure); err == nil || next != 0 {
				t.Fatal("unproved or ineligible rollback selected another command", next)
			}
		})
	}
}

func TestDirectorySourcePassAdvanceAttemptDeniesNonterminalForeignAndUnheldPages(t *testing.T) {
	for name, change := range map[string]func(*scim.Scope, *identity.CommandBinding, *uint64, *uint64, *uint8, *identity.CommandResult){
		"unknown": func(_ *scim.Scope, _ *identity.CommandBinding, _ *uint64, _ *uint64, _ *uint8, r *identity.CommandResult) {
			r.Outcome = identity.CommitOutcomeUnknown
		},
		"in progress": func(_ *scim.Scope, _ *identity.CommandBinding, _ *uint64, _ *uint64, _ *uint8, r *identity.CommandResult) {
			r.Outcome, r.RetryAfter = identity.CommitOutcomeInProgress, time.Second
		},
		"already committed": func(_ *scim.Scope, _ *identity.CommandBinding, _ *uint64, _ *uint64, _ *uint8, r *identity.CommandResult) {
			r.Outcome, r.AuditEventID = identity.CommitOutcomeCommitted, "audit"
			r.Feature.BeforeVersion, r.Feature.AfterVersion = 8, 9
		},
		"absent receipt": func(_ *scim.Scope, _ *identity.CommandBinding, _ *uint64, _ *uint64, _ *uint8, r *identity.CommandResult) {
			*r = identity.CommandResult{}
		},
		"unheld direct page": func(_ *scim.Scope, _ *identity.CommandBinding, _ *uint64, held *uint64, _ *uint8, _ *identity.CommandResult) {
			*held = 0
		},
		"later held version": func(_ *scim.Scope, _ *identity.CommandBinding, _ *uint64, held *uint64, _ *uint8, _ *identity.CommandResult) {
			*held = 9
		},
		"different original version": func(_ *scim.Scope, _ *identity.CommandBinding, expected *uint64, _ *uint64, _ *uint8, _ *identity.CommandResult) {
			*expected = 6
		},
		"skipped ordinal": func(_ *scim.Scope, _ *identity.CommandBinding, _ *uint64, _ *uint64, ordinal *uint8, _ *identity.CommandResult) {
			*ordinal = 1
		},
		"foreign scope": func(s *scim.Scope, _ *identity.CommandBinding, _ *uint64, _ *uint64, _ *uint8, _ *identity.CommandResult) {
			s.ConnectionID = "other-connection"
		},
		"foreign actor": func(_ *scim.Scope, _ *identity.CommandBinding, _ *uint64, _ *uint64, _ *uint8, r *identity.CommandResult) {
			r.Binding.ActorID = "other-actor"
		},
		"foreign command": func(_ *scim.Scope, _ *identity.CommandBinding, _ *uint64, _ *uint64, _ *uint8, r *identity.CommandResult) {
			r.Binding.CommandID = "AwMDAwMDAwMDAwMDAwMDAw"
			r.Binding.CorrelationID = string(r.Binding.CommandID)
		},
		"wrong operation": func(_ *scim.Scope, _ *identity.CommandBinding, _ *uint64, _ *uint64, _ *uint8, r *identity.CommandResult) {
			r.Feature.Operation = identity.SSODirectorySyncSourcePassFinishOperation()
		},
	} {
		t.Run(name, func(t *testing.T) {
			scope, current, receipt := directorySourcePassAdvanceAttemptCase(t, 0)
			expected, held, ordinal := uint64(7), uint64(8), uint8(0)
			change(&scope, &current, &expected, &held, &ordinal, &receipt)
			if next, err := directorySourcePassAdvanceNextAttemptOrdinal(scope, current, expected, held, ordinal, receipt, identity.UnavailableError{}); err == nil || next != 0 {
				t.Fatal("nonterminal, foreign or unheld original obtained another attempt", next)
			}
		})
	}
}

func TestDirectorySourcePassAdvanceAttemptCapRequiresReconciliation(t *testing.T) {
	scope, current, receipt := directorySourcePassAdvanceAttemptCase(t, 2)
	if next, err := directorySourcePassAdvanceNextAttemptOrdinal(scope, current, 7, 8, 2, receipt, identity.UnavailableError{}); next != 0 || !errors.Is(err, sso.ErrDirectoryReconciliation) {
		t.Fatal("third terminal rollback must stop without selecting a fourth command", next, err)
	}
}

func directorySourcePassAdvanceAttemptCase(t *testing.T, ordinal uint8) (scim.Scope, identity.CommandBinding, identity.CommandResult) {
	t.Helper()
	scope := scim.Scope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection"}
	receipt := directorySourcePassAdvanceReplayReceiptCase()
	commandID, err := directorySourcePassAdvanceAttemptCommandID(scope, identity.CommandID(receipt.Binding.RecordID), 7, ordinal)
	if err != nil {
		t.Fatal(err)
	}
	if ordinal == 0 {
		original, err := directorySourcePassAdvanceCommandID(scope, identity.CommandID(receipt.Binding.RecordID), 7)
		if err != nil || commandID != original {
			t.Fatal("first identity changed", err)
		}
	}
	receipt.Binding.CommandID, receipt.Binding.CorrelationID = commandID, string(commandID)
	receipt.Outcome, receipt.AuditEventID = identity.CommitOutcomeNotCommitted, ""
	receipt.Feature.BeforeVersion, receipt.Feature.AfterVersion = 0, 0
	if err := receipt.Validate(); err != nil {
		t.Fatal(fmt.Errorf("structural attempt receipt: %w", err))
	}
	return scope, receipt.Binding, receipt
}
