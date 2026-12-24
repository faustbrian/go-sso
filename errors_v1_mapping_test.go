package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func TestV1OperationErrorMappingUsesEachOperationsOwnVariants(t *testing.T) {
	if len(v1OperationErrorMappers) != 21 {
		t.Fatalf("expected 21 operation mappers, got %d", len(v1OperationErrorMappers))
	}
	for i, m := range v1OperationErrorMappers {
		sibling := v1OperationErrorMappers[(i+1)%len(v1OperationErrorMappers)]
		t.Run(m.operation, func(t *testing.T) {
			for _, row := range []struct {
				name    string
				native  error
				variant error
				class   error
			}{
				{"sso invalid", ErrInvalidInput, m.invalid, ErrInvalidInput},
				{"identity invalid", identity.InvalidInputError{Field: "x"}, m.invalid, ErrInvalidInput},
				{"organization invalid", organization.ErrInvalidInput, m.invalid, ErrInvalidInput},
				{"sso forbidden", ErrForbidden, m.denied, ErrForbidden},
				{"identity forbidden", identity.ForbiddenError{}, m.denied, ErrForbidden},
				{"organization forbidden", organization.ErrForbidden, m.denied, ErrForbidden},
				{"sso unavailable", ErrUnavailable, m.unavailable, ErrUnavailable},
				{"sso throttled", ErrThrottled, m.unavailable, ErrUnavailable},
				{"identity unavailable", identity.UnavailableError{}, m.unavailable, ErrUnavailable},
				{"organization limit", organization.ErrLimit, m.unavailable, ErrUnavailable},
			} {
				mapped := m.mapError(row.native)
				if mapped.Error() != row.variant.Error() || !errors.Is(mapped, row.variant) || !errors.Is(mapped, row.class) {
					t.Fatal(row.name, "was not mapped onto the operation's variant and class", mapped)
				}
				if sibling.invalid != nil && (errors.Is(mapped, sibling.invalid) || errors.Is(mapped, sibling.denied) || errors.Is(mapped, sibling.unavailable)) {
					t.Fatal(row.name, "mapped error also matched a sibling operation's variant")
				}
				if again := m.mapError(mapped); again != mapped {
					t.Fatal(row.name, "mapping twice changed the error")
				}
			}
			conflict := m.mapError(ErrConflict)
			if m.replay == nil {
				if conflict != ErrConflict {
					t.Fatal("a conflict was forced into a variant on an operation without Replay", conflict)
				}
			} else if !errors.Is(conflict, m.replay) || !errors.Is(conflict, ErrConflict) {
				t.Fatal("a conflict was not mapped onto the Replay variant", conflict)
			}
			unknown := identity.UnknownCommitError{CommandID: "original-command"}
			mappedUnknown := m.mapError(unknown)
			var cause identity.UnknownCommitError
			if m.unknown == nil {
				if mappedUnknown != unknown {
					t.Fatal("an unknown completion was forced into a variant on an operation without one")
				}
			} else if !errors.Is(mappedUnknown, m.unknown) || !errors.As(mappedUnknown, &cause) || cause.CommandID != "original-command" {
				t.Fatal("an unknown completion lost its variant or its original CommandID", mappedUnknown)
			}
			retry := m.mapError(UnavailableError{RetryAfter: 30 * time.Second})
			var native UnavailableError
			if !errors.Is(retry, m.unavailable) || !errors.As(retry, &native) || native.RetryDelay() != 30*time.Second || fmt.Sprint(variantRetry(retry)) != "30s" {
				t.Fatal("Retry-After guidance did not survive on the cause and the variant", retry)
			}
			for _, untouched := range []error{nil, context.Canceled, context.DeadlineExceeded, identity.CancelledError{}, errors.New("unclassified")} {
				if got := m.mapError(untouched); got != untouched {
					t.Fatal("a cancellation, nil or unclassified error was mapped", untouched, got)
				}
			}
		})
	}
}

// variantRetry reads RetryAfter off whichever operation variant the error is.
func variantRetry(err error) time.Duration {
	var mapped v1OperationError
	if !errors.As(err, &mapped) {
		return 0
	}
	if r, ok := mapped.variant.(interface{ RetryDelay() time.Duration }); ok {
		return r.RetryDelay()
	}
	return 0
}

func TestV1OperationErrorHidesOnlyABareSentinelCause(t *testing.T) {
	mapped := ProviderEnableV1Error(ErrForbidden)
	if errors.Unwrap(mapped) != nil || errors.Is(mapped, ProviderDeleteAuthorizationDeniedError{}) {
		t.Fatal("a bare sentinel cause leaked and matched a sibling operation's variant")
	}
	if throttled := ProviderEnableV1Error(ErrThrottled); !errors.Is(throttled, ErrThrottled) || !errors.Is(throttled, ErrUnavailable) || errors.Is(throttled, ProviderDeleteUnavailableError{}) {
		t.Fatal("a throttled cause was lost or matched a sibling operation's variant")
	}
	wrapped := ProviderEnableV1Error(identity.ForbiddenError{})
	if !errors.As(wrapped, new(identity.ForbiddenError)) {
		t.Fatal("a typed native cause was not reachable")
	}
}

func TestV1OperationErrorSanitizesJoinedAndWrappedSentinels(t *testing.T) {
	command := identity.CommandID("original-command")
	verify := DomainVerifyV1Error(errors.Join(identity.UnknownCommitError{CommandID: command}, ErrUnavailable))
	var unknown identity.UnknownCommitError
	if !errors.Is(verify, DomainVerifyUnknownCompletionError{}) || errors.Is(verify, ErrUnavailable) || !errors.As(verify, &unknown) || unknown.CommandID != command {
		t.Fatal("a joined unknown completion did not map onto only its variant with its CommandID", verify)
	}
	for _, m := range v1OperationErrorMappers {
		if errors.Is(verify, m.unavailable) {
			t.Fatal("a joined bare unavailable sentinel leaked an unavailable variant", m.operation)
		}
	}
	deleted := ProviderDeleteV1Error(errors.Join(identity.NotCommittedError{CommandID: command}, ErrForbidden))
	var notCommitted identity.NotCommittedError
	if !errors.Is(deleted, ProviderDeleteAuthorizationDeniedError{}) || !errors.As(deleted, &notCommitted) || notCommitted.CommandID != command {
		t.Fatal("a joined denial lost its variant or its NotCommittedError", deleted)
	}
	for _, m := range v1OperationErrorMappers {
		if m.operation != "identity.sso.provider.delete" && errors.Is(deleted, m.denied) {
			t.Fatal("a joined bare forbidden sentinel leaked a sibling's denied variant", m.operation)
		}
	}
	wrapped := ProviderEnableV1Error(fmt.Errorf("native detail: %w", ErrForbidden))
	if !errors.Is(wrapped, ProviderEnableAuthorizationDeniedError{}) || errors.Is(wrapped, ProviderDeleteAuthorizationDeniedError{}) || errors.Unwrap(wrapped) != nil {
		t.Fatal("a %w-wrapped bare sentinel leaked a sibling's variant", wrapped)
	}
}

func TestV1OperationErrorRemapsAnotherOperationsMappedError(t *testing.T) {
	remapped := ProviderEnableV1Error(ProviderDeleteV1Error(identity.UnknownCommitError{CommandID: "original"}))
	var unknown identity.UnknownCommitError
	if !errors.Is(remapped, ProviderEnableUnknownCompletionError{}) || errors.Is(remapped, ProviderDeleteUnknownCompletionError{}) || !errors.As(remapped, &unknown) || unknown.CommandID != "original" {
		t.Fatal("another operation's mapped error was not remapped onto this operation", remapped)
	}
	own := ProviderEnableV1Error(ErrForbidden)
	if again := ProviderEnableV1Error(own); again != own {
		t.Fatal("this operation's own mapped error was remapped")
	}
}

// Each mapper's replay and unknown-completion presence matches the vendored
// contract, so a kind is never dropped or invented.
func TestV1OperationErrorMappersMatchTheVendoredKinds(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "v1", "sso-service-errors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var slice struct {
		Operations []struct {
			ID     string
			Errors struct{ Variants []struct{ Identity string } }
		}
	}
	if err := json.Unmarshal(raw, &slice); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]map[string]bool{}
	for _, op := range slice.Operations {
		present := map[string]bool{}
		for _, v := range op.Errors.Variants {
			present[v.Identity[strings.LastIndex(v.Identity, ".")+1:]] = true
		}
		kinds[op.ID] = present
	}
	if len(kinds) != len(v1OperationErrorMappers) {
		t.Fatal("mapper table and vendored contract list different operations")
	}
	for _, m := range v1OperationErrorMappers {
		k, ok := kinds[m.operation]
		if !ok || k["replayed"] != (m.replay != nil) || k["unknown_completion"] != (m.unknown != nil) || !k["invalid_request"] || !k["authorization_denied"] || !k["unavailable"] {
			t.Fatal("mapper kinds differ from the vendored contract", m.operation)
		}
	}
}

func TestV1OperationErrorDropsAForeignVariantWithoutAKindHere(t *testing.T) {
	bare := ProviderEnableV1Error(BreakGlassConsumeV1Error(ErrConflict))
	if bare != (ConflictError{}) || errors.Is(bare, BreakGlassConsumeReplayError{}) {
		t.Fatal("a foreign replay with no cause did not become the conflict class root", bare)
	}
	conflict := identity.ConflictError{}
	typed := ProviderEnableV1Error(BreakGlassConsumeV1Error(conflict))
	if !errors.As(typed, new(identity.ConflictError)) || errors.Is(typed, BreakGlassConsumeReplayError{}) {
		t.Fatal("a foreign replay did not return its typed cause", typed)
	}
	unknown := SigninStartV1Error(ProviderDeleteV1Error(identity.UnknownCommitError{CommandID: "original"}))
	var commit identity.UnknownCommitError
	if !errors.As(unknown, &commit) || commit.CommandID != "original" || errors.Is(unknown, ProviderDeleteUnknownCompletionError{}) {
		t.Fatal("a foreign unknown completion kept its variant on an operation without one", unknown)
	}
}

type testBusyWrapperError struct{}

func (testBusyWrapperError) Error() string { return "busy" }

func (testBusyWrapperError) Unwrap() error { return ErrConflict }

type testCarrierError struct{ inner error }

func (e testCarrierError) Error() string { return "carrier" }

func (e testCarrierError) Unwrap() error { return e.inner }

func TestV1OperationErrorKeepsTypedWrappersOpaque(t *testing.T) {
	busy := BreakGlassConsumeV1Error(testBusyWrapperError{})
	if !errors.Is(busy, BreakGlassConsumeReplayError{}) || errors.Is(busy, BreakGlassIssueReplayError{}) || !errors.As(busy, new(testBusyWrapperError)) {
		t.Fatal("a typed wrapper lost its type or leaked its sentinel", busy)
	}
	if cause := errors.Unwrap(busy); cause == nil || errors.Unwrap(cause) != nil {
		t.Fatal("the opaque leaf exposed its sentinel", cause)
	}
	carried := ProviderDeleteV1Error(testCarrierError{inner: errors.Join(identity.UnknownCommitError{CommandID: "c"}, ErrForbidden)})
	var commit identity.UnknownCommitError
	if !errors.As(carried, new(testCarrierError)) || !errors.As(carried, &commit) || commit.CommandID != "c" || errors.Is(carried, ProviderEnableAuthorizationDeniedError{}) {
		t.Fatal("a typed wrapper did not keep its sanitized typed inner leaves", carried)
	}
}

type testUncomparableError struct{ parts []string }

func (e testUncomparableError) Error() string { return strings.Join(e.parts, ",") }

func TestV1OperationErrorSanitizesUncomparableLeaves(t *testing.T) {
	mapped := ProviderEnableV1Error(errors.Join(testUncomparableError{parts: []string{"a"}}, ErrForbidden))
	if !errors.Is(mapped, ProviderEnableAuthorizationDeniedError{}) || !errors.As(mapped, new(testUncomparableError)) || errors.Is(mapped, ProviderDeleteAuthorizationDeniedError{}) {
		t.Fatal("an uncomparable leaf was lost or the sentinel leaked", mapped)
	}
}

func TestV1ClassRootCoversEveryVariantClass(t *testing.T) {
	for _, m := range v1OperationErrorMappers {
		rows := []struct {
			variant, root error
		}{{m.invalid, InvalidArgumentError{}}, {m.denied, UnauthorizedError{}}, {m.replay, ConflictError{}}, {m.unknown, identity.UnknownCommitError{}}}
		for _, row := range rows {
			if row.variant != nil && v1ClassRoot(row.variant) != row.root {
				t.Fatal("class root mismatch", m.operation, row.variant)
			}
		}
		if got := v1ClassRoot(m.unavailable); got != (UnavailableError{}) {
			t.Fatal("unavailable class root mismatch", m.operation, got)
		}
	}
	if got := v1ClassRoot(BreakGlassConsumeUnavailableError{RetryAfter: 7 * time.Second}); got != (UnavailableError{RetryAfter: 7 * time.Second}) {
		t.Fatal("unavailable class root lost the variant's retry guidance", got)
	}
}

func TestV1OperationErrorRemapKeepsTheJoinsOtherTypedMembers(t *testing.T) {
	command := identity.CommandID("retry-command")
	joined := errors.Join(ProviderDeleteV1Error(ErrForbidden), identity.NotCommittedError{CommandID: command})
	mapped := ProviderEnableV1Error(joined)
	var notCommitted identity.NotCommittedError
	if !errors.Is(mapped, ProviderEnableAuthorizationDeniedError{}) || errors.Is(mapped, ProviderDeleteAuthorizationDeniedError{}) || !errors.As(mapped, &notCommitted) || notCommitted.CommandID != command {
		t.Fatal("a remap dropped the join's other typed members or kept the foreign variant", mapped)
	}
	wrapped := ProviderEnableV1Error(fmt.Errorf("context: %w", errors.Join(BreakGlassConsumeV1Error(ErrConflict), identity.NotCommittedError{CommandID: command})))
	if errors.Is(wrapped, BreakGlassConsumeReplayError{}) || !errors.Is(wrapped, ErrConflict) || !errors.As(wrapped, &notCommitted) {
		t.Fatal("a remap without a kind here lost the join's typed members or kept the foreign variant", wrapped)
	}
}

func TestV1OperationErrorRemapsAJoinOfOwnAndForeign(t *testing.T) {
	command := identity.CommandID("retry-command")
	joined := errors.Join(ProviderEnableV1Error(ErrForbidden), ProviderDeleteV1Error(errors.Join(identity.NotCommittedError{CommandID: command}, ErrForbidden)))
	mapped := ProviderEnableV1Error(joined)
	var notCommitted identity.NotCommittedError
	if mapped == error(joined) || !errors.Is(mapped, ProviderEnableAuthorizationDeniedError{}) || errors.Is(mapped, ProviderDeleteAuthorizationDeniedError{}) ||
		!errors.As(mapped, &notCommitted) || notCommitted.CommandID != command {
		t.Fatal("a join of an own and a foreign mapped error kept the foreign variant", mapped)
	}
}
