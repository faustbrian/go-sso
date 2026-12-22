package sso

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestV1OperationErrorVariantsMatchContractAndClass(t *testing.T) {
	if len(v1OperationErrorVariants) != 84 {
		t.Fatalf("variants = %d, want 84", len(v1OperationErrorVariants))
	}
	classes := map[string]struct {
		legacy Error
		root   error
	}{
		"invalid_request":      {ErrInvalidInput, InvalidArgumentError{}},
		"authorization_denied": {ErrForbidden, UnauthorizedError{}},
		"replayed":             {ErrConflict, ConflictError{}},
		"unavailable":          {ErrUnavailable, UnavailableError{}},
	}
	seen := map[string]bool{}
	for _, row := range v1OperationErrorVariants {
		t.Run(row.identity, func(t *testing.T) {
			if seen[row.identity] || row.variant.Error() != row.identity || !strings.HasSuffix(row.identity, "."+row.kind) {
				t.Fatalf("message %q is not the unique v1 identity", row.variant.Error())
			}
			seen[row.identity] = true
			wrapped := fmt.Errorf("operation: %w", row.variant)
			if !errors.Is(wrapped, row.variant) {
				t.Fatal("variant does not match itself through wrapping")
			}
			if class, ok := classes[row.kind]; ok {
				if !errors.Is(wrapped, class.legacy) || !errors.Is(wrapped, class.root) || !errors.Is(class.legacy, row.variant) {
					t.Fatalf("variant not interchangeable with class %q", class.legacy)
				}
				if errors.Is(class.root, row.variant) {
					t.Fatal("class-level error claimed to be an operation-specific variant")
				}
				for kind, other := range classes {
					if kind != row.kind && (errors.Is(wrapped, other.legacy) || errors.Is(wrapped, other.root) || errors.Is(other.legacy, row.variant)) {
						t.Fatalf("variant crossed into class %q", other.legacy)
					}
				}
			} else {
				if row.kind != "unknown_completion" || !errors.Is(wrapped, identity.UnknownCommitError{}) {
					t.Fatal("unknown completion does not match identity.UnknownCommitError")
				}
				for _, other := range classes {
					if errors.Is(wrapped, other.legacy) || errors.Is(wrapped, other.root) || errors.Is(other.legacy, row.variant) {
						t.Fatal("unknown completion folded into a terminal class")
					}
				}
			}
			for _, sibling := range v1OperationErrorVariants {
				if sibling.identity != row.identity && errors.Is(row.variant, sibling.variant) {
					t.Fatalf("variant matched sibling %q", sibling.identity)
				}
			}
		})
	}
}

func TestV1UnavailableVariantsKeepBoundedRetryGuidance(t *testing.T) {
	guided := EnforcementUpdateUnavailableError{RetryAfter: time.Minute}
	if guided.RetryDelay() != time.Minute || (EnforcementUpdateUnavailableError{RetryAfter: MaxRetryAfter + 1}).RetryDelay() != 0 {
		t.Fatal("retry guidance not bounded")
	}
	if !errors.Is(guided, EnforcementUpdateUnavailableError{}) || !errors.Is(EnforcementUpdateUnavailableError{}, guided) || !errors.Is(guided, UnavailableError{RetryAfter: time.Second}) {
		t.Fatal("retry guidance changed the variant or class identity")
	}
	if strings.Contains(guided.Error(), "1m") {
		t.Fatal("retry guidance leaked into the message")
	}
}
