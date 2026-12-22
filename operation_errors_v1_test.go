package sso

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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

// v1ServiceErrorsSHA256 pins the vendored v1 contract slice. Changing the
// slice requires rerunning scripts/generate-v1-errors.rb and this constant.
const v1ServiceErrorsSHA256 = "f3d14abd5f727fd6d622a57f725ccc3e6cfbf3eda1e3ab1d0c9f8fb03c0e3f58"

func TestV1OperationErrorsMatchVendoredContract(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "v1", "sso-service-errors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != v1ServiceErrorsSHA256 {
		t.Fatal("vendored v1 slice changed without updating its pinned sha256")
	}
	generated, err := os.ReadFile("operation_errors_v1.go")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(generated, []byte("sha256 "+v1ServiceErrorsSHA256+"\n")) {
		t.Fatal("operation_errors_v1.go was not generated from the pinned slice")
	}
	var slice struct {
		Provenance struct {
			Upstream       string `json:"upstream"`
			UpstreamSHA256 string `json:"upstream_sha256"`
			Extraction     string `json:"extraction"`
		}
		Operations []struct {
			ID     string
			Errors struct {
				Variants []struct {
					Type, Identity string
					Fields         []struct{ Name string }
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &slice); err != nil {
		t.Fatal(err)
	}
	classes := map[string]Error{
		"invalid_request": ErrInvalidInput, "authorization_denied": ErrForbidden, "replayed": ErrConflict,
		"unavailable": ErrUnavailable, "unknown_completion": errUnknownCompletion,
	}
	var want []string
	var wantFields [][]string
	for _, op := range slice.Operations {
		for _, v := range op.Errors.Variants {
			kind := v.Identity[strings.LastIndex(v.Identity, ".")+1:]
			if _, ok := classes[kind]; !ok || !strings.HasPrefix(v.Identity, op.ID+".") {
				t.Fatalf("vendored variant %q has no known kind or another operation", v.Identity)
			}
			names := []string{}
			for _, f := range v.Fields {
				names = append(names, f.Name)
			}
			expected := []string{}
			if kind == "unavailable" {
				expected = []string{"RetryAfter"}
			}
			if !slices.Equal(names, expected) {
				t.Fatalf("vendored variant %q has fields %v, want %v", v.Identity, names, expected)
			}
			want = append(want, v.Type+" "+v.Identity+" "+kind)
			wantFields = append(wantFields, names)
		}
	}
	if len(slice.Provenance.UpstreamSHA256) != 64 || slice.Provenance.Upstream == "" || slice.Provenance.Extraction == "" {
		t.Fatal("vendored slice lost its upstream provenance")
	}
	if len(want) != len(v1OperationErrorVariants) {
		t.Fatalf("vendored %d variants, generated %d", len(want), len(v1OperationErrorVariants))
	}
	for i, row := range v1OperationErrorVariants {
		got := reflect.TypeOf(row.variant).Name() + " " + row.identity + " " + row.kind
		if got != want[i] || row.variant.Error() != row.identity {
			t.Fatalf("generated %q, vendored %q", got, want[i])
		}
		typ := reflect.TypeOf(row.variant)
		fields := []string{}
		for i := range typ.NumField() {
			fields = append(fields, typ.Field(i).Name)
		}
		if !slices.Equal(fields, wantFields[i]) || typ.Kind() != reflect.Struct {
			t.Fatalf("%s generated fields %v, vendored %v", row.identity, fields, wantFields[i])
		}
		if len(fields) == 1 && typ.Field(0).Type != reflect.TypeFor[time.Duration]() {
			t.Fatalf("%s RetryAfter is not a time.Duration", row.identity)
		}
		class, ok := row.variant.(errorClass)
		if !ok || class.ssoErrorClass() != classes[row.kind] {
			t.Fatalf("%s has the wrong class", row.identity)
		}
	}
}
