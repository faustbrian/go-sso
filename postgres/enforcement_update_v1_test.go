package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
)

func v1TestOwner(t *testing.T) enforcementRecoveryOwner {
	t.Helper()
	return enforcementRecoveryOwner{user: "admin", totp: string(deactivationTestCommandID(t)), enrollment: 4, authority: 7}
}

func v1TestExclusion(t *testing.T, owner enforcementRecoveryOwner, version uint64) sso.RecoveryExclusion {
	t.Helper()
	e, err := sso.NewRecoveryExclusion(sso.RecoveryExclusionSpec{TenantID: "tenant", OrganizationID: "organization", UserID: owner.user,
		PolicyVersion: version, FactorID: identity.CommandID(owner.totp), EnrollmentVersion: owner.enrollment, FactorAuthorityVersion: owner.authority})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestEnforcementV1DeclaredSetsMustEqualDerivedSets(t *testing.T) {
	owner := v1TestOwner(t)
	exact := enforcementV1Declaration{selected: true, domains: []string{"example.com"}, exclusions: []sso.RecoveryExclusion{v1TestExclusion(t, owner, 8)}}
	if err := exact.requireActivation("tenant", "organization", 8, owner, []string{"example.com"}); err != nil {
		t.Fatal("exact declaration refused", err)
	}
	several := enforcementV1Declaration{selected: true, domains: []string{"a.example", "b.example"}, exclusions: exact.exclusions}
	if err := several.requireActivation("tenant", "organization", 8, owner, []string{"b.example", "a.example"}); err != nil {
		t.Fatal("exact multi-domain declaration refused", err)
	}
	if err := several.requireActivation("tenant", "organization", 8, owner, []string{"a.example"}); !errors.Is(err, sso.ConflictError{}) {
		t.Fatal("a declared domain without a route was accepted", err)
	}
	if err := (enforcementV1Declaration{}).requireActivation("tenant", "organization", 8, owner, []string{"example.com"}); err != nil {
		t.Fatal("native profile declared nothing but was refused", err)
	}
	other := owner
	other.enrollment++
	mismatches := map[string]enforcementV1Declaration{
		"other domain":         {selected: true, domains: []string{"other.example"}, exclusions: exact.exclusions},
		"extra domain":         {selected: true, domains: []string{"example.com", "other.example"}, exclusions: exact.exclusions},
		"no exclusion":         {selected: true, domains: exact.domains},
		"stale enrollment":     {selected: true, domains: exact.domains, exclusions: []sso.RecoveryExclusion{v1TestExclusion(t, other, 8)}},
		"wrong policy version": {selected: true, domains: exact.domains, exclusions: []sso.RecoveryExclusion{v1TestExclusion(t, owner, 7)}},
		"extra exclusion":      {selected: true, domains: exact.domains, exclusions: []sso.RecoveryExclusion{v1TestExclusion(t, owner, 8), v1TestExclusion(t, other, 8)}},
	}
	var first error
	for name, d := range mismatches {
		err := d.requireActivation("tenant", "organization", 8, owner, []string{"example.com"})
		if !errors.Is(err, sso.ConflictError{}) {
			t.Fatalf("%s: got %v, want conflict", name, err)
		}
		if first == nil {
			first = err
		}
		if err != first || fmt.Sprintf("%#v|%v", err, err) != fmt.Sprintf("%#v|%v", first, first) {
			t.Fatalf("%s: mismatch error differs and could reveal which element differed", name)
		}
	}
	if err := (enforcementV1Declaration{selected: true, exclusions: exact.exclusions}).requireDeactivation(); err != first {
		t.Fatal("disabled mode with declared exclusions did not give the identical conflict", err)
	}
	if err := (enforcementV1Declaration{selected: true}).requireDeactivation(); err != nil {
		t.Fatal("disabled mode with the derived empty set refused", err)
	}
	for _, native := range []error{identity.ConflictError{}, fmt.Errorf("work: %w", identity.ConflictError{}), sso.ErrConflict} {
		if got := enforcementV1Error(native); got != first {
			t.Fatalf("native conflict %v is distinguishable from a declared-set mismatch", native)
		}
	}
	if got := enforcementV1Error(sso.ErrForbidden); got != sso.ErrForbidden {
		t.Fatal("non-conflict error was reclassified")
	}
}

func TestEnforcementV1BindsTheIdempotencyKeyIntoTheIntent(t *testing.T) {
	key := func(raw string) identity.IdempotencyKey {
		k, err := identity.NewIdempotencyKey([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	base := []identity.FeatureField{{Name: "sso.enforcement.mode", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "disabled"}}}
	if got, err := (enforcementV1Declaration{}).bind(base); err != nil || len(got) != 1 {
		t.Fatal("native profile gained an idempotency field", err)
	}
	a, err := enforcementV1Declaration{selected: true, key: key("Key-A")}.bind(base)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := enforcementV1Declaration{selected: true, key: key("Key-A")}.bind(base)
	b, _ := enforcementV1Declaration{selected: true, key: key("Key-B")}.bind(base)
	if len(a) != 2 || a[1].Name != "sso.enforcement.idempotency-key" || a[1].Value.Kind != identity.FeatureBytes || len(a[1].Value.Bytes) != 32 {
		t.Fatal("idempotency key not bound as one 32-byte digest field")
	}
	if !bytes.Equal(a[1].Value.Bytes, again[1].Value.Bytes) || bytes.Equal(a[1].Value.Bytes, b[1].Value.Bytes) {
		t.Fatal("key digest is not stable per key and distinct across keys")
	}
	if bytes.Contains(a[1].Value.Bytes, []byte("Key-A")) {
		t.Fatal("raw idempotency key entered the intent")
	}
	if _, err := (enforcementV1Declaration{selected: true}).bind(base); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("v1 declaration without a key bound an intent", err)
	}
}

func TestEnforcementUpdateV1RefusesBeforeNativeAccess(t *testing.T) {
	s := &EnforcementUpdateKeyedService{activation: &EnforcementActivationService{}, deactivation: &EnforcementDeactivationService{}}
	auth := EnforcementAdminRequest{TenantID: "tenant", OrganizationID: "organization"}
	request := func(mode string, domains ...string) sso.EnforcementUpdateRequest {
		selected, err := sso.ParseEnforcementMode(mode)
		if err != nil {
			t.Fatal(err)
		}
		k, _ := identity.NewIdempotencyKey([]byte("v1-key"))
		r := sso.EnforcementUpdateRequest{CommandID: deactivationTestCommandID(t), OrganizationID: "organization", ExpectedVersion: 7,
			VerifiedDomains: domains, Mode: selected, IdempotencyKey: k}
		if mode == "required" {
			r.RecoveryExclusions = []sso.RecoveryExclusion{v1TestExclusion(t, v1TestOwner(t), 8)}
		}
		return r
	}
	for name, c := range map[string]struct {
		auth EnforcementAdminRequest
		r    sso.EnforcementUpdateRequest
	}{
		"multi-domain required":  {auth, request("required", "a.example", "b.example")},
		"foreign organization":   {EnforcementAdminRequest{TenantID: "tenant", OrganizationID: "other"}, request("disabled", "a.example")},
		"invalid tenant binding": {EnforcementAdminRequest{OrganizationID: "organization"}, request("disabled", "a.example")},
		"invalid request":        {auth, sso.EnforcementUpdateRequest{}},
	} {
		if _, err := s.EnforcementUpdate(context.Background(), c.auth, c.r); !errors.Is(err, sso.ErrInvalidInput) {
			t.Fatalf("%s: got %v, want invalid argument", name, err)
		}
	}
	var unset *EnforcementUpdateKeyedService
	if _, err := unset.EnforcementUpdate(context.Background(), auth, request("disabled", "a.example")); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("unconfigured service accepted a request", err)
	}
}

func TestEnforcementV1CorrelationBindsKeyAndWholeRequest(t *testing.T) {
	key := func(raw string) identity.IdempotencyKey {
		k, err := identity.NewIdempotencyKey([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	required, _ := sso.ParseEnforcementMode("required")
	disabled, _ := sso.ParseEnforcementMode("disabled")
	owner := v1TestOwner(t)
	base := sso.EnforcementUpdateRequest{CommandID: deactivationTestCommandID(t), OrganizationID: "organization", ExpectedVersion: 7,
		VerifiedDomains: []string{"a.example", "b.example"}, Mode: required, RecoveryExclusions: []sso.RecoveryExclusion{v1TestExclusion(t, owner, 8)}, IdempotencyKey: key("k1")}
	correlate := func(r sso.EnforcementUpdateRequest) string {
		t.Helper()
		got, err := enforcementV1Correlation(r, enforcementV1Declaration{domains: slices.Sorted(slices.Values(r.VerifiedDomains)), exclusions: r.RecoveryExclusions})
		if err != nil || len(got) != 64 || !providerID(got) {
			t.Fatal("correlation is not a 64-character printable digest", got, err)
		}
		return got
	}
	original := correlate(base)
	same := base
	same.IdempotencyKey = key("k1")
	same.VerifiedDomains = []string{"b.example", "a.example"}
	if correlate(same) != original {
		t.Fatal("the same key and request produced another correlation")
	}
	for name, change := range map[string]func(*sso.EnforcementUpdateRequest){
		"key":       func(r *sso.EnforcementUpdateRequest) { r.IdempotencyKey = key("k2") },
		"version":   func(r *sso.EnforcementUpdateRequest) { r.ExpectedVersion++ },
		"mode":      func(r *sso.EnforcementUpdateRequest) { r.Mode = disabled },
		"domain":    func(r *sso.EnforcementUpdateRequest) { r.VerifiedDomains = []string{"a.example"} },
		"exclusion": func(r *sso.EnforcementUpdateRequest) { r.RecoveryExclusions = nil },
		"org":       func(r *sso.EnforcementUpdateRequest) { r.OrganizationID = "other" },
	} {
		changed := base
		change(&changed)
		if correlate(changed) == original {
			t.Fatalf("changing the %s kept the original correlation", name)
		}
	}
}

func TestEnforcementV1DiscloseOnlyTheCallersOwnOriginalCommand(t *testing.T) {
	required, _ := sso.ParseEnforcementMode("required")
	k, _ := identity.NewIdempotencyKey([]byte("k1"))
	r := sso.EnforcementUpdateRequest{CommandID: deactivationTestCommandID(t), OrganizationID: "organization", ExpectedVersion: 7,
		VerifiedDomains: []string{"a.example"}, Mode: required, IdempotencyKey: k}
	const correlation = "correlation-a"
	own := identity.CommandResult{Outcome: identity.CommitOutcomeCommitted,
		Binding: identity.CommandBinding{CommandID: r.CommandID, UserID: "admin-a", ActorID: "admin-a", RecordID: "organization", CorrelationID: correlation},
		Feature: &identity.FeatureReceipt{Operation: enforcementAdminUpdate, BeforeVersion: 7, AfterVersion: 8}}
	got, err := enforcementV1Disclose(own, "admin-a", r, correlation, r.VerifiedDomains)
	if err != nil || got.PolicyVersion != 8 || got.Completion.Binding.CommandID != r.CommandID {
		t.Fatal("own committed command was not replayed", err)
	}
	var first error
	for name, change := range map[string]func(*identity.CommandResult) (identity.UserID, string){
		"another administrator": func(*identity.CommandResult) (identity.UserID, string) { return "admin-b", correlation },
		"another organization": func(c *identity.CommandResult) (identity.UserID, string) {
			c.Binding.RecordID = "other-org"
			return "admin-a", correlation
		},
		"another key": func(*identity.CommandResult) (identity.UserID, string) { return "admin-a", "correlation-b" },
		"another command": func(c *identity.CommandResult) (identity.UserID, string) {
			c.Binding.CommandID = deactivationTestCommandID(t)
			return "admin-a", correlation
		},
		"not committed": func(c *identity.CommandResult) (identity.UserID, string) {
			c.Outcome = identity.CommitOutcomeNotCommitted
			return "admin-a", correlation
		},
	} {
		receipt := own
		actor, corr := change(&receipt)
		got, err := enforcementV1Disclose(receipt, actor, r, corr, r.VerifiedDomains)
		if !errors.Is(err, sso.ConflictError{}) || !reflect.DeepEqual(got, sso.EnforcementUpdateResult{}) {
			t.Fatalf("%s: got %v and a disclosed completion", name, err)
		}
		if first == nil {
			first = err
		}
		if err != first {
			t.Fatalf("%s: conflict differs from the others", name)
		}
	}
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeUnknown, identity.CommitOutcomeInProgress} {
		receipt := own
		receipt.Outcome = outcome
		if _, err := enforcementV1Disclose(receipt, "admin-a", r, correlation, r.VerifiedDomains); !errors.Is(err, sso.EnforcementUpdateUnknownCompletionError{}) {
			t.Fatalf("outcome %v did not map to the unknown completion: %v", outcome, err)
		}
	}
}

func TestEnforcementV1CorrelationIgnoresExclusionOrder(t *testing.T) {
	required, _ := sso.ParseEnforcementMode("required")
	k, _ := identity.NewIdempotencyKey([]byte("k1"))
	a, b := v1TestExclusion(t, v1TestOwner(t), 8), v1TestExclusion(t, enforcementRecoveryOwner{user: "admin-b", totp: string(deactivationTestCommandID(t)), enrollment: 1, authority: 1}, 8)
	r := sso.EnforcementUpdateRequest{CommandID: deactivationTestCommandID(t), OrganizationID: "organization", ExpectedVersion: 7,
		VerifiedDomains: []string{"a.example"}, Mode: required, IdempotencyKey: k}
	one, err := enforcementV1Correlation(r, enforcementV1Declaration{domains: r.VerifiedDomains, exclusions: []sso.RecoveryExclusion{a, b}})
	if err != nil {
		t.Fatal(err)
	}
	two, err := enforcementV1Correlation(r, enforcementV1Declaration{domains: r.VerifiedDomains, exclusions: []sso.RecoveryExclusion{b, a}})
	if err != nil || one != two {
		t.Fatal("exclusion order changed the correlation", err)
	}
}

func TestEnforcementV1OutcomeAndLookupMapping(t *testing.T) {
	required, _ := sso.ParseEnforcementMode("required")
	k, _ := identity.NewIdempotencyKey([]byte("k1"))
	r := sso.EnforcementUpdateRequest{CommandID: deactivationTestCommandID(t), OrganizationID: "organization", ExpectedVersion: 7,
		VerifiedDomains: []string{"a.example"}, Mode: required, IdempotencyKey: k}
	const correlation = "correlation-a"
	own := identity.CommandResult{Binding: identity.CommandBinding{CommandID: r.CommandID, UserID: "admin-a", ActorID: "admin-a", RecordID: "organization", CorrelationID: correlation},
		Feature: &identity.FeatureReceipt{Operation: enforcementAdminUpdate, BeforeVersion: 7, AfterVersion: 8}}
	for _, c := range []struct {
		outcome identity.CommitOutcome
		want    error
	}{
		{identity.CommitOutcomeNotCommitted, sso.ConflictError{}},
		{identity.CommitOutcomeConflict, sso.ConflictError{}},
		{identity.CommitOutcomeInvalid, sso.ErrUnavailable},
		{identity.CommitOutcomeUnknown, sso.EnforcementUpdateUnknownCompletionError{}},
		{identity.CommitOutcomeInProgress, sso.EnforcementUpdateUnknownCompletionError{}},
	} {
		receipt := own
		receipt.Outcome = c.outcome
		got, err := enforcementV1Disclose(receipt, "admin-a", r, correlation, r.VerifiedDomains)
		if err != c.want || got.PolicyVersion != 0 {
			t.Fatalf("outcome %v: got %v, want %v", c.outcome, err, c.want)
		}
	}
	// Fresh-attempt or backstop unknown: the receipt only for the caller's own command.
	owned, err := enforcementV1Unknown(own, "admin-a", r, correlation)
	if err != (sso.EnforcementUpdateUnknownCompletionError{}) || owned.Completion.Binding.CommandID != r.CommandID {
		t.Fatal("own unknown completion lost its receipt", err)
	}
	for name, actor := range map[string]identity.UserID{"foreign actor": "admin-b"} {
		foreign, err := enforcementV1Unknown(own, actor, r, correlation)
		if err != (sso.EnforcementUpdateUnknownCompletionError{}) || !reflect.DeepEqual(foreign, sso.EnforcementUpdateResult{}) {
			t.Fatalf("%s: unknown completion disclosed another caller's receipt", name)
		}
	}
	if zero, err := enforcementV1Unknown(identity.CommandResult{}, "admin-a", r, correlation); err != (sso.EnforcementUpdateUnknownCompletionError{}) || !reflect.DeepEqual(zero, sso.EnforcementUpdateResult{}) {
		t.Fatal("bindingless unknown completion was not the bare unknown class", err)
	}
	// Journal lookup classification.
	committed := own
	committed.Outcome = identity.CommitOutcomeCommitted
	for name, c := range map[string]struct {
		receipt identity.CommandResult
		err     error
		found   bool
		want    error
	}{
		"missing or denied":  {identity.CommandResult{}, identity.ForbiddenError{}, false, nil},
		"sso forbidden":      {identity.CommandResult{}, sso.ErrForbidden, false, nil},
		"unknown":            {committed, identity.UnknownCommitError{CommandID: r.CommandID}, false, sso.EnforcementUpdateUnknownCompletionError{}},
		"unavailable":        {identity.CommandResult{}, sso.ErrUnavailable, true, sso.ErrUnavailable},
		"own command":        {committed, nil, true, nil},
		"another command id": {identity.CommandResult{Binding: identity.CommandBinding{CommandID: deactivationTestCommandID(t)}}, nil, false, nil},
	} {
		got, found, err := enforcementV1Lookup(c.receipt, c.err, r.CommandID)
		if found != c.found || err != c.want {
			t.Fatalf("%s: found=%t err=%v", name, found, err)
		}
		if name == "unknown" && got != (identity.CommandResult{}) {
			t.Fatal("unknown lookup disclosed a receipt")
		}
	}
}
