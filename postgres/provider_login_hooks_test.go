package postgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

type loginHookRecorder struct {
	before   []identity.BeforeHookInput
	after    []identity.AfterHookInput
	decision identity.BeforeHookResult
	err      error
}

func (r *loginHookRecorder) Before(_ context.Context, in identity.BeforeHookInput) (identity.BeforeHookResult, error) {
	r.before = append(r.before, in)
	return r.decision, r.err
}

func (r *loginHookRecorder) After(_ context.Context, in identity.AfterHookInput) error {
	r.after = append(r.after, in)
	return nil
}

func testLoginHooks(t *testing.T, r *loginHookRecorder) *LoginHooks {
	t.Helper()
	hooks, err := NewLoginHooks([]identity.Hook{r}, LoginHooksConfig{Reasons: []identity.PolicyReason{"blocked"}, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return hooks
}

func testLoginHookProposal(t *testing.T, kind string) loginHookProposal {
	t.Helper()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	p := loginHookProposal{operation: "identity.sso.oidc-callback", tenant: "tenant", command: command, kind: kind, protocol: "oidc",
		provider: "provider", organization: "organization", user: "user", roles: []organization.ID{"role-b", "role-a", "role-b"}}
	if kind == LoginHookKindJITCreate {
		p.user, p.roles = "", nil
	}
	return p
}

// A hook sees exactly the six registered read-only proposal fields: no email,
// token, raw claim or provider subject, with roles sorted, de-duplicated and
// comma-joined.
func TestLoginHooksBeforeSeesOnlyTheRedactedProposal(t *testing.T) {
	r := &loginHookRecorder{decision: identity.BeforeHookResult{Decision: identity.BeforeHookContinue}}
	p := testLoginHookProposal(t, LoginHookKindRepeatLogin)
	if err := testLoginHooks(t, r).before(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if len(r.before) != 1 {
		t.Fatal("hook not called once")
	}
	got := map[string]string{}
	for _, f := range r.before[0].Fields {
		got[f.Name] = f.Value.String
	}
	want := map[string]string{"sso_login_kind": "repeat-login", "sso_login_protocol": "oidc", "sso_login_provider": "provider",
		"sso_login_organization": "organization", "sso_login_user": "user", "sso_login_roles": "role-a,role-b"}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("hook saw fields other than the redacted proposal", got)
	}
	if c := r.before[0].Context; c.OperationID != p.operation || c.TenantID != p.tenant || c.CommandID != p.command || c.ActorID != "" {
		t.Fatal("hook operation context lost the callback command", c)
	}
}

func TestLoginHooksDecisionsFailClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		decision identity.BeforeHookResult
		err      error
		want     error
	}{
		"continue":   {decision: identity.BeforeHookResult{Decision: identity.BeforeHookContinue}},
		"reject":     {decision: identity.BeforeHookResult{Decision: identity.BeforeHookReject, Reasons: []identity.PolicyReason{"blocked"}}, want: identity.ForbiddenError{}},
		"hook error": {err: errors.New("private"), want: identity.UnavailableError{}},
		"enrichment": {decision: identity.BeforeHookResult{Decision: identity.BeforeHookContinue, Enrichments: []identity.HookEnrichment{{Fields: []identity.HookField{{Name: "sso_login_roles",
			Value: identity.AttributeScalar{Kind: identity.AttributeString, String: "admin"}, Sensitivity: identity.SensitivitySensitive}}}}}, want: identity.UnavailableError{}},
	} {
		t.Run(name, func(t *testing.T) {
			r := &loginHookRecorder{decision: tc.decision, err: tc.err}
			err := testLoginHooks(t, r).before(t.Context(), testLoginHookProposal(t, LoginHookKindJITCreate))
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) && reflect.TypeOf(err) != reflect.TypeOf(tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// Malformed proposals never reach a hook: an unbounded role set, a JIT that
// names a user, a repeat login without one, or an ambiguous role ID.
func TestLoginHooksRefuseMalformedProposalsBeforeTheHook(t *testing.T) {
	for name, change := range map[string]func(*loginHookProposal){
		"too many roles": func(p *loginHookProposal) {
			p.roles = nil
			for i := range maximumLoginHookRoles + 1 {
				p.roles = append(p.roles, organization.ID(fmt.Sprintf("role-%02d", i)))
			}
		},
		"jit with user":    func(p *loginHookProposal) { p.kind = LoginHookKindJITCreate },
		"repeat no user":   func(p *loginHookProposal) { p.user = "" },
		"comma role":       func(p *loginHookProposal) { p.roles = []organization.ID{"a,b"} },
		"empty role":       func(p *loginHookProposal) { p.roles = []organization.ID{""} },
		"unknown kind":     func(p *loginHookProposal) { p.kind = "merge" },
		"missing provider": func(p *loginHookProposal) { p.provider = "" },
		"missing protocol": func(p *loginHookProposal) { p.protocol = "" },
		"missing org":      func(p *loginHookProposal) { p.organization = "" },
	} {
		t.Run(name, func(t *testing.T) {
			r := &loginHookRecorder{decision: identity.BeforeHookResult{Decision: identity.BeforeHookContinue}}
			p := testLoginHookProposal(t, LoginHookKindRepeatLogin)
			change(&p)
			if err := testLoginHooks(t, r).before(t.Context(), p); !errors.As(err, new(identity.UnavailableError)) || len(r.before) != 0 {
				t.Fatal("a malformed proposal reached the hook", err)
			}
		})
	}
	r := &loginHookRecorder{decision: identity.BeforeHookResult{Decision: identity.BeforeHookContinue}}
	p := testLoginHookProposal(t, LoginHookKindRepeatLogin)
	p.roles = nil
	for i := range maximumLoginHookRoles {
		p.roles = append(p.roles, organization.ID(strings.Repeat("r", 100)+fmt.Sprintf("%02d", i)))
	}
	if err := testLoginHooks(t, r).before(t.Context(), p); err != nil {
		t.Fatal("the maximum role set was refused", err)
	}
}

func TestLoginHooksAfterObservesOnlyKnownOutcomes(t *testing.T) {
	r := &loginHookRecorder{}
	hooks := testLoginHooks(t, r)
	p := testLoginHookProposal(t, LoginHookKindRepeatLogin)
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeCommitted, identity.CommitOutcomeNotCommitted, identity.CommitOutcomeUnknown, identity.CommitOutcomeInProgress} {
		hooks.after(t.Context(), p, identity.CommandResult{Outcome: outcome})
	}
	if len(r.after) != 2 || r.after[0].Observation.Outcome != identity.AttemptedCommitOutcomeCommitted || r.after[1].Observation.Outcome != identity.AttemptedCommitOutcomeNotCommitted {
		t.Fatal("After observed something other than fresh known outcomes", r.after)
	}
	var none *LoginHooks
	if err := none.before(t.Context(), p); err != nil {
		t.Fatal("unselected hooks refused a proposal", err)
	}
	none.after(t.Context(), p, identity.CommandResult{Outcome: identity.CommitOutcomeCommitted})
}

// The sign-in proposal takes the OAuth2 role snapshot's role IDs, role sync's
// otherwise, and nothing for a JIT first login.
func TestSigninHookProposalCarriesTheProposedRoles(t *testing.T) {
	snapshot := &providerLoginOAuth2RoleSnapshotWire{RoleIDs: []organization.ID{"snapshot-role"}}
	update := &providerLoginRoleUpdateWire{Grants: organization.ProviderRoleGrantInput{RoleIDs: []organization.ID{"synced-role"}}}
	for name, tc := range map[string]struct {
		jit      *providerLoginJITWire
		snapshot *providerLoginOAuth2RoleSnapshotWire
		update   *providerLoginRoleUpdateWire
		kind     string
		user     identity.UserID
		roles    []organization.ID
	}{
		"oauth2 role snapshot": {snapshot: snapshot, kind: LoginHookKindRepeatLogin, user: "user", roles: snapshot.RoleIDs},
		"role sync":            {update: update, kind: LoginHookKindRepeatLogin, user: "user", roles: update.Grants.RoleIDs},
		"no roles":             {kind: LoginHookKindRepeatLogin, user: "user"},
		"jit":                  {jit: &providerLoginJITWire{}, snapshot: snapshot, kind: LoginHookKindJITCreate},
	} {
		kind, user, roles := signinHookProposal("user", tc.jit, tc.snapshot, tc.update)
		if kind != tc.kind || user != tc.user || !reflect.DeepEqual(roles, tc.roles) {
			t.Fatalf("%s: got %s %s %v", name, kind, user, roles)
		}
	}
}
