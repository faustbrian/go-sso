package postgres

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestProviderTokenErasureMigrationIsGuardedAndForwardOnly(t *testing.T) {
	for _, bad := range []ProviderTokenErasureMigrationSource{{}, {Version: 2, ValidationVersion: 2}, {Version: 3, ValidationVersion: 2}} {
		if _, err := bad.Load(t.Context()); err == nil {
			t.Fatal("invalid versions loaded", bad.Version, bad.ValidationVersion)
		}
	}
	steps, err := ProviderTokenErasureMigrationSource{Version: 1, ValidationVersion: 2}.Load(t.Context())
	if err != nil || len(steps) != 2 {
		t.Fatal(err)
	}
	expand, validate := steps[0].UpSQL(), steps[1].UpSQL()
	for _, sql := range []string{expand, validate} {
		if !strings.HasPrefix(sql, "SET LOCAL lock_timeout='5s';") {
			t.Fatal("a step lacks the lock timeout")
		}
	}
	if !strings.Contains(expand, "RAISE EXCEPTION 'install ProviderOIDCLocalDispositionMigrationSource") || strings.Count(expand, "NOT VALID") != 2 || strings.Contains(expand, "VALIDATE") {
		t.Fatal("the expansion is not guarded or adds validated constraints")
	}
	if strings.Count(validate, "VALIDATE CONSTRAINT") != 2 || steps[0].DownSQL() != "" || steps[1].DownSQL() != "" {
		t.Fatal("validation or forward-only history changed")
	}
}

func TestEraseProviderTokenSetsSelectsExactlyOneScope(t *testing.T) {
	source := bytes.Repeat([]byte{1}, 16)
	var got string
	exec := func(_ context.Context, sql string, args ...any) (int64, error) { got = sql; return 1, nil }
	for name, scope := range map[string]providerTokenErasureScope{
		"user":     {tenant: "t", user: "u"},
		"account":  {tenant: "t", user: "u", account: "a"},
		"provider": {tenant: "t", organization: "o", provider: "p"},
	} {
		if _, err := eraseProviderTokenSets(t.Context(), exec, providerTokenErasureUnlinked, source, scope); err != nil || !strings.Contains(got, "local_disposition='retained'") {
			t.Fatal("valid scope refused", name, err)
		}
	}
	for name, scope := range map[string]providerTokenErasureScope{
		"empty":         {tenant: "t"},
		"no-tenant":     {user: "u"},
		"mixed":         {tenant: "t", user: "u", provider: "p", organization: "o"},
		"half-provider": {tenant: "t", provider: "p"},
		"account-only":  {tenant: "t", account: "a"},
	} {
		if _, err := eraseProviderTokenSets(t.Context(), exec, providerTokenErasureUnlinked, source, scope); err == nil {
			t.Fatal("invalid scope accepted", name)
		}
	}
	if _, err := eraseProviderTokenSets(t.Context(), exec, "expired", source, providerTokenErasureScope{tenant: "t", user: "u"}); err == nil {
		t.Fatal("unknown reason accepted")
	}
	if _, err := eraseProviderTokenSets(t.Context(), exec, providerTokenErasureUnlinked, source[:15], providerTokenErasureScope{tenant: "t", user: "u"}); err == nil {
		t.Fatal("short source accepted")
	}
}
