package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const fixture = "github.com/faustbrian/go-sso/tools/cmd/redactguard/testdata/fixture"

func allowlistFile(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "allowlist")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunReportsEveryRule(t *testing.T) {
	allow := allowlistFile(t,
		"# comment",
		"",
		fixture+"/inner.Receipt receipt carrying a redacted leaf",
		fixture+".Mapped map of leaves kept for this test",
		fixture+".Plain nothing to exempt",
	)
	findings, err := run(allow, []string{"./testdata/fixture/..."})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"allowlist entry " + fixture + ".Plain exempts nothing",
		fixture + ".Aliased holds a redacted value at Leaf (" + fixture + "/inner.Secret) but does not redact Format",
		fixture + ".Hidden holds a redacted value at leaf (" + fixture + "/inner.Secret) printed raw by fmt but does not redact Format",
		fixture + ".Holder holds a redacted value at Items (" + fixture + "/inner.Secret) but does not redact Format",
		fixture + ".Nested holds a redacted value at Wrapper.Leaf (" + fixture + "/inner.Secret) but does not redact Format",
		fixture + ".NoEncoders redacts Format but has no MarshalJSON refusal",
		fixture + ".NoEncoders redacts Format but has no MarshalText refusal",
		fixture + ".PointerEncoders.MarshalJSON has a pointer receiver, so a value still encodes its fields",
		fixture + ".PointerEncoders.MarshalText has a pointer receiver, so a value still encodes its fields",
		fixture + ".PointerFormat: a pointer-receiver Format is skipped when a value is printed",
		fixture + ".ForeignSentinel.MarshalJSON does more than return nil, sso.ErrSensitiveSerialization",
		fixture + ".RawService holds a redacted value at secret (" + fixture + "/inner.Secret) printed raw by fmt but does not redact Format",
		fixture + ".Token redacts Format but has no MarshalJSON refusal",
		fixture + ".Token redacts Format but has no MarshalText refusal",
		fixture + ".Wrapped holds a redacted value at Value.secret (" + fixture + "/inner.Secret) printed raw by fmt but does not redact Format",
		fixture + ".WrongBody.MarshalJSON does more than return nil, sso.ErrSensitiveSerialization",
		fixture + ".WrongBody.MarshalText does more than return nil, sso.ErrSensitiveSerialization",
	}
	slices.Sort(want)
	if !slices.Equal(findings, want) {
		t.Fatalf("findings:\n%s\nwant:\n%s", strings.Join(findings, "\n"), strings.Join(want, "\n"))
	}
}

func TestRunWithoutAllowlistFlagsTheReceiptPath(t *testing.T) {
	findings, err := run("", []string{"./testdata/fixture"})
	if err != nil {
		t.Fatal(err)
	}
	want := fixture + ".ThroughReceipt holds a redacted value at Receipt.Leaf (" + fixture + "/inner.Secret) but does not redact Format"
	if !slices.Contains(findings, want) {
		t.Fatalf("findings lack %q:\n%s", want, strings.Join(findings, "\n"))
	}
}

func TestRunRefusesBadInput(t *testing.T) {
	for name, tc := range map[string]struct {
		allowlist string
		patterns  []string
		want      string
	}{
		"no patterns":       {"", nil, "no package patterns"},
		"missing allowlist": {filepath.Join(t.TempDir(), "absent"), []string{"./testdata/fixture"}, "no such file"},
		"reasonless entry":  {allowlistFile(t, fixture+".Holder"), []string{"./testdata/fixture"}, "without a reason"},
		"repeated entry":    {allowlistFile(t, fixture+".Holder a", fixture+".Holder b"), []string{"./testdata/fixture"}, "repeats"},
		"broken package":    {"", []string{"./testdata/absent"}, "loading packages"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := run(tc.allowlist, tc.patterns); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}
