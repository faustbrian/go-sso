package main

import (
	"github.com/faustbrian/go-sso/tools/internal/anchor"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Two jobs covering different blocks of the same module merge into one
// count; a nested module keeps its own blocks; floors mark the module.
func TestMergeAttributesBlocksToTheLongestModule(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/root\n")
	writeFile(t, filepath.Join(root, "sub", "go.mod"), "module example.com/root/sub\n")
	writeFile(t, filepath.Join(root, "tools", "go.mod"), "module example.com/root/tools\n")
	unit := filepath.Join(root, "unit.out")
	writeFile(t, unit, "mode: atomic\nexample.com/root/a.go:1.1,2.1 3 1\nexample.com/root/a.go:3.1,4.1 1 0\nexample.com/root/sub/b.go:1.1,2.1 2 0\n")
	integration := filepath.Join(root, "integration.out")
	writeFile(t, integration, "mode: set\nexample.com/root/a.go:3.1,4.1 1 1\nexample.com/root/sub/b.go:1.1,2.1 2 0\n")
	floors := filepath.Join(root, "floors")
	writeFile(t, floors, "# floors\n. = 100\nsub = 10\n")
	var b strings.Builder
	out := filepath.Join(root, "merged")
	if err := run(&b, root, floors, "", out, true, []string{unit, integration}); err == nil {
		t.Fatal("a module below its floor passed with -enforce")
	}
	got := b.String()
	for _, want := range []string{"| . | 4 | 100.0% | 100.0% | ok |", "| sub | 2 | 0.0% | 10.0% | below floor |"} {
		if !strings.Contains(got, want) {
			t.Fatalf("report lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "tools") {
		t.Fatal("the tools module was reported")
	}
	merged, err := os.ReadFile(filepath.Join(out, "root.out"))
	if err != nil || !strings.Contains(string(merged), "example.com/root/a.go:3.1,4.1 1 1") {
		t.Fatal("the merged profile did not keep the covered block", err)
	}
	b.Reset()
	if err := run(&b, root, floors, "", "", false, []string{unit, integration}); err != nil {
		t.Fatal("report-only mode failed", err)
	}
}

func TestMergeRefusesMalformedOrConflictingProfiles(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/root\n")
	for name, content := range map[string]string{
		"no mode":  "example.com/root/a.go:1.1,2.1 3 1\n",
		"fields":   "mode: set\nexample.com/root/a.go:1.1,2.1 3\n",
		"negative": "mode: set\nexample.com/root/a.go:1.1,2.1 -3 1\n",
		"foreign":  "mode: set\nexample.org/other/a.go:1.1,2.1 3 1\n",
	} {
		profile := filepath.Join(root, "p.out")
		writeFile(t, profile, content)
		var b strings.Builder
		if err := run(&b, root, "", "", "", false, []string{profile}); err == nil {
			t.Fatal(name, "was accepted")
		}
	}
	first, second := filepath.Join(root, "1.out"), filepath.Join(root, "2.out")
	writeFile(t, first, "mode: set\nexample.com/root/a.go:1.1,2.1 3 1\n")
	writeFile(t, second, "mode: set\nexample.com/root/a.go:1.1,2.1 4 1\n")
	var b strings.Builder
	if err := run(&b, root, "", "", "", false, []string{first, second}); err == nil {
		t.Fatal("profiles disagreeing on a block's statements were merged")
	}
	if err := run(&b, root, "", "", "", false, nil); err == nil {
		t.Fatal("no profiles was accepted")
	}
}

// excludedSource holds two distinct guarded returns, at lines 6-7 and 10-11,
// and a covered tail at 12-13.
const excludedSource = `package p

func F() error {
	v, err := g()
	if err != nil {
		return err
	}
	w, err := g()
	if err != nil {
		return err
	}
	_, _ = v, w
	return nil
}

func g() (int, error) { return 0, nil }
`

// anchorOf writes excludedSource at rel and returns the anchor for lines.
func anchorOf(t *testing.T, root, rel string, start, end int) string {
	t.Helper()
	writeFile(t, filepath.Join(root, filepath.FromSlash(rel)), excludedSource)
	named, err := anchor.For(root, rel, start, end)
	if err != nil {
		t.Fatal(err)
	}
	return named
}

// An excluded block leaves the module's statements entirely, so a module
// whose only uncovered block is excluded reports 100%; the merged profile
// omits it too.
func TestExclusionsDropMatchingBlocksBeforeCoverage(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/root\n")
	writeFile(t, filepath.Join(root, "sub", "go.mod"), "module example.com/root/sub\n")
	profile := filepath.Join(root, "unit.out")
	writeFile(t, profile, "mode: set\nexample.com/root/a.go:1.1,2.1 3 1\nexample.com/root/sub/b.go:6.3,7.3 1 0\nexample.com/root/sub/b.go:12.2,13.12 2 1\n")
	exclusions := filepath.Join(root, ".coverage-exclusions")
	writeFile(t, exclusions, "# defensive\n"+anchorOf(t, root, "sub/b.go", 6, 7)+"  unreachable defensive check\n")
	floors := filepath.Join(root, "floors")
	writeFile(t, floors, "sub = 100\n")
	var b strings.Builder
	out := filepath.Join(root, "merged")
	if err := run(&b, root, floors, exclusions, out, true, []string{profile}); err != nil {
		t.Fatal("excluded block still held the module below its floor", err, b.String())
	}
	got := b.String()
	for _, want := range []string{"| sub | 2 | 100.0% | 100.0% | ok |", "Excluded 1 statements named in .coverage-exclusions."} {
		if !strings.Contains(got, want) {
			t.Fatalf("report lacks %q:\n%s", want, got)
		}
	}
	merged, err := os.ReadFile(filepath.Join(out, "sub.out"))
	if err != nil || strings.Contains(string(merged), "b.go:6.3") {
		t.Fatal("the merged profile kept the excluded block", err)
	}
}

func TestExclusionsRefuseStaleUnreasonedOverlappingDuplicateOrLineEntries(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/root\n")
	profile := filepath.Join(root, "unit.out")
	writeFile(t, profile, "mode: set\nexample.com/root/a.go:6.3,7.3 1 0\nexample.com/root/a.go:12.2,13.12 2 1\n")
	guard, unprofiled, wide, tail := anchorOf(t, root, "a.go", 6, 7), anchorOf(t, root, "a.go", 10, 11), anchorOf(t, root, "a.go", 6, 12), anchorOf(t, root, "a.go", 12, 13)
	for name, test := range map[string]struct{ entries, want string }{
		"stale":      {unprofiled + "  no such block\n", "stale exclusion"},
		"no reason":  {guard + "\n", "has no reason"},
		"blank":      {guard + "   \n", "has no reason"},
		"overlap":    {wide + "  straddles the covered block\n", "only partly overlaps"},
		"duplicate":  {guard + "  first\n" + guard + "  second\n", "already excluded"},
		"line entry": {"a.go:6-7  numbered\n", "line-numbered exclusions are refused"},
		"malformed":  {"a.go:F#abc  missing length\n", "want dir/file.go"},
		"escape":     {"../a.go:F@00000000+2#00000000  outside the root\n", "want dir/file.go"},
		"covered":    {tail + "  names a covered block\n", "is covered"},
		"drifted":    {"a.go:F@00000000+2#00000000  changed function\n", "anchor drifted"},
	} {
		exclusions := filepath.Join(root, "exclusions")
		writeFile(t, exclusions, test.entries)
		var b strings.Builder
		err := run(&b, root, "", exclusions, "", true, []string{profile})
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatal(name, "exclusion not refused by its own guard", err)
		}
		// The unexcluded report is still written.
		if !strings.Contains(b.String(), "| . | 3 |") {
			t.Fatal(name, "refused exclusions suppressed the report", b.String())
		}
		// Without -enforce a report-only run warns instead of failing.
		b.Reset()
		if err := run(&b, root, "", exclusions, "", false, []string{profile}); err != nil ||
			!strings.Contains(b.String(), "Exclusions not applied:") || !strings.Contains(b.String(), test.want) {
			t.Fatal(name, "report-only run did not warn", err, b.String())
		}
	}
}

func TestExclusionsAcceptATabSeparatedReason(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/root\n")
	profile := filepath.Join(root, "unit.out")
	writeFile(t, profile, "mode: set\nexample.com/root/a.go:6.3,7.3 1 0\n")
	exclusions := filepath.Join(root, "exclusions")
	writeFile(t, exclusions, anchorOf(t, root, "a.go", 6, 7)+"\tdefensive check\n")
	var b strings.Builder
	if err := run(&b, root, "", exclusions, "", false, []string{profile}); err != nil {
		t.Fatal("tab-separated reason refused", err)
	}
}

// A per-module run lacks other modules' profiles: an entry for such a module
// is skipped with a note, not called stale, while a module present in the
// input still has its stale entries refused.
func TestExclusionsSkipEntriesForModulesWithoutAProfile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/root\n")
	writeFile(t, filepath.Join(root, "sub", "go.mod"), "module example.com/root/sub\n")
	writeFile(t, filepath.Join(root, "sub", "deep", "go.mod"), "module example.com/root/sub/deep\n")
	profile := filepath.Join(root, "sub.out")
	writeFile(t, profile, "mode: set\nexample.com/root/sub/b.go:6.3,7.3 1 0\n")
	exclusions := filepath.Join(root, "exclusions")
	writeFile(t, exclusions, anchorOf(t, root, "sub/b.go", 6, 7)+"  defensive\n"+anchorOf(t, root, "a.go", 6, 7)+"  root module absent\n"+anchorOf(t, root, "sub/deep/c.go", 6, 7)+"  nested module absent\n")
	var b strings.Builder
	if err := run(&b, root, "", exclusions, "", true, []string{profile}); err != nil {
		t.Fatal("an entry for a module without a profile was refused", err, b.String())
	}
	for _, want := range []string{"Excluded 1 statements", "Skipped 2 exclusions for modules with no profile in this run:", "exclusions:2", "exclusions:3"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("report lacks %q:\n%s", want, b.String())
		}
	}
	writeFile(t, exclusions, anchorOf(t, root, "sub/b.go", 6, 7)+"  defensive\n"+anchorOf(t, root, "sub/b.go", 10, 11)+"  stale in a profiled module\n")
	b.Reset()
	if err := run(&b, root, "", exclusions, "", true, []string{profile}); err == nil || !strings.Contains(err.Error(), "stale exclusion") {
		t.Fatal("a stale entry in a profiled module was not refused", err)
	}
}
