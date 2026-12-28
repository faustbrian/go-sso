package main

import (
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

// An excluded block leaves the module's statements entirely, so a module
// whose only uncovered block is excluded reports 100%; the merged profile
// omits it too.
func TestExclusionsDropMatchingBlocksBeforeCoverage(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/root\n")
	writeFile(t, filepath.Join(root, "sub", "go.mod"), "module example.com/root/sub\n")
	profile := filepath.Join(root, "unit.out")
	writeFile(t, profile, "mode: set\nexample.com/root/a.go:1.1,2.1 3 1\nexample.com/root/sub/b.go:10.3,11.1 1 0\nexample.com/root/sub/b.go:12.2,14.1 2 1\n")
	exclusions := filepath.Join(root, ".coverage-exclusions")
	writeFile(t, exclusions, "# defensive\nsub/b.go:10-11  unreachable defensive check\n")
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
	if err != nil || strings.Contains(string(merged), "b.go:10.3") {
		t.Fatal("the merged profile kept the excluded block", err)
	}
}

func TestExclusionsRefuseStaleUnreasonedOverlappingOrDuplicateEntries(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/root\n")
	profile := filepath.Join(root, "unit.out")
	writeFile(t, profile, "mode: set\nexample.com/root/a.go:10.3,11.1 1 0\nexample.com/root/a.go:12.2,14.1 2 1\n")
	for name, test := range map[string]struct{ entries, want string }{
		"stale":     {"a.go:40-41  no such block\n", "stale exclusion"},
		"no reason": {"a.go:10-11\n", "has no reason"},
		"blank":     {"a.go:10-11   \n", "has no reason"},
		"overlap":   {"a.go:10-13  straddles the covered block\n", "only partly overlaps"},
		"duplicate": {"a.go:10-11  first\na.go:9-11  second\n", "already excluded"},
		"malformed": {"a.go:11  missing range end\n", "want dir/file.go"},
		"reversed":  {"a.go:11-10  end before start\n", "want dir/file.go"},
		"escape":    {"../a.go:10-11  outside the root\n", "want dir/file.go"},
		"covered":   {"a.go:12-14  names a covered block\n", "is covered"},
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
	writeFile(t, profile, "mode: set\nexample.com/root/a.go:10.3,11.1 1 0\n")
	exclusions := filepath.Join(root, "exclusions")
	writeFile(t, exclusions, "a.go:10-11\tdefensive check\n")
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
	writeFile(t, profile, "mode: set\nexample.com/root/sub/b.go:10.3,11.1 1 0\n")
	exclusions := filepath.Join(root, "exclusions")
	writeFile(t, exclusions, "sub/b.go:10-11  defensive\na.go:5-6  root module absent\nsub/deep/c.go:1-2  nested module absent\n")
	var b strings.Builder
	if err := run(&b, root, "", exclusions, "", true, []string{profile}); err != nil {
		t.Fatal("an entry for a module without a profile was refused", err, b.String())
	}
	for _, want := range []string{"Excluded 1 statements", "Skipped 2 exclusions for modules with no profile in this run:", "exclusions:2", "exclusions:3"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("report lacks %q:\n%s", want, b.String())
		}
	}
	writeFile(t, exclusions, "sub/b.go:10-11  defensive\nsub/b.go:40-41  stale in a profiled module\n")
	b.Reset()
	if err := run(&b, root, "", exclusions, "", true, []string{profile}); err == nil || !strings.Contains(err.Error(), "stale exclusion") {
		t.Fatal("a stale entry in a profiled module was not refused", err)
	}
}
