package main

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// anchorSource lines: Build guards its first statement (7-8) and has two
// identical guarded returns (11-12 and 15-16); Run is a method.
const anchorSource = `package a

import "errors"

func Build(ok bool) error {
	if !ok {
		return errors.New("off")
	}
	first, err := make1()
	if err != nil {
		return err
	}
	_, err = make1()
	if err != nil {
		return err
	}
	_ = first
	return nil
}

type T struct{}

func (*T) Run() error {
	value, err := make1()
	if err != nil {
		return errors.New("run")
	}
	_ = value
	return nil
}

func make1() (int, error) { return 0, nil }
`

func anchorRoot(t *testing.T, source string) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/root\n")
	writeFile(t, filepath.Join(root, "a.go"), source)
	return root
}

func printedAnchor(t *testing.T, root, where string) string {
	t.Helper()
	var b strings.Builder
	if err := writeAnchors(&b, root, []string{where}); err != nil {
		t.Fatal(where, err)
	}
	return strings.TrimSpace(b.String())
}

// -print-anchors names a range by function and block, anchors a guard on the
// body's first statement, numbers each repeated block by occurrence and
// names a method by its receiver type; every printed anchor resolves back to
// its own lines.
func TestPrintAnchorsNamesEachRangeByCode(t *testing.T) {
	root := anchorRoot(t, anchorSource)
	opening, first, second, method := printedAnchor(t, root, "a.go:7-8"), printedAnchor(t, root, "a.go:11-12"), printedAnchor(t, root, "a.go:15-16"), printedAnchor(t, root, "a.go:26-27")
	if !strings.HasPrefix(opening, "a.go:Build@") || strings.Count(opening, ".") != 1 {
		t.Fatal("a guard on the first statement was not anchored", opening)
	}
	if !strings.HasSuffix(first, ".1") || !strings.HasSuffix(second, ".2") || strings.TrimSuffix(first, ".1") != strings.TrimSuffix(second, ".2") {
		t.Fatal("identical blocks were not numbered by occurrence", first, second)
	}
	if !strings.HasPrefix(method, "a.go:T.Run@") || strings.Count(method, ".") != 2 {
		t.Fatal("method anchor does not name its receiver", method)
	}
	src, err := readSource(root, "a.go")
	if err != nil {
		t.Fatal(err)
	}
	for where, anchor := range map[string]string{"7-8": opening, "11-12": first, "15-16": second, "26-27": method} {
		a, ok := parseAnchor(strings.TrimPrefix(anchor, "a.go:"))
		start, end, err := src.resolve(a)
		if !ok || err != nil || where != strconv.Itoa(start)+"-"+strconv.Itoa(end) {
			t.Fatal("printed anchor does not round-trip", where, anchor, start, end, err)
		}
	}
	for _, bad := range []string{"a.go:1-2", "a.go:5-6", "a.go:40-41", "a.go:9-8", "a.go:20-21", "../a.go:11-12"} {
		if err := writeAnchors(&strings.Builder{}, root, []string{bad}); err == nil {
			t.Fatal("anchored a range outside one function body", bad)
		}
	}
}

// An anchored entry keeps excluding its block after its function moves in the
// file, and drifts on any edit to the function: the block, the guard above
// it, a distant precondition or the function's name.
func TestAnchoredExclusionsFollowMovedCodeAndRefuseEditedFunctions(t *testing.T) {
	root := anchorRoot(t, anchorSource)
	anchor := printedAnchor(t, root, "a.go:26-27")
	moved := strings.Replace(anchorSource, "type T struct{}", "// A comment and a blank line moved Run down.\n\ntype T struct{}", 1)
	writeFile(t, filepath.Join(root, "a.go"), moved)
	profile := filepath.Join(root, "unit.out")
	writeFile(t, profile, "mode: set\nexample.com/root/a.go:28.3,29.3 1 0\nexample.com/root/a.go:5.24,7.11 2 1\n")
	exclusions := filepath.Join(root, "exclusions")
	writeFile(t, exclusions, anchor+"  make1 never fails here\n")
	var b strings.Builder
	if err := run(&b, root, "", exclusions, "", true, []string{profile}); err != nil || !strings.Contains(b.String(), "Excluded 1 statements") {
		t.Fatal("anchored entry did not follow its moved function", err, b.String())
	}
	for name, source := range map[string]string{
		"changed block":        strings.Replace(moved, `errors.New("run")`, `errors.New("ran")`, 1),
		"changed guard":        strings.Replace(moved, "value, err := make1()", "value, err := make2()", 1),
		"changed precondition": strings.Replace(moved, "_ = value\n\treturn nil", "_ = value\n\tvalue++\n\treturn nil", 1),
		"renamed function":     strings.Replace(moved, "func (*T) Run()", "func (*T) Start()", 1),
	} {
		writeFile(t, filepath.Join(root, "a.go"), source)
		err := run(&strings.Builder{}, root, "", exclusions, "", true, []string{profile})
		if err == nil || !strings.Contains(err.Error(), "anchor drifted") || !strings.Contains(err.Error(), "exclusions:1") {
			t.Fatal(name, "edit was not refused as drift naming the entry", err)
		}
	}
}

// Identical blocks need an ordinal, an ordinal past the occurrences drifts,
// and malformed anchors are refused.
func TestAnchoredExclusionsRefuseAmbiguousAndMalformedAnchors(t *testing.T) {
	root := anchorRoot(t, anchorSource)
	first := printedAnchor(t, root, "a.go:11-12")
	bare := strings.TrimSuffix(first, ".1")
	profile := filepath.Join(root, "unit.out")
	writeFile(t, profile, "mode: set\nexample.com/root/a.go:11.3,12.3 1 0\nexample.com/root/a.go:15.3,16.3 1 0\n")
	exclusions := filepath.Join(root, "exclusions")
	for name, test := range map[string]struct{ entry, want string }{
		"ambiguous":       {bare, "ambiguous"},
		"ordinal too big": {bare + ".3", "not 3"},
		"short hash":      {"a.go:Build@abc+2#00000000", "want dir/file.go"},
		"upper hex":       {"a.go:Build@ABCDEF01+2#00000000", "want dir/file.go"},
		"no length":       {"a.go:Build@00000000#00000000", "want dir/file.go"},
		"zero ordinal":    {bare + ".0", "want dir/file.go"},
	} {
		writeFile(t, exclusions, test.entry+"  reason\n")
		err := run(&strings.Builder{}, root, "", exclusions, "", true, []string{profile})
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatal(name, "anchor not refused", err)
		}
	}
	writeFile(t, exclusions, first+"  reason\n"+bare+".2  reason\n")
	var b strings.Builder
	if err := run(&b, root, "", exclusions, "", true, []string{profile}); err != nil || !strings.Contains(b.String(), "Excluded 2 statements") {
		t.Fatal("numbered anchors did not each exclude their block", err, b.String())
	}
}

// A window must end on code: a hand-written anchor whose block fingerprint
// matches only because a trailing blank line is dropped resolves nowhere.
func TestAnchorWindowsEndOnCode(t *testing.T) {
	root := anchorRoot(t, "package a\n\nfunc F() error {\n\tv := 1\n\t_ = v\n\n\treturn nil\n}\n")
	src, err := readSource(root, "a.go")
	if err != nil {
		t.Fatal(err)
	}
	fn, err := src.find("F")
	if err != nil {
		t.Fatal(err)
	}
	a := anchorTarget{function: "F", body: src.fingerprint(fn.start, fn.end), lines: 2, block: src.fingerprint(5, 5)}
	if _, _, err := src.resolve(a); err == nil || !strings.Contains(err.Error(), "anchor drifted") {
		t.Fatal("a window ending on a blank line matched", err)
	}
}

// -enforce-exclusions fails on a drifted entry while a module below its floor
// only warns.
func TestEnforceExclusionsKeepsFloorsReportOnly(t *testing.T) {
	root := anchorRoot(t, anchorSource)
	profile := filepath.Join(root, "unit.out")
	writeFile(t, profile, "mode: set\nexample.com/root/a.go:26.3,27.3 1 0\nexample.com/root/a.go:9.2,9.24 2 0\n")
	floors := filepath.Join(root, "floors")
	writeFile(t, floors, ". = 100\n")
	exclusions := filepath.Join(root, "exclusions")
	writeFile(t, exclusions, printedAnchor(t, root, "a.go:26-27")+"  make1 never fails here\n")
	var b strings.Builder
	if err := runWith(&b, root, floors, exclusions, "", false, true, []string{profile}); err != nil || !strings.Contains(b.String(), "below floor") {
		t.Fatal("a module below its floor failed an exclusions-only run", err, b.String())
	}
	writeFile(t, exclusions, "a.go:T.Run@00000000+2#00000000  drifted\n")
	if err := runWith(&strings.Builder{}, root, floors, exclusions, "", false, true, []string{profile}); err == nil || !strings.Contains(err.Error(), "anchor drifted") {
		t.Fatal("an exclusions-only run accepted a drifted entry", err)
	}
}

// -check-anchors resolves every entry from source alone: a current file
// passes, and a drifted, ambiguous or line-numbered entry fails.
func TestCheckAnchorsFailsOnDriftWithoutProfiles(t *testing.T) {
	root := anchorRoot(t, anchorSource)
	exclusions := filepath.Join(root, "exclusions")
	good := printedAnchor(t, root, "a.go:26-27") + "  make1 never fails here\n" + printedAnchor(t, root, "a.go:11-12") + "  first\n"
	writeFile(t, exclusions, good)
	var b strings.Builder
	if err := checkExclusionAnchors(&b, root, exclusions); err != nil || !strings.Contains(b.String(), "All 2 exclusion anchors") {
		t.Fatal("current anchors were refused", err, b.String())
	}
	first := printedAnchor(t, root, "a.go:11-12")
	for name, test := range map[string]struct{ entries, source, want string }{
		"drifted function": {good, strings.Replace(anchorSource, `errors.New("run")`, `errors.New("ran")`, 1), "anchor drifted"},
		"ambiguous":        {strings.TrimSuffix(first, ".1") + "  no ordinal\n", anchorSource, "ambiguous"},
		"line entry":       {"a.go:26-27  numbered\n", anchorSource, "line-numbered exclusions are refused"},
	} {
		writeFile(t, filepath.Join(root, "a.go"), test.source)
		writeFile(t, exclusions, test.entries)
		if err := checkExclusionAnchors(&strings.Builder{}, root, exclusions); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatal(name, "check passed", err)
		}
	}
	if err := checkExclusionAnchors(&strings.Builder{}, root, ""); err == nil {
		t.Fatal("a check without an exclusions file passed")
	}
}
