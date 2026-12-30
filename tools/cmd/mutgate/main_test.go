package main

import (
	"encoding/json"
	"github.com/faustbrian/go-sso/tools/internal/anchor"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type mutant struct {
	ID       string `json:"id"`
	Function string `json:"function"`
	Type     string `json:"type"`
	Status   string `json:"status"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
}

func writeReport(t *testing.T, version int, mutants ...mutant) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"schema_version": version,
		"files":          []map[string]any{{"file_name": "code.go", "mutations": mutants}},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeDispositions(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dispositions")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// stable returns the stable ID of the testdata function, computed the way
// mutgate does, so the tests notice a change to the fingerprint rule only
// through the drift row.
func stable(t *testing.T, function, mutator string, ordinal string) string {
	t.Helper()
	prints, err := fingerprints(filepath.Join("testdata", "mod", "code.go"))
	if err != nil {
		t.Fatal(err)
	}
	return "mod/code.go:" + function + "@" + prints[function] + ":" + mutator + "#" + ordinal
}

var today = time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)

// exclusionsFile names Clamp's negative guard, line 6 of the testdata file,
// as a coverage exclusion.
func exclusionsFile(t *testing.T) string {
	t.Helper()
	named, err := anchor.For("testdata", "mod/code.go", 6, 6)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "exclusions")
	if err := os.WriteFile(path, []byte(named+"  the guard is excluded in this test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// coverageFile is a profile in which Clamp's guarded return, line 6 from
// column 3 up to the exclusive end column 11, has no hits.
func coverageFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cover.out")
	profile := "mode: set\nexample.com/mod/code.go:5.12,6.3 1 1\nexample.com/mod/code.go:6.3,6.11 1 0\nexample.com/mod/code.go:8.17,9.15 1 0\nexample.org/other/x.go:1.1,2.2 1 0\n"
	if err := os.WriteFile(path, []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func noExclusions(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "exclusions")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunAppliesStatusRules(t *testing.T) {
	lived := mutant{ID: "code.go:Clamp:CONDITIONALS_BOUNDARY#1", Function: "Clamp", Type: "CONDITIONALS_BOUNDARY", Status: "LIVED", Line: 5, Column: 7}
	undisposed := mutant{ID: "code.go:Clamp:CONDITIONALS_BOUNDARY#2", Function: "Clamp", Type: "CONDITIONALS_BOUNDARY", Status: "LIVED", Line: 8, Column: 7}
	loop := mutant{ID: "code.go:Counter.Step:INCREMENT_DECREMENT#1", Function: "Counter.Step", Type: "INCREMENT_DECREMENT", Status: "TIMED OUT", Line: 19, Column: 6}
	wrongKind := mutant{ID: "code.go:Counter.Step:CONDITIONALS_NEGATION#1", Function: "Counter.Step", Type: "CONDITIONALS_NEGATION", Status: "TIMED OUT", Line: 18, Column: 9}
	report := writeReport(t, 1,
		lived, undisposed, loop, wrongKind,
		mutant{ID: "code.go:Clamp:CONDITIONALS_NEGATION#1", Function: "Clamp", Type: "CONDITIONALS_NEGATION", Status: "KILLED", Line: 5},
		mutant{ID: "code.go:Clamp:CONDITIONALS_NEGATION#2", Function: "Clamp", Type: "CONDITIONALS_NEGATION", Status: "NOT VIABLE", Line: 8},
		mutant{ID: "code.go:Clamp:INVERT_NEGATIVES#1", Function: "Clamp", Type: "INVERT_NEGATIVES", Status: "NOT COVERED", Line: 6, Column: 10},
		mutant{ID: "code.go:Clamp:INVERT_NEGATIVES#2", Function: "Clamp", Type: "INVERT_NEGATIVES", Status: "NOT COVERED", Line: 9, Column: 10},
		mutant{ID: "code.go:Clamp:INVERT_NEGATIVES#3", Function: "Clamp", Type: "INVERT_NEGATIVES", Status: "NOT COVERED", Line: 6, Column: 12},
		mutant{ID: "code.go:Clamp:INVERT_NEGATIVES#4", Function: "Clamp", Type: "INVERT_NEGATIVES", Status: "NOT COVERED", Line: 6, Column: 11},
		mutant{ID: "code.go:Clamp:ARITHMETIC_BASE#1", Function: "Clamp", Type: "ARITHMETIC_BASE", Status: "ERRORED", Line: 9, Column: 3},
	)
	livedID := stable(t, "Clamp", "CONDITIONALS_BOUNDARY", "1")
	loopID := stable(t, "Counter.Step", "INCREMENT_DECREMENT", "1")
	wrongID := stable(t, "Counter.Step", "CONDITIONALS_NEGATION", "1")
	staleID := stable(t, "Clamp", "CONDITIONALS_BOUNDARY", "9")
	expiredID := "other/x.go:F@00000000:ARITHMETIC_BASE#1"
	dispositions := writeDispositions(t,
		"# reviewed dispositions",
		livedID+" equivalent reviewer-a 2026-12-01 2027-03-01 the boundary value returns the same result",
		loopID+" infinite-loop reviewer-a 2026-12-01 2027-03-01 the decrement never reaches the limit, so the loop never ends",
		wrongID+" equivalent reviewer-a 2026-12-01 2027-03-01 a timed-out mutant claimed as equivalent",
		staleID+" equivalent reviewer-a 2026-12-01 2027-03-01 names no mutant",
		expiredID+" invalid reviewer-a 2026-12-01 2027-03-01 another module's entry is ignored",
	)
	exclusions := exclusionsFile(t)
	notes, findings, err := run("testdata", "mod", dispositions, exclusions, coverageFile(t), report, today)
	if err != nil {
		t.Fatal(err)
	}
	named, err := anchor.For("testdata", "mod/code.go", 6, 6)
	if err != nil {
		t.Fatal(err)
	}
	if wantNotes := []string{"excluded:" + named + " code.go:Clamp:INVERT_NEGATIVES#1 at mod/code.go:6:10"}; !slices.Equal(notes, wantNotes) {
		t.Fatalf("notes %q, want %q", notes, wantNotes)
	}
	want := []string{
		"disposition line 4 disposes of " + wrongID + " as equivalent, which a TIMED OUT mutant cannot be",
		"disposition line 5 for " + staleID + " names no surviving mutant",
		stable(t, "Clamp", "CONDITIONALS_BOUNDARY", "2") + " LIVED at mod/code.go:8:7 has no disposition",
		"mod/code.go:9:10 code.go:Clamp:INVERT_NEGATIVES#2 ended NOT COVERED, which no disposition can accept",
		"mod/code.go:6:12 code.go:Clamp:INVERT_NEGATIVES#3 ended NOT COVERED, which no disposition can accept",
		// A profile block's end column is exclusive, so column 11 of 6.3,6.11 is outside it.
		"mod/code.go:6:11 code.go:Clamp:INVERT_NEGATIVES#4 ended NOT COVERED, which no disposition can accept",
		"mod/code.go:9:3 code.go:Clamp:ARITHMETIC_BASE#1 ended ERRORED, which no disposition can accept",
	}
	slices.Sort(want)
	if !slices.Equal(findings, want) {
		t.Fatalf("findings:\n%s\nwant:\n%s", strings.Join(findings, "\n"), strings.Join(want, "\n"))
	}
}

func TestRunChecksDatesAndDrift(t *testing.T) {
	lived := mutant{ID: "code.go:Clamp:CONDITIONALS_BOUNDARY#1", Function: "Clamp", Type: "CONDITIONALS_BOUNDARY", Status: "LIVED", Line: 5, Column: 7}
	id := stable(t, "Clamp", "CONDITIONALS_BOUNDARY", "1")
	drifted := "mod/code.go:Clamp@00000000:CONDITIONALS_BOUNDARY#1"
	for name, tc := range map[string]struct {
		line string
		want []string
	}{
		"expired": {id + " equivalent reviewer-a 2026-09-01 2026-12-01 old", []string{"disposition line 1 for " + id + " expired on 2026-12-01"}},
		"future":  {id + " equivalent reviewer-a 2027-01-05 2027-03-01 later", []string{"disposition line 1 for " + id + " is reviewed in the future"}},
		"drifted": {drifted + " equivalent reviewer-a 2026-12-01 2027-03-01 Clamp changed since", []string{
			"disposition line 1 for " + drifted + " names no surviving mutant",
			id + " LIVED at mod/code.go:5:7 has no disposition",
		}},
		"current": {id + " equivalent reviewer-a 2026-12-29 2026-12-30 reviewed today", nil},
	} {
		t.Run(name, func(t *testing.T) {
			_, findings, err := run("testdata", "mod", writeDispositions(t, tc.line), noExclusions(t), coverageFile(t), writeReport(t, 1, lived), today)
			if err != nil {
				t.Fatal(err)
			}
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(findings, want) {
				t.Fatalf("findings %q, want %q", findings, want)
			}
		})
	}
}

func TestRunRefusesBadInput(t *testing.T) {
	good := writeReport(t, 1)
	id := "mod/code.go:Clamp@00000000:CONDITIONALS_BOUNDARY#1"
	none := noExclusions(t)
	cover := coverageFile(t)
	notProfile := writeDispositions(t, "not a profile")
	badBlock := writeDispositions(t, "mode: set", "example.com/mod/code.go:6 1 0")
	drifted := filepath.Join(t.TempDir(), "drifted")
	if err := os.WriteFile(drifted, []byte("mod/code.go:Clamp@00000000+1#00000000  stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		report, dispositions, exclusions, coverage, want string
	}{
		"schema":         {writeReport(t, 2), writeDispositions(t), none, cover, "schema version 2"},
		"report":         {filepath.Join(t.TempDir(), "absent"), writeDispositions(t), none, cover, "no such file"},
		"not json":       {writeDispositions(t, "{"), writeDispositions(t), none, cover, "reading"},
		"dispositions":   {good, filepath.Join(t.TempDir(), "absent"), none, cover, "no such file"},
		"short line":     {good, writeDispositions(t, id+" equivalent reviewer-a 2026-12-01 2027-03-01"), none, cover, "needs an ID"},
		"kind":           {good, writeDispositions(t, id+" harmless reviewer-a 2026-12-01 2027-03-01 r"), none, cover, "want equivalent"},
		"review date":    {good, writeDispositions(t, id+" equivalent reviewer-a 12/01 2027-03-01 r"), none, cover, "review date"},
		"expiry date":    {good, writeDispositions(t, id+" equivalent reviewer-a 2026-12-01 never r"), none, cover, "expiry"},
		"expiry order":   {good, writeDispositions(t, id+" equivalent reviewer-a 2026-12-01 2026-12-01 r"), none, cover, "expires before"},
		"repeated":       {good, writeDispositions(t, id+" equivalent reviewer-a 2026-12-01 2027-03-01 r", id+" invalid reviewer-b 2026-12-01 2027-03-01 r"), none, cover, "repeats"},
		"mutant id":      {writeReport(t, 1, mutant{ID: "code.go:Other:X#1", Function: "Clamp", Type: "CONDITIONALS_BOUNDARY", Status: "LIVED"}), writeDispositions(t), none, cover, "does not name"},
		"exclusions":     {good, writeDispositions(t), filepath.Join(t.TempDir(), "absent"), cover, "no such file"},
		"drifted anchor": {good, writeDispositions(t), drifted, cover, "drifted"},
		"coverage":       {good, writeDispositions(t), none, filepath.Join(t.TempDir(), "absent"), "no such file"},
		"not a profile":  {good, writeDispositions(t), none, notProfile, "not a coverage profile"},
		"bad block":      {good, writeDispositions(t), none, badBlock, "malformed block"},
		"function":       {writeReport(t, 1, mutant{ID: "code.go:Gone:CONDITIONALS_BOUNDARY#1", Function: "Gone", Type: "CONDITIONALS_BOUNDARY", Status: "LIVED"}), writeDispositions(t), none, cover, "no single function"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := run("testdata", "mod", tc.dispositions, tc.exclusions, tc.coverage, tc.report, today); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

// The root module, ".", owns stable IDs without a module directory and every
// file outside a nested module, and leaves a nested module's entries alone.
func TestRunChecksTheRootModule(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"code.go", "go.mod"} {
		data, err := os.ReadFile(filepath.Join("testdata", "mod", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "nested", "deeper"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "nested", "go.mod"), []byte("module example.com/mod/nested\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prints, err := fingerprints(filepath.Join(root, "code.go"))
	if err != nil {
		t.Fatal(err)
	}
	lived := mutant{ID: "code.go:Clamp:CONDITIONALS_BOUNDARY#1", Function: "Clamp", Type: "CONDITIONALS_BOUNDARY", Status: "LIVED", Line: 5, Column: 7}
	undisposed := mutant{ID: "code.go:Clamp:CONDITIONALS_BOUNDARY#2", Function: "Clamp", Type: "CONDITIONALS_BOUNDARY", Status: "LIVED", Line: 8, Column: 7}
	livedID := "code.go:Clamp@" + prints["Clamp"] + ":CONDITIONALS_BOUNDARY#1"
	packageID := "sub/x.go:F@00000000:ARITHMETIC_BASE#1"
	dispositions := writeDispositions(t,
		livedID+" equivalent reviewer-a 2026-12-01 2027-03-01 the boundary value returns the same result",
		packageID+" equivalent reviewer-a 2026-12-01 2027-03-01 a root package outside every nested module",
		"nested/deeper/y.go:F@00000000:ARITHMETIC_BASE#1 invalid reviewer-a 2026-12-01 2027-03-01 the nested module's entry is ignored",
	)
	notes, findings, err := run(root, ".", dispositions, noExclusions(t), coverageFile(t), writeReport(t, 1, lived, undisposed), today)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"code.go:Clamp@" + prints["Clamp"] + ":CONDITIONALS_BOUNDARY#2 LIVED at code.go:8:7 has no disposition",
		"disposition line 2 for " + packageID + " names no surviving mutant",
	}
	if len(notes) != 0 || !slices.Equal(findings, want) {
		t.Fatalf("notes %q, findings:\n%s\nwant:\n%s", notes, strings.Join(findings, "\n"), strings.Join(want, "\n"))
	}
}

// A module owns the files under its directory except those of a module
// nested inside it, and the root module owns neither nested module's files.
func TestInModuleStopsAtNestedModules(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"risk", "risk/valkey"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(dir), "go.mod"), []byte("module example.com/"+dir+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		module, id string
		want       bool
	}{
		{"risk", "risk/x.go:F@00000000:ARITHMETIC_BASE#1", true},
		{"risk", "risk/sub/x.go:F@00000000:ARITHMETIC_BASE#1", true},
		{"risk", "risk/valkey/y.go:F@00000000:ARITHMETIC_BASE#1", false},
		{"risk", "riskier/x.go:F@00000000:ARITHMETIC_BASE#1", false},
		{"risk/valkey", "risk/valkey/y.go:F@00000000:ARITHMETIC_BASE#1", true},
		{".", "code.go:F@00000000:ARITHMETIC_BASE#1", true},
		{".", "risk/x.go:F@00000000:ARITHMETIC_BASE#1", false},
		{".", "risk/valkey/y.go:F@00000000:ARITHMETIC_BASE#1", false},
	} {
		if got := inModule(root, tc.id, tc.module); got != tc.want {
			t.Errorf("inModule(%q, %q) = %t, want %t", tc.id, tc.module, got, tc.want)
		}
	}
}

// A mutant in a package-level constant or variable initializer is named
// after the declared name, which fingerprints like a function: its own
// spec's lines, apart from the other names in its block.
func TestFingerprintsPackageLevelValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "values.go")
	source := "package values\n\nconst Age = 3 + 4\n\nvar (\n\tLimit = 2 * 8\n\tOther = 1\n)\n\nfunc F() int { return 1 }\n"
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	prints, err := fingerprints(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Age", "Limit", "Other", "F"} {
		if len(prints[name]) != 8 {
			t.Fatalf("%s has no fingerprint: %v", name, prints)
		}
	}
	if prints["Limit"] == prints["Other"] {
		t.Fatal("two specs of one block share a fingerprint")
	}
}

// A surviving mutant in a constant initializer is judged against its
// disposition instead of stopping mutgate.
func TestRunJudgesAConstantInitializerMutant(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "mod"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"go.mod": "module example.com/mod\n", "code.go": "package mod\n\nconst Age = 3 + 4\n"} {
		if err := os.WriteFile(filepath.Join(root, "mod", name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	prints, err := fingerprints(filepath.Join(root, "mod", "code.go"))
	if err != nil {
		t.Fatal(err)
	}
	lived := mutant{ID: "code.go:Age:ARITHMETIC_BASE#1", Function: "Age", Type: "ARITHMETIC_BASE", Status: "LIVED", Line: 3, Column: 15}
	dispositions := writeDispositions(t, "mod/code.go:Age@"+prints["Age"]+":ARITHMETIC_BASE#1 equivalent reviewer-a 2026-12-01 2027-03-01 the constant is unused in this test")
	notes, findings, err := run(root, "mod", dispositions, noExclusions(t), coverageFile(t), writeReport(t, 1, lived), today)
	if err != nil || len(notes) != 0 || len(findings) != 0 {
		t.Fatalf("notes %q, findings %q, err %v", notes, findings, err)
	}
}

// gremlins names every blank-identifier initializer's mutant "_" and numbers
// them across the file, so the file's blank specs share one fingerprint
// that follows their content, not their position.
func TestFingerprintsBlankValues(t *testing.T) {
	write := func(source string) map[string]string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "blank.go")
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		prints, err := fingerprints(path)
		if err != nil {
			t.Fatal(err)
		}
		return prints
	}
	base := write("package blank\n\nvar _ = 1 + 2\n\nvar _ = 3 * 4\n")
	moved := write("package blank\n\n// a comment above\n\nvar _ = 1 + 2\n\nfunc F() {}\n\nvar _ = 3 * 4\n")
	edited := write("package blank\n\nvar _ = 1 + 2\n\nvar _ = 3 * 5\n")
	if len(base["_"]) != 8 || base["_"] != moved["_"] || base["_"] == edited["_"] {
		t.Fatalf("blank specs fingerprint %q, moved %q, edited %q", base["_"], moved["_"], edited["_"])
	}
	// Beside a function named _, the shared name fails closed.
	if shared, ok := write("package blank\n\nvar _ = 1 + 2\n\nfunc _() { _ = 3 + 4 }\n")["_"]; ok {
		t.Fatalf("a blank spec beside func _ was fingerprinted %q", shared)
	}
}

// An ID that no module of the repository could own is an input error in
// every module, not an entry each module silently skips.
func TestReadDispositionsRefusesUnownedIDs(t *testing.T) {
	root := t.TempDir()
	for path, text := range map[string]string{"go.mod": "module example.com/root\n", "risk/go.mod": "module example.com/risk\n", "risk/x.go": "package risk\n"} {
		full := filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const tail = " equivalent reviewer-a 2026-12-01 2027-03-01 reason"
	if _, err := readDispositions(strings.NewReader("risk/x.go:F@00000000:CONDITIONALS_BOUNDARY#1"+tail+"\n"), root, "risk"); err != nil {
		t.Fatal("an owned ID was refused:", err)
	}
	for _, id := range []string{
		filepath.ToSlash(filepath.Join(root, "risk/x.go")) + ":F@00000000:CONDITIONALS_BOUNDARY#1",
		"/risk/x.go:F@00000000:CONDITIONALS_BOUNDARY#1",
		"./risk/x.go:F@00000000:CONDITIONALS_BOUNDARY#1",
		"risk/../risk/x.go:F@00000000:CONDITIONALS_BOUNDARY#1",
		"../x.go:F@00000000:CONDITIONALS_BOUNDARY#1",
		"Users/someone/risk/x.go:F@00000000:CONDITIONALS_BOUNDARY#1",
		"risk/x.go@00000000RITHMETIC_BASE#2",
		"risk/x.go:",
		"risk/x.txt:F@00000000:CONDITIONALS_BOUNDARY#1",
	} {
		for _, module := range []string{".", "risk"} {
			if _, err := readDispositions(strings.NewReader(id+tail+"\n"), root, module); err == nil {
				t.Fatalf("module %q accepted %q", module, id)
			}
		}
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "y.go"), []byte("package y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "loose"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := readDispositions(strings.NewReader("loose/y.go:F@00000000:CONDITIONALS_BOUNDARY#1"+tail+"\n"), root, "risk"); err == nil {
		t.Fatal("an ID in no module was accepted")
	}
}
