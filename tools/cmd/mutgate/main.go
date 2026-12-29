// Command mutgate checks a gremlins mutation report against the reviewed
// dispositions. Every mutant must end KILLED or NOT VIABLE, the latter a
// mutant that does not compile, unless .mutation-dispositions names it.
//
// Usage: mutgate -root DIR -module DIR -dispositions FILE -exclusions FILE [-today DATE] REPORT
//
// A NOT COVERED mutant settles only when it lies inside a block that the
// coverage exclusions file names, resolved through its anchor; mutgate
// prints it as "excluded:<anchor>" rather than passing it silently.
//
// LIVED mutants may be disposed of as equivalent or invalid, and TIMED OUT
// or RUN TIMED OUT ones only as infinite-loop, with evidence in the reason
// that the mutant loops rather than slows a test. NOT COVERED always fails,
// since coverage has its own gate, as do ERRORED, FLAKY and SKIPPED, which
// are failed runs, not verdicts.
//
// A disposition line is
//
//	module/file.go:Func@function:MUTATOR#N  kind  reviewer  reviewed  expires  reason
//
// Func is the enclosing function, or Type.Method, and function the first 8
// hex digits of the SHA-256 of its trimmed, non-blank lines, as in the
// coverage anchors, so any edit to Func makes the entry stale and forces a
// new review. MUTATOR#N is gremlins' own ordinal of that mutator inside Func.
// kind is equivalent, invalid or infinite-loop; reviewed and expires are YYYY-MM-DD dates.
// An entry fails when it has expired, is reviewed in the future, names no
// surviving mutant of the module's report, or repeats another.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/faustbrian/go-sso/tools/internal/anchor"
)

func main() {
	root := flag.String("root", ".", "repository root")
	module := flag.String("module", "", "module directory relative to root, such as oauth2")
	dispositions := flag.String("dispositions", "", "file of reviewed dispositions")
	exclusions := flag.String("exclusions", "", "coverage exclusions file whose blocks settle NOT COVERED mutants")
	today := flag.String("today", "", "date to check expiry against, YYYY-MM-DD; defaults to today in UTC")
	flag.Parse()
	if flag.NArg() != 1 || *module == "" || *dispositions == "" || *exclusions == "" {
		fmt.Fprintln(os.Stderr, "usage: mutgate -root DIR -module DIR -dispositions FILE -exclusions FILE [-today DATE] REPORT")
		os.Exit(2)
	}
	now := time.Now().UTC()
	if *today != "" {
		parsed, err := time.Parse(time.DateOnly, *today)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mutgate:", err)
			os.Exit(2)
		}
		now = parsed
	}
	notes, findings, err := run(*root, *module, *dispositions, *exclusions, flag.Arg(0), now)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mutgate:", err)
		os.Exit(2)
	}
	for _, note := range notes {
		fmt.Println(note)
	}
	for _, finding := range findings {
		fmt.Println(finding)
	}
	if len(findings) > 0 {
		os.Exit(1)
	}
}

type report struct {
	SchemaVersion int `json:"schema_version"`
	Files         []struct {
		Filename  string `json:"file_name"`
		Mutations []struct {
			ID       string `json:"id"`
			Function string `json:"function"`
			Type     string `json:"type"`
			Status   string `json:"status"`
			Line     int    `json:"line"`
			Column   int    `json:"column"`
		} `json:"mutations"`
	} `json:"files"`
}

type disposition struct {
	line             int
	kind, reviewer   string
	reviewed, expiry time.Time
}

// settled are the statuses that need no disposition.
var settled = map[string]bool{"KILLED": true, "NOT VIABLE": true}

// disposable maps each status that a reviewed disposition may accept to the
// kinds it accepts.
var disposable = map[string]map[string]bool{
	"LIVED":         {"equivalent": true, "invalid": true},
	"TIMED OUT":     {"infinite-loop": true},
	"RUN TIMED OUT": {"infinite-loop": true},
}

// run returns notes, one per NOT COVERED mutant an exclusion settles, and
// findings, each a reason to fail.
func run(root, module, dispositionsFile, exclusionsFile, reportFile string, now time.Time) ([]string, []string, error) {
	data, err := os.ReadFile(reportFile)
	if err != nil {
		return nil, nil, err
	}
	var r report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, nil, fmt.Errorf("reading %s: %w", reportFile, err)
	}
	if r.SchemaVersion != 1 {
		return nil, nil, fmt.Errorf("%s has schema version %d, want 1", reportFile, r.SchemaVersion)
	}
	file, err := os.Open(dispositionsFile)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	entries, err := readDispositions(file, module)
	if err != nil {
		return nil, nil, err
	}
	excluded, err := anchor.ReadExclusions(root, exclusionsFile)
	if err != nil {
		return nil, nil, err
	}
	sources := map[string]map[string]string{}
	var notes, findings []string
	used := map[string]bool{}
	for _, f := range r.Files {
		for _, m := range f.Mutations {
			if settled[m.Status] {
				continue
			}
			path := filepath.ToSlash(filepath.Join(module, f.Filename))
			if m.Status == "NOT COVERED" {
				if block, ok := excludedBlock(excluded, path, m.Line); ok {
					notes = append(notes, fmt.Sprintf("excluded:%s:%s %s at %s:%d:%d", block.File, block.Anchor, m.ID, path, m.Line, m.Column))
					continue
				}
			}
			kinds, canDispose := disposable[m.Status]
			if !canDispose {
				findings = append(findings, fmt.Sprintf("%s/%s:%d:%d %s ended %s, which no disposition can accept", module, f.Filename, m.Line, m.Column, m.ID, m.Status))
				continue
			}
			id, err := stableID(root, module, f.Filename, m.Function, m.ID, m.Type, sources)
			if err != nil {
				return nil, nil, err
			}
			entry, ok := entries[id]
			if !ok {
				findings = append(findings, fmt.Sprintf("%s %s at %s/%s:%d:%d has no disposition", id, m.Status, module, f.Filename, m.Line, m.Column))
				continue
			}
			used[id] = true
			if !kinds[entry.kind] {
				findings = append(findings, fmt.Sprintf("disposition line %d disposes of %s as %s, which a %s mutant cannot be", entry.line, id, entry.kind, m.Status))
			}
			if entry.expiry.Before(now) {
				findings = append(findings, fmt.Sprintf("disposition line %d for %s expired on %s", entry.line, id, entry.expiry.Format(time.DateOnly)))
			}
			if entry.reviewed.After(now) {
				findings = append(findings, fmt.Sprintf("disposition line %d for %s is reviewed in the future", entry.line, id))
			}
		}
	}
	for id, entry := range entries {
		if !used[id] {
			findings = append(findings, fmt.Sprintf("disposition line %d for %s names no surviving mutant", entry.line, id))
		}
	}
	sort.Strings(notes)
	sort.Strings(findings)
	return notes, findings, nil
}

// excludedBlock finds the coverage exclusion whose lines hold line of path.
func excludedBlock(excluded []anchor.Exclusion, path string, line int) (anchor.Exclusion, bool) {
	for _, block := range excluded {
		if block.File == path && block.Start <= line && line <= block.End {
			return block, true
		}
	}
	return anchor.Exclusion{}, false
}

// readDispositions keeps the module's entries, keyed by stable ID.
func readDispositions(r io.Reader, module string) (map[string]disposition, error) {
	entries := map[string]disposition{}
	scanner := bufio.NewScanner(r)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Fields(text)
		if len(fields) < 6 {
			return nil, fmt.Errorf("disposition line %d needs an ID, kind, reviewer, review date, expiry and reason", line)
		}
		id, kind, reviewer := fields[0], fields[1], fields[2]
		if kind != "equivalent" && kind != "invalid" && kind != "infinite-loop" {
			return nil, fmt.Errorf("disposition line %d has kind %q, want equivalent, invalid or infinite-loop", line, kind)
		}
		reviewed, err := time.Parse(time.DateOnly, fields[3])
		if err != nil {
			return nil, fmt.Errorf("disposition line %d: review date: %w", line, err)
		}
		expiry, err := time.Parse(time.DateOnly, fields[4])
		if err != nil {
			return nil, fmt.Errorf("disposition line %d: expiry: %w", line, err)
		}
		if !expiry.After(reviewed) {
			return nil, fmt.Errorf("disposition line %d expires before it was reviewed", line)
		}
		if !strings.HasPrefix(id, module+"/") {
			continue
		}
		if _, repeated := entries[id]; repeated {
			return nil, fmt.Errorf("disposition line %d repeats %s", line, id)
		}
		entries[id] = disposition{line: line, kind: kind, reviewer: reviewer, reviewed: reviewed, expiry: expiry}
	}
	return entries, scanner.Err()
}

// stableID builds module/file.go:Func@function:MUTATOR#N from gremlins' ID
// "file.go:Func:MUTATOR#N" and the function's current text.
func stableID(root, module, file, function, gremlinsID, mutator string, sources map[string]map[string]string) (string, error) {
	_, ordinal, ok := strings.Cut(gremlinsID, ":"+function+":"+mutator+"#")
	if !ok || ordinal == "" {
		return "", fmt.Errorf("mutant ID %q does not name %s and %s", gremlinsID, function, mutator)
	}
	path := filepath.ToSlash(filepath.Join(module, file))
	prints, ok := sources[path]
	if !ok {
		var err error
		if prints, err = fingerprints(filepath.Join(root, filepath.FromSlash(path))); err != nil {
			return "", err
		}
		sources[path] = prints
	}
	print, ok := prints[function]
	if !ok {
		return "", fmt.Errorf("%s has no single function %s", path, function)
	}
	return fmt.Sprintf("%s:%s@%s:%s#%s", path, function, print, mutator, ordinal), nil
}

// fingerprints maps each uniquely named function of a file to its fingerprint.
func fingerprints(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, path, data, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(data), "\n")
	prints, seen := map[string]string{}, map[string]int{}
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		name := functionName(fn)
		seen[name]++
		h := sha256.New()
		for _, line := range lines[fset.Position(fn.Pos()).Line-1 : fset.Position(fn.End()).Line] {
			if text := strings.TrimSpace(line); text != "" {
				h.Write([]byte(text))
				h.Write([]byte{'\n'})
			}
		}
		prints[name] = hex.EncodeToString(h.Sum(nil))[:8]
	}
	for name, count := range seen {
		if count > 1 {
			delete(prints, name)
		}
	}
	return prints, nil
}

func functionName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	t := fn.Recv.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	switch r := t.(type) {
	case *ast.IndexExpr:
		t = r.X
	case *ast.IndexListExpr:
		t = r.X
	}
	if ident, ok := t.(*ast.Ident); ok {
		return ident.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}
