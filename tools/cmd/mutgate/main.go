// Command mutgate checks a gremlins mutation report against the reviewed
// dispositions. Every mutant must end KILLED or NOT VIABLE, the latter a
// mutant that does not compile, unless .mutation-dispositions names it.
//
// Usage: mutgate -root DIR -module DIR -dispositions FILE -exclusions FILE -coverage PROFILE [-today DATE] REPORT
//
// A NOT COVERED mutant settles only when it lies inside an uncovered block
// of the coverage profile that sits wholly within lines the coverage
// exclusions file names, as covmerge excludes it; the block's columns are
// compared too, so another block on the same line does not settle. mutgate
// prints a settled mutant as "excluded:<anchor>" rather than passing it
// silently.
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
// Func is the enclosing function, or Type.Method, or the declared name of a
// package-level constant or variable whose initializer holds the mutant,
// and function the first 8 hex digits of the SHA-256 of its trimmed,
// non-blank lines, as in the coverage anchors, so any edit to Func makes
// the entry stale and forces a new review. MUTATOR#N is gremlins' own ordinal of that mutator inside Func.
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
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/faustbrian/go-sso/tools/internal/anchor"
)

func main() {
	root := flag.String("root", ".", "repository root")
	module := flag.String("module", "", "module directory relative to root, such as oauth2, or . for the root module")
	dispositions := flag.String("dispositions", "", "file of reviewed dispositions")
	exclusions := flag.String("exclusions", "", "coverage exclusions file whose blocks settle NOT COVERED mutants")
	coverage := flag.String("coverage", "", "the coverage profile of the mutation run, for the excluded blocks' columns")
	today := flag.String("today", "", "date to check expiry against, YYYY-MM-DD; defaults to today in UTC")
	flag.Parse()
	if flag.NArg() != 1 || *module == "" || *dispositions == "" || *exclusions == "" || *coverage == "" {
		fmt.Fprintln(os.Stderr, "usage: mutgate -root DIR -module DIR -dispositions FILE -exclusions FILE -coverage PROFILE [-today DATE] REPORT")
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
	notes, findings, err := run(*root, *module, *dispositions, *exclusions, *coverage, flag.Arg(0), now)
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
func run(root, module, dispositionsFile, exclusionsFile, coverageFile, reportFile string, now time.Time) ([]string, []string, error) {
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
	entries, err := readDispositions(file, root, module)
	if err != nil {
		return nil, nil, err
	}
	exclusions, err := anchor.ReadExclusions(root, exclusionsFile)
	if err != nil {
		return nil, nil, err
	}
	excluded, err := excludedBlocks(root, module, coverageFile, exclusions)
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
				if block, ok := excludedBlock(excluded, path, m.Line, m.Column); ok {
					notes = append(notes, fmt.Sprintf("excluded:%s:%s %s at %s:%d:%d", block.File, block.Anchor, m.ID, path, m.Line, m.Column))
					continue
				}
			}
			kinds, canDispose := disposable[m.Status]
			if !canDispose {
				findings = append(findings, fmt.Sprintf("%s:%d:%d %s ended %s, which no disposition can accept", path, m.Line, m.Column, m.ID, m.Status))
				continue
			}
			id, err := stableID(root, module, f.Filename, m.Function, m.ID, m.Type, sources)
			if err != nil {
				return nil, nil, err
			}
			entry, ok := entries[id]
			if !ok {
				findings = append(findings, fmt.Sprintf("%s %s at %s:%d:%d has no disposition", id, m.Status, path, m.Line, m.Column))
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

// coveredBlock is one uncovered profile block that an exclusion holds.
type coveredBlock struct {
	exclusion                               anchor.Exclusion
	startLine, startCol, endLine, endColumn int
}

// excludedBlocks reads the module's coverage profile and keeps each block
// that has no hits and lies wholly within an exclusion's lines.
func excludedBlocks(root, module, coverageFile string, exclusions []anchor.Exclusion) ([]coveredBlock, error) {
	modulePath, err := readModulePath(filepath.Join(root, filepath.FromSlash(module), "go.mod"))
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(coverageFile)
	if err != nil {
		return nil, err
	}
	var blocks []coveredBlock
	for number, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if number == 0 {
			if !strings.HasPrefix(line, "mode: ") {
				return nil, fmt.Errorf("%s is not a coverage profile", coverageFile)
			}
			continue
		}
		var file string
		var sl, sc, el, ec, statements, count int
		where, counts, ok := strings.Cut(line, " ")
		colon := strings.LastIndex(where, ":")
		if !ok || colon < 0 {
			return nil, fmt.Errorf("%s:%d: malformed block %q", coverageFile, number+1, line)
		}
		file = where[:colon]
		if _, err := fmt.Sscanf(where[colon+1:]+" "+counts, "%d.%d,%d.%d %d %d", &sl, &sc, &el, &ec, &statements, &count); err != nil {
			return nil, fmt.Errorf("%s:%d: malformed block %q", coverageFile, number+1, line)
		}
		relative, ours := strings.CutPrefix(file, modulePath+"/")
		if count != 0 || !ours {
			continue
		}
		path := filepath.ToSlash(filepath.Join(module, relative))
		for _, exclusion := range exclusions {
			if exclusion.File == path && exclusion.Start <= sl && el <= exclusion.End {
				blocks = append(blocks, coveredBlock{exclusion: exclusion, startLine: sl, startCol: sc, endLine: el, endColumn: ec})
			}
		}
	}
	return blocks, nil
}

func readModulePath(goMod string) (string, error) {
	data, err := os.ReadFile(goMod)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if path, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.TrimSpace(path), nil
		}
	}
	return "", fmt.Errorf("%s names no module", goMod)
}

// excludedBlock finds the excluded profile block of path holding the
// mutant's line and column. A profile block's end column is exclusive.
func excludedBlock(blocks []coveredBlock, path string, line, column int) (anchor.Exclusion, bool) {
	for _, block := range blocks {
		after := line > block.startLine || line == block.startLine && column >= block.startCol
		before := line < block.endLine || line == block.endLine && column < block.endColumn
		if block.exclusion.File == path && after && before {
			return block.exclusion, true
		}
	}
	return anchor.Exclusion{}, false
}

// readDispositions keeps the module's entries, keyed by stable ID.
func readDispositions(r io.Reader, root, module string) (map[string]disposition, error) {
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
		if err := checkDispositionPath(root, id); err != nil {
			return nil, fmt.Errorf("disposition line %d: %w", line, err)
		}
		if !inModule(root, id, module) {
			continue
		}
		if _, repeated := entries[id]; repeated {
			return nil, fmt.Errorf("disposition line %d repeats %s", line, id)
		}
		entries[id] = disposition{line: line, kind: kind, reviewer: reviewer, reviewed: reviewed, expiry: expiry}
	}
	return entries, scanner.Err()
}

// checkDispositionPath refuses an ID whose file no module of the
// repository could own: an absolute or unclean path, or a directory that
// is not in the repository. Every module skips the entries of the others,
// so without this check such an entry would settle nothing anywhere and
// say so nowhere.
func checkDispositionPath(root, id string) error {
	file, mutant, ok := strings.Cut(id, ":")
	if !ok || mutant == "" || !strings.HasSuffix(file, ".go") {
		return fmt.Errorf("ID %q does not name a Go file and a mutant", id)
	}
	if strings.HasPrefix(file, "/") || filepath.IsAbs(file) || path.Clean(file) != file || file == ".." || strings.HasPrefix(file, "../") {
		return fmt.Errorf("ID %q is not a clean repository-relative path", id)
	}
	dir := path.Dir(file)
	if info, err := os.Stat(filepath.Join(root, filepath.FromSlash(dir))); err != nil || !info.IsDir() {
		return fmt.Errorf("ID %q names a directory that is not in the repository", id)
	}
	for d := dir; ; d = path.Dir(d) {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(d), "go.mod")); err == nil {
			return nil
		}
		if d == "." {
			return fmt.Errorf("ID %q is in no module", id)
		}
	}
}

// inModule reports whether a stable ID names a file of module. A module
// owns every file under its directory, the root module "." the whole
// repository, except the files of a module nested inside it, which hold
// their own go.mod.
func inModule(root, id, module string) bool {
	file, _, _ := strings.Cut(id, ":")
	relative := file
	if module != "." {
		var ok bool
		if relative, ok = strings.CutPrefix(file, module+"/"); !ok {
			return false
		}
	}
	for dir := relative; ; {
		slash := strings.LastIndexByte(dir, '/')
		if slash < 0 {
			return true
		}
		dir = dir[:slash]
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(module), filepath.FromSlash(dir), "go.mod")); err == nil {
			return false
		}
	}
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
	write := func(h io.Writer, from, to token.Pos) {
		for _, line := range lines[fset.Position(from).Line-1 : fset.Position(to).Line] {
			if text := strings.TrimSpace(line); text != "" {
				_, _ = io.WriteString(h, text+"\n")
			}
		}
	}
	add := func(name string, from, to token.Pos) {
		seen[name]++
		h := sha256.New()
		write(h, from, to)
		prints[name] = hex.EncodeToString(h.Sum(nil))[:8]
	}
	// gremlins names every mutant in a blank-identifier initializer "_" and
	// numbers them across all of the file's blank specs, so those specs
	// fingerprint as one unit, in source order and by content alone.
	var blanks []*ast.ValueSpec
	for _, decl := range parsed.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				add(functionName(d), d.Pos(), d.End())
			}
		case *ast.GenDecl:
			// gremlins names a mutant in a package-level constant or
			// variable initializer after the declared name.
			if d.Tok != token.CONST && d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				value := spec.(*ast.ValueSpec)
				for _, name := range value.Names {
					if name.Name == "_" {
						blanks = append(blanks, value)
						continue
					}
					add(name.Name, value.Pos(), value.End())
				}
			}
		}
	}
	switch {
	case len(blanks) > 0 && seen["_"] > 0:
		// A function named _ would share that name with the blank specs;
		// leave the name unfingerprinted so its mutants fail closed.
		delete(prints, "_")
	case len(blanks) > 0:
		h := sha256.New()
		for _, value := range blanks {
			write(h, value.Pos(), value.End())
		}
		prints["_"] = hex.EncodeToString(h.Sum(nil))[:8]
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
