// Package anchor names lines of Go source by code rather than by number,
// for the coverage exclusions covmerge reads and the mutation gate reuses.
package anchor

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// An anchored exclusion names its lines by code, not by number:
//
//	dir/file.go:Func@function+L#block[.N]  reason
//
// Func is the enclosing function, or Type.Method for a method. function is a
// fingerprint of Func's whole text, so any edit to Func, including one to a
// precondition the reason relies on, fails the entry as drifted and forces
// the reason to be confirmed again; moving Func elsewhere in the file does
// not. L is the number of excluded lines and block their fingerprint, which
// locates them inside Func. When the same L lines occur more than once in
// Func, .N picks the Nth occurrence from the top; without it the entry is
// ambiguous and fails. Because function pins Func's text, the occurrences
// cannot shift under an ordinal without the entry drifting first.
//
// A fingerprint is the first 8 hex digits of the SHA-256 of the lines, each
// trimmed of surrounding space, blank lines dropped.

// anchorTarget is one parsed anchored location before resolution.
type anchorTarget struct {
	function string
	body     string
	lines    int
	block    string
	ordinal  int
}

func (a anchorTarget) String() string {
	text := fmt.Sprintf("%s@%s+%d#%s", a.function, a.body, a.lines, a.block)
	if a.ordinal > 0 {
		text += "." + strconv.Itoa(a.ordinal)
	}
	return text
}

// parseAnchor reads "Func@function+L#block[.N]".
func parseAnchor(text string) (anchorTarget, bool) {
	function, rest, ok := strings.Cut(text, "@")
	body, rest, counted := strings.Cut(rest, "+")
	count, block, hashed := strings.Cut(rest, "#")
	if !ok || !counted || !hashed || function == "" || !isFingerprint(body) {
		return anchorTarget{}, false
	}
	lines, err := strconv.Atoi(count)
	if err != nil || lines < 1 || !isDigits(count) {
		return anchorTarget{}, false
	}
	ordinal := 0
	if b, n, numbered := strings.Cut(block, "."); numbered {
		if ordinal, err = strconv.Atoi(n); err != nil || ordinal < 1 || !isDigits(n) {
			return anchorTarget{}, false
		}
		block = b
	}
	if !isFingerprint(block) {
		return anchorTarget{}, false
	}
	return anchorTarget{function: function, body: body, lines: lines, block: block, ordinal: ordinal}, true
}

func isFingerprint(text string) bool {
	if len(text) != 8 || strings.ToLower(text) != text {
		return false
	}
	_, err := hex.DecodeString(text)
	return err == nil
}

// sourceFile is one Go file read for anchoring: its trimmed lines (index 0 is
// line 1) and each function's name and line span.
type sourceFile struct {
	lines     []string
	functions []function
}

type function struct {
	name       string
	start, end int
}

func readSource(root, file string) (sourceFile, error) {
	path := filepath.Join(root, filepath.FromSlash(file))
	data, err := os.ReadFile(path)
	if err != nil {
		return sourceFile{}, err
	}
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, path, data, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		return sourceFile{}, err
	}
	var src sourceFile
	for _, line := range strings.Split(string(data), "\n") {
		src.lines = append(src.lines, strings.TrimSpace(line))
	}
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		src.functions = append(src.functions, function{name: functionName(fn), start: fset.Position(fn.Pos()).Line, end: fset.Position(fn.End()).Line})
	}
	return src, nil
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

// fingerprint hashes lines start..end of src, blank lines dropped.
func (src sourceFile) fingerprint(start, end int) string {
	h := sha256.New()
	for _, text := range src.lines[start-1 : end] {
		if text == "" {
			continue
		}
		h.Write([]byte(text))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))[:8]
}

// find returns the single function named name.
func (src sourceFile) find(name string) (function, error) {
	var found []function
	for _, fn := range src.functions {
		if fn.name == name {
			found = append(found, fn)
		}
	}
	switch len(found) {
	case 0:
		return function{}, fmt.Errorf("anchor drifted: function %s no longer exists", name)
	case 1:
		return found[0], nil
	}
	return function{}, fmt.Errorf("anchor function %s is declared more than once", name)
}

// occurrences lists the first lines of every L-line window inside fn's body
// whose fingerprint is block, top to bottom.
func (src sourceFile) occurrences(fn function, lines int, block string) []int {
	var starts []int
	for start := fn.start + 1; start+lines-1 < fn.end; start++ {
		// A window starts and ends on code, so blank lines dropped from the
		// fingerprint cannot let a shifted window match.
		if src.lines[start-1] != "" && src.lines[start+lines-2] != "" && src.fingerprint(start, start+lines-1) == block {
			starts = append(starts, start)
		}
	}
	return starts
}

// resolve finds the lines an anchor names in src.
func (src sourceFile) resolve(a anchorTarget) (int, int, error) {
	fn, err := src.find(a.function)
	if err != nil {
		return 0, 0, err
	}
	if got := src.fingerprint(fn.start, fn.end); got != a.body {
		return 0, 0, fmt.Errorf("anchor drifted: %s changed since this exclusion was reviewed (fingerprint %s, now %s); confirm the reason still holds and re-anchor with -print-anchors", a.function, a.body, got)
	}
	starts := src.occurrences(fn, a.lines, a.block)
	switch {
	case len(starts) == 0:
		return 0, 0, fmt.Errorf("anchor drifted: no %d lines in %s match block %s", a.lines, a.function, a.block)
	case a.ordinal == 0 && len(starts) > 1:
		return 0, 0, fmt.Errorf("anchor is ambiguous: %d places in %s match block %s; name one with .1 to .%d", len(starts), a.function, a.block, len(starts))
	case a.ordinal > len(starts):
		return 0, 0, fmt.Errorf("anchor drifted: %s has %d places matching block %s, not %d", a.function, len(starts), a.block, a.ordinal)
	}
	start := starts[0]
	if a.ordinal > 0 {
		start = starts[a.ordinal-1]
	}
	return start, start + a.lines - 1, nil
}

// anchorFor names lines start..end of file as an anchor and checks that the
// anchor resolves back to exactly those lines.
func anchorFor(root, file string, start, end int) (string, error) {
	src, err := readSource(root, file)
	if err != nil {
		return "", err
	}
	if start < 1 || end < start || end > len(src.lines) {
		return "", fmt.Errorf("%s:%d-%d: lines outside the file", file, start, end)
	}
	if src.lines[start-1] == "" || src.lines[end-1] == "" {
		return "", fmt.Errorf("%s:%d-%d: a range must start and end on code, not a blank line", file, start, end)
	}
	var fn *function
	for i := range src.functions {
		if src.functions[i].start < start && end < src.functions[i].end {
			fn = &src.functions[i]
		}
	}
	if fn == nil {
		return "", fmt.Errorf("%s:%d-%d: lines are not inside one function body", file, start, end)
	}
	a := anchorTarget{function: fn.name, body: src.fingerprint(fn.start, fn.end), lines: end - start + 1, block: src.fingerprint(start, end)}
	if starts := src.occurrences(*fn, a.lines, a.block); len(starts) > 1 {
		for i, s := range starts {
			if s == start {
				a.ordinal = i + 1
			}
		}
	}
	gotStart, gotEnd, err := src.resolve(a)
	if err != nil {
		return "", fmt.Errorf("%s:%d-%d: %w", file, start, end, err)
	}
	if gotStart != start || gotEnd != end {
		return "", fmt.Errorf("%s:%d-%d: anchor %s resolves to %d-%d instead", file, start, end, a, gotStart, gotEnd)
	}
	return file + ":" + a.String(), nil
}

func isDigits(text string) bool {
	if text == "" {
		return false
	}
	for _, r := range text {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// For names lines start..end of file, relative to root, as an anchor and
// checks that the anchor resolves back to exactly those lines.
func For(root, file string, start, end int) (string, error) { return anchorFor(root, file, start, end) }

// Exclusion is one resolved entry of a coverage exclusions file.
type Exclusion struct {
	Source     string // file:line of the entry, for errors
	File       string // path relative to the root
	Start, End int
	Anchor     string // the entry's Func@function+L#block[.N]
	Reason     string
}

// ReadExclusions reads an exclusions file and resolves every anchored entry
// against the source under root. Line-numbered and malformed entries fail.
func ReadExclusions(root, name string) ([]Exclusion, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var entries []Exclusion
	sources := map[string]sourceFile{}
	scanner := bufio.NewScanner(file)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		source := fmt.Sprintf("%s:%d", name, line)
		where, reason := text, ""
		if i := strings.IndexAny(text, " \t"); i >= 0 {
			where, reason = text[:i], strings.TrimSpace(text[i:])
		}
		if reason == "" {
			return nil, fmt.Errorf("%s: exclusion has no reason", source)
		}
		path, lines, ok := strings.Cut(where, ":")
		if !ok || !strings.HasSuffix(path, ".go") || filepath.IsAbs(path) || strings.Contains(path, "..") {
			return nil, fmt.Errorf("%s: want dir/file.go:Func@function+L#block reason", source)
		}
		var start, end int
		if anchor, anchored := parseAnchor(lines); anchored {
			src, read := sources[path]
			if !read {
				if src, err = readSource(root, path); err != nil {
					return nil, fmt.Errorf("%s: %w", source, err)
				}
				sources[path] = src
			}
			if start, end, err = src.resolve(anchor); err != nil {
				return nil, fmt.Errorf("%s: %w", source, err)
			}
		} else if first, last, ranged := strings.Cut(lines, "-"); ranged && isDigits(first) && isDigits(last) {
			return nil, fmt.Errorf("%s: line-numbered exclusions are refused because they go stale; anchor it with covmerge -print-anchors %s", source, where)
		} else {
			return nil, fmt.Errorf("%s: want dir/file.go:Func@function+L#block reason", source)
		}
		entries = append(entries, Exclusion{Source: source, File: filepath.ToSlash(path), Start: start, End: end, Anchor: lines, Reason: reason})
	}
	return entries, scanner.Err()
}
