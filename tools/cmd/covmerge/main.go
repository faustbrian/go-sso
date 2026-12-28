// Command covmerge merges Go coverage profiles from several CI jobs and
// reports statement coverage per module.
//
// Usage: covmerge -root DIR -floors FILE -exclusions FILE -out DIR PROFILE...
//
// A block counts as covered when any profile covered it. Each block is
// attributed to the module whose path is the longest prefix of its import
// path, with modules read from every go.mod under -root. The report is a
// Markdown table on stdout; -out receives one merged profile per module. With
// -floors it marks each module against its floor, a "dir = percent" line per
// module keyed by the module's directory relative to -root ("." for the
// root), and exits 1 when -enforce is set and a module falls below it.
//
// -exclusions names a file of anchored "dir/file.go:Func@function+L#block[.N]
// reason" lines, paths relative to -root; line-numbered entries are refused.
// An anchor names its lines by the code they hold (see anchor.go), so moving
// code does not stale it, and any edit to the enclosing function fails it as
// drifted so its reason is confirmed again. -print-anchors prints the anchor
// for each dir/file.go:start-end argument, and -check-anchors resolves every
// entry against the source without profiles. Every profile block lying wholly
// within an entry's lines is dropped before coverage is computed. An entry without a reason, an
// entry that matches no block (stale), a block that only partly overlaps an
// entry, a covered block inside an entry, or a block matched by two entries
// fails the run with -enforce or -enforce-exclusions and is reported as a
// warning without them, so
// the list cannot silently drift from the code it names. An entry whose
// module has no block in any input profile is skipped with a note instead of
// being called stale, so a run over some modules' profiles does not judge
// entries for the others.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type block struct {
	statements int
	covered    bool
}

func main() {
	root := flag.String("root", ".", "repository root holding the go.mod files")
	floors := flag.String("floors", "", "file of module-directory = percent floors")
	out := flag.String("out", "", "directory receiving one merged profile per module")
	enforce := flag.Bool("enforce", false, "exit 1 when a module falls below its floor")
	exclusions := flag.String("exclusions", "", "file of dir/file.go:Func@function+L#block reason lines to drop")
	enforceExclusions := flag.Bool("enforce-exclusions", false, "exit 1 on a drifted, stale, partial, covered or duplicate exclusion, while floors stay report-only")
	checkAnchors := flag.Bool("check-anchors", false, "resolve every entry of the -exclusions file against the source, without profiles, and exit 1 on drift")
	printAnchors := flag.Bool("print-anchors", false, "print the anchor naming each dir/file.go:start-end argument, then exit")
	flag.Parse()
	if *checkAnchors {
		if err := checkExclusionAnchors(os.Stdout, *root, *exclusions); err != nil {
			fmt.Fprintln(os.Stderr, "covmerge:", err)
			os.Exit(1)
		}
		return
	}
	if *printAnchors {
		if err := writeAnchors(os.Stdout, *root, flag.Args()); err != nil {
			fmt.Fprintln(os.Stderr, "covmerge:", err)
			os.Exit(1)
		}
		return
	}
	if err := runWith(os.Stdout, *root, *floors, *exclusions, *out, *enforce, *enforce || *enforceExclusions, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "covmerge:", err)
		os.Exit(1)
	}
}

// run enforces floors and exclusions together, as -enforce does.
func run(w io.Writer, root, floorsFile, exclusionsFile, out string, enforce bool, profiles []string) error {
	return runWith(w, root, floorsFile, exclusionsFile, out, enforce, enforce, profiles)
}

// runWith enforces floors and exclusions separately, so CI can fail on a
// drifted exclusion while a module below its floor only warns.
func runWith(w io.Writer, root, floorsFile, exclusionsFile, out string, enforce, enforceExclusions bool, profiles []string) error {
	if len(profiles) == 0 {
		return errors.New("no coverage profiles")
	}
	modules, err := readModules(root)
	if err != nil {
		return err
	}
	blocks := map[string]block{}
	for _, name := range profiles {
		if err := mergeProfile(name, blocks); err != nil {
			return err
		}
	}
	// An exclusion error still yields the unexcluded report and merged
	// profiles. It fails the run only with -enforce; a report-only run warns,
	// so a stale entry never blanks a scheduled report.
	var exclusionErr error
	if exclusionsFile != "" {
		entries, err := readExclusions(root, exclusionsFile)
		dropped := 0
		var skipped []string
		if err == nil {
			dropped, skipped, err = exclude(blocks, modules, entries)
		}
		if len(skipped) > 0 {
			defer fmt.Fprintf(w, "\nSkipped %d exclusions for modules with no profile in this run: %s.\n", len(skipped), strings.Join(skipped, ", "))
		}
		if err != nil {
			exclusionErr = err
		} else {
			defer fmt.Fprintf(w, "\nExcluded %d statements named in %s.\n", dropped, filepath.Base(exclusionsFile))
		}
	}
	floors := map[string]float64{}
	if floorsFile != "" {
		if floors, err = readFloors(floorsFile); err != nil {
			return err
		}
	}
	if err := report(w, modules, blocks, floors, out, enforce); err != nil {
		return errors.Join(err, exclusionErr)
	}
	if exclusionErr != nil && !enforceExclusions {
		fmt.Fprintf(w, "\nExclusions not applied: %v\n", exclusionErr)
		return nil
	}
	return exclusionErr
}

// readModules maps each module path to its directory relative to root.
func readModules(root string) (map[string]string, error) {
	modules := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || d.Name() == ".git" || path != root && d.Name() == "tools" && filepath.Dir(path) == root) {
			return filepath.SkipDir
		}
		if d.Name() != "go.mod" {
			return nil
		}
		module, err := modulePath(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		modules[module] = filepath.ToSlash(rel)
		return nil
	})
	if err == nil && len(modules) == 0 {
		err = errors.New("no go.mod under root")
	}
	return modules, err
}

func modulePath(goMod string) (string, error) {
	file, err := os.Open(goMod)
	if err != nil {
		return "", err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if line := strings.TrimSpace(scanner.Text()); strings.HasPrefix(line, "module ") {
			return strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "module ")), `"`), nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("%s names no module", goMod)
}

// mergeProfile adds one profile's blocks; a block is keyed by its file and
// position, so the same block from two jobs is counted once.
func mergeProfile(name string, blocks map[string]block) error {
	file, err := os.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for line := 1; scanner.Scan(); line++ {
		text := scanner.Text()
		if line == 1 {
			if !strings.HasPrefix(text, "mode: ") {
				return fmt.Errorf("%s: not a coverage profile", name)
			}
			continue
		}
		fields := strings.Fields(text)
		if len(fields) != 3 || !strings.Contains(fields[0], ":") {
			return fmt.Errorf("%s:%d: malformed block", name, line)
		}
		statements, err := strconv.Atoi(fields[1])
		if err != nil || statements < 0 {
			return fmt.Errorf("%s:%d: malformed statement count", name, line)
		}
		count, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || count < 0 {
			return fmt.Errorf("%s:%d: malformed hit count", name, line)
		}
		prior, seen := blocks[fields[0]]
		if seen && prior.statements != statements {
			return fmt.Errorf("%s:%d: block %s has %d statements, another profile %d", name, line, fields[0], statements, prior.statements)
		}
		blocks[fields[0]] = block{statements: statements, covered: prior.covered || count > 0}
	}
	return scanner.Err()
}

func readFloors(name string) (map[string]float64, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	floors := map[string]float64{}
	scanner := bufio.NewScanner(file)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		module, value, ok := strings.Cut(text, "=")
		percent, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if !ok || err != nil || percent < 0 || percent > 100 {
			return nil, fmt.Errorf("%s:%d: want module = percent", name, line)
		}
		floors[strings.Trim(strings.TrimSpace(module), `"`)] = percent
	}
	return floors, scanner.Err()
}

func owner(file string, modules map[string]string) string {
	best := ""
	for module := range modules {
		if (strings.HasPrefix(file, module+"/") || file == module) && len(module) > len(best) {
			best = module
		}
	}
	return best
}

func report(w io.Writer, modules map[string]string, blocks map[string]block, floors map[string]float64, out string, enforce bool) error {
	type total struct{ covered, statements int }
	totals := map[string]*total{}
	byModule := map[string][]string{}
	for key, b := range blocks {
		file, _, _ := strings.Cut(key, ":")
		module := owner(file, modules)
		if module == "" {
			return fmt.Errorf("block %s belongs to no module", key)
		}
		t := totals[module]
		if t == nil {
			t = &total{}
			totals[module] = t
		}
		t.statements += b.statements
		if b.covered {
			t.covered += b.statements
		}
		byModule[module] = append(byModule[module], key)
	}
	names := make([]string, 0, len(totals))
	for module := range totals {
		names = append(names, module)
	}
	sort.Slice(names, func(i, j int) bool { return modules[names[i]] < modules[names[j]] })
	fmt.Fprintln(w, "| Module | Statements | Covered | Floor | Status |")
	fmt.Fprintln(w, "|---|---:|---:|---:|---|")
	below := false
	for _, module := range names {
		t := totals[module]
		percent := 100.0
		if t.statements > 0 {
			percent = float64(t.covered) * 100 / float64(t.statements)
		}
		floor, hasFloor := floors[modules[module]]
		status, floorText := "no floor", "-"
		if hasFloor {
			floorText = fmt.Sprintf("%.1f%%", floor)
			status = "ok"
			if percent+1e-9 < floor {
				status, below = "below floor", true
			}
		}
		fmt.Fprintf(w, "| %s | %d | %.1f%% | %s | %s |\n", modules[module], t.statements, percent, floorText, status)
		if out != "" {
			if err := writeProfile(out, modules[module], byModule[module], blocks); err != nil {
				return err
			}
		}
	}
	if enforce && below {
		return errors.New("a module fell below its coverage floor")
	}
	return nil
}

func writeProfile(out, dir string, keys []string, blocks map[string]block) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("mode: set\n")
	for _, key := range keys {
		hit := 0
		if blocks[key].covered {
			hit = 1
		}
		fmt.Fprintf(&b, "%s %d %d\n", key, blocks[key].statements, hit)
	}
	name := strings.ReplaceAll(dir, "/", "_")
	if name == "." {
		name = "root"
	}
	return os.WriteFile(filepath.Join(out, name+".out"), []byte(b.String()), 0o644)
}

// exclusion is one named, reasoned range of a file's lines.
type exclusion struct {
	source     string // file:line of the entry, for errors
	file       string // path relative to the root
	start, end int
	reason     string
}

// checkExclusionAnchors resolves every entry of an exclusions file against
// the source alone. It needs no coverage profile, so it can run on every
// change and fail the change that drifts an anchor; whether each entry still
// names a whole uncovered block needs profiles and is checked by a coverage
// run.
func checkExclusionAnchors(w io.Writer, root, exclusionsFile string) error {
	if exclusionsFile == "" {
		return errors.New("-check-anchors needs -exclusions")
	}
	entries, err := readExclusions(root, exclusionsFile)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "All %d exclusion anchors in %s resolve.\n", len(entries), filepath.Base(exclusionsFile))
	return nil
}

// writeAnchors prints the anchor for each dir/file.go:start-end range.
func writeAnchors(w io.Writer, root string, ranges []string) error {
	if len(ranges) == 0 {
		return errors.New("no dir/file.go:start-end ranges to anchor")
	}
	for _, text := range ranges {
		path, lines, ok := strings.Cut(text, ":")
		first, last, ranged := strings.Cut(lines, "-")
		start, startErr := strconv.Atoi(first)
		end, endErr := strconv.Atoi(last)
		if !ok || !ranged || startErr != nil || endErr != nil || !strings.HasSuffix(path, ".go") || filepath.IsAbs(path) || strings.Contains(path, "..") {
			return fmt.Errorf("%s: want dir/file.go:start-end", text)
		}
		anchor, err := anchorFor(root, filepath.ToSlash(path), start, end)
		if err != nil {
			return err
		}
		fmt.Fprintln(w, anchor)
	}
	return nil
}

func readExclusions(root, name string) ([]exclusion, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var entries []exclusion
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
		entries = append(entries, exclusion{source: source, file: filepath.ToSlash(path), start: start, end: end, reason: reason})
	}
	return entries, scanner.Err()
}

// exclude drops every block lying wholly within an entry and returns the
// statements dropped and the sources of entries it skipped because their
// module has no block in the input. Stale entries, partial overlaps, covered
// blocks and blocks matched twice are errors.
func exclude(blocks map[string]block, modules map[string]string, entries []exclusion) (int, []string, error) {
	profiled := map[string]bool{}
	for key := range blocks {
		file, _, _ := strings.Cut(key, ":")
		if module := owner(file, modules); module != "" {
			profiled[modules[module]] = true
		}
	}
	matched := make([]int, len(entries))
	drop := map[string]bool{}
	dropped := 0
	for key, b := range blocks {
		file, position, _ := strings.Cut(key, ":")
		rel, ok := relativeFile(file, modules)
		if !ok {
			continue
		}
		start, end, err := blockLines(position)
		if err != nil {
			return 0, nil, fmt.Errorf("block %s: %w", key, err)
		}
		for i, e := range entries {
			if e.file != rel || end < e.start || start > e.end {
				continue
			}
			if start < e.start || end > e.end {
				return 0, nil, fmt.Errorf("%s: block %s only partly overlaps the excluded lines", e.source, key)
			}
			if drop[key] {
				return 0, nil, fmt.Errorf("%s: block %s is already excluded by another entry", e.source, key)
			}
			if b.covered {
				return 0, nil, fmt.Errorf("%s: block %s is covered, so it needs no exclusion", e.source, key)
			}
			drop[key] = true
			matched[i]++
			dropped += b.statements
		}
	}
	var skipped []string
	for i, e := range entries {
		if matched[i] > 0 {
			continue
		}
		if !profiled[entryModule(e.file, modules)] {
			skipped = append(skipped, e.source)
			continue
		}
		return 0, nil, fmt.Errorf("%s: stale exclusion matches no block", e.source)
	}
	for key := range drop {
		delete(blocks, key)
	}
	return dropped, skipped, nil
}

// entryModule names the directory of the module owning a root-relative file:
// the longest module directory containing it, "." for the root module.
func entryModule(file string, modules map[string]string) string {
	best := ""
	for _, dir := range modules {
		if dir == "." && best == "" {
			best = dir
		} else if dir != "." && strings.HasPrefix(file, dir+"/") && len(dir) > len(best) {
			best = dir
		}
	}
	return best
}

// relativeFile maps a profile's import path to its path relative to the root.
func relativeFile(file string, modules map[string]string) (string, bool) {
	module := owner(file, modules)
	if module == "" {
		return "", false
	}
	rest := strings.TrimPrefix(strings.TrimPrefix(file, module), "/")
	if dir := modules[module]; dir != "." {
		return dir + "/" + rest, true
	}
	return rest, true
}

// blockLines reads the start and end lines of a "l.c,l.c" block position.
func blockLines(position string) (int, int, error) {
	from, to, ok := strings.Cut(position, ",")
	startText, _, okStart := strings.Cut(from, ".")
	endText, _, okEnd := strings.Cut(to, ".")
	start, startErr := strconv.Atoi(startText)
	end, endErr := strconv.Atoi(endText)
	if !ok || !okStart || !okEnd || startErr != nil || endErr != nil || end < start {
		return 0, 0, errors.New("malformed block position")
	}
	return start, end, nil
}
