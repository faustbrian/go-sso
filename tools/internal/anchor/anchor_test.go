package anchor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A window must end on code: a hand-written anchor whose block fingerprint
// matches only because a trailing blank line is dropped resolves nowhere.
func TestAnchorWindowsEndOnCode(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.go"), []byte("package a\n\nfunc F() error {\n\tv := 1\n\t_ = v\n\n\treturn nil\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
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
