package postgres

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

// Every exported type here that redacts Format must also refuse JSON and
// text encodings by returning sso.ErrSensitiveSerialization, so a value that
// is hidden from fmt cannot reach a log or audit serializer another way. The
// check reads the package source, so a new type cannot skip it.
func TestRedactedTypesRefuseEveryEncoding(t *testing.T) {
	methods := map[string]map[string]bool{}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(files, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || len(fn.Recv.List) != 1 {
				continue
			}
			receiver := fn.Recv.List[0].Type
			if star, ok := receiver.(*ast.StarExpr); ok {
				receiver = star.X
			}
			ident, ok := receiver.(*ast.Ident)
			if !ok || !ident.IsExported() {
				continue
			}
			method := fn.Name.Name
			if method == "MarshalJSON" || method == "MarshalText" {
				if !refusesSensitive(fn) {
					t.Errorf("%s.%s does not only return nil, sso.ErrSensitiveSerialization", ident.Name, method)
				}
			}
			if methods[ident.Name] == nil {
				methods[ident.Name] = map[string]bool{}
			}
			methods[ident.Name][method] = true
		}
	}
	var missing []string
	checked := 0
	for name, set := range methods {
		if !set["Format"] {
			continue
		}
		checked++
		for _, method := range []string{"MarshalJSON", "MarshalText"} {
			if !set[method] {
				missing = append(missing, name+"."+method)
			}
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("redacted types without a refusing encoder: %s", strings.Join(missing, ", "))
	}
	if checked < 100 {
		t.Fatalf("found only %d redacted types; the source scan is broken", checked)
	}
}

func refusesSensitive(fn *ast.FuncDecl) bool {
	if fn.Body == nil || len(fn.Body.List) != 1 {
		return false
	}
	ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 2 {
		return false
	}
	if result, ok := ret.Results[0].(*ast.Ident); !ok || result.Name != "nil" {
		return false
	}
	sel, ok := ret.Results[1].(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "ErrSensitiveSerialization" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "sso"
}
