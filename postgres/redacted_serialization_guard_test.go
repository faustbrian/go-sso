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
	// methods maps an exported type to its methods and whether each has a
	// pointer receiver.
	methods := map[string]map[string]bool{}
	// exportedFields names the struct types with at least one exported field.
	exportedFields := map[string]bool{}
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
		ast.Inspect(file, func(node ast.Node) bool {
			spec, ok := node.(*ast.TypeSpec)
			if !ok {
				return true
			}
			if fields, ok := spec.Type.(*ast.StructType); ok {
				for _, field := range fields.Fields.List {
					for _, name := range field.Names {
						exportedFields[spec.Name.Name] = exportedFields[spec.Name.Name] || name.IsExported()
					}
					if len(field.Names) == 0 {
						exportedFields[spec.Name.Name] = exportedFields[spec.Name.Name] || embedsExported(field.Type)
					}
				}
			}
			return false
		})
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || len(fn.Recv.List) != 1 {
				continue
			}
			typeName, pointer := receiverType(fn.Recv.List[0].Type)
			if typeName == "" || !ast.IsExported(typeName) {
				continue
			}
			method := fn.Name.Name
			if method == "MarshalJSON" || method == "MarshalText" {
				if !refusesSensitive(fn) {
					t.Errorf("%s.%s does not only return nil, sso.ErrSensitiveSerialization", typeName, method)
				}
			}
			if methods[typeName] == nil {
				methods[typeName] = map[string]bool{}
			}
			methods[typeName][method] = pointer
		}
	}
	var missing []string
	checked := 0
	for name, set := range methods {
		formatPointer, redacted := set["Format"]
		if !redacted {
			continue
		}
		checked++
		if formatPointer && exportedFields[name] {
			// Printing a value skips a pointer-receiver Format and writes the
			// exported fields.
			missing = append(missing, name+".Format (pointer receiver on a type with exported fields)")
		}
		for _, method := range []string{"MarshalJSON", "MarshalText"} {
			pointer, ok := set[method]
			switch {
			case !ok:
				missing = append(missing, name+"."+method)
			case pointer && !formatPointer:
				// A value redacts Format but would encode its fields, since
				// a pointer-receiver encoder is not in the value's method set.
				missing = append(missing, name+"."+method+" (pointer receiver on a value-redacted type)")
			}
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("redaction gaps: %s", strings.Join(missing, ", "))
	}
	if checked < 100 {
		t.Fatalf("found only %d redacted types; the source scan is broken", checked)
	}
}

// receiverType returns the receiver's type name, looking through a pointer
// and generic type parameters, and whether the receiver is a pointer.
func receiverType(expr ast.Expr) (string, bool) {
	pointer := false
	if star, ok := expr.(*ast.StarExpr); ok {
		pointer, expr = true, star.X
	}
	switch generic := expr.(type) {
	case *ast.IndexExpr:
		expr = generic.X
	case *ast.IndexListExpr:
		expr = generic.X
	}
	if ident, ok := expr.(*ast.Ident); ok {
		return ident.Name, pointer
	}
	return "", false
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

// embedsExported reports whether an embedded field, local or qualified and
// behind an optional pointer or type arguments, is promoted as exported.
func embedsExported(expr ast.Expr) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	switch generic := expr.(type) {
	case *ast.IndexExpr:
		expr = generic.X
	case *ast.IndexListExpr:
		expr = generic.X
	}
	switch name := expr.(type) {
	case *ast.Ident:
		return name.IsExported()
	case *ast.SelectorExpr:
		return name.Sel.IsExported()
	}
	return false
}
