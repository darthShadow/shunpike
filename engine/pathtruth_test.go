package engine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// TestPathTruthReadsNoStatusAddress fails when a non-test file of this package
// selects CurAddr. Path, Registration and LiveConfirmations read only the record
// magicsock publishes through directPathPublished. The status address is a second
// copy of the path, and it disagrees with that record across a switch, a rebind
// or an idle restart, so a read of it brings back the split read behind a
// refused request.
func TestPathTruthReadsNoStatusAddress(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	parsed := 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		parsed++
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "CurAddr" {
				t.Errorf("%s: reads CurAddr; the direct path comes only from the record magicsock publishes through directPathPublished", fset.Position(sel.Sel.Pos()))
			}
			return true
		})
	}
	if parsed == 0 {
		t.Fatal("no non-test Go file found in the package directory")
	}
}
