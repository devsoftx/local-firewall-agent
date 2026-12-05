package agent

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoToolReadsTrafficHistory: the traffic history (SPEC section 12)
// never reaches a prompt, so no code of the agent, its tools included,
// calls the store's traffic functions or names the accountant (SPEC
// section 10, M11).
func TestNoToolReadsTrafficHistory(t *testing.T) {
	for _, dir := range []string{".", "anthropic"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			src, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ImportsOnly|parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			for _, imp := range f.Imports {
				if strings.HasSuffix(imp.Path.Value, `/internal/traffic"`) {
					t.Errorf("%s imports the traffic accountant", path)
				}
			}
			full, err := parser.ParseFile(token.NewFileSet(), path, src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(full, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && strings.Contains(sel.Sel.Name, "Traffic") {
					t.Errorf("%s uses %s", path, sel.Sel.Name)
				}
				return true
			})
		}
	}
}
