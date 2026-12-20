//go:build ignore

// Fail when an exported API names a type from the quic-go or Tailscale forks.
//
// Run from the module root: go run scripts/checkapi.go
//
// The scan loads every package of the module for the current GOOS and GOARCH, skips package main and internal
// packages, and walks each exported object: functions, variables, constants, type declarations, exported struct
// fields and exported methods (including promoted ones). It follows slices, maps, channels, pointers, signatures,
// type arguments, type-parameter constraints and the unexported or internal types they reach, and stops at a fork
// type. Each leak prints as "<file>:<line>: <pkg>.<symbol> exposes <fork type>". Exit status is 1 for a leak and 2
// when the packages cannot load.
package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

func main() {
	leaks, err := scan()
	if err != nil {
		fmt.Fprintln(os.Stderr, "checkapi:", err)
		os.Exit(2)
	}
	for _, leak := range leaks {
		fmt.Println(leak)
	}
	if len(leaks) > 0 {
		fmt.Fprintf(os.Stderr, "checkapi: %d fork type leaks in the exported API\n", len(leaks))
		os.Exit(1)
	}
}

// scanner holds the packages of one run and the leaks found so far.
type scanner struct {
	dir   string          // report paths relative to this directory
	all   map[string]bool // import paths of every loaded package
	roots map[string]bool // import paths of the packages whose API is checked
	found map[string]bool // report lines, without duplicates

	// The package being scanned.
	fset *token.FileSet
	pkg  *packages.Package
}

func scan() ([]string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("working directory: %w", err)
	}
	cfg := &packages.Config{Mode: packages.NeedName | packages.NeedTypes | packages.NeedTypesInfo | packages.NeedSyntax}
	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		return nil, fmt.Errorf("load packages: %w", err)
	}
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("no packages match ./... in %s", dir)
	}
	var loadErrors []string
	for _, p := range pkgs {
		for _, e := range p.Errors {
			loadErrors = append(loadErrors, e.Error())
		}
	}
	if len(loadErrors) > 0 {
		return nil, fmt.Errorf("load errors:\n%s", strings.Join(loadErrors, "\n"))
	}

	s := &scanner{dir: dir, all: map[string]bool{}, roots: map[string]bool{}, found: map[string]bool{}}
	for _, p := range pkgs {
		s.all[p.PkgPath] = true
		if p.Name != "main" && !strings.Contains(p.PkgPath, "/internal/") && !strings.HasSuffix(p.PkgPath, "/internal") {
			s.roots[p.PkgPath] = true
		}
	}
	for _, p := range pkgs {
		if s.roots[p.PkgPath] {
			s.scanPackage(p)
		}
	}
	leaks := make([]string, 0, len(s.found))
	for line := range s.found {
		leaks = append(leaks, line)
	}
	sort.Strings(leaks)
	return leaks, nil
}

func (s *scanner) scanPackage(p *packages.Package) {
	s.fset, s.pkg = p.Fset, p
	// The expression on the right of each type declaration, by the position of its name.
	rhs := map[token.Pos]types.Type{}
	for _, f := range p.Syntax {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts := spec.(*ast.TypeSpec)
				rhs[ts.Name.Pos()] = p.TypesInfo.TypeOf(ts.Type)
			}
		}
	}
	scope := p.Types.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		if !obj.Exported() {
			continue
		}
		if tn, ok := obj.(*types.TypeName); ok {
			s.scanType(tn, rhs[tn.Pos()])
			continue
		}
		s.check(obj.Pos(), p.Name+"."+name, obj.Type())
	}
}

// scanType checks one exported type declaration: what it is declared as, its type parameters, its exported
// fields and its exported methods. decl is the type expression on the right of the declaration.
func (s *scanner) scanType(tn *types.TypeName, decl types.Type) {
	sym := s.pkg.Name + "." + tn.Name()
	var literal *types.Struct
	literalInterface := false
	switch d := types.Unalias(decl).(type) {
	case nil:
	case *types.Struct:
		// Its fields are checked one by one below.
		literal = d
	case *types.Interface:
		// Its methods are checked below with the method set. Embedded interfaces may add no method of their own.
		literalInterface = true
		for i := range d.NumEmbeddeds() {
			s.check(tn.Pos(), sym, d.EmbeddedType(i))
		}
	default:
		s.check(tn.Pos(), sym, decl)
	}
	// A defined type is a *types.Named. An alias of a struct or interface literal is a *types.Alias that has the
	// literal's fields and methods itself. An alias of any other type has nothing of its own: decl was checked above.
	t := tn.Type()
	_, defined := t.(*types.Named)
	if !defined && literal == nil && !literalInterface {
		return
	}
	if params, ok := t.(interface{ TypeParams() *types.TypeParamList }); ok {
		for i := range params.TypeParams().Len() {
			s.check(tn.Pos(), sym, params.TypeParams().At(i))
		}
	}
	if literal != nil {
		for i := range literal.NumFields() {
			if f := literal.Field(i); f.Exported() || f.Embedded() {
				s.check(f.Pos(), sym+"."+f.Name(), f.Type())
			}
		}
	}
	for _, sel := range methodSet(types.Unalias(t)) {
		// A method promoted from another package has no position in this one.
		pos := tn.Pos()
		if sel.Obj().Pkg() == s.pkg.Types {
			pos = sel.Obj().Pos()
		}
		s.check(pos, sym+"."+sel.Obj().Name(), sel.Type())
	}
}

// methodSet returns the exported methods callable on a value of t or, for a concrete type, on *t.
func methodSet(t types.Type) []*types.Selection {
	var recv types.Type = types.NewPointer(t)
	if types.IsInterface(t) {
		recv = t
	}
	set := types.NewMethodSet(recv)
	var sels []*types.Selection
	for i := range set.Len() {
		if sel := set.At(i); sel.Obj().Exported() {
			sels = append(sels, sel)
		}
	}
	return sels
}

// check records every fork type that t names, against the exported symbol sym at pos.
func (s *scanner) check(pos token.Pos, sym string, t types.Type) {
	s.walk(t, map[types.Type]bool{}, func(fork string) {
		at := s.fset.Position(pos)
		file := at.Filename
		if rel, err := filepath.Rel(s.dir, file); err == nil {
			file = rel
		}
		s.found[fmt.Sprintf("%s:%d: %s exposes %s", filepath.ToSlash(file), at.Line, sym, fork)] = true
	})
}

// walk calls emit with the name of each fork type that t names. seen breaks cycles through named types and type
// parameters.
func (s *scanner) walk(t types.Type, seen map[types.Type]bool, emit func(fork string)) {
	switch t := t.(type) {
	case *types.Alias:
		if isFork(t.Obj()) {
			emit(qualified(t.Obj()))
			return
		}
		s.walk(types.Unalias(t), seen, emit)
	case *types.Named:
		if isFork(t.Obj()) {
			emit(qualified(t.Obj()))
			return
		}
		for i := range t.TypeArgs().Len() {
			s.walk(t.TypeArgs().At(i), seen, emit)
		}
		// An exported type of a checked package is its own symbol. Any other type of this module can only be
		// reached through an exported symbol, so what it exposes is part of that symbol.
		if !s.reachesThrough(t.Obj()) || seen[t.Origin()] {
			return
		}
		seen[t.Origin()] = true
		s.walk(t.Underlying(), seen, emit)
		for _, sel := range methodSet(t) {
			s.walk(sel.Type(), seen, emit)
		}
	case *types.Pointer:
		s.walk(t.Elem(), seen, emit)
	case *types.Slice:
		s.walk(t.Elem(), seen, emit)
	case *types.Array:
		s.walk(t.Elem(), seen, emit)
	case *types.Chan:
		s.walk(t.Elem(), seen, emit)
	case *types.Map:
		s.walk(t.Key(), seen, emit)
		s.walk(t.Elem(), seen, emit)
	case *types.Signature:
		s.walkTuple(t.Params(), seen, emit)
		s.walkTuple(t.Results(), seen, emit)
		for i := range t.TypeParams().Len() {
			s.walk(t.TypeParams().At(i), seen, emit)
		}
	case *types.Struct:
		for i := range t.NumFields() {
			if f := t.Field(i); f.Exported() || f.Embedded() {
				s.walk(f.Type(), seen, emit)
			}
		}
	case *types.Interface:
		for i := range t.NumMethods() {
			if m := t.Method(i); m.Exported() {
				s.walk(m.Type(), seen, emit)
			}
		}
		for i := range t.NumEmbeddeds() {
			s.walk(t.EmbeddedType(i), seen, emit)
		}
	case *types.Union:
		for i := range t.Len() {
			s.walk(t.Term(i).Type(), seen, emit)
		}
	case *types.TypeParam:
		if seen[t] {
			return
		}
		seen[t] = true
		s.walk(t.Constraint(), seen, emit)
	}
}

func (s *scanner) walkTuple(tup *types.Tuple, seen map[types.Type]bool, emit func(fork string)) {
	for i := range tup.Len() {
		s.walk(tup.At(i).Type(), seen, emit)
	}
}

// reachesThrough reports whether a walk that reaches the named type obj continues into it: the type belongs to
// this module and is not an exported type of a checked package.
func (s *scanner) reachesThrough(obj *types.TypeName) bool {
	pkg := obj.Pkg()
	if pkg == nil || !s.all[pkg.Path()] {
		return false
	}
	return !obj.Exported() || !s.roots[pkg.Path()]
}

// isFork reports whether obj is declared in the quic-go or Tailscale modules.
func isFork(obj *types.TypeName) bool {
	if obj.Pkg() == nil {
		return false
	}
	path := obj.Pkg().Path()
	for _, module := range []string{"github.com/quic-go/quic-go", "tailscale.com"} {
		if path == module || strings.HasPrefix(path, module+"/") {
			return true
		}
	}
	return false
}

func qualified(obj *types.TypeName) string {
	return obj.Pkg().Path() + "." + obj.Name()
}
