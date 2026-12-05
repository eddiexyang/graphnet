// Package archtest checks the package layering and bans
// anonymous interface assertions in production code.
package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/eddiexyang/graphnet/"

// Data-plane layers: a package imports only packages of lower layers, or of
// its own layer when sameLayer allows it.
var layer = map[string]int{
	"internal/packetbuf": 0, "internal/sockets": 0, "internal/ippkt": 0, "internal/wire": 0,
	"internal/noise":   1,
	"internal/carrier": 2,
	"internal/link":    3, "internal/hop": 3, "internal/eventlog": 3,
	"internal/edge": 4, "internal/streamproxy": 4,
	"internal/forwarding": 5, "internal/routing": 5, "internal/linkstate": 5, "internal/tunnel": 5,
	"internal/discovery": 5, "internal/gateway": 5, "internal/netstacklink": 5,
	"internal/agent": 6, "internal/agentcontrolsync": 6,
}

var sameLayer = map[[2]string]bool{
	{"internal/linkstate", "internal/routing"}: true,
}

// quic is a copy of quic-go: checked like a third-party module, not as
// GraphNet code.
const quic = "internal/quic"

// The domain model may be used from layer 3 up, and by the control plane.
const model = "internal/model"

// Control-plane packages, and the data-plane packages they may use.
var controlPlane = []string{
	"internal/controlcarrier", "internal/control", "internal/cluster", "internal/store", "internal/pki",
	"internal/update", "internal/geoip", "internal/webui", "internal/resources", "internal/wintunsetup",
	"internal/boltcompat",
}
var controlPlaneMayUse = []string{"internal/carrier", "internal/sockets", "internal/discovery", "internal/routing"}

// agentcontrolsync talks to the controller with these control-plane packages.
var syncMayUse = []string{"internal/controlcarrier", "internal/pki", "internal/resources"}

type pkg struct {
	path    string // relative to the module, e.g. internal/link
	imports map[string]bool
	files   map[string]*ast.File
}

func load(t *testing.T) map[string]*pkg {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	pkgs := map[string]*pkg{}
	fset := token.NewFileSet()
	for _, top := range []string{"internal", "client", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() && path == filepath.Join(root, quic) {
				return filepath.SkipDir
			}
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, _ := filepath.Rel(root, filepath.Dir(path))
			rel = filepath.ToSlash(rel)
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution|parser.ParseComments)
			if err != nil {
				return err
			}
			p := pkgs[rel]
			if p == nil {
				p = &pkg{path: rel, imports: map[string]bool{}, files: map[string]*ast.File{}}
				pkgs[rel] = p
			}
			p.files[path] = f
			for _, spec := range f.Imports {
				imp, _ := strconv.Unquote(spec.Path.Value)
				if strings.HasPrefix(imp, module) && !strings.HasPrefix(imp, module+quic) {
					p.imports[strings.TrimPrefix(imp, module)] = true
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return pkgs
}

func TestLayers(t *testing.T) {
	for _, p := range load(t) {
		for imp := range p.imports {
			if imp == "internal/testutil" {
				t.Errorf("%s: production code imports testutil", p.path)
			}
			own, inDataPlane := layer[p.path]
			switch {
			case inDataPlane:
				if imp == model {
					if own < 3 {
						t.Errorf("%s (layer %d) imports model", p.path, own)
					}
					continue
				}
				if slices.Contains(controlPlane, imp) {
					if p.path != "internal/agentcontrolsync" || !slices.Contains(syncMayUse, imp) {
						t.Errorf("%s imports control-plane package %s", p.path, imp)
					}
					continue
				}
				other, ok := layer[imp]
				if !ok {
					t.Errorf("%s imports %s, which has no layer", p.path, imp)
				} else if other > own || other == own && !sameLayer[[2]string{p.path, imp}] {
					t.Errorf("%s (layer %d) imports %s (layer %d)", p.path, own, imp, other)
				}
			case slices.Contains(controlPlane, p.path):
				if _, data := layer[imp]; data && !slices.Contains(controlPlaneMayUse, imp) {
					t.Errorf("control-plane %s imports data-plane %s", p.path, imp)
				}
			}
		}
	}
}

// noise takes only the plaintext bound from wire, none of its frame layouts.
func TestNoiseUsesOnlyWireLimits(t *testing.T) {
	use := regexp.MustCompile(`\bwire\.(\w+)`)
	for _, p := range load(t) {
		if p.path != "internal/noise" {
			continue
		}
		for path := range p.files {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range use.FindAllStringSubmatch(string(raw), -1) {
				if m[1] != "MaxPlaintext" {
					t.Errorf("%s uses wire.%s", path, m[1])
				}
			}
		}
	}
}

// A capability a caller needs belongs in a named interface.
func TestNoAnonymousInterfaceAssertions(t *testing.T) {
	for _, p := range load(t) {
		for path, f := range p.files {
			ast.Inspect(f, func(n ast.Node) bool {
				if a, ok := n.(*ast.TypeAssertExpr); ok {
					if _, anonymous := a.Type.(*ast.InterfaceType); anonymous {
						t.Errorf("%s: anonymous interface assertion", path)
					}
				}
				return true
			})
		}
	}
}

// Every package documents itself.
func TestPackageDocs(t *testing.T) {
	for _, p := range load(t) {
		documented := false
		for _, f := range p.files {
			documented = documented || f.Doc != nil
		}
		if !documented {
			t.Errorf("%s has no package comment", p.path)
		}
	}
}
