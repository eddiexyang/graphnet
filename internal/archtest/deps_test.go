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
	"internal/packetbuf": 0, "internal/sockets": 0, "internal/underlay": 0, "internal/ippkt": 0, "internal/wire": 0, "internal/stackmtu": 0,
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

// The domain model may be used from layer 3 up, and by the control plane.
const model = "internal/model"

// Control-plane packages, and the data-plane packages they may use.
var controlPlane = []string{
	"internal/controlcarrier", "internal/control", "internal/controlmetrics", "internal/cluster", "internal/store", "internal/pki",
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
	fset    *token.FileSet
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
				p = &pkg{path: rel, imports: map[string]bool{}, files: map[string]*ast.File{}, fset: fset}
				pkgs[rel] = p
			}
			p.files[path] = f
			for _, spec := range f.Imports {
				imp, _ := strconv.Unquote(spec.Path.Value)
				if strings.HasPrefix(imp, module) {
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

// agentSocketPackages are the packages that run in an Agent or the embedded
// client, besides internal/sockets: every socket they open and every name
// they resolve goes through internal/sockets, so the socket hooks reach it.
// internal/sockets alone uses the standard library's sockets, and
// net.DefaultResolver when there is no GoResolver hook.
func agentSocketPackages() []string {
	packages := []string{"client", "internal/controlcarrier", "internal/update"}
	for path := range layer {
		if path != "internal/sockets" {
			packages = append(packages, path)
		}
	}
	return packages
}

// Entry points of the standard library that open a socket or resolve a
// name with no socket hooks.
var (
	bareNet = map[string]bool{
		"Dialer": true, "ListenConfig": true, "Resolver": true, "DefaultResolver": true,
		"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true, "DialIP": true, "DialUnix": true,
		"Listen": true, "ListenTCP": true, "ListenUDP": true, "ListenPacket": true, "ListenIP": true, "ListenMulticastUDP": true, "ListenUnix": true, "ListenUnixgram": true,
		"LookupHost": true, "LookupIP": true, "LookupAddr": true, "LookupCNAME": true, "LookupPort": true, "LookupSRV": true, "LookupMX": true, "LookupNS": true, "LookupTXT": true,
		"ResolveTCPAddr": true, "ResolveUDPAddr": true, "ResolveIPAddr": true,
	}
	bareHTTP = map[string]bool{"DefaultClient": true, "DefaultTransport": true, "Get": true, "Head": true, "Post": true, "PostForm": true}
)

// An Agent's socket that bypasses internal/sockets misses the mark or bound
// interface that keeps the Agent's own traffic out of GraphNet interfaces.
func TestAgentSocketsGoThroughSockets(t *testing.T) {
	agentPackages := agentSocketPackages()
	for _, p := range load(t) {
		if !slices.Contains(agentPackages, p.path) {
			continue
		}
		for _, f := range p.files {
			for _, finding := range bareSockets(f) {
				t.Errorf("%s: %s: an Agent's sockets and lookups go through internal/sockets (sockets.Dialer, sockets.Listen, sockets.ListenPacket, sockets.LookupNetIP)", p.fset.Position(finding.pos), finding.what)
			}
		}
	}
}

type bareSocket struct {
	pos  token.Pos
	what string
}

// bareSockets finds the uses in f of the standard library that open a
// socket or resolve a name without the socket hooks.
func bareSockets(f *ast.File) []bareSocket {
	names := map[string]string{}
	for _, spec := range f.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		name := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		names[name] = path
	}
	selector := func(e ast.Expr) (pkgPath, sel string) {
		s, ok := e.(*ast.SelectorExpr)
		if !ok {
			return "", ""
		}
		x, ok := s.X.(*ast.Ident)
		if !ok {
			return "", ""
		}
		return names[x.Name], s.Sel.Name
	}
	var found []bareSocket
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			switch path, sel := selector(n); {
			case path == "net" && bareNet[sel]:
				found = append(found, bareSocket{n.Pos(), "net." + sel})
			case path == "net/http" && bareHTTP[sel]:
				found = append(found, bareSocket{n.Pos(), "http." + sel})
			}
		case *ast.CompositeLit:
			if path, sel := selector(n.Type); path == "net/http" && sel == "Transport" && !hasKey(n, "DialContext") {
				found = append(found, bareSocket{n.Pos(), "http.Transport without DialContext"})
			}
		case *ast.CallExpr:
			if path, sel := selector(n.Fun); path == "github.com/coder/websocket" && sel == "Dial" {
				options, ok := ast.Unparen(n.Args[len(n.Args)-1]).(*ast.UnaryExpr)
				var lit *ast.CompositeLit
				if ok {
					lit, _ = options.X.(*ast.CompositeLit)
				}
				if lit == nil || !hasKey(lit, "HTTPClient") {
					found = append(found, bareSocket{n.Pos(), "websocket.Dial without an HTTPClient"})
				}
			}
		}
		return true
	})
	return found
}

func hasKey(lit *ast.CompositeLit, key string) bool {
	for _, element := range lit.Elts {
		if kv, ok := element.(*ast.KeyValueExpr); ok {
			if ident, ok := kv.Key.(*ast.Ident); ok && ident.Name == key {
				return true
			}
		}
	}
	return false
}
