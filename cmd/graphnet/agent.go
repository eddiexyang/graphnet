package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/eddiexyang/graphnet/internal/agent"
	"github.com/eddiexyang/graphnet/internal/agentcontrolsync"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/sockets"
	"github.com/eddiexyang/graphnet/internal/tunnel"
	"github.com/eddiexyang/graphnet/internal/underlay"
)

// agentGCPercent is the Agent's heap growth target unless GOGC sets one.
const agentGCPercent = 25

// testAgentDataPlane lets package tests run the CLI DataPlane embedded without
// creating host TUN interfaces or firewall rules.
var testAgentDataPlane func(*agent.DataPlaneOptions)

func runAgent(args []string) error {
	if len(args) > 0 && args[0] == "service" {
		return runManagedService("agent", args[1:])
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runAgentContext(ctx, args)
}

func runAgentContext(parent context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "update":
			return runAgentUpdate(args[1:])
		case "install-wintun":
			return runInstallWintun(parent, args[1:])
		case "enroll":
			return runAgentEnroll(args[1:])
		case "status":
			return runAgentStatus(args[1:])
		case "key":
			return runAgentKey(args[1:])
		case "genkey":
			return runAgentGenkey(args[1:])
		case "run":
			args = args[1:]
		}
	}
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	server := fs.String("server", strings.TrimSpace(os.Getenv("GRAPHNET_SERVER")), "preferred controller HTTPS origin; cached directory provides failover")
	defaultTransport := strings.TrimSpace(os.Getenv("GRAPHNET_SERVER_TRANSPORT"))
	serverTransport := fs.String("server-transport", defaultTransport, "preferred controller carrier: tcp, websocket, grpc, wss or https (TLS-terminating gateway)")
	data := fs.String("data-dir", "./graphnet-agent-data", "private persistent agent directory")
	name := fs.String("name", strings.TrimSpace(os.Getenv("GRAPHNET_NAME")), "agent display name for first enrollment")
	ca := fs.String("ca", strings.TrimSpace(os.Getenv("GRAPHNET_CA")), "PEM CA certificate to trust for controller HTTPS")
	gatewayCA := fs.String("gateway-ca", strings.TrimSpace(os.Getenv("GRAPHNET_GATEWAY_CA")), "optional PEM CA certificate to trust for an HTTPS or WSS gateway")
	underlayFlags := addUnderlayFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(fs.Args()) != 0 {
		return errors.New("unexpected positional arguments")
	}
	underlayOptions, err := underlayFlags.options()
	if err != nil {
		return err
	}
	if *name == "" {
		hostname, err := os.Hostname()
		if err != nil {
			return err
		}
		*name = hostname
	}
	cache, _, err := openAgentStateCache(*data)
	if err != nil {
		return err
	}
	defer cache.Close()
	reg, err := cache.Registration()
	if err != nil {
		return err
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if reg != nil && len(reg.CA) > 0 {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(reg.CA) {
			return errors.New("invalid cached CA")
		}
	} else if *ca != "" {
		raw, err := os.ReadFile(*ca)
		if err != nil {
			return err
		}
		if !roots.AppendCertsFromPEM(raw) {
			return errors.New("CA file contains no certificates")
		}
	}
	if reg == nil && *server == "" {
		return errors.New("first start requires --server (enrollment or registration by public key)")
	}
	policy, err := underlay.New(underlayOptions, tunnel.OwnedInterface, slog.Default())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if hooks, ok := underlayHooks(policy.Control()); ok {
		ctx = sockets.With(ctx, hooks)
	}
	if os.Getenv("GOGC") == "" {
		// The heap is mostly packet buffers, which hold no pointers and cost
		// the collector little: a smaller growth target keeps the memory the
		// Agent takes from the host near what it holds.
		debug.SetGCPercent(agentGCPercent)
	}
	if err := prepareAgentPlatform(ctx); err != nil {
		return err
	}
	var client *agentcontrolsync.Client
	var gatewayRoots *x509.CertPool
	if *gatewayCA != "" {
		raw, err := os.ReadFile(*gatewayCA)
		if err != nil {
			return err
		}
		gatewayRoots = x509.NewCertPool()
		if !gatewayRoots.AppendCertsFromPEM(raw) {
			return errors.New("gateway-ca contains no certificates")
		}
	}
	dpOpts := agent.DataPlaneOptions{Endpoints: func(endpoints []model.Endpoint) error {
		if client == nil {
			return nil
		}
		return client.SetEndpoints(endpoints)
	}}
	if testAgentDataPlane != nil {
		testAgentDataPlane(&dpOpts)
	}
	runtime, err := agent.NewDataPlane(ctx, cache.PrivateKey(), dpOpts)
	if err != nil {
		return err
	}
	defer runtime.Close()
	go policy.Watch(ctx, func() { runtime.RebuildUnderlay(ctx) })
	go writeLinkState(ctx, *data, runtime.LinkState)
	updater, err := managedUpdater(ctx, *data)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(os.Getenv("GRAPHNET_ENROLLMENT_TOKEN"))
	if reg != nil {
		// Once registered, ignore any residual one-time token left in the environment.
		token = ""
	}
	client, err = agentcontrolsync.NewClient(cache, runtime, agentcontrolsync.Options{Updater: updater, Server: *server, ServerTransport: *serverTransport, Name: *name, EnrollmentToken: token, Roots: roots, GatewayRoots: gatewayRoots, Version: version})
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return fmt.Errorf("agent: %w", err)
	}
	return nil
}

// underlayFlags are the flags that keep the Agent's own traffic out of the
// GraphNet interfaces, for agent run and agent service install.
type underlayFlags struct{ fwmark, bindInterface *string }

func addUnderlayFlags(fs *flag.FlagSet) underlayFlags {
	return underlayFlags{
		fwmark:        fs.String("fwmark", strings.TrimSpace(os.Getenv("GRAPHNET_FWMARK")), "Linux: firewall mark, decimal or 0x hex, of every socket of the Agent, for the host's routing rules to keep its own traffic out of GraphNet interfaces"),
		bindInterface: fs.String("bind-interface", strings.TrimSpace(os.Getenv("GRAPHNET_BIND_INTERFACE")), "macOS and Windows: auto, or the interface every socket of the Agent is bound to; auto is the interface of the default route that is not a GraphNet interface, followed as routes change"),
	}
}

func (f underlayFlags) options() (underlay.Options, error) {
	mark, err := underlay.ParseFWMark(*f.fwmark)
	if err != nil {
		return underlay.Options{}, err
	}
	bind, err := underlay.ParseBindInterface(*f.bindInterface)
	if err != nil {
		return underlay.Options{}, err
	}
	options := underlay.Options{FWMark: mark, BindInterface: bind}
	return options, options.Validate(goruntime.GOOS)
}

// runAgentEnroll reads invitations from stdin/files/environment so secrets need
// not appear in process arguments. Explicit file input takes precedence over env.
func runAgentEnroll(args []string) error {
	fs := flag.NewFlagSet("agent enroll", flag.ContinueOnError)
	file := fs.String("invitation-file", "", "invitation file, or - for stdin (default: GRAPHNET_AGENT_INVITATION)")
	data := fs.String("data-dir", "./graphnet-agent-data", "private persistent agent directory")
	name := fs.String("name", strings.TrimSpace(os.Getenv("GRAPHNET_NAME")), "agent name (default: hostname)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(fs.Args()) != 0 {
		return errors.New("unexpected positional arguments")
	}
	raw := os.Getenv("GRAPHNET_AGENT_INVITATION")
	if *file != "" {
		var reader io.Reader = os.Stdin
		if *file != "-" {
			f, err := os.Open(*file)
			if err != nil {
				return err
			}
			defer f.Close()
			reader = f
		}
		b, err := io.ReadAll(io.LimitReader(reader, model.MaxEnrollmentInvitation+1))
		if err != nil {
			return err
		}
		raw = string(b)
	}
	if strings.TrimSpace(raw) == "" {
		return errors.New("provide --invitation-file PATH, --invitation-file - for stdin, or GRAPHNET_AGENT_INVITATION")
	}
	invite, err := model.ParseAgentInvitation(raw)
	if err != nil {
		return err
	}
	if *name == "" {
		*name, err = os.Hostname()
		if err != nil {
			return err
		}
	}
	cache, _, err := openAgentStateCache(*data)
	if err != nil {
		return err
	}
	defer cache.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	reg, err := agentcontrolsync.Enroll(ctx, cache, invite, *name)
	if err != nil {
		return err
	}
	fmt.Printf("Agent registered: %s\nData directory: %s\n", reg.AgentID, *data)
	return nil
}

// agentPrivateKeyEnv holds an Agent's private key. It is the Agent's identity;
// the data directory then only caches state for it.
const agentPrivateKeyEnv = "GRAPHNET_PRIVATE_KEY"

// openAgentCache opens an in-memory cache for the key in agentPrivateKeyEnv.
func openAgentCache(_ string) (cache *agentcontrolsync.Cache, explicit bool, err error) {
	key, err := agentPrivateKey()
	if err != nil {
		return nil, false, err
	}
	cache, err = agentcontrolsync.NewMemoryCache(key)
	return cache, true, err
}

// openAgentStateCache opens the persistent cache in the data directory so
// registration metadata and fallback snapshots survive restarts.
func openAgentStateCache(data string) (*agentcontrolsync.Cache, bool, error) {
	key, err := agentPrivateKey()
	if err != nil {
		return nil, false, err
	}
	cache, err := agentcontrolsync.OpenDiskCache(filepath.Join(data, "agent.db"), key, nil)
	return cache, true, err
}

func agentPrivateKey() (ed25519.PrivateKey, error) {
	text := strings.TrimSpace(os.Getenv(agentPrivateKeyEnv))
	if text == "" {
		return nil, errors.New(agentPrivateKeyEnv + " is required for agent startup")
	}
	key, ok := model.ParseAgentPrivateKey(text)
	if !ok {
		return nil, errors.New(agentPrivateKeyEnv + " is not a base64 Ed25519 private key")
	}
	return key, nil
}

// runAgentKey prints the Agent's public key, creating its identity on first
// use. An operator registers this key on the controller instead of enrolling.
// With --export-private it prints the private key instead, to move an identity
// the data directory created into agentPrivateKeyEnv.
func runAgentKey(args []string) error {
	fs := flag.NewFlagSet("agent key", flag.ContinueOnError)
	data := fs.String("data-dir", "./graphnet-agent-data", "private persistent agent directory")
	private := fs.Bool("export-private", false, "print the private key instead of the public key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(fs.Args()) != 0 {
		return errors.New("unexpected positional arguments")
	}
	cache, _, err := openAgentCache(*data)
	if err != nil {
		return err
	}
	defer cache.Close()
	if *private {
		fmt.Println(model.EncodeAgentPrivateKey(cache.PrivateKey()))
		return nil
	}
	fmt.Println(model.EncodeAgentKey(cache.PublicKey()))
	return nil
}

// runAgentGenkey prints a new private key for agentPrivateKeyEnv.
func runAgentGenkey(args []string) error {
	if len(args) != 0 {
		return errors.New("unexpected arguments")
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	fmt.Println(model.EncodeAgentPrivateKey(key))
	return nil
}

// underlayHooks are the socket hooks of an underlay policy's control, if it
// has one. Every socket of the Agent, to peers, the controller, STUN and DNS
// servers and an exit's destinations, takes the policy's mark or interface:
// the host's routing rules keep them out of the GraphNet interfaces. Each
// one is held in a Registry while open, so that a packet of one read from a
// GraphNet interface is dropped as a loop. Without a policy there is no
// Registry, and no packet is checked.
// net.DefaultResolver opens its DNS sockets without the hook, so names are
// resolved by the Go resolver, whose DNS sockets take it. Without a policy,
// the Agent resolves names with net.DefaultResolver.
func underlayHooks(control func(network, address string, c syscall.RawConn) error) (sockets.Hooks, bool) {
	if control == nil {
		return sockets.Hooks{}, false
	}
	return sockets.Hooks{Control: control, GoResolver: true, Registry: sockets.NewRegistry()}, true
}
