package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/eddiexyang/graphnet/internal/agentcontrolsync"
	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/cluster"
	"github.com/eddiexyang/graphnet/internal/control"
	"github.com/eddiexyang/graphnet/internal/controlcarrier"
	"github.com/eddiexyang/graphnet/internal/controlmetrics"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/store"
)

var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		slog.Error("graphnet failed", "error", err)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: graphnet server | agent | network create/list | node list | edge add | version (use --help after a command)")
	}
	switch args[0] {
	case "_apply-update":
		return runUpdateHelper(args[1:])
	case "version":
		fmt.Println("GraphNet", version)
		return nil
	case "agent":
		return runAgent(args[1:])
	case "server":
		return runServer(args[1:])
	case "network", "node", "edge":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runAdmin(ctx, args, os.Stdout)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}
func runServer(args []string) error {
	if len(args) > 0 && args[0] == "service" {
		return runManagedService("server", args[1:])
	}
	if len(args) > 0 && args[0] == "password" {
		return runServerPassword(args[1:])
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServerContext(ctx, args)
}

func runServerPassword(args []string) error {
	fs := flag.NewFlagSet("server password", flag.ContinueOnError)
	data := fs.String("data-dir", "./graphnet-data", "private persistent state directory")
	fromStdin := fs.Bool("password-stdin", false, "read new admin password from stdin (default: GRAPHNET_ADMIN_PASSWORD)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(fs.Args()) != 0 {
		return errors.New("unexpected positional arguments")
	}
	password := os.Getenv("GRAPHNET_ADMIN_PASSWORD")
	if *fromStdin {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1025))
		if err != nil {
			return err
		}
		password = strings.TrimRight(string(raw), "\r\n")
	}
	db, err := store.Open(filepath.Join(*data, "controller.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	if err := control.ResetPassword(db, password); err != nil {
		return err
	}
	fmt.Println("Admin password updated.")
	return nil
}

func runServerContext(parent context.Context, args []string) error {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8443", "HTTP(S) listen address")
	data := fs.String("data-dir", "./graphnet-data", "private persistent state directory")
	hosts := fs.String("tls-hosts", "localhost,127.0.0.1,::1", "comma-separated TLS hostnames/IPs")
	insecure := fs.Bool("http", false, "serve plaintext HTTP on loopback for local development")
	metricsListen := fs.String("metrics-listen", "", "Prometheus metrics HTTP listen address (disabled when empty)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(fs.Args()) != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *insecure {
		host, _, err := net.SplitHostPort(*listen)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return errors.New("--http requires a literal loopback listen address")
		}
	}
	ctx, stop := context.WithCancel(parent)
	defer stop()
	updater, err := managedUpdater(ctx, *data)
	if err != nil {
		return err
	}
	for ctx.Err() == nil {
		reload, err := serveController(ctx, *listen, *data, *hosts, *insecure, *metricsListen, updater)
		if err != nil {
			return err
		}
		if !reload {
			return nil
		}
	}
	return nil
}

func serveController(ctx context.Context, listen, data, hosts string, insecure bool, metricsListen string, updater agentcontrolsync.Updater) (bool, error) {
	db, err := store.Open(filepath.Join(data, "controller.db"))
	if err != nil {
		return false, err
	}
	defer db.Close()
	if err := cluster.InstallPending(db); err != nil {
		return false, err
	}
	app, err := control.New(db, control.Options{
		Version: version, Updater: updater,
		Password:        os.Getenv("GRAPHNET_ADMIN_PASSWORD"),
		APIToken:        os.Getenv("GRAPHNET_API_TOKEN"),
		GeoIPDirectory:  filepath.Join(data, "geoip"),
		UpdateDirectory: filepath.Join(data, "updates"),
		// Agent binaries ship beside the web UI, as assets/agent/<version>/
		// under the working directory (the image's /usr/local/share/graphnet).
		AgentAssetDirectory: agentAssetDirectory(),
		Metrics:             metricsListen != "",
	})
	if err != nil {
		return false, err
	}
	defer app.Close()
	if err := os.WriteFile(filepath.Join(data, "ca.pem"), app.Authority().PEM, 0644); err != nil {
		return false, err
	}
	server := &http.Server{Addr: listen, Handler: app, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 32 << 10}
	var carriers *controlcarrier.Server
	var runtime *cluster.Runtime
	if !insecure {
		listener, err := carrier.ListenTCP(ctx, listen)
		if err != nil {
			return false, err
		}
		defer listener.Close()
		identity, err := cluster.LoadIdentity(db)
		if err != nil {
			return false, err
		}
		if err = cluster.Initialize(db, app.Authority(), &identity, []model.ServerEndpoint{}); err != nil {
			return false, err
		}
		runtime, err = app.StartCluster(identity, data)
		if err != nil {
			return false, err
		}
		defer runtime.Close()
		tlsHosts := append(strings.Split(hosts, ","), (model.Server{ID: identity.ID}).TLSName())
		server.TLSConfig, err = app.Authority().ServerTLS(tlsHosts)
		if err != nil {
			return false, err
		}
		carriers = controlcarrier.NewServer(listener, app, app.TunnelHandler(), server.TLSConfig)
		defer carriers.Close()
		go func() {
			for {
				if _, leader := runtime.Raft.LeaderWithID(); leader != "" {
					if err := runtime.PublishEndpoints(nil); err == nil {
						return
					}
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(500 * time.Millisecond):
				}
			}
		}()
	}
	var metricsErr chan error
	stopMetrics := func() {}
	if metricsListen != "" {
		metricsListener, err := net.Listen("tcp", metricsListen)
		if err != nil {
			return false, err
		}
		metricsServer := &http.Server{
			Handler:           controlmetrics.Handler(app),
			ReadHeaderTimeout: 5 * time.Second,
			WriteTimeout:      30 * time.Second,
		}
		metricsErr = make(chan error, 1)
		metricsClosed := make(chan struct{})
		go func() {
			defer close(metricsClosed)
			if err := metricsServer.Serve(metricsListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				metricsErr <- err
			}
		}()
		var stopOnce sync.Once
		stopMetrics = func() {
			stopOnce.Do(func() {
				shutdown, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				if err := metricsServer.Shutdown(shutdown); err != nil {
					metricsServer.Close()
				}
				<-metricsClosed
			})
		}
		defer stopMetrics()
	}
	done := make(chan error, 1)
	go func() {
		if insecure {
			done <- server.ListenAndServe()
		} else {
			done <- carriers.Serve()
		}
	}()
	slog.Info("GraphNet controller starting", "listen", listen, "tls", !insecure, "metrics_listen", metricsListen, "ca", filepath.Join(data, "ca.pem"))
	reload := false
	select {
	case err := <-done:
		if controlcarrier.Closed(err) {
			return false, nil
		}
		return false, err
	case err := <-metricsErr:
		return false, err
	case <-ctx.Done():
	case <-app.Reload():
		reload = true
	}
	stopMetrics()
	app.Close()
	if runtime != nil {
		runtime.Close()
	}
	if carriers != nil {
		carriers.Close()
		err = <-done
		carriers.Wait()
	} else {
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err = server.Shutdown(shutdown); err != nil {
			server.Close()
			return false, err
		}
		err = <-done
	}
	if controlcarrier.Closed(err) {
		return reload, nil
	}
	return false, err
}

func agentAssetDirectory() string {
	directory, err := filepath.Abs(filepath.Join("assets", "agent"))
	if err != nil {
		return ""
	}
	return directory
}
