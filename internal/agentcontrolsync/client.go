package agentcontrolsync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/eddiexyang/graphnet/internal/controlcarrier"
	"github.com/eddiexyang/graphnet/internal/discovery"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/sockets"
	"github.com/eddiexyang/graphnet/internal/wire"
)

type Updater interface {
	Status() *model.UpdateStatus
	Start(model.UpdateRequest, *http.Client, string) error
	Poll(func() *http.Client, string)
}
type Options struct {
	Updater         Updater
	Server          string
	ServerTransport string
	Name            string
	EnrollmentToken string
	// Roots authenticates the server before any enrollment token is sent. Nil
	// uses system roots; callers must explicitly add a self-hosted controller CA.
	Roots *x509.CertPool
	// GatewayRoots authenticates an "https" gateway entrance. Nil uses system roots.
	GatewayRoots *x509.CertPool
	Version      string
	Logger       *slog.Logger

	// CA is the PEM behind Roots, when it is a pinned controller CA. It lets
	// the control session reuse the connection that registered the Agent.
	CA []byte
	// EagerFallback applies the configuration saved by the previous process
	// as soon as Run starts, so Links come up while the control session is
	// still being set up; the controller's first configuration replaces it.
	// Without it the saved configuration runs only when no controller
	// answers at startup.
	EagerFallback bool
	// NetworkDial, when set, reaches the configured server address through a
	// network this process runs. Once a direct dial of it fails while a
	// configuration runs, the next attempt dials the same address that way.
	NetworkDial sockets.NetworkDial
	// ControllerAddress, when set, learns each host address a connection to
	// a controller, or to the gateway in front of it, is dialed to.
	ControllerAddress func(netip.Addr)
}

type Client struct {
	enrollmentDirectory *model.ServerDirectory
	cache               *Cache
	reconcile           *Reconciler
	options             Options
	configuredServer    string
	server              string
	lastTarget          string
	failedTargets       map[string]bool
	http                *http.Client
	transport           *http.Transport
	signer              *challengeSigner
	mu                  sync.Mutex
	endpoints           []model.Endpoint
	endpointsSet        bool
	endpointsChanged    chan struct{}
	pendingUpdate       *model.UpdateRequest
	fallbackTried       bool // Run-only state
	fallbackRunning     bool
	directDialFailed    bool // the last direct control dial failed

	// transportKey identifies what transport was built from; a control
	// target that would build the same one reuses it and its connections.
	transportKey string
	// spare is the transport's tunnel dialer, whose untaken spare closes
	// with the transport.
	spare *spareDialer
}

func serverURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.Path != "" && u.Path != "/" {
		return "", errors.New("controller must be an HTTPS origin without credentials, path, query or fragment")
	}
	u.Path = ""
	return u.String(), nil
}
func NewClient(cache *Cache, runtime Runtime, options Options) (*Client, error) {
	if cache == nil || runtime == nil {
		return nil, errors.New("agent requires cache and runtime")
	}
	existing, err := cache.Registration()
	if err != nil {
		return nil, err
	}
	configured := options.Server != ""
	if existing != nil {
		if !configured {
			options.Server = existing.Server
			options.ServerTransport = existing.Transport
		} else if options.ServerTransport == "" {
			options.ServerTransport = existing.Transport
		}
		if !existing.KeyOnly() {
			if _, err := cache.TLSCertificate(*existing); err != nil {
				return nil, err
			}
		}
		if err := validateDirectory(*existing, existing.Directory); err != nil {
			return nil, err
		}
		if len(existing.CA) > 0 {
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(existing.CA) {
				return nil, errors.New("invalid cached CA")
			}
			options.Roots = roots
		}
	}
	server, err := serverURL(options.Server)
	if err != nil {
		return nil, err
	}
	if err := controlcarrier.Validate(options.ServerTransport); err != nil {
		return nil, err
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	if len(options.Version) > 128 {
		return nil, errors.New("version too long")
	}
	tlsConfig := &tls.Config{RootCAs: options.Roots, MinVersion: tls.VersionTLS13}
	dial := observed(options.ControllerAddress, controlcarrier.DialContext(options.ServerTransport, options.Roots))
	var spare *spareDialer
	if tunnelTransport(options.ServerTransport) {
		// Registration happens before the directory can name the controller's
		// TLS identity, and a gateway entrance never matches it: pin the
		// controller by chain, not by the entrance hostname. The gateway hop,
		// where one exists, is authenticated separately by GatewayDialContext.
		tlsConfig = pinnedTLSConfig(options.Roots, "")
		spare = newSpareDialer(observed(options.ControllerAddress, controlcarrier.GatewayDialContext(options.ServerTransport, options.GatewayRoots)))
		dial = spare.DialContext
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig, DialContext: dial, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, MaxIdleConnsPerHost: 2}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	last, _ := cache.lastServer()
	configuredServer := ""
	if configured {
		configuredServer = server
		// An explicit startup entrance takes precedence over the last entrance
		// saved by an earlier process. Successful connections retain normal affinity.
		last = ""
	}
	key := ""
	if tunnelTransport(options.ServerTransport) {
		ca := options.CA
		if existing != nil && len(existing.CA) > 0 {
			ca = existing.CA
		}
		key = transportKey(options.ServerTransport, server, "", true, ca, nil)
	}
	return &Client{configuredServer: configuredServer, lastTarget: last, failedTargets: map[string]bool{}, cache: cache, reconcile: NewReconciler(cache, runtime), options: options, server: server, http: client, transport: transport, transportKey: key, spare: spare, endpointsChanged: make(chan struct{}, 1)}, nil
}
func (c *Client) Close() {
	c.transport.CloseIdleConnections()
	if c.spare != nil {
		c.spare.close()
	}
}

// observed reports to learn each host address dial connects a socket to.
func observed(learn func(netip.Addr), dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	if learn == nil {
		return dial
	}
	report := func(address netip.AddrPort) { learn(address.Addr()) }
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		return dial(sockets.WithDialObserver(ctx, report), network, address)
	}
}

// tunnelTransport reports carriers whose byte stream reaches the controller
// through a tunnel, so the controller TLS handshake runs above the carrier.
func tunnelTransport(kind string) bool {
	return kind == "websocket" || kind == "wss" || kind == "https"
}

// pinnedTLSConfig verifies the controller certificate chain against the pinned
// CA without comparing it to the entrance hostname. Behind a gateway the entry
// name belongs to the gateway, and during registration the controller's own
// TLS name is not known yet.
func pinnedTLSConfig(roots *x509.CertPool, serverName string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         serverName,
		InsecureSkipVerify: true, // the chain is verified below against the pinned CA
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("controller presented no certificate")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			intermediates := x509.NewCertPool()
			for _, raw := range rawCerts[1:] {
				cert, err := x509.ParseCertificate(raw)
				if err != nil {
					return err
				}
				intermediates.AddCert(cert)
			}
			_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			return err
		},
	}
}
func (c *Client) Report() model.AgentReport {
	r := c.reconcile.Report(c.options.Version)
	if c.options.Updater != nil {
		r.Update = c.options.Updater.Status()
	}
	return r
}
func (c *Client) updateHTTP() *http.Client {
	transport := c.transport.Clone()
	transport.ResponseHeaderTimeout = 60 * time.Second
	return &http.Client{Transport: c.roundTripper(transport), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 20 * time.Minute}
}
func (c *Client) roundTripper(transport *http.Transport) http.RoundTripper {
	if c.signer == nil {
		return transport
	}
	return &challengeSigner{base: transport, id: c.signer.id, key: c.signer.key}
}

// SetEndpoints replaces the discovered set. Manual endpoints come exclusively
// from controller snapshots and must not be included here.
func (c *Client) SetEndpoints(endpoints []model.Endpoint) error {
	if len(endpoints) > model.MaxEndpoints {
		return errors.New("too many endpoints")
	}
	for _, e := range endpoints {
		if e.Source != model.Interface && e.Source != model.Observed {
			return errors.New("discovery cannot publish manual endpoints")
		}
		if err := e.Validate(); err != nil {
			return err
		}
	}
	c.mu.Lock()
	endpoints = discovery.CoalesceEndpoints(c.endpoints, endpoints, time.Now())
	if c.endpointsSet && slices.Equal(c.endpoints, endpoints) {
		c.mu.Unlock()
		return nil
	}
	c.endpoints = endpoints
	c.endpointsSet = true
	c.mu.Unlock()
	select {
	case c.endpointsChanged <- struct{}{}:
	default:
	}
	return nil
}

func (c *Client) registration(ctx context.Context) (*Registration, error) {
	reg, err := c.cache.Registration()
	if err != nil {
		return nil, err
	}
	if reg != nil {
		return reg, nil
	}
	if c.options.EnrollmentToken == "" {
		return c.keyRegistration(ctx)
	}
	csr, err := c.cache.CSR()
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]any{"name": c.options.Name, "csr": csr})
	if err != nil {
		return nil, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, "POST", c.server+"/api/v1/enroll", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	requestID := sha256.Sum256(body)
	req.Header.Set("Idempotency-Key", hex.EncodeToString(requestID[:]))
	req.Header.Set("Authorization", "Bearer "+c.options.EnrollmentToken)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, &unreachableError{fmt.Errorf("enroll: %w", err)}
	}
	defer resp.Body.Close()
	if gatewayFailure(resp.StatusCode) {
		return nil, &unreachableError{fmt.Errorf("enroll: controller unavailable: HTTP %d", resp.StatusCode)}
	}
	if resp.StatusCode != 201 {
		return nil, fmt.Errorf("enrollment rejected: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSnapshotBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxSnapshotBytes {
		return nil, errors.New("enrollment response too large")
	}
	var result struct {
		CA          []byte                 `json:"ca_certificate"`
		Directory   *model.ServerDirectory `json:"servers"`
		AgentID     model.ID               `json:"agent_id"`
		Certificate []byte                 `json:"certificate"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, err
	}
	if expected := c.enrollmentDirectory; expected != nil {
		if result.Directory == nil || result.Directory.ClusterID != expected.ClusterID || !bytes.Equal(result.CA, expected.CA) || !bytes.Equal(result.Directory.CA, expected.CA) {
			return nil, errors.New("enrollment response changed invited cluster identity")
		}
	}
	reg = &Registration{CA: result.CA, Transport: c.options.ServerTransport, Directory: result.Directory, AgentID: result.AgentID, Server: c.server, Certificate: result.Certificate}
	cert, err := c.cache.TLSCertificate(*reg)
	if err != nil {
		return nil, err
	}
	if _, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: c.options.Roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, fmt.Errorf("verify issued agent certificate: %w", err)
	}
	if err := validateDirectory(*reg, reg.Directory); err != nil {
		return nil, err
	}
	if len(reg.CA) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(reg.CA) {
			return nil, errors.New("invalid enrolled CA")
		}
		if _, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			return nil, err
		}
	}
	if err := c.cache.SaveRegistration(*reg); err != nil {
		return nil, err
	}
	c.options.Logger.Info("agent enrolled", "agent_id", reg.AgentID, "server", reg.Server)
	// Do not retain the bearer secret once its one-time purpose has succeeded.
	c.options.EnrollmentToken = ""
	return reg, nil
}

// unreachableError marks a controller that could not be reached, as opposed
// to one that answered and refused.
type unreachableError struct{ err error }

func (e *unreachableError) Error() string { return e.err.Error() }
func (e *unreachableError) Unwrap() error { return e.err }

func controllerUnreachable(err error) bool {
	var u *unreachableError
	return errors.As(err, &u)
}

// gatewayFailure is an HTTPS gateway answering for a controller it cannot reach.
func gatewayFailure(code int) bool {
	return code == http.StatusBadGateway || code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout
}

// startupFallbackAfter bounds how long an Agent without configuration keeps
// trying controllers before it applies its disk fallback.
const startupFallbackAfter = 10 * time.Second

// Run maintains control synchronization until canceled. Reconnect attempts
// never tear down working runtime resources. The disk fallback is applied only
// when no controller can be reached at startup (see restoreFallback).
// A Client instance must have at most one concurrent Run call.
func (c *Client) Run(ctx context.Context) error {
	runStart := time.Now()
	if c.options.EagerFallback && !c.fallbackTried {
		c.fallbackTried = true
		revision, err := c.reconcile.RestoreFallback(ctx)
		if revision != 0 {
			c.options.Logger.Info("running saved configuration until the controller answers", "revision", revision)
		}
		if err != nil {
			c.options.Logger.Warn("saved configuration failed", "error", err)
		}
		c.fallbackRunning = revision != 0
	}
	reg, err := c.registration(ctx)
	for delay := 250 * time.Millisecond; err != nil; delay = min(delay*2, 30*time.Second) {
		// Without a fallback running, exit as before and let the supervisor retry.
		if ctx.Err() != nil || !controllerUnreachable(err) || !c.restoreFallback(ctx, err) {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		c.options.Logger.Warn("controller unreachable; retrying registration", "server", c.server, "error", err)
		timer := time.NewTimer(delay/2 + time.Duration(rand.Int64N(int64(delay/2)+1)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		reg, err = c.registration(ctx)
	}
	runtimeCtx, stopRuntime := context.WithCancel(ctx)
	updates := make(chan model.Snapshot, 1)
	acks := make(chan struct{}, 1)
	workerDone := make(chan struct{})
	go func() { defer close(workerDone); c.applyLoop(runtimeCtx, updates, acks) }()
	defer func() { stopRuntime(); <-workerDone }()
	delay := 250 * time.Millisecond
	for ctx.Err() == nil {
		start := time.Now()
		err := c.connect(ctx, reg.AgentID, updates, acks)
		if ctx.Err() != nil {
			break
		}
		c.options.Logger.Warn("controller disconnected; retaining local configuration", "server", c.server, "error", err)
		if !c.reconcile.Configured() && (len(c.failedTargets) >= len(c.targets(*reg)) || time.Since(runStart) >= startupFallbackAfter) {
			c.restoreFallback(ctx, err)
		}
		if time.Since(start) > time.Minute {
			delay = 250 * time.Millisecond
		}
		wait := delay/2 + time.Duration(rand.Int64N(int64(delay/2)+1))
		if saved, e := c.cache.Registration(); e == nil && saved != nil && len(c.failedTargets) < len(c.targets(*saved)) {
			wait = 50 * time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
		delay = min(delay*2, 30*time.Second)
	}
	return ctx.Err()
}

// restoreFallback applies the disk fallback once, the first time the
// controller is found unreachable before any configuration runs. It reports
// whether a fallback configuration is running.
func (c *Client) restoreFallback(ctx context.Context, cause error) bool {
	if !c.fallbackTried {
		c.fallbackTried = true
		revision, err := c.reconcile.RestoreFallback(ctx)
		if revision != 0 {
			c.options.Logger.Warn("controller unreachable at startup; running cached configuration", "revision", revision, "cause", cause)
		}
		if err != nil {
			c.options.Logger.Error("cached configuration failed", "error", err)
		}
		c.fallbackRunning = revision != 0
	}
	return c.fallbackRunning
}

func (c *Client) connect(parent context.Context, id model.ID, updates chan model.Snapshot, acks chan struct{}) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	target, err := c.selectTarget()
	if err != nil {
		return err
	}
	if renewed, err := c.renewCertificateIfDue(ctx); err != nil {
		c.options.Logger.Warn("agent certificate renewal failed; retrying on the next connection", "server", c.server, "error", err)
	} else if renewed {
		// Present the new certificate on this connection.
		if target, err = c.selectTarget(); err != nil {
			return err
		}
	}
	defer func() { c.failedTargets[target.key] = true }()
	dialCtx, stop := context.WithTimeout(ctx, 4*time.Second)
	conn, resp, err := websocket.Dial(dialCtx, c.server+"/api/v1/agent/control", &websocket.DialOptions{HTTPClient: c.http, Subprotocols: []string{model.ControlSubprotocol}, CompressionMode: websocket.CompressionNoContextTakeover})
	stop()
	if err != nil {
		if resp != nil {
			resp.Body.Close()
		}
		if !target.network {
			c.directDialFailed = true
		}
		return err
	}
	if target.network {
		c.options.Logger.Warn("controller reached through the network", "server", c.server)
	} else {
		// Reconnects start with the direct address; the network path is only
		// taken after it fails again.
		c.directDialFailed = false
		c.lastTarget = target.key
	}
	clear(c.failedTargets)
	if !target.network {
		if err := c.cache.saveLastServer(target.key); err != nil {
			conn.CloseNow()
			return err
		}
	}
	defer conn.CloseNow()
	conn.SetReadLimit(maxSnapshotBytes)
	readerDone := make(chan error, 1)
	// live is whether the controller says someone watches live telemetry,
	// as of its last message on this connection.
	var live atomic.Bool
	go func() { readerDone <- c.readControl(ctx, conn, id, updates, acks, &live) }()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var previous, lastSent model.AgentReport
	var lastReport time.Time
	settling := false
	// The installed routes go to the controller once per route change, and
	// the events after sentEvents with the next full report.
	sentRoutes := ""
	var sentEvents uint64
	// Publish discovery once per connection, including an intentionally empty set.
	if err := c.sendEndpoints(ctx, conn); err != nil {
		conn.CloseNow()
		<-readerDone
		return err
	}
	for {
		force := false
		select {
		case err := <-readerDone:
			return err
		case <-ctx.Done():
			conn.CloseNow()
			<-readerDone
			return ctx.Err()
		case <-c.endpointsChanged:
			if err := c.sendEndpoints(ctx, conn); err != nil {
				conn.CloseNow()
				<-readerDone
				return err
			}
			continue
		case <-acks:
			force = true
		case <-ticker.C:
		}
		if c.options.Updater != nil {
			c.mu.Lock()
			pending := c.pendingUpdate
			c.mu.Unlock()
			if pending != nil {
				client := c.updateHTTP()
				if err := c.options.Updater.Start(*pending, client, c.server); err == nil {
					c.mu.Lock()
					if c.pendingUpdate == pending {
						c.pendingUpdate = nil
					}
					c.mu.Unlock()
				} else {
					client.CloseIdleConnections()
				}
			} else {
				c.options.Updater.Poll(c.updateHTTP, c.server)
			}
		}
		report := c.Report()
		routes := withoutRoutes(&report)
		comparison := previous
		comparison.AppliedRevision = report.AppliedRevision
		events := c.reconcile.Events(sentEvents)
		changed := reportChanged(comparison, report) || len(events) > 0 || live.Load() && metricsChanged(lastSent, report)
		if previous.Version != "" && !changed && !settling && time.Since(lastReport) < idleReportInterval {
			if report.ConfigError == "" && (force || previous.AppliedRevision != report.AppliedRevision) {
				writeCtx, stop := context.WithTimeout(ctx, 10*time.Second)
				err := wsjson.Write(writeCtx, conn, model.ControlMessage{Type: "ack_revision", Ack: &model.RevisionAck{AppliedRevision: report.AppliedRevision}})
				stop()
				if err != nil {
					conn.CloseNow()
					<-readerDone
					return err
				}
			}
			previous = report
			continue
		}
		// Send one final unchanged sample after a change, then report idle
		// metrics and traffic counters every idleReportInterval.
		if !force && !settling && time.Since(lastReport) < idleReportInterval && !changed {
			continue
		}
		out, sent := routedReport(report, routes, sentRoutes)
		out.Events = events
		writeCtx, stop := context.WithTimeout(ctx, 10*time.Second)
		err := wsjson.Write(writeCtx, conn, model.ControlMessage{Type: "ack", Report: &out})
		stop()
		if err != nil {
			conn.CloseNow()
			<-readerDone
			return err
		}
		sentRoutes = sent
		if len(events) > 0 {
			sentEvents = events[len(events)-1].Seq
		}
		previous, lastSent, lastReport = report, report, time.Now()
		settling = changed
	}
}

// idleReportInterval bounds controller traffic for unchanged Agents.
const idleReportInterval = 10 * time.Second

func (c *Client) sendEndpoints(ctx context.Context, conn *websocket.Conn) error {
	c.mu.Lock()
	endpoints := append([]model.Endpoint{}, c.endpoints...)
	set := c.endpointsSet
	c.mu.Unlock()
	if !set {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return wsjson.Write(ctx, conn, model.ControlMessage{Type: "endpoints", Endpoints: endpoints, LinkFeatures: wire.LinkFeatures})
}
func (c *Client) readControl(ctx context.Context, conn *websocket.Conn, id model.ID, updates chan model.Snapshot, acks chan struct{}, live *atomic.Bool) error {
	var received *model.Snapshot
	for {
		var message model.ControlMessage
		readCtx, stop := context.WithTimeout(ctx, 45*time.Second)
		err := wsjson.Read(readCtx, conn, &message)
		stop()
		if err != nil {
			return err
		}
		live.Store(message.Live)
		switch message.Type {
		case "update":
			if message.Update == nil || message.Update.Validate() != nil {
				return errors.New("invalid update request")
			}
			if c.options.Updater != nil {
				c.mu.Lock()
				c.pendingUpdate = message.Update
				c.mu.Unlock()
			}
		case "routes":
			if message.Routes == nil {
				return errors.New("missing live routes")
			}
			if err := c.reconcile.AcceptRoutes(*message.Routes); err != nil {
				return err
			}
		case "config", "config_delta":
			if message.Type == "config_delta" {
				if message.Delta == nil || received == nil {
					return errors.New("baseless configuration delta")
				}
				next, err := message.Delta.Apply(*received)
				if err != nil {
					return err
				}
				message.Snapshot = &next
			}
			if message.Snapshot == nil {
				return errors.New("controller omitted snapshot")
			}
			// A controller before route mode was removed may still send it:
			// it is off, not a reason to refuse the whole configuration.
			if n := message.Snapshot.RetireRouteGateways(); n > 0 {
				c.options.Logger.Warn("the controller sent advertised subnets in gateway mode route, which this Agent no longer has: they are off", "subnets", n, "revision", message.Snapshot.Revision)
			}
			if err := message.Snapshot.Validate(id); err != nil {
				return fmt.Errorf("invalid controller snapshot: %w", err)
			}
			if err := c.cache.SaveDirectory(message.Snapshot.Servers, c.options.Roots); err != nil {
				return err
			}
			received = message.Snapshot
			// Coalesce queued revisions, never the currently applying revision.
			select {
			case <-updates:
			default:
			}
			select {
			case updates <- *message.Snapshot:
			case <-ctx.Done():
				return ctx.Err()
			}
		case "heartbeat":
			select {
			case acks <- struct{}{}:
			default:
			}
		case "error":
			return fmt.Errorf("controller error: %.4096s", strings.TrimSpace(message.Error))
		default:
			return fmt.Errorf("unknown controller message %q", message.Type)
		}
	}
}

// Configuration application has the lifetime of Run, not a control connection.
// A controller outage cannot cancel a staged local update or its retry timer.
func (c *Client) applyLoop(ctx context.Context, updates chan model.Snapshot, acks chan struct{}) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		var snapshot model.Snapshot
		select {
		case <-ctx.Done():
			return
		case snapshot = <-updates:
		case <-ticker.C:
			desired, _, err := c.cache.Snapshots()
			if err != nil {
				c.options.Logger.Error("read desired configuration", "error", err)
				continue
			}
			report := c.Report()
			if desired == nil || report.AppliedRevision == desired.Revision && report.ConfigError == "" {
				continue
			}
			snapshot = *desired
		}
		if err := c.reconcile.Accept(ctx, snapshot); err != nil {
			c.options.Logger.Error("configuration rejected", "revision", snapshot.Revision, "error", err)
		}
		select {
		case acks <- struct{}{}:
		default:
		}
	}
}

func (c *Client) selectTarget() (controlTarget, error) {
	reg, err := c.cache.Registration()
	if err != nil {
		return controlTarget{}, err
	}
	if reg == nil {
		return controlTarget{}, errors.New("missing registration")
	}
	list := c.targets(*reg)
	if len(list) == 0 {
		return controlTarget{}, errors.New("no controller endpoints in local directory")
	}
	var selected *controlTarget
	for i := range list {
		if list[i].key == c.lastTarget && !c.failedTargets[list[i].key] {
			selected = &list[i]
			break
		}
	}
	if selected == nil {
		for i := range list {
			if !c.failedTargets[list[i].key] {
				selected = &list[i]
				break
			}
		}
	}
	if selected == nil {
		clear(c.failedTargets)
		selected = &list[0]
	}
	var certificates []tls.Certificate
	if !reg.KeyOnly() {
		cert, err := c.cache.TLSCertificate(*reg)
		if err != nil {
			return controlTarget{}, err
		}
		certificates = []tls.Certificate{cert}
	}
	roots := c.options.Roots
	if len(reg.CA) > 0 {
		roots = x509.NewCertPool()
		roots.AppendCertsFromPEM(reg.CA)
	}
	c.signer = nil
	gateway := selected.transport == "https" || selected.transport == "wss" && selected.origin == c.configuredServer
	ca := reg.CA
	if len(ca) == 0 {
		ca = c.options.CA
	}
	key := transportKey(selected.transport, selected.origin, selected.tlsName, gateway, ca, certificates)
	if key != "" && selected.network {
		key += "/network"
	}
	if key != "" && key == c.transportKey {
		// The same entrance, carrier and identities as the transport that
		// registered: keep its connection instead of opening another tunnel.
		c.transport.TLSHandshakeTimeout, c.transport.ResponseHeaderTimeout, c.transport.MaxIdleConnsPerHost = 3*time.Second, 4*time.Second, 2
		if reg.KeyOnly() {
			c.signer = &challengeSigner{id: reg.AgentID, key: c.cache.PrivateKey()}
		}
		c.http.Transport = c.roundTripper(c.transport)
		c.server = selected.origin
		return *selected, nil
	}
	c.transport.CloseIdleConnections()
	if c.spare != nil {
		c.spare.close()
		c.spare = nil
	}
	c.transportKey = key
	dial := observed(c.options.ControllerAddress, controlcarrier.DialContext(selected.transport, roots, selected.tlsName))
	if gateway {
		// The configured entrance is a gateway: the outer TLS is the
		// gateway's own certificate, and the controller is verified above
		// the tunnel by its pinned CA below.
		c.spare = newSpareDialer(observed(c.options.ControllerAddress, controlcarrier.GatewayDialContext(selected.transport, c.options.GatewayRoots)))
		dial = c.spare.DialContext
	}
	if selected.network {
		// The same address, carrier and TLS, carried through the network.
		direct, through := dial, c.options.NetworkDial
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			return direct(sockets.WithNetwork(ctx, through), network, address)
		}
	}
	inner := &tls.Config{RootCAs: roots, Certificates: certificates, ServerName: selected.tlsName, MinVersion: tls.VersionTLS13}
	if tunnelTransport(selected.transport) {
		// Behind a tunnel the entrance name is never the controller name;
		// pin the controller by chain and keep only its TLS name as SNI.
		inner = pinnedTLSConfig(roots, selected.tlsName)
		inner.Certificates = certificates
	}
	c.transport = &http.Transport{TLSClientConfig: inner, DialContext: dial, TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 4 * time.Second, MaxIdleConnsPerHost: 2}
	if reg.KeyOnly() {
		// Without a certificate the Agent proves its key per request.
		c.signer = &challengeSigner{id: reg.AgentID, key: c.cache.PrivateKey()}
	}
	c.http.Transport = c.roundTripper(c.transport)
	c.server = selected.origin
	return *selected, nil
}

// transportKey names the inputs of a control transport, or "" when the CA
// behind its roots is not known, which never matches.
func transportKey(kind, origin, tlsName string, gateway bool, ca []byte, certificates []tls.Certificate) string {
	if len(ca) == 0 {
		return ""
	}
	h := sha256.New()
	for _, field := range []string{kind, origin, tlsName, strconv.FormatBool(gateway), string(ca)} {
		h.Write([]byte(field))
		h.Write([]byte{0})
	}
	for _, cert := range certificates {
		for _, der := range cert.Certificate {
			h.Write(der)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}
