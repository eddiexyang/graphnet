package control

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/eddiexyang/graphnet/internal/discovery"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/routing"
	"github.com/eddiexyang/graphnet/internal/store"
)

func (s *Server) notify() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.watchers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// authenticatedAgent accepts a verified client certificate on direct TLS, or a
// signed challenge on plaintext forwarded by a TLS-terminating gateway.
func (s *Server) authenticatedAgent(r *http.Request) (model.ID, error) {
	id, pub, err := s.requestAgent(r)
	if err != nil {
		return "", err
	}
	state, err := s.db.Read()
	if err != nil {
		return "", err
	}
	for _, a := range state.Agents {
		if a.ID == id && !a.Revoked && pub.Equal(ed25519.PublicKey(a.PublicKey)) {
			return id, nil
		}
	}
	return "", errors.New("unknown or revoked agent")
}

// requestAgent accepts a verified client certificate, or a signed challenge
// when no certificate is presented: behind a TLS-terminating gateway, or from
// an Agent registered by public key, which has no certificate.
func (s *Server) requestAgent(r *http.Request) (model.ID, ed25519.PublicKey, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return s.signedAgent(r)
	}
	if len(r.TLS.VerifiedChains) == 0 {
		return "", nil, errors.New("client certificate required")
	}
	cert := r.TLS.PeerCertificates[0]
	id := model.ID(cert.Subject.CommonName)
	if err := id.Validate(); err != nil {
		return "", nil, err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return "", nil, errors.New("invalid certificate key")
	}
	return id, pub, nil
}

func (s *Server) agentControl(w http.ResponseWriter, r *http.Request) {
	id, err := s.authenticatedAgent(r)
	if err != nil {
		fail(w, 401, "valid agent certificate required")
		return
	}
	// The upgraded connection has its own per-message deadlines. Clear the
	// HTTP server's request deadlines before handing it to the WebSocket layer.
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Time{}); err != nil {
		s.internal(w, err)
		return
	}
	if err := rc.SetWriteDeadline(time.Time{}); err != nil {
		s.internal(w, err)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{model.ControlSubprotocol}, CompressionMode: websocket.CompressionNoContextTakeover})
	if err != nil {
		return
	}
	if conn.Subprotocol() != model.ControlSubprotocol {
		conn.Close(websocket.StatusProtocolError, "control subprotocol required")
		return
	}
	conn.SetReadLimit(maxBody)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	changed := make(chan struct{}, 1)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.log.Info("closed an Agent's control connection", "agent_id", id, "reason", "the controller is shutting down")
		conn.CloseNow()
		return
	}
	s.streamWG.Add(1)
	old := s.streams[id]
	s.streams[id] = conn
	s.watchers[changed] = true
	s.statuses[id] = model.AgentStatus{AgentID: id, Connected: true, LastSeen: time.Now(), ReportEpoch: model.NewID()}
	s.mu.Unlock()
	defer s.streamWG.Done()
	if old != nil {
		old.CloseNow()
	}
	// reason says why the connection ends, for the log.
	var reason error
	defer func() {
		conn.CloseNow()
		s.mu.Lock()
		replaced := s.streams[id] != conn
		delete(s.watchers, changed)
		if !replaced {
			delete(s.streams, id)
			status := s.statuses[id]
			status.Connected = false
			s.statuses[id] = status
		}
		s.mu.Unlock()
		s.logClosed(id, reason, replaced)
	}()
	done := make(chan error, 1)
	go func() { done <- s.readAgent(ctx, conn, id) }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var sentUpdate model.ID
	var last uint64
	var snapshot model.Snapshot
	var routeHash string
	var lastUp map[routing.EdgeKey]bool
	var lastWrite time.Time
	// sentLive is what the Agent was last told of live telemetry viewers.
	sentLive := false
	first := true
	for {
		state, err := s.db.Read()
		if err != nil {
			reason = fmt.Errorf("read the configuration: %w", err)
			conn.CloseNow()
			<-done
			return
		}
		message := model.ControlMessage{Type: "heartbeat"}
		if first || state.Revision != last {
			previous := snapshot
			snapshot, err = routing.Compile(state, id)
			if err != nil {
				reason = fmt.Errorf("compile the Agent's configuration: %w", err)
				conn.CloseNow()
				<-done
				return
			}
			message.Type = "config"
			message.Snapshot = &snapshot
			if !first {
				if delta := model.EndpointDeltaFrom(previous, snapshot); delta != nil {
					message.Type, message.Delta, message.Snapshot = "config_delta", delta, nil
				}
			}
			last = snapshot.Revision
			first = false
			routeHash = ""
		} else {
			s.mu.Lock()
			ack := s.statuses[id].AppliedRevision
			s.mu.Unlock()
			if ack == state.Revision {
				up := routing.Availability(state, s.telemetry(state), time.Now())
				if routeHash == "" || !maps.Equal(up, lastUp) {
					lastUp = up
					routes := routing.LiveRoutes(state, snapshot, up)
					if hash := routes.Hash(); hash != routeHash {
						message.Type, message.Routes = "routes", &routes
						routeHash = hash
					}
				}
			}
		}
		if message.Type == "heartbeat" {
			s.mu.Lock()
			capable := s.statuses[id].Update != nil && s.statuses[id].Update.Managed
			s.mu.Unlock()
			if capable {
				for _, a := range state.Agents {
					if a.ID == id && !a.Revoked && a.Update != nil && a.Update.ID != sentUpdate {
						message.Type, message.Update = "update", a.Update
						sentUpdate = a.Update.ID
						break
					}
				}
			}
		}
		s.mu.Lock()
		message.Live = s.eventCount > 0
		s.mu.Unlock()
		if message.Type != "heartbeat" || time.Since(lastWrite) >= 15*time.Second || message.Live != sentLive {
			writeCtx, stop := context.WithTimeout(ctx, 10*time.Second)
			err = wsjson.Write(writeCtx, conn, message)
			stop()
			if err != nil {
				reason = fmt.Errorf("send %s: %w", message.Type, err)
				conn.CloseNow()
				<-done
				return
			}
			lastWrite, sentLive = time.Now(), message.Live
		}
		select {
		case reason = <-done:
			return
		case <-ctx.Done():
			reason = fmt.Errorf("the request ended: %w", context.Cause(ctx))
			conn.CloseNow()
			<-done
			return
		case <-changed:
		case <-ticker.C:
		}
	}
}

func (s *Server) readAgent(ctx context.Context, conn *websocket.Conn, id model.ID) error {
	for {
		var message model.ControlMessage
		readCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		err := wsjson.Read(readCtx, conn, &message)
		cancel()
		if err != nil {
			return err
		}
		fullReport := message.Type == "ack"
		if message.Type == "ack_revision" {
			if message.Ack == nil {
				return errors.New("missing revision acknowledgement")
			}
			s.mu.Lock()
			status := s.statuses[id]
			s.mu.Unlock()
			if status.Version == "" || status.ConfigError != "" || message.Ack.AppliedRevision < status.AppliedRevision {
				return errors.New("revision acknowledgement needs a valid full report")
			}
			report := status.AgentReport
			report.AppliedRevision = message.Ack.AppliedRevision
			report.Links = slices.Clone(report.Links)
			if report.LinkState != nil {
				ls := *report.LinkState
				ls.Revision = report.AppliedRevision
				report.LinkState = &ls
			}
			message.Type, message.Report = "ack", &report
		}
		switch message.Type {
		case "ack":
			if message.Report == nil {
				return errors.New("missing agent report")
			}
			state, err := s.db.Read()
			if err != nil {
				return err
			}
			snapshot, err := routing.Compile(state, id)
			if err != nil {
				return err
			}
			// Endpoint discovery changes revisions without changing live sessions.
			// Keep still-admitted health reports while configuration catches up;
			// clearing all links here would spuriously withdraw healthy paths.
			if message.Report.AppliedRevision < snapshot.Revision {
				allowed := map[[2]model.ID]model.Edge{}
				for _, n := range snapshot.Networks {
					for _, p := range n.Peers {
						allowed[[2]model.ID{n.ID, p.Edge.ID}] = p.Edge
					}
				}
				links := message.Report.Links[:0]
				for _, l := range message.Report.Links {
					if e, ok := allowed[[2]model.ID{l.NetworkID, l.EdgeID}]; ok && slices.Contains(e.Transports, l.Transport) {
						links = append(links, l)
					}
				}
				message.Report.Links = links
				if old := message.Report.Telemetry; old != nil {
					filtered := *old
					filtered.Links = nil
					for _, v := range old.Links {
						if e, ok := allowed[[2]model.ID{v.NetworkID, v.EdgeID}]; ok && slices.Contains(e.Transports, v.Transport) {
							filtered.Links = append(filtered.Links, v)
						}
					}
					message.Report.Telemetry = &filtered
				}
			}
			// Telemetry that does not check out is dropped, not the
			// connection: configuration, routes and updates keep reaching
			// the Agent.
			if t := message.Report.Telemetry; t != nil {
				var problems []string
				message.Report.Telemetry, problems = cleanTelemetry(t, snapshotEdges(snapshot))
				for _, problem := range problems {
					s.reportErrors.Add(1)
					s.warnTelemetry(id, problem)
				}
			}
			if err := validateReport(snapshot, *message.Report); err != nil {
				s.reportErrors.Add(1)
				return err
			}
			s.mu.Lock()
			if s.streams[id] == conn {
				now := time.Now()
				status := s.statuses[id]
				status.Connected, status.LastSeen = true, now
				if fullReport {
					status.ReportedAt = now
					s.recordMetricsLocked(id, *message.Report, now)
				}
				message.Report.LinkState = keepRoutes(status.LinkState, message.Report.LinkState)
				events := retainEvents(status.Events, message.Report.Events)
				status.AgentReport = *message.Report
				status.Events = events
				s.statuses[id] = status
			}
			s.mu.Unlock()
		case "endpoints":
			if err := s.updateEndpoints(id, message.Endpoints, message.LinkFeatures); err != nil && !errors.Is(err, store.ErrUnavailable) && !errors.Is(err, store.ErrConflict) {
				return err
			}
		default:
			return fmt.Errorf("unknown control message %q", message.Type)
		}
	}
}

func validateReport(snapshot model.Snapshot, report model.AgentReport) error {
	if u := report.Update; u != nil {
		if len(u.Service) > 80 || len(u.OS) > 16 || len(u.Arch) > 16 || len(u.Version) > 128 || len(u.Error) > 4096 {
			return errors.New("invalid updater telemetry")
		}
		if u.RequestID != "" {
			if err := u.RequestID.Validate(); err != nil {
				return err
			}
		}
		switch u.Phase {
		case "", "downloading", "installing", "succeeded", "failed":
		default:
			return errors.New("invalid update phase")
		}
	}

	if report.AppliedRevision > snapshot.Revision || len(report.RoutingHash) > 64 || len(report.Version) > 128 || len(report.ConfigError) > 4096 || len(report.RuntimeError) > 4096 || len(report.Links) > 4096 {
		return errors.New("invalid agent report")
	}
	if report.Resources != nil {
		if err := report.Resources.Validate(); err != nil {
			return err
		}
	}
	if len(report.Events) > model.MaxReportedEvents {
		return errors.New("too many events")
	}
	for _, e := range report.Events {
		if len(e.Kind) > 32 || len(e.LinkID) > 128 || len(e.Reason) > 256 || e.Transport != "" && !e.Transport.Valid() {
			return errors.New("invalid event")
		}
	}
	if err := validateRoutes(snapshot, report.LinkState); err != nil {
		return err
	}
	edges := snapshotEdges(snapshot)
	active := map[[2]model.ID]bool{}
	links := map[string]bool{}
	for _, link := range report.Links {
		key := [2]model.ID{link.NetworkID, link.EdgeID}
		edge, ok := edges[key]
		if !ok || !slices.Contains(edge.Transports, link.Transport) || len(link.LinkID) == 0 || len(link.LinkID) > 128 || len(link.CandidateID) > 256 || len(link.Remote) > 2048 || len(link.Local) > 2048 || len(link.ObservedLocal) > 2048 || links[link.LinkID] {
			return errors.New("invalid link identity")
		}
		links[link.LinkID] = true
		if math.IsNaN(link.RTTMillis) || math.IsInf(link.RTTMillis, 0) || link.RTTMillis < 0 || math.IsNaN(link.Loss) || link.Loss < 0 || link.Loss > 1 {
			return errors.New("invalid link metrics")
		}
		if link.Active {
			if active[key] || (!link.Healthy && !link.Unhealthy) {
				return errors.New("invalid active link")
			}
			active[key] = true
		}
	}
	return nil
}

func isLinkLocalEndpoint(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && ip.Unmap().IsLinkLocalUnicast()
}

func (s *Server) updateEndpoints(id model.ID, endpoints []model.Endpoint, features uint64) error {
	if len(endpoints) > model.MaxEndpoints {
		return errors.New("too many endpoints")
	}
	filtered := make([]model.Endpoint, 0, len(endpoints))
	for _, e := range endpoints {
		if e.Source != model.Interface && e.Source != model.Observed {
			return errors.New("agent cannot change manual endpoints")
		}
		if err := e.Validate(); err != nil {
			return err
		}
		if e.Source == model.Interface && isLinkLocalEndpoint(e.URL) {
			continue
		}
		filtered = append(filtered, e)
	}
	endpoints = filtered
	for range 8 {
		state, err := s.db.Read()
		if err != nil {
			return err
		}
		_, err = s.db.Update(state.Revision, func(state *model.State) error {
			for i := range state.Agents {
				a := &state.Agents[i]
				if a.ID != id {
					continue
				}
				if a.Revoked {
					return errors.New("agent revoked")
				}
				combined := discovery.CoalesceEndpoints(a.Endpoints, endpoints, time.Now())
				for _, e := range a.Endpoints {
					if e.Source == model.Manual {
						combined = append(combined, e)
					}
				}
				if reflect.DeepEqual(a.Endpoints, combined) && a.LinkFeatures == features {
					return errUnchanged
				}
				a.Endpoints, a.LinkFeatures = combined, features
				return nil
			}
			return errNotFound
		})
		if errors.Is(err, errUnchanged) {
			return nil
		}
		if errors.Is(err, store.ErrConflict) {
			continue
		}
		if err == nil {
			s.notify()
		}
		return err
	}
	return store.ErrConflict
}

var errUnchanged = errors.New("unchanged endpoints")

func (s *Server) getTelemetry(w http.ResponseWriter, r *http.Request) {
	state, err := s.db.Read()
	if err != nil {
		s.internal(w, err)
		return
	}
	respond(w, 200, s.telemetry(state))
}

// telemetry copies shared reports before HTTP writes and suppresses runtime
// paths that no longer belong to desired topology. Offline metrics are historical.
func (s *Server) telemetry(state model.State) []model.AgentStatus {
	allowed := map[model.ID]map[[2]model.ID]bool{}
	for _, n := range state.Networks {
		agents := map[model.ID]model.ID{}
		for _, node := range n.Nodes {
			agents[node.ID] = node.AgentID
		}
		for _, edge := range n.EffectiveEdges() {
			if !edge.Enabled {
				continue
			}
			for _, node := range []model.ID{edge.A, edge.B} {
				id := agents[node]
				if allowed[id] == nil {
					allowed[id] = map[[2]model.ID]bool{}
				}
				allowed[id][[2]model.ID{n.ID, edge.ID}] = true
			}
		}
	}
	remote := map[model.ID]model.AgentStatus{}
	if s.cluster != nil {
		for _, status := range s.cluster.RemoteAgents() {
			if status.LastSeen.After(remote[status.AgentID].LastSeen) {
				remote[status.AgentID] = status
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	statuses := make([]model.AgentStatus, 0, len(state.Agents))
	for _, a := range state.Agents {
		status := s.statuses[a.ID]
		if candidate := remote[a.ID]; candidate.LastSeen.After(status.LastSeen) {
			status = candidate
		}
		status.AgentID = a.ID
		status.Resources = status.Resources.Clone()
		if a.Revoked || time.Since(status.LastSeen) > 45*time.Second {
			status.Connected = false
		}
		links := []model.LinkStatus{}
		for _, link := range status.Links {
			if !allowed[a.ID][[2]model.ID{link.NetworkID, link.EdgeID}] {
				continue
			}
			if !status.Connected {
				if link.State == model.LinkDialing || link.State == model.LinkHandshaking {
					continue
				}
				link.Healthy, link.Unhealthy, link.Active = false, false, false
				link.State, link.Reason = "", model.LinkReason{}
			}
			links = append(links, link)
		}
		status.Links = links
		statuses = append(statuses, status)
	}
	return statuses
}

// Close terminates browser streams and hijacked Agent connections before the
// database is closed.
func (s *Server) Close() {
	s.mu.Lock()
	if !s.closed {
		close(s.done)
	}
	s.closed = true
	conns := make([]*websocket.Conn, 0, len(s.streams))
	for _, conn := range s.streams {
		conns = append(conns, conn)
	}
	s.mu.Unlock()
	for _, conn := range conns {
		conn.CloseNow()
	}
	s.streamWG.Wait()
	s.geoip.Close()
}

// keepRoutes gives a report without routes those of the previous report,
// when they describe the same routes: an Agent sends them only when they
// change.
func keepRoutes(old, next *model.LinkStateReport) *model.LinkStateReport {
	if next == nil || next.Routes != nil || old == nil || old.RouteHash != next.RouteHash {
		return next
	}
	kept := *next
	kept.Routes = old.Routes
	return &kept
}

// validateRoutes admits reported routes whose Networks are the Agent's and
// whose Nodes are members of them, at most one route per member.
func validateRoutes(snapshot model.Snapshot, ls *model.LinkStateReport) error {
	if ls == nil || ls.Routes == nil {
		return nil
	}
	members := map[model.ID]map[model.ID]bool{}
	for _, n := range snapshot.Networks {
		nodes := map[model.ID]bool{n.Self.ID: true}
		for _, d := range n.Directory {
			nodes[d.NodeID] = true
		}
		members[n.ID] = nodes
	}
	for network, routes := range ls.Routes {
		nodes, ok := members[network]
		if !ok || len(routes) > len(nodes) {
			return errors.New("invalid reported routes")
		}
		for _, r := range routes {
			if !nodes[r.Destination] || !nodes[r.NextHop] || len(r.Alternates) >= len(nodes) {
				return errors.New("invalid reported route")
			}
			for _, a := range r.Alternates {
				if !nodes[a] {
					return errors.New("invalid reported route")
				}
			}
		}
	}
	return nil
}

// retainEvents adds to kept the reported events newer than its last, and
// keeps the latest model.MaxRetainedEvents. An Agent sends its events again
// on a new connection, numbered from its start; a restarted Agent numbers
// from 1 again but later in time.
func retainEvents(kept, reported []model.AgentEvent) []model.AgentEvent {
	out := slices.Clone(kept)
	for _, e := range reported {
		if n := len(out); n > 0 {
			last := out[n-1]
			if e.At.Before(last.At) || e.At.Equal(last.At) && e.Seq <= last.Seq {
				continue
			}
		}
		out = append(out, e)
	}
	if len(out) > model.MaxRetainedEvents {
		out = out[len(out)-model.MaxRetainedEvents:]
	}
	return out
}

// logClosed records why the controller closed, or saw the end of, an
// Agent's control connection: at Info when the Agent went away or opened a
// newer one, at Warn when the controller ended it.
func (s *Server) logClosed(id model.ID, reason error, replaced bool) {
	switch {
	case replaced:
		s.log.Info("closed an Agent's control connection", "agent_id", id, "reason", "the Agent opened a newer one")
	case reason == nil:
		s.log.Info("an Agent's control connection ended", "agent_id", id)
	case websocket.CloseStatus(reason) != -1 || errors.Is(reason, io.EOF) || errors.Is(reason, context.Canceled):
		s.log.Info("an Agent's control connection ended", "agent_id", id, "reason", reason.Error())
	default:
		s.log.Warn("closed an Agent's control connection", "agent_id", id, "reason", reason.Error())
	}
}
