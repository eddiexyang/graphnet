package edge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/testutil"
	"github.com/eddiexyang/graphnet/internal/wire"
)

func TestUDPPunchAcrossPortRestrictedConeAndBlockAllFirewall(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	_, keyA, _ := ed25519.GenerateKey(rand.Reader)
	_, keyB, _ := ed25519.GenerateKey(rand.Reader)

	gotA := make(chan []byte, 4)
	gotB := make(chan []byte, 4)
	mA, err := New(ctx, keyA, "127.0.0.1", 0, receiveEach(func(_ context.Context, _ model.ID, data []byte) error {
		select {
		case gotA <- bytes.Clone(data):
		default:
		}
		return nil
	}), zeroHeaders{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer mA.Close()

	mB, err := New(ctx, keyB, "127.0.0.1", 0, receiveEach(func(_ context.Context, _ model.ID, data []byte) error {
		select {
		case gotB <- bytes.Clone(data):
		default:
		}
		return nil
	}), zeroHeaders{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer mB.Close()

	// A is behind a strict Port-Restricted Cone NAT (3s pinhole TTL).
	// B is behind a block-all conntrack firewall (only accepts replies after B sends to A).
	wanA, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wanA.Close()
	lanA, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lanA.Close()
	wanB, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wanB.Close()
	lanB, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lanB.Close()

	localA := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(mA.Port())}
	localB := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(mB.Port())}
	wanAddrA := wanA.LocalAddr().(*net.UDPAddr)
	wanAddrB := wanB.LocalAddr().(*net.UDPAddr)

	var aMu sync.Mutex
	aAllowed := map[string]time.Time{}
	var bMu sync.Mutex
	bAllowed := map[string]bool{}

	// A <-> wanA <-> wanB <-> B
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, _, err := lanA.ReadFrom(buf)
			if err != nil {
				return
			}
			aMu.Lock()
			aAllowed[wanAddrB.String()] = time.Now().Add(3 * time.Second)
			aMu.Unlock()
			_, _ = wanA.WriteTo(buf[:n], wanAddrB)
		}
	}()
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, from, err := wanA.ReadFrom(buf)
			if err != nil {
				return
			}
			aMu.Lock()
			exp, ok := aAllowed[from.String()]
			aMu.Unlock()
			if !ok || time.Now().After(exp) {
				continue
			}
			_, _ = lanA.WriteTo(buf[:n], localA)
		}
	}()
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, _, err := lanB.ReadFrom(buf)
			if err != nil {
				return
			}
			bMu.Lock()
			bAllowed[wanAddrA.String()] = true
			bMu.Unlock()
			_, _ = wanB.WriteTo(buf[:n], wanAddrA)
		}
	}()
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, from, err := wanB.ReadFrom(buf)
			if err != nil {
				return
			}
			bMu.Lock()
			ok := bAllowed[from.String()]
			bMu.Unlock()
			if !ok {
				continue
			}
			_, _ = lanB.WriteTo(buf[:n], localB)
		}
	}()

	netID := testutil.ID(1)
	nodeA := testutil.ID(21)
	nodeB := testutil.ID(22)
	edgeID := testutil.ID(31)

	dir := []model.Destination{
		{NodeID: nodeA, Address: netip.MustParseAddr("10.99.0.1"), Client: true, Index: 1},
		{NodeID: nodeB, Address: netip.MustParseAddr("10.99.0.2"), Index: 2},
	}
	snapA := func(rev uint64) model.Snapshot {
		return model.Snapshot{
			Schema:     model.SchemaVersion,
			Revision:   rev,
			AgentID:    testutil.ID(11),
			ListenPort: mA.Port(),
			Endpoints: []model.Endpoint{
				{ID: testutil.ID(41), Transport: model.UDP, Source: model.Observed, URL: "udp://" + lanB.LocalAddr().String(), ExpiresAt: time.Now().Add(2 * time.Minute)},
			},
			Networks: []model.NetworkConfig{{
				ID: netID, Name: "net", CIDR: netip.MustParsePrefix("10.99.0.0/24"), MTU: 1280, Cipher: model.AES128GCM,
				Self:      model.Node{ID: nodeA, AgentID: testutil.ID(11), Name: "A", Address: netip.MustParseAddr("10.99.0.1"), Client: true},
				Directory: dir,
				Peers: []model.Peer{{
					Node:      model.Node{ID: nodeB, AgentID: testutil.ID(12), Name: "B", Address: netip.MustParseAddr("10.99.0.2")},
					PublicKey: keyB.Public().(ed25519.PublicKey),
					Endpoints: []model.Endpoint{
						{ID: testutil.ID(42), Transport: model.UDP, Source: model.Manual, URL: "udp://" + lanA.LocalAddr().String()},
					},
					Edge: model.Edge{ID: edgeID, A: nodeA, B: nodeB, Weight: 10, Enabled: true, Transports: []model.Transport{model.UDP}, Methods: model.ConnectionMethods{HolePunch: true}},
				}},
			}},
		}
	}
	snapB := func(rev uint64, withA bool) model.Snapshot {
		var peers []model.Peer
		if withA {
			peers = []model.Peer{{
				Node:      model.Node{ID: nodeA, AgentID: testutil.ID(11), Name: "A", Address: netip.MustParseAddr("10.99.0.1"), Client: true},
				PublicKey: keyA.Public().(ed25519.PublicKey),
				Endpoints: []model.Endpoint{
					{ID: testutil.ID(41), Transport: model.UDP, Source: model.Observed, URL: "udp://" + lanB.LocalAddr().String(), ExpiresAt: time.Now().Add(2 * time.Minute)},
				},
				Edge: model.Edge{ID: edgeID, A: nodeA, B: nodeB, Weight: 10, Enabled: true, Transports: []model.Transport{model.UDP}, Methods: model.ConnectionMethods{HolePunch: true}},
			}}
		}
		return model.Snapshot{
			Schema:     model.SchemaVersion,
			Revision:   rev,
			AgentID:    testutil.ID(12),
			ListenPort: mB.Port(),
			Endpoints: []model.Endpoint{
				{ID: testutil.ID(42), Transport: model.UDP, Source: model.Manual, URL: "udp://" + lanA.LocalAddr().String()},
			},
			Networks: []model.NetworkConfig{{
				ID: netID, Name: "net", CIDR: netip.MustParsePrefix("10.99.0.0/24"), MTU: 1280, Cipher: model.AES128GCM,
				Self:      model.Node{ID: nodeB, AgentID: testutil.ID(12), Name: "B", Address: netip.MustParseAddr("10.99.0.2")},
				Directory: dir,
				Peers:     peers,
			}},
		}
	}

	if err := mA.Apply(snapA(1)); err != nil {
		t.Fatal(err)
	}
	// B initially does not have A's STUN endpoint yet.
	if err := mB.Apply(snapB(1, false)); err != nil {
		t.Fatal(err)
	}

	// Wait past A's first 10s dial timeout so A would previously be in long
	// backoff and let its 3s PR-cone pinhole expire.
	time.Sleep(11 * time.Second)

	// Now B learns A's STUN endpoint and dials via lanB -> wanB -> wanA -> A.
	if err := mB.Apply(snapB(2, true)); err != nil {
		t.Fatal(err)
	}

	payloadA := make([]byte, wire.OverlayHeaderSize+16)
	copy(payloadA[wire.OverlayHeaderSize:], "from-A")
	payloadB := make([]byte, wire.OverlayHeaderSize+16)
	copy(payloadB[wire.OverlayHeaderSize:], "from-B")

	deadline := time.Now().Add(6 * time.Second)
	for {
		if err := mA.Send(ctx, netID, nodeB, payloadA); err == nil {
			if err := mB.Send(ctx, netID, nodeA, payloadB); err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("UDP punch failed to connect across PR-cone NAT + block-all firewall: A=%+v B=%+v", mA.Report(), mB.Report())
		}
		time.Sleep(50 * time.Millisecond)
	}
	select {
	case msg := <-gotB:
		if !bytes.Equal(msg, payloadA) {
			t.Fatalf("B received %x, want %x", msg, payloadA)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("B did not receive packet from A")
	}
	select {
	case msg := <-gotA:
		if !bytes.Equal(msg, payloadB) {
			t.Fatalf("A received %x, want %x", msg, payloadB)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("A did not receive packet from B")
	}
}

func TestTCPPunchIgnoresDirectDialStarvation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Create 8 stalling TCP listeners that accept connections and never send
	// GraphNet hellos, saturating all normal Direct dial slots for 12s.
	var stalledEndpoints []model.Endpoint
	for i := range 8 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				t.Cleanup(func() { c.Close() })
			}
		}()
		stalledEndpoints = append(stalledEndpoints, model.Endpoint{
			ID:        testutil.ID(60 + i),
			Transport: model.TCP,
			Source:    model.Manual,
			URL:       "tcp://" + ln.Addr().String(),
		})
	}

	_, keyA, _ := ed25519.GenerateKey(rand.Reader)
	_, keyB, _ := ed25519.GenerateKey(rand.Reader)
	gotB := make(chan []byte, 4)
	mA, err := New(ctx, keyA, "127.0.0.1", 0, receiveEach(func(context.Context, model.ID, []byte) error { return nil }), zeroHeaders{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer mA.Close()
	mB, err := New(ctx, keyB, "127.0.0.1", 0, receiveEach(func(_ context.Context, _ model.ID, data []byte) error {
		select {
		case gotB <- bytes.Clone(data):
		default:
		}
		return nil
	}), zeroHeaders{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer mB.Close()

	netID := testutil.ID(1)
	nodeA := testutil.ID(21)
	nodeB := testutil.ID(22)
	edgeID := testutil.ID(31)

	epA := model.Endpoint{ID: testutil.ID(41), Transport: model.TCP, Source: model.Observed, URL: fmt.Sprintf("tcp://127.0.0.1:%d", mA.Port()), ExpiresAt: time.Now().Add(2 * time.Minute)}
	epB := model.Endpoint{ID: testutil.ID(42), Transport: model.TCP, Source: model.Manual, URL: fmt.Sprintf("tcp://127.0.0.1:%d", mB.Port())}

	dir := []model.Destination{
		{NodeID: nodeA, Address: netip.MustParseAddr("10.99.0.1"), Client: true, Index: 1},
		{NodeID: nodeB, Address: netip.MustParseAddr("10.99.0.2"), Index: 2},
	}
	// A has 8 stalling Direct endpoints + 1 Punch endpoint to B.
	aPeersEndpoints := append([]model.Endpoint{}, stalledEndpoints...)
	aPeersEndpoints = append(aPeersEndpoints, epB)
	if err := mA.Apply(model.Snapshot{
		Schema: model.SchemaVersion, Revision: 1, AgentID: testutil.ID(11), ListenPort: mA.Port(),
		Endpoints: []model.Endpoint{epA},
		Networks: []model.NetworkConfig{{
			ID: netID, Name: "net", CIDR: netip.MustParsePrefix("10.99.0.0/24"), MTU: 1280, Cipher: model.AES128GCM,
			Self:      model.Node{ID: nodeA, AgentID: testutil.ID(11), Name: "A", Address: netip.MustParseAddr("10.99.0.1"), Client: true},
			Directory: dir,
			Peers: []model.Peer{{
				Node:      model.Node{ID: nodeB, AgentID: testutil.ID(12), Name: "B", Address: netip.MustParseAddr("10.99.0.2")},
				PublicKey: keyB.Public().(ed25519.PublicKey),
				Endpoints: aPeersEndpoints,
				Edge:      model.Edge{ID: edgeID, A: nodeA, B: nodeB, Weight: 10, Enabled: true, Transports: []model.Transport{model.TCP}, Methods: model.ConnectionMethods{IPv4Direct: true, HolePunch: true}},
			}},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := mB.Apply(model.Snapshot{
		Schema: model.SchemaVersion, Revision: 1, AgentID: testutil.ID(12), ListenPort: mB.Port(),
		Endpoints: []model.Endpoint{epB},
		Networks: []model.NetworkConfig{{
			ID: netID, Name: "net", CIDR: netip.MustParsePrefix("10.99.0.0/24"), MTU: 1280, Cipher: model.AES128GCM,
			Self:      model.Node{ID: nodeB, AgentID: testutil.ID(12), Name: "B", Address: netip.MustParseAddr("10.99.0.2")},
			Directory: dir,
			Peers: []model.Peer{{
				Node:      model.Node{ID: nodeA, AgentID: testutil.ID(11), Name: "A", Address: netip.MustParseAddr("10.99.0.1"), Client: true},
				PublicKey: keyA.Public().(ed25519.PublicKey),
				Endpoints: []model.Endpoint{epA},
				Edge:      model.Edge{ID: edgeID, A: nodeA, B: nodeB, Weight: 10, Enabled: true, Transports: []model.Transport{model.TCP}, Methods: model.ConnectionMethods{HolePunch: true}},
			}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	payload := make([]byte, wire.OverlayHeaderSize+16)
	copy(payload[wire.OverlayHeaderSize:], "tcp-punch-ok")
	deadline := time.Now().Add(4 * time.Second)
	for {
		if err := mA.Send(ctx, netID, nodeB, payload); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("TCP punch was starved by Direct dials: %+v", mA.Report())
		}
		time.Sleep(25 * time.Millisecond)
	}
	select {
	case msg := <-gotB:
		if !bytes.Equal(msg, payload) {
			t.Fatalf("B received %x, want %x", msg, payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("B did not receive TCP punch packet")
	}
}

func TestWaitForInstalledPunchWakesImmediately(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, keyA, _ := ed25519.GenerateKey(rand.Reader)
	_, keyB, _ := ed25519.GenerateKey(rand.Reader)
	mA, err := New(ctx, keyA, "127.0.0.1", 0, receiveEach(func(context.Context, model.ID, []byte) error { return nil }), zeroHeaders{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer mA.Close()
	mB, err := New(ctx, keyB, "127.0.0.1", 0, receiveEach(func(context.Context, model.ID, []byte) error { return nil }), zeroHeaders{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer mB.Close()

	netID := testutil.ID(1)
	nodeA := testutil.ID(21)
	nodeB := testutil.ID(22)
	edgeID := testutil.ID(31)
	if err := mA.Apply(model.Snapshot{
		Schema: model.SchemaVersion, Revision: 1, AgentID: testutil.ID(11), ListenPort: mA.Port(),
		Networks: []model.NetworkConfig{{
			ID: netID, Name: "net", CIDR: netip.MustParsePrefix("10.99.0.0/24"), MTU: 1280, Cipher: model.AES128GCM,
			Self: model.Node{ID: nodeA, AgentID: testutil.ID(11), Name: "A", Address: netip.MustParseAddr("10.99.0.1"), Client: true},
			Directory: []model.Destination{
				{NodeID: nodeA, Address: netip.MustParseAddr("10.99.0.1"), Client: true, Index: 1},
				{NodeID: nodeB, Address: netip.MustParseAddr("10.99.0.2"), Index: 2},
			},
			Peers: []model.Peer{{
				Node:      model.Node{ID: nodeB, AgentID: testutil.ID(12), Name: "B", Address: netip.MustParseAddr("10.99.0.2")},
				PublicKey: keyB.Public().(ed25519.PublicKey),
				Edge:      model.Edge{ID: edgeID, A: nodeA, B: nodeB, Weight: 10, Enabled: true, Transports: []model.Transport{model.TCP}, Methods: model.ConnectionMethods{HolePunch: true}},
			}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c1, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	remote := netip.MustParseAddrPort("127.0.0.1:42424")
	var peerIdentity [32]byte
	copy(peerIdentity[:], keyB.Public().(ed25519.PublicKey))

	time.AfterFunc(100*time.Millisecond, func() {
		entry := &punched{stream: carrier.NewStream(c1, true), identity: keyB.Public().(ed25519.PublicKey)}
		mA.mu.Lock()
		mA.punches[punchKey{remote: remote, identity: peerIdentity, local: netip.MustParseAddrPort("127.0.0.1:10001")}] = entry
		if mA.punchNotify != nil {
			close(mA.punchNotify)
			mA.punchNotify = make(chan struct{})
		}
		mA.mu.Unlock()
	})

	start := time.Now()
	session := mA.waitForInstalledPunch(ctx, remote, peerIdentity, 2*time.Second)
	if session == nil {
		t.Fatal("waitForInstalledPunch returned nil")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("waitForInstalledPunch took %v, expected immediate wake", elapsed)
	}
}

type fixedAddrConn struct {
	net.Conn
	local  net.Addr
	remote net.Addr
}

func (c fixedAddrConn) LocalAddr() net.Addr  { return c.local }
func (c fixedAddrConn) RemoteAddr() net.Addr { return c.remote }

func TestInstallPunchReusesSameStreamAndRejectsConflict(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, keyA, _ := ed25519.GenerateKey(rand.Reader)
	_, keyB, _ := ed25519.GenerateKey(rand.Reader)
	peerPub := keyB.Public().(ed25519.PublicKey)

	mA, err := New(ctx, keyA, "127.0.0.1", 0, receiveEach(func(context.Context, model.ID, []byte) error { return nil }), zeroHeaders{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer mA.Close()

	netID := testutil.ID(1)
	nodeA := testutil.ID(21)
	nodeB := testutil.ID(22)
	edgeID := testutil.ID(31)
	if err := mA.Apply(model.Snapshot{
		Schema: model.SchemaVersion, Revision: 1, AgentID: testutil.ID(11), ListenPort: mA.Port(),
		Networks: []model.NetworkConfig{{
			ID: netID, Name: "net", CIDR: netip.MustParsePrefix("10.99.0.0/24"), MTU: 1280, Cipher: model.AES128GCM,
			Self: model.Node{ID: nodeA, AgentID: testutil.ID(11), Name: "A", Address: netip.MustParseAddr("10.99.0.1"), Client: true},
			Directory: []model.Destination{
				{NodeID: nodeA, Address: netip.MustParseAddr("10.99.0.1"), Client: true, Index: 1},
				{NodeID: nodeB, Address: netip.MustParseAddr("10.99.0.2"), Index: 2},
			},
			Peers: []model.Peer{{
				Node:      model.Node{ID: nodeB, AgentID: testutil.ID(12), Name: "B", Address: netip.MustParseAddr("10.99.0.2")},
				PublicKey: peerPub,
				Edge:      model.Edge{ID: edgeID, A: nodeA, B: nodeB, Weight: 10, Enabled: true, Transports: []model.Transport{model.TCP}, Methods: model.ConnectionMethods{HolePunch: true}},
			}},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	localAddr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41001}
	remoteAddr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41002}

	a1, b1 := net.Pipe()
	t.Cleanup(func() { a1.Close(); b1.Close() })
	s1 := carrier.NewStream(fixedAddrConn{Conn: a1, local: localAddr, remote: remoteAddr}, true)
	t.Cleanup(func() { s1.Close() })

	a2, b2 := net.Pipe()
	t.Cleanup(func() { a2.Close(); b2.Close() })
	s2 := carrier.NewStream(fixedAddrConn{Conn: a2, local: localAddr, remote: remoteAddr}, true)
	t.Cleanup(func() { s2.Close() })

	if !mA.installPunch(s1, peerPub) {
		t.Fatal("initial installPunch(s1) returned false")
	}

	k := punchKey{
		remote:   netip.MustParseAddrPort("127.0.0.1:41002"),
		identity: [32]byte(peerPub),
		local:    netip.MustParseAddrPort("127.0.0.1:41001"),
	}
	mA.mu.Lock()
	entry1 := mA.punches[k]
	notify1 := mA.punchNotify
	mA.mu.Unlock()
	if entry1 == nil || entry1.stream != s1 {
		t.Fatalf("installed entry = %+v, want s1", entry1)
	}

	// Re-installing the exact same live stream for the same peer must succeed
	// without replacing the entry or starting a duplicate accept loop.
	if !mA.installPunch(s1, peerPub) {
		t.Fatal("duplicate installPunch(s1) returned false, want true")
	}
	mA.mu.Lock()
	entryAfterReuse := mA.punches[k]
	notifyAfterReuse := mA.punchNotify
	mA.mu.Unlock()
	if entryAfterReuse != entry1 {
		t.Fatal("duplicate installPunch(s1) replaced existing punch entry")
	}
	if notifyAfterReuse != notify1 {
		t.Fatal("duplicate installPunch(s1) re-triggered punchNotify")
	}

	// A different stream on the same four-tuple while s1 is live must be rejected.
	if mA.installPunch(s2, peerPub) {
		t.Fatal("conflicting installPunch(s2) returned true, want false")
	}
	mA.mu.Lock()
	entryAfterConflict := mA.punches[k]
	mA.mu.Unlock()
	if entryAfterConflict != entry1 {
		t.Fatal("conflicting installPunch(s2) altered existing punch entry")
	}

	// Once s1 is closed, s2 can take over the slot.
	s1.Close()
	select {
	case <-s1.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("s1.Done() did not close")
	}
	if !mA.installPunch(s2, peerPub) {
		t.Fatal("installPunch(s2) after s1 closed returned false")
	}
	mA.mu.Lock()
	entry2 := mA.punches[k]
	mA.mu.Unlock()
	if entry2 == nil || entry2.stream != s2 {
		t.Fatalf("replacement entry = %+v, want s2", entry2)
	}
}
