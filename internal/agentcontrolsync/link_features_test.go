package agentcontrolsync

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// An Agent states its Link features to the controller with its endpoints.
func TestEndpointsStateLinkFeatures(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	received := make(chan model.ControlMessage, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{model.ControlSubprotocol}})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		var message model.ControlMessage
		if wsjson.Read(ctx, conn, &message) == nil {
			received <- message
		}
		<-ctx.Done()
	}))
	defer server.Close()
	conn, _, err := websocket.Dial(ctx, strings.Replace(server.URL, "http://", "ws://", 1), &websocket.DialOptions{Subprotocols: []string{model.ControlSubprotocol}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	c := &Client{endpointsChanged: make(chan struct{}, 1)}
	if err := c.SetEndpoints([]model.Endpoint{{ID: model.NewID(), Source: model.Interface, Transport: model.UDP, URL: "udp://192.0.2.7:24752"}}); err != nil {
		t.Fatal(err)
	}
	if err := c.sendEndpoints(ctx, conn); err != nil {
		t.Fatal(err)
	}
	select {
	case message := <-received:
		if message.Type != "endpoints" || message.LinkFeatures != wire.LinkFeatures {
			t.Fatalf("sent %q with Link features %b, want endpoints with %b", message.Type, message.LinkFeatures, wire.LinkFeatures)
		}
	case <-ctx.Done():
		t.Fatal("no endpoints message")
	}
}
