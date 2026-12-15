package edge

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"testing"
)

func TestBufferedConnGatherPreservesPeekedBytes(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	reader := bufio.NewReader(a)
	conn := &bufferedConn{Conn: a, reader: reader}
	done := make(chan error, 1)
	go func() { _, err := b.Write([]byte("admission")); done <- err }()
	if peek, err := reader.Peek(1); err != nil || peek[0] != 'a' {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	go func() { _, err := conn.WriteBuffers(net.Buffers{[]byte("first"), []byte("last")}); done <- err }()
	got := make([]byte, len("firstlast"))
	if _, err := io.ReadFull(b, got); err != nil || !bytes.Equal(got, []byte("firstlast")) {
		t.Fatal(string(got), err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got = make([]byte, len("admission"))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "admission" {
		t.Fatal("gather write lost read-ahead ownership", string(got), err)
	}
}

func TestBufferedConnForwardsCloseWrite(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	serverRaw := <-accepted
	defer serverRaw.Close()

	server := &bufferedConn{Conn: serverRaw, reader: bufio.NewReader(serverRaw)}
	if _, err := server.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	if err := server.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite failed: %v", err)
	}
	// Peer must receive "tail" then clean EOF while still able to write back.
	all, err := io.ReadAll(client)
	if err != nil || string(all) != "tail" {
		t.Fatalf("client read %q err=%v", all, err)
	}
	if _, err := client.Write([]byte("reply")); err != nil {
		t.Fatalf("client write after server CloseWrite failed: %v", err)
	}
	buf := make([]byte, len("reply"))
	if _, err := io.ReadFull(server, buf); err != nil || string(buf) != "reply" {
		t.Fatalf("server read %q err=%v", buf, err)
	}
}
