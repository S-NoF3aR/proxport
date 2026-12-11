package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func dialProxy(t *testing.T, port int) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// echo copies everything back until the client closes.
func echo(conn net.Conn) { _, _ = io.Copy(conn, conn) }

func expectEcho(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("no echo: %v", err)
	}
}

func expectClosed(t *testing.T, conn net.Conn, within time.Duration) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(within))
	if _, err := conn.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("connection should have been closed, got %v", err)
	}
}

func TestMaxConnectionsPerIP(t *testing.T) {
	backendPort := startTCPBackend(t, echo)
	listenPort := freePort(t, "tcp")
	startApp(t, Config{
		MaxConnsPerIP: 2,
		Forwards: []ForwardRule{{
			ListenPort: listenPort, TargetHost: "127.0.0.1", TargetPort: backendPort,
		}},
	})

	// Let startApp's readiness probe release its slot.
	time.Sleep(200 * time.Millisecond)

	first, second := dialProxy(t, listenPort), dialProxy(t, listenPort)
	expectEcho(t, first, "1")
	expectEcho(t, second, "2")

	third := dialProxy(t, listenPort)
	expectClosed(t, third, 5*time.Second)

	// Freeing a slot lets the next connection in.
	first.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn := dialProxy(t, listenPort)
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte("x")); err == nil {
			if _, err := conn.Read(make([]byte, 1)); err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("slot was not released after a connection closed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestMaxConnectionsTotal(t *testing.T) {
	limiter := newConnLimiter(2, 10)
	if ok, _ := limiter.acquire("a"); !ok {
		t.Fatal("first acquire failed")
	}
	if ok, _ := limiter.acquire("b"); !ok {
		t.Fatal("second acquire failed")
	}
	if ok, reason := limiter.acquire("c"); ok || !strings.Contains(reason, "max_connections") {
		t.Fatalf("third acquire should fail on the total limit, got %v %q", ok, reason)
	}
	limiter.release("a")
	if ok, _ := limiter.acquire("c"); !ok {
		t.Fatal("acquire after release failed")
	}
	limiter.release("b")
	limiter.release("c")
	if limiter.total != 0 || len(limiter.perIP) != 0 {
		t.Fatalf("limiter not empty: total=%d perIP=%v", limiter.total, limiter.perIP)
	}
}

func TestTCPIdleTimeout(t *testing.T) {
	backendPort := startTCPBackend(t, echo)
	listenPort := freePort(t, "tcp")
	startApp(t, Config{
		TCPIdleTimeout: Duration{300 * time.Millisecond},
		Forwards: []ForwardRule{{
			ListenPort: listenPort, TargetHost: "127.0.0.1", TargetPort: backendPort,
		}},
	})

	// Traffic keeps the connection alive past the idle timeout...
	conn := dialProxy(t, listenPort)
	for i := 0; i < 6; i++ {
		expectEcho(t, conn, "ping")
		time.Sleep(100 * time.Millisecond)
	}
	// ...and silence closes it.
	expectClosed(t, conn, 3*time.Second)
}

func TestTCPIdleTimeoutOneWayStream(t *testing.T) {
	// The backend streams data without the client ever sending anything.
	// Activity in one direction must keep the connection open.
	backendPort := startTCPBackend(t, func(conn net.Conn) {
		for i := 0; i < 8; i++ {
			if _, err := conn.Write([]byte("tick\n")); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	listenPort := freePort(t, "tcp")
	startApp(t, Config{
		TCPIdleTimeout: Duration{300 * time.Millisecond},
		Forwards: []ForwardRule{{
			ListenPort: listenPort, TargetHost: "127.0.0.1", TargetPort: backendPort,
		}},
	})

	conn := dialProxy(t, listenPort)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	data, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), "tick"); got != 8 {
		t.Fatalf("got %d ticks, want 8 (stream cut off by idle timeout?)", got)
	}
}

func TestProxyHeader(t *testing.T) {
	src4 := &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 51234}
	dst4 := &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 443}
	src6 := &net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 51234}
	dst6 := &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443}

	got, err := proxyHeader("v1", src4, dst4)
	if err != nil || string(got) != "PROXY TCP4 203.0.113.7 198.51.100.1 51234 443\r\n" {
		t.Errorf("v1 IPv4 = %q, %v", got, err)
	}
	got, err = proxyHeader("v1", src6, dst6)
	if err != nil || string(got) != "PROXY TCP6 2001:db8::7 2001:db8::1 51234 443\r\n" {
		t.Errorf("v1 IPv6 = %q, %v", got, err)
	}

	// An IPv4 client on a dual-stack (::) listener shows up as ::ffff:a.b.c.d
	// and must still be sent as TCP4.
	mapped := &net.TCPAddr{IP: net.ParseIP("::ffff:203.0.113.7"), Port: 51234}
	mappedDst := &net.TCPAddr{IP: net.ParseIP("::ffff:198.51.100.1"), Port: 443}
	got, _ = proxyHeader("v1", mapped, mappedDst)
	if !strings.HasPrefix(string(got), "PROXY TCP4 203.0.113.7 ") {
		t.Errorf("v1 mapped = %q", got)
	}

	got, err = proxyHeader("v2", src4, dst4)
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte{}, proxyV2Signature...)
	want = append(want, 0x21, 0x11, 0, 12, 203, 0, 113, 7, 198, 51, 100, 1)
	want = binary.BigEndian.AppendUint16(want, 51234)
	want = binary.BigEndian.AppendUint16(want, 443)
	if !bytes.Equal(got, want) {
		t.Errorf("v2 IPv4 =\n%x\nwant\n%x", got, want)
	}

	got, _ = proxyHeader("v2", src6, dst6)
	if len(got) != 16+36 || got[13] != 0x21 || binary.BigEndian.Uint16(got[14:16]) != 36 {
		t.Errorf("v2 IPv6 header malformed: %x", got)
	}
}

func TestProxyProtocolEndToEnd(t *testing.T) {
	headers := make(chan string, 1)
	backendPort := startTCPBackend(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		headers <- line
		rest, _ := reader.ReadString('\n')
		_, _ = conn.Write([]byte(rest))
	})
	listenPort := freePort(t, "tcp")
	startApp(t, Config{Forwards: []ForwardRule{{
		ListenPort: listenPort, TargetHost: "127.0.0.1", TargetPort: backendPort, ProxyProtocol: "v1",
	}}})

	// startApp's readiness probe also opened a connection; skip its header.
	time.Sleep(100 * time.Millisecond)
	for len(headers) > 0 {
		<-headers
	}

	conn := dialProxy(t, listenPort)
	clientPort := conn.LocalAddr().(*net.TCPAddr).Port
	expectEcho(t, conn, "hello\n")

	header := <-headers
	want := "PROXY TCP4 127.0.0.1 127.0.0.1 " + strconv.Itoa(clientPort) + " " + strconv.Itoa(listenPort) + "\r\n"
	if header != want {
		t.Fatalf("header = %q, want %q", header, want)
	}
}

func TestClientKey(t *testing.T) {
	tests := map[net.Addr]string{
		&net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 1}:          "203.0.113.7",
		&net.TCPAddr{IP: net.ParseIP("::ffff:203.0.113.7"), Port: 1}:   "203.0.113.7",
		&net.UDPAddr{IP: net.ParseIP("2001:db8:1:2:3:4:5:6"), Port: 1}: "2001:db8:1:2::/64",
		&net.UDPAddr{IP: net.ParseIP("2001:db8:1:2:ffff::1"), Port: 1}: "2001:db8:1:2::/64",
	}
	for addr, want := range tests {
		if got := clientKey(addr); got != want {
			t.Errorf("clientKey(%s) = %q, want %q", addr, got, want)
		}
	}
}

func TestRateLimitedLog(t *testing.T) {
	var buf bytes.Buffer
	r := newRateLimitedLog(log.New(&buf, "", 0), 50*time.Millisecond)
	for i := 0; i < 5; i++ {
		r.Printf("msg %d", i)
	}
	time.Sleep(60 * time.Millisecond)
	r.Printf("later")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 || lines[0] != "msg 0" || lines[1] != "later (4 similar messages suppressed)" {
		t.Fatalf("unexpected log output: %q", lines)
	}
}

func TestProxyProtocolConfig(t *testing.T) {
	const base = "forwards:\n  - listen_port: 80\n    target_host: 10.0.0.1\n    target_port: 80\n"

	cfg, err := loadConfig(writeTempConfig(t, "ok.yaml", base+"    proxy_protocol: V2\n"))
	if err != nil || cfg.Forwards[0].ProxyProtocol != "v2" {
		t.Fatalf("proxy_protocol v2: %v %+v", err, cfg.Forwards)
	}
	if _, err := loadConfig(writeTempConfig(t, "bad.yaml", base+"    proxy_protocol: v3\n")); err == nil {
		t.Error("proxy_protocol v3 should be rejected")
	}
	if _, err := loadConfig(writeTempConfig(t, "udp.yaml", base+"    protocol: udp\n    proxy_protocol: v1\n")); err == nil {
		t.Error("proxy_protocol on udp should be rejected")
	}
	if cfg.MaxConnections != defaultMaxConnections || cfg.MaxConnsPerIP != defaultMaxConnsPerIP ||
		cfg.TCPIdleTimeout.Duration != defaultTCPIdleTimeout {
		t.Errorf("defaults not applied: %+v", cfg)
	}
}
