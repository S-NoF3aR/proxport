package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func testLogger(t *testing.T) *log.Logger {
	return log.New(testWriter{t}, "", 0)
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Helper()
	w.t.Log(string(bytes.TrimRight(p, "\n")))
	return len(p), nil
}

func freePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.LocalAddr().(*net.UDPAddr).Port
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// startApp runs proxport with the given rules and returns a function that
// shuts it down and returns Run's error.
func startApp(t *testing.T, cfg Config) func() error {
	t.Helper()
	cfg.ListenAddress = "127.0.0.1"
	applyDefaults(&cfg)
	if err := validateConfig(&cfg); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- NewApp(cfg, testLogger(t)).Run(ctx) }()

	// Wait until every listener is up.
	for _, rule := range cfg.Forwards {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(rule.ListenPort))
		deadline := time.Now().Add(5 * time.Second)
		for rule.Protocol == "tcp" {
			conn, err := net.Dial("tcp", addr)
			if err == nil {
				conn.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("listener %s did not start", addr)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if hasUDP(cfg) {
		time.Sleep(50 * time.Millisecond)
	}

	stopped := false
	stop := func() error {
		if stopped {
			return nil
		}
		stopped = true
		cancel()
		select {
		case err := <-result:
			return err
		case <-time.After(30 * time.Second):
			t.Fatal("app did not stop")
			return nil
		}
	}
	t.Cleanup(func() { _ = stop() })
	return stop
}

func hasUDP(cfg Config) bool {
	for _, rule := range cfg.Forwards {
		if rule.Protocol == "udp" {
			return true
		}
	}
	return false
}

// startTCPBackend accepts connections and handles each with handler.
func startTCPBackend(t *testing.T, handler func(net.Conn)) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				handler(conn)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// replyAfterEOF reads the whole request, then answers with its length. It
// only works if the proxy passes on half-closes.
func replyAfterEOF(conn net.Conn) {
	data, err := io.ReadAll(conn)
	if err != nil {
		return
	}
	_, _ = conn.Write([]byte("got " + strconv.Itoa(len(data))))
}

func TestTCPForwardWithHalfClose(t *testing.T) {
	backendPort := startTCPBackend(t, replyAfterEOF)
	listenPort := freePort(t, "tcp")
	startApp(t, Config{Forwards: []ForwardRule{{
		Name: "tcp", ListenPort: listenPort, TargetHost: "127.0.0.1", TargetPort: backendPort,
	}}})

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	payload := bytes.Repeat([]byte("x"), 100_000)
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}

	reply, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(reply) != "got 100000" {
		t.Fatalf("reply = %q", reply)
	}
}

func TestTCPBackendDown(t *testing.T) {
	listenPort := freePort(t, "tcp")
	deadPort := freePort(t, "tcp")
	startApp(t, Config{Forwards: []ForwardRule{{
		ListenPort: listenPort, TargetHost: "127.0.0.1", TargetPort: deadPort,
	}}})

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected connection to be closed when the backend is down")
	}
}

func TestShutdownClosesIdleConnections(t *testing.T) {
	// The backend never answers and never closes, like an idle SSH session.
	backendPort := startTCPBackend(t, func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) })
	listenPort := freePort(t, "tcp")
	stop := startApp(t, Config{
		ShutdownTimeout: Duration{200 * time.Millisecond},
		Forwards: []ForwardRule{{
			ListenPort: listenPort, TargetHost: "127.0.0.1", TargetPort: backendPort,
		}},
	})

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	started := time.Now()
	if err := stop(); err != nil {
		t.Fatalf("shutdown returned error: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("shutdown took %s", elapsed)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("client connection still open after shutdown")
	}
}

func writeTestCert(t *testing.T, dir, commonName string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     []string{commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestTLSTermination(t *testing.T) {
	certFile, keyFile := writeTestCert(t, t.TempDir(), "proxport.test")
	backendPort := startTCPBackend(t, replyAfterEOF)
	listenPort := freePort(t, "tcp")
	startApp(t, Config{Forwards: []ForwardRule{{
		Name: "tls", ListenPort: listenPort, TargetHost: "127.0.0.1", TargetPort: backendPort,
		TLSEnabled: true, TLSCertFile: certFile, TLSKeyFile: keyFile,
	}}})

	conn, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)), &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if cn := conn.ConnectionState().PeerCertificates[0].Subject.CommonName; cn != "proxport.test" {
		t.Errorf("served certificate CN = %q", cn)
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(reply) != "got 5" {
		t.Fatalf("reply = %q", reply)
	}
}

func TestTLSHandshakeFailureDoesNotReachBackend(t *testing.T) {
	certFile, keyFile := writeTestCert(t, t.TempDir(), "proxport.test")
	reached := make(chan struct{}, 10)
	backendPort := startTCPBackend(t, func(net.Conn) { reached <- struct{}{} })
	listenPort := freePort(t, "tcp")
	startApp(t, Config{Forwards: []ForwardRule{{
		ListenPort: listenPort, TargetHost: "127.0.0.1", TargetPort: backendPort,
		TLSCertFile: certFile, TLSKeyFile: keyFile,
	}}})

	// Drain the connection startApp made while waiting for the listener.
	time.Sleep(100 * time.Millisecond)
	for len(reached) > 0 {
		<-reached
	}

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.ReadAll(conn)
	conn.Close()

	select {
	case <-reached:
		t.Fatal("backend was contacted for a failed TLS handshake")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestCertReloader(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeTestCert(t, dir, "old.test")
	r, err := newCertReloader(certFile, keyFile, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	r.checkInterval = 0

	commonName := func() string {
		cert, err := r.GetCertificate(nil)
		if err != nil {
			t.Fatal(err)
		}
		return cert.Leaf.Subject.CommonName
	}
	if got := commonName(); got != "old.test" {
		t.Fatalf("CN = %q", got)
	}

	// A broken certificate must not replace the working one.
	future := time.Now().Add(time.Minute)
	if err := os.WriteFile(certFile, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(certFile, future, future)
	if got := commonName(); got != "old.test" {
		t.Fatalf("CN after broken update = %q", got)
	}

	writeTestCert(t, dir, "new.test")
	future = future.Add(time.Minute)
	_ = os.Chtimes(certFile, future, future)
	_ = os.Chtimes(keyFile, future, future)
	if got := commonName(); got != "new.test" {
		t.Fatalf("CN after renewal = %q", got)
	}
}

func TestUDPForward(t *testing.T) {
	backend, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := backend.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = backend.WriteTo(append([]byte("echo "), buf[:n]...), addr)
		}
	}()

	listenPort := freePort(t, "udp")
	startApp(t, Config{
		UDPIdleTimeout: Duration{300 * time.Millisecond},
		Forwards: []ForwardRule{{
			Protocol: "udp", ListenPort: listenPort, TargetHost: "127.0.0.1",
			TargetPort: backend.LocalAddr().(*net.UDPAddr).Port,
		}},
	})

	proxyAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort))
	roundTrip := func(conn net.Conn, msg string) {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(buf[:n]); got != "echo "+msg {
			t.Fatalf("reply = %q", got)
		}
	}

	clientA, err := net.Dial("udp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer clientA.Close()
	clientB, err := net.Dial("udp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer clientB.Close()

	roundTrip(clientA, "a1")
	roundTrip(clientB, "b1")
	roundTrip(clientA, "a2")

	// After the idle timeout the session is gone; a new one must work.
	time.Sleep(600 * time.Millisecond)
	roundTrip(clientA, "a3")
}

func TestUDPSessionLimit(t *testing.T) {
	backend, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := backend.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = backend.WriteTo(buf[:n], addr)
		}
	}()

	listenPort := freePort(t, "udp")
	startApp(t, Config{
		UDPMaxSessions: 1,
		Forwards: []ForwardRule{{
			Protocol: "udp", ListenPort: listenPort, TargetHost: "127.0.0.1",
			TargetPort: backend.LocalAddr().(*net.UDPAddr).Port,
		}},
	})

	proxyAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort))
	dial := func() net.Conn {
		conn, err := net.Dial("udp", proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	answered := func(conn net.Conn, msg string, wait time.Duration) bool {
		buf := make([]byte, 64)
		_, _ = conn.Write([]byte(msg))
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		_, err := conn.Read(buf)
		return err == nil
	}

	// A client that sent only one packet is unconfirmed and gets evicted
	// when a new client needs the slot.
	oneShot := dial()
	if !answered(oneShot, "1", 5*time.Second) {
		t.Fatal("first client got no reply")
	}
	regular := dial()
	if !answered(regular, "a", 5*time.Second) {
		t.Fatal("new client was not let in by evicting the unconfirmed session")
	}
	if !answered(regular, "b", 5*time.Second) {
		t.Fatal("second packet of the client got no reply")
	}

	// Now the only session is confirmed, so it is kept and new clients wait.
	late := dial()
	if answered(late, "x", 300*time.Millisecond) {
		t.Fatal("new client should be dropped while the confirmed session is active")
	}
	if !answered(regular, "c", 5*time.Second) {
		t.Fatal("confirmed client was evicted")
	}
}
