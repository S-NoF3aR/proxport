package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const tlsHandshakeTimeout = 10 * time.Second

func (a *App) startTCPRule(ctx context.Context, rule ForwardRule) error {
	addr := net.JoinHostPort(a.cfg.ListenAddress, strconv.Itoa(rule.ListenPort))

	var tlsConfig *tls.Config
	if rule.hasTLS() {
		reloader, err := a.certReloaderFor(rule.TLSCertFile, rule.TLSKeyFile)
		if err != nil {
			return err
		}
		tlsConfig = &tls.Config{
			GetCertificate: reloader.GetCertificate,
			MinVersion:     tls.VersionTLS12,
		}
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	a.listeners = append(a.listeners, listener)

	mode := "tcp"
	if tlsConfig != nil {
		mode = "tls"
	}
	a.logger.Printf("listening on %s %s -> %s (%s)", mode, listener.Addr(), rule.targetAddress(), rule.displayName())

	a.goTracked(func() { a.serveTCPListener(ctx, listener, tlsConfig, rule) })
	return nil
}

func (a *App) serveTCPListener(ctx context.Context, listener net.Listener, tlsConfig *tls.Config, rule ForwardRule) {
	var backoff time.Duration
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}

			// Usually a resource limit such as too many open files: back
			// off instead of spinning.
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			a.logger.Printf("accept failed for %q: %v; retrying in %s", rule.displayName(), err, backoff)
			time.Sleep(backoff)
			continue
		}
		backoff = 0

		if tlsConfig != nil {
			conn = tls.Server(conn, tlsConfig)
		}
		a.goTracked(func() { a.handleTCPConnection(ctx, conn, rule) })
	}
}

func (a *App) handleTCPConnection(ctx context.Context, client net.Conn, rule ForwardRule) {
	a.activeConns.Add(1)
	defer a.activeConns.Add(-1)
	defer client.Close()

	stopForce := context.AfterFunc(a.forceClose, func() { _ = client.Close() })
	defer stopForce()

	// Finish the TLS handshake before touching the backend, so scanners and
	// broken clients never open a connection to the VM.
	if tlsConn, ok := client.(*tls.Conn); ok {
		handshakeCtx, cancel := context.WithTimeout(ctx, tlsHandshakeTimeout)
		err := tlsConn.HandshakeContext(handshakeCtx)
		cancel()
		if err != nil {
			a.logger.Printf("%q tls handshake failed from %s: %v", rule.displayName(), client.RemoteAddr(), err)
			return
		}
	}

	target := rule.targetAddress()
	dialer := net.Dialer{Timeout: a.cfg.DialTimeout.Duration}
	upstream, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		a.logger.Printf("%q connect to %s failed for %s: %v", rule.displayName(), target, client.RemoteAddr(), err)
		return
	}
	defer upstream.Close()

	stopForceUpstream := context.AfterFunc(a.forceClose, func() { _ = upstream.Close() })
	defer stopForceUpstream()

	started := time.Now()
	a.logger.Printf("%q connected %s -> %s", rule.displayName(), client.RemoteAddr(), target)

	sent, received := proxyTCP(client, upstream)

	a.logger.Printf("%q disconnected %s (sent %d bytes, received %d bytes, %s)",
		rule.displayName(), client.RemoteAddr(), sent, received, time.Since(started).Round(time.Millisecond))
}

type closeWriter interface {
	CloseWrite() error
}

// proxyTCP copies data in both directions until both sides are done. A clean
// EOF in one direction is passed on as a half-close, so protocols that close
// their write side before reading the reply keep working. An error in either
// direction tears the whole connection down.
func proxyTCP(client, upstream net.Conn) (sent, received int64) {
	var wg sync.WaitGroup
	wg.Add(2)

	pipe := func(dst, src net.Conn, written *int64) {
		defer wg.Done()
		n, err := io.Copy(dst, src)
		*written = n
		if cw, ok := dst.(closeWriter); ok && err == nil {
			if cw.CloseWrite() == nil {
				return
			}
		}
		_ = dst.Close()
		_ = src.Close()
	}

	go pipe(upstream, client, &sent)
	go pipe(client, upstream, &received)
	wg.Wait()
	return sent, received
}
