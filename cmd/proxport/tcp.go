package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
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

		client := clientKey(conn.RemoteAddr())
		if ok, reason := a.limiter.acquire(client); !ok {
			a.noisy.Printf("%q rejected connection from %s: %s", rule.displayName(), conn.RemoteAddr(), reason)
			_ = conn.Close()
			continue
		}

		if tlsConfig != nil {
			conn = tls.Server(conn, tlsConfig)
		}
		a.goTracked(func() {
			defer a.limiter.release(client)
			a.handleTCPConnection(ctx, conn, rule)
		})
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
			a.noisy.Printf("%q tls handshake failed from %s: %v", rule.displayName(), client.RemoteAddr(), err)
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

	if rule.ProxyProtocol != "" {
		if err := writeProxyHeader(upstream, rule.ProxyProtocol, client, a.cfg.DialTimeout.Duration); err != nil {
			a.logger.Printf("%q proxy protocol header to %s failed: %v", rule.displayName(), target, err)
			return
		}
	}

	started := time.Now()
	a.logger.Printf("%q connected %s -> %s", rule.displayName(), client.RemoteAddr(), target)

	result := proxyTCP(client, upstream, a.cfg.TCPIdleTimeout.Duration)

	reason := ""
	if result.idle {
		reason = ", idle timeout"
	}
	a.logger.Printf("%q disconnected %s (sent %d bytes, received %d bytes, %s%s)",
		rule.displayName(), client.RemoteAddr(), result.sent, result.received,
		time.Since(started).Round(time.Millisecond), reason)
}

func writeProxyHeader(upstream net.Conn, version string, client net.Conn, timeout time.Duration) error {
	header, err := proxyHeader(version, client.RemoteAddr(), client.LocalAddr())
	if err != nil {
		return err
	}
	_ = upstream.SetWriteDeadline(time.Now().Add(timeout))
	_, err = upstream.Write(header)
	_ = upstream.SetWriteDeadline(time.Time{})
	return err
}

type closeWriter interface {
	CloseWrite() error
}

type proxyResult struct {
	sent, received int64
	idle           bool // closed because no data moved for the idle timeout
}

// proxyTCP copies data in both directions until both sides are done.
//
//   - A clean EOF in one direction is passed on as a half-close, so protocols
//     that close their write side before reading the reply keep working.
//   - An error in either direction tears the whole connection down.
//   - If no data moves in either direction for idleTimeout, or a peer stops
//     reading for that long, the connection is closed. This stops clients
//     from holding connections open forever.
func proxyTCP(client, upstream net.Conn, idleTimeout time.Duration) proxyResult {
	var (
		result       proxyResult
		lastActivity atomic.Int64
		idle         atomic.Bool
		wg           sync.WaitGroup
	)
	lastActivity.Store(time.Now().UnixNano())
	idleFor := func() time.Duration { return time.Since(time.Unix(0, lastActivity.Load())) }

	pipe := func(dst, src net.Conn, written *int64) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idleTimeout - idleFor()))
			n, err := src.Read(buf)
			if n > 0 {
				lastActivity.Store(time.Now().UnixNano())
				_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					if isTimeout(werr) {
						idle.Store(true)
					}
					break
				}
				*written += int64(n)
			}
			if err == nil {
				continue
			}

			if isTimeout(err) {
				if idleFor() < idleTimeout {
					continue // the other direction is still active
				}
				idle.Store(true)
				break
			}
			if errors.Is(err, io.EOF) {
				if cw, ok := dst.(closeWriter); ok && cw.CloseWrite() == nil {
					return
				}
			}
			break
		}
		_ = dst.Close()
		_ = src.Close()
	}

	wg.Add(2)
	go pipe(upstream, client, &result.sent)
	go pipe(client, upstream, &result.received)
	wg.Wait()

	result.idle = idle.Load()
	return result
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
