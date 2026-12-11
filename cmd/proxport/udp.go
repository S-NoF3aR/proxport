package main

import (
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const udpReadBufferSize = 64 * 1024

// udpForwarder relays datagrams for one rule. Each client address gets its
// own upstream socket, so replies from the VM can be sent back to the right
// client. Sessions end after udp_idle_timeout without traffic.
type udpForwarder struct {
	app        *App
	rule       ForwardRule
	downstream net.PacketConn

	mu       sync.Mutex
	sessions map[string]*udpSession
	closed   bool
	lastWarn time.Time
}

type udpSession struct {
	key        string
	clientAddr net.Addr
	upstream   net.Conn
	lastSeen   atomic.Int64 // unix nanoseconds
}

func (s *udpSession) touch() { s.lastSeen.Store(time.Now().UnixNano()) }

func (s *udpSession) idleFor() time.Duration {
	return time.Since(time.Unix(0, s.lastSeen.Load()))
}

func (a *App) startUDPRule(rule ForwardRule) error {
	addr := net.JoinHostPort(a.cfg.ListenAddress, strconv.Itoa(rule.ListenPort))
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	a.listeners = append(a.listeners, conn)
	a.logger.Printf("listening on udp %s -> %s (%s)", conn.LocalAddr(), rule.targetAddress(), rule.displayName())

	f := &udpForwarder{
		app:        a,
		rule:       rule,
		downstream: conn,
		sessions:   map[string]*udpSession{},
	}
	a.goTracked(f.serve)
	return nil
}

func (f *udpForwarder) serve() {
	defer f.closeAll()

	name := f.rule.displayName()
	buffer := make([]byte, udpReadBufferSize)
	for {
		n, clientAddr, err := f.downstream.ReadFrom(buffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			f.app.logger.Printf("udp read failed for %q: %v", name, err)
			continue
		}

		session, err := f.session(clientAddr)
		if err != nil {
			f.app.logger.Printf("udp upstream connect failed for %q: %v", name, err)
			continue
		}
		if session == nil {
			continue // session limit reached, packet dropped
		}

		session.touch()
		_ = session.upstream.SetWriteDeadline(time.Now().Add(f.app.cfg.DialTimeout.Duration))
		if _, err := session.upstream.Write(buffer[:n]); err != nil {
			f.app.logger.Printf("udp upstream write failed for %q: %v", name, err)
			f.remove(session)
		}
	}
}

// session returns the session for clientAddr, creating it if needed. It
// returns nil, nil when the session limit is reached.
func (f *udpForwarder) session(clientAddr net.Addr) (*udpSession, error) {
	key := clientAddr.String()

	f.mu.Lock()
	defer f.mu.Unlock()

	if session, ok := f.sessions[key]; ok {
		return session, nil
	}
	if f.closed {
		return nil, nil
	}
	if limit := f.app.cfg.UDPMaxSessions; len(f.sessions) >= limit {
		if time.Since(f.lastWarn) >= 10*time.Second {
			f.lastWarn = time.Now()
			f.app.logger.Printf("%q udp session limit (%d) reached, dropping packets from new clients", f.rule.displayName(), limit)
		}
		return nil, nil
	}

	// Dialing UDP does not send anything; it only binds a local socket.
	upstream, err := net.Dial("udp", f.rule.targetAddress())
	if err != nil {
		return nil, err
	}

	session := &udpSession{key: key, clientAddr: clientAddr, upstream: upstream}
	session.touch()
	f.sessions[key] = session

	f.app.logger.Printf("%q udp session %s -> %s", f.rule.displayName(), key, f.rule.targetAddress())
	f.app.goTracked(func() { f.relayResponses(session) })
	return session, nil
}

func (f *udpForwarder) relayResponses(session *udpSession) {
	defer f.remove(session)

	idleTimeout := f.app.cfg.UDPIdleTimeout.Duration
	name := f.rule.displayName()
	buffer := make([]byte, udpReadBufferSize)
	for {
		_ = session.upstream.SetReadDeadline(time.Now().Add(idleTimeout - session.idleFor()))
		n, err := session.upstream.Read(buffer)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				if session.idleFor() >= idleTimeout {
					break
				}
				continue
			}
			if !errors.Is(err, net.ErrClosed) {
				f.app.logger.Printf("udp upstream read failed for %q: %v", name, err)
			}
			break
		}

		session.touch()
		if _, err := f.downstream.WriteTo(buffer[:n], session.clientAddr); err != nil {
			if !errors.Is(err, net.ErrClosed) {
				f.app.logger.Printf("udp downstream write failed for %q: %v", name, err)
			}
			break
		}
	}

	f.app.logger.Printf("%q udp session closed %s", name, session.key)
}

// remove deletes session from the table, but only if it is still the current
// session for its client, so a late cleanup never removes a newer session.
func (f *udpForwarder) remove(session *udpSession) {
	f.mu.Lock()
	if f.sessions[session.key] == session {
		delete(f.sessions, session.key)
	}
	f.mu.Unlock()
	_ = session.upstream.Close()
}

func (f *udpForwarder) closeAll() {
	f.mu.Lock()
	f.closed = true
	sessions := make([]*udpSession, 0, len(f.sessions))
	for _, session := range f.sessions {
		sessions = append(sessions, session)
	}
	f.mu.Unlock()

	for _, session := range sessions {
		f.remove(session)
	}
}
