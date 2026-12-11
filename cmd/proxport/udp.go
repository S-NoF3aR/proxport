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
//
// UDP source addresses are trivial to fake, so a flood can create a session
// for every packet. A session only counts as "confirmed" once its client has
// sent a second packet, which floods with random fake addresses never do.
// When the table is full, an unconfirmed session is evicted to make room, so
// a flood cannot lock real clients out.
type udpForwarder struct {
	app        *App
	rule       ForwardRule
	downstream net.PacketConn

	mu          sync.Mutex
	sessions    map[string]*udpSession
	unconfirmed map[*udpSession]struct{}
	perIP       map[string]int
	closed      bool
}

type udpSession struct {
	key        string
	client     string // clientKey, for the per-IP limit
	clientAddr net.Addr
	upstream   net.Conn
	lastSeen   atomic.Int64 // unix nanoseconds
	packets    atomic.Int64 // datagrams received from the client
	confirmed  atomic.Bool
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
		app:         a,
		rule:        rule,
		downstream:  conn,
		sessions:    map[string]*udpSession{},
		unconfirmed: map[*udpSession]struct{}{},
		perIP:       map[string]int{},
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
			f.app.noisy.Printf("udp read failed for %q: %v", name, err)
			continue
		}

		session, err := f.session(clientAddr)
		if err != nil {
			f.app.noisy.Printf("udp upstream connect failed for %q: %v", name, err)
			continue
		}
		if session == nil {
			continue // over a limit, packet dropped
		}

		session.touch()
		if session.packets.Add(1) == 2 {
			f.confirm(session)
		}

		_ = session.upstream.SetWriteDeadline(time.Now().Add(f.app.cfg.DialTimeout.Duration))
		if _, err := session.upstream.Write(buffer[:n]); err != nil {
			f.app.noisy.Printf("udp upstream write failed for %q: %v", name, err)
			f.remove(session)
		}
	}
}

// session returns the session for clientAddr, creating it if needed. It
// returns nil, nil when the packet must be dropped because of a limit.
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

	client := clientKey(clientAddr)
	if perIP := f.app.cfg.MaxConnsPerIP; f.perIP[client] >= perIP {
		f.app.noisy.Printf("%q udp: max_connections_per_ip (%d) reached for %s, dropping packets", f.rule.displayName(), perIP, client)
		return nil, nil
	}
	if limit := f.app.cfg.UDPMaxSessions; len(f.sessions) >= limit {
		if !f.evictUnconfirmedLocked() {
			f.app.noisy.Printf("%q udp: session limit (%d) reached, dropping packets from new clients", f.rule.displayName(), limit)
			return nil, nil
		}
	}

	// Dialing UDP does not send anything; it only binds a local socket.
	upstream, err := net.Dial("udp", f.rule.targetAddress())
	if err != nil {
		return nil, err
	}

	session := &udpSession{key: key, client: client, clientAddr: clientAddr, upstream: upstream}
	session.touch()
	f.sessions[key] = session
	f.unconfirmed[session] = struct{}{}
	f.perIP[client]++

	f.app.goTracked(func() { f.relayResponses(session) })
	return session, nil
}

func (f *udpForwarder) confirm(session *udpSession) {
	f.mu.Lock()
	delete(f.unconfirmed, session)
	f.mu.Unlock()
	session.confirmed.Store(true)
	f.app.logger.Printf("%q udp session %s -> %s", f.rule.displayName(), session.key, f.rule.targetAddress())
}

// evictUnconfirmedLocked closes one unconfirmed session. f.mu must be held.
func (f *udpForwarder) evictUnconfirmedLocked() bool {
	for session := range f.unconfirmed {
		f.removeLocked(session)
		return true
	}
	return false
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
			if isTimeout(err) {
				if session.idleFor() >= idleTimeout {
					break
				}
				continue
			}
			if !errors.Is(err, net.ErrClosed) {
				f.app.noisy.Printf("udp upstream read failed for %q: %v", name, err)
			}
			break
		}

		session.touch()
		if _, err := f.downstream.WriteTo(buffer[:n], session.clientAddr); err != nil {
			if !errors.Is(err, net.ErrClosed) {
				f.app.noisy.Printf("udp downstream write failed for %q: %v", name, err)
			}
			break
		}
	}

	if session.confirmed.Load() {
		f.app.logger.Printf("%q udp session closed %s", name, session.key)
	}
}

// remove deletes session from the table, but only if it is still the current
// session for its client, so a late cleanup never removes a newer session.
func (f *udpForwarder) remove(session *udpSession) {
	f.mu.Lock()
	f.removeLocked(session)
	f.mu.Unlock()
}

func (f *udpForwarder) removeLocked(session *udpSession) {
	if f.sessions[session.key] == session {
		delete(f.sessions, session.key)
		delete(f.unconfirmed, session)
		if f.perIP[session.client] <= 1 {
			delete(f.perIP, session.client)
		} else {
			f.perIP[session.client]--
		}
	}
	_ = session.upstream.Close()
}

func (f *udpForwarder) closeAll() {
	f.mu.Lock()
	f.closed = true
	for _, session := range f.sessions {
		f.removeLocked(session)
	}
	f.mu.Unlock()
}
