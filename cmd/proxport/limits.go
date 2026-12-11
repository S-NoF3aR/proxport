package main

import (
	"fmt"
	"log"
	"net"
	"sync"
	"time"
)

// connLimiter caps open TCP connections in total and per client.
type connLimiter struct {
	maxTotal, maxPerIP int

	mu    sync.Mutex
	total int
	perIP map[string]int
}

func newConnLimiter(maxTotal, maxPerIP int) *connLimiter {
	return &connLimiter{maxTotal: maxTotal, maxPerIP: maxPerIP, perIP: map[string]int{}}
}

// acquire reserves a slot for client and reports whether it is allowed in.
// Every successful acquire must be paired with release.
func (l *connLimiter) acquire(client string) (ok bool, reason string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.total >= l.maxTotal {
		return false, fmt.Sprintf("max_connections (%d) reached", l.maxTotal)
	}
	if l.perIP[client] >= l.maxPerIP {
		return false, fmt.Sprintf("max_connections_per_ip (%d) reached for %s", l.maxPerIP, client)
	}
	l.total++
	l.perIP[client]++
	return true, ""
}

func (l *connLimiter) release(client string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.total--
	if l.perIP[client] <= 1 {
		delete(l.perIP, client)
	} else {
		l.perIP[client]--
	}
}

// clientKey identifies a client for per-IP limits. IPv6 clients are grouped
// by /64, because a single host usually controls a whole /64.
func clientKey(addr net.Addr) string {
	var ip net.IP
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return addr.String()
		}
		ip = net.ParseIP(host)
		if ip == nil {
			return host
		}
	}

	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// rateLimitedLog logs at most one message per interval and reports how many
// were dropped in between. It keeps floods (scanners, limit hits) from
// flooding the journal.
type rateLimitedLog struct {
	logger   *log.Logger
	interval time.Duration

	mu         sync.Mutex
	last       time.Time
	suppressed int
}

func newRateLimitedLog(logger *log.Logger, interval time.Duration) *rateLimitedLog {
	return &rateLimitedLog{logger: logger, interval: interval}
}

func (r *rateLimitedLog) Printf(format string, args ...any) {
	r.mu.Lock()
	if time.Since(r.last) < r.interval {
		r.suppressed++
		r.mu.Unlock()
		return
	}
	r.last = time.Now()
	suppressed := r.suppressed
	r.suppressed = 0
	r.mu.Unlock()

	msg := fmt.Sprintf(format, args...)
	if suppressed > 0 {
		msg += fmt.Sprintf(" (%d similar messages suppressed)", suppressed)
	}
	r.logger.Print(msg)
}
