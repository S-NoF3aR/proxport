package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

type App struct {
	cfg    Config
	logger *log.Logger

	listeners []io.Closer
	certs     map[string]*certReloader
	limiter   *connLimiter
	wg        sync.WaitGroup

	// noisy is for messages an attacker can trigger at will, such as failed
	// TLS handshakes or rejected connections.
	noisy *rateLimitedLog

	// forceClose is cancelled when the shutdown grace period ends; open
	// connections close themselves when it fires.
	forceClose  context.Context
	cancelForce context.CancelFunc
	activeConns atomic.Int64
}

func NewApp(cfg Config, logger *log.Logger) *App {
	forceClose, cancel := context.WithCancel(context.Background())
	return &App{
		cfg:         cfg,
		logger:      logger,
		certs:       map[string]*certReloader{},
		limiter:     newConnLimiter(cfg.MaxConnections, cfg.MaxConnsPerIP),
		noisy:       newRateLimitedLog(logger, 10*time.Second),
		forceClose:  forceClose,
		cancelForce: cancel,
	}
}

// Run starts every forward rule and blocks until ctx is cancelled. It then
// stops accepting traffic, gives open connections up to shutdown_timeout to
// finish, and closes whatever is left.
func (a *App) Run(ctx context.Context) error {
	defer a.cancelForce()

	for _, rule := range a.cfg.Forwards {
		var err error
		switch rule.Protocol {
		case "tcp":
			err = a.startTCPRule(ctx, rule)
		case "udp":
			err = a.startUDPRule(rule)
		default:
			err = fmt.Errorf("unsupported protocol %q", rule.Protocol)
		}
		if err != nil {
			a.closeListeners()
			a.cancelForce()
			a.wg.Wait()
			return fmt.Errorf("rule %q: %w", rule.displayName(), err)
		}
	}

	<-ctx.Done()
	a.logger.Printf("shutdown signal received, closing listeners")
	a.closeListeners()

	done := make(chan struct{})
	go func() {
		a.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(a.cfg.ShutdownTimeout.Duration):
		a.logger.Printf("shutdown timeout reached, closing %d open connections", a.activeConns.Load())
		a.cancelForce()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			return errors.New("shutdown timed out while waiting for active handlers")
		}
	}

	a.logger.Printf("shutdown complete")
	return nil
}

func (a *App) closeListeners() {
	for _, listener := range a.listeners {
		_ = listener.Close()
	}
}

// goTracked runs fn in a goroutine that Run waits for during shutdown.
func (a *App) goTracked(fn func()) {
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		fn()
	}()
}
