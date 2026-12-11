package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"sync"
	"time"
)

const certCheckInterval = time.Minute

// certReloader serves a certificate from disk and reloads it when the files
// change, so renewed certificates (for example from Proxmox ACME) are picked
// up without restarting proxport.
type certReloader struct {
	certFile, keyFile string
	logger            *log.Logger
	checkInterval     time.Duration

	mu        sync.Mutex
	cert      *tls.Certificate
	certMod   time.Time
	keyMod    time.Time
	lastCheck time.Time
}

func (a *App) certReloaderFor(certFile, keyFile string) (*certReloader, error) {
	key := certFile + "\x00" + keyFile
	if reloader, ok := a.certs[key]; ok {
		return reloader, nil
	}

	reloader, err := newCertReloader(certFile, keyFile, a.logger)
	if err != nil {
		return nil, err
	}
	a.certs[key] = reloader
	return reloader, nil
}

func newCertReloader(certFile, keyFile string, logger *log.Logger) (*certReloader, error) {
	r := &certReloader{
		certFile:      certFile,
		keyFile:       keyFile,
		logger:        logger,
		checkInterval: certCheckInterval,
	}
	certMod, keyMod, err := r.modTimes()
	if err != nil {
		return nil, err
	}
	if err := r.load(certMod, keyMod); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if time.Since(r.lastCheck) >= r.checkInterval {
		r.lastCheck = time.Now()
		certMod, keyMod, err := r.modTimes()
		if err != nil {
			r.logger.Printf("tls: cannot check %s for changes: %v", r.certFile, err)
		} else if !certMod.Equal(r.certMod) || !keyMod.Equal(r.keyMod) {
			// On failure keep serving the old certificate; the files may be
			// mid-update and the next check will try again.
			if err := r.load(certMod, keyMod); err != nil {
				r.logger.Printf("tls: reload failed, keeping previous certificate: %v", err)
			}
		}
	}

	return r.cert, nil
}

func (r *certReloader) modTimes() (certMod, keyMod time.Time, err error) {
	certInfo, err := os.Stat(r.certFile)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("tls certificate: %w", err)
	}
	keyInfo, err := os.Stat(r.keyFile)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("tls key: %w", err)
	}
	return certInfo.ModTime(), keyInfo.ModTime(), nil
}

// load must be called with r.mu held, or before r is shared.
func (r *certReloader) load(certMod, keyMod time.Time) error {
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("load TLS certificate %s / key %s: %w", r.certFile, r.keyFile, err)
	}

	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse TLS certificate %s: %w", r.certFile, err)
	}
	cert.Leaf = leaf

	r.cert = &cert
	r.certMod = certMod
	r.keyMod = keyMod

	subject := leaf.Subject.CommonName
	if len(leaf.DNSNames) > 0 {
		subject = fmt.Sprint(leaf.DNSNames)
	}
	r.logger.Printf("tls: loaded certificate %s for %s, valid until %s", r.certFile, subject, leaf.NotAfter.UTC().Format(time.RFC3339))
	if time.Now().After(leaf.NotAfter) {
		r.logger.Printf("tls: WARNING certificate %s has expired", r.certFile)
	}
	return nil
}
