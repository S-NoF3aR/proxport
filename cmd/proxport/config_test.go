package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTempConfig(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadExampleConfig(t *testing.T) {
	cfg, err := loadConfig("../../config.example.yaml")
	if err != nil {
		t.Fatalf("example config does not load: %v", err)
	}
	if len(cfg.Forwards) == 0 {
		t.Fatal("example config has no forwards")
	}
}

func TestParseYAMLConfig(t *testing.T) {
	path := writeTempConfig(t, "config.yaml", `
# global settings
listen_address: "::"   # dual stack
dial_timeout: 2s
udp_idle_timeout: 90s
forwards:
- name: ssh # no indent before the dash is valid YAML too
  listen_port: 2222
  target_host: 10.0.0.1
  target_port: 22
-
  name: 'web #1'
  protocol: TCP
  listen_port: 443
  target_host: 10.0.0.2
  target_port: 80
  tls: true
-   name: game
    protocol: udp
    listen_port: 27015
    target_host: fd00::3
    target_port: 27015
`)

	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.ListenAddress != "::" || cfg.DialTimeout.Duration != 2*time.Second || cfg.UDPIdleTimeout.Duration != 90*time.Second {
		t.Errorf("unexpected globals: %+v", cfg)
	}
	if cfg.ShutdownTimeout.Duration != defaultShutdownTimeout || cfg.UDPMaxSessions != defaultUDPMaxSessions {
		t.Errorf("defaults not applied: %+v", cfg)
	}
	if len(cfg.Forwards) != 3 {
		t.Fatalf("want 3 forwards, got %d", len(cfg.Forwards))
	}

	ssh, web, game := cfg.Forwards[0], cfg.Forwards[1], cfg.Forwards[2]
	if ssh.Protocol != "tcp" || ssh.ListenPort != 2222 || ssh.TargetPort != 22 || ssh.hasTLS() {
		t.Errorf("ssh rule: %+v", ssh)
	}
	if web.Name != "web #1" || web.Protocol != "tcp" || !web.hasTLS() ||
		web.TLSCertFile != defaultProxmoxTLSCertFile || web.TLSKeyFile != defaultProxmoxTLSKeyFile {
		t.Errorf("web rule: %+v", web)
	}
	if game.Protocol != "udp" || game.TargetHost != "fd00::3" || game.targetAddress() != "[fd00::3]:27015" {
		t.Errorf("game rule: %+v", game)
	}
}

func TestLoadJSONConfig(t *testing.T) {
	path := writeTempConfig(t, "config.json", `{
		"dial_timeout": "3s",
		"forwards": [{"listen_port": 8080, "target_host": "10.0.0.1", "target_port": 80}]
	}`)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DialTimeout.Duration != 3*time.Second || cfg.ListenAddress != defaultListenAddress {
		t.Errorf("unexpected config: %+v", cfg)
	}
	if got := cfg.Forwards[0].displayName(); got != "tcp-8080" {
		t.Errorf("displayName = %q", got)
	}

	path = writeTempConfig(t, "bad.json", `{"forwardz": []}`)
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "forwardz") {
		t.Errorf("unknown JSON key not rejected: %v", err)
	}
}

func TestConfigErrors(t *testing.T) {
	const rule = "forwards:\n  - listen_port: 80\n    target_host: 10.0.0.1\n    target_port: 80\n"

	tests := []struct {
		name, config, wantErr string
	}{
		{"no forwards", "listen_address: 0.0.0.0\n", "at least one forward"},
		{"bad listen address", "listen_address: example.com\n" + rule, "listen_address"},
		{"unknown key", "listen_adress: 0.0.0.0\n" + rule, "unknown config key"},
		{"unknown forward key", rule + "    target_hots: x\n", "unknown forward key"},
		{"bad port", "forwards:\n  - listen_port: http\n", "invalid listen_port"},
		{"port range", "forwards:\n  - listen_port: 70000\n    target_host: 10.0.0.1\n    target_port: 80\n", "listen_port must be"},
		{"hostname target", "forwards:\n  - listen_port: 80\n    target_host: vm.local\n    target_port: 80\n", "target_host"},
		{"bad protocol", rule + "    protocol: sctp\n", "protocol"},
		{"udp tls", rule + "    protocol: udp\n    tls: true\n", "only supported for tcp"},
		{"bad bool", rule + "    tls: yes\n", "invalid tls"},
		{"misaligned field", rule + "      name: x\n", "not aligned"},
		{"tab indent", "forwards:\n\t- listen_port: 80\n", "tabs"},
		{"list outside forwards", "- listen_port: 80\n", "only valid under forwards"},
		{"duplicate port", rule + "  - listen_port: 80\n    target_host: 10.0.0.2\n    target_port: 81\n", "used by both"},
		{"bad duration", "dial_timeout: 5\n" + rule, "invalid dial_timeout"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeTempConfig(t, "config.yaml", tt.config)
			_, err := loadConfig(path)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("want error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestSameListenPortDifferentProtocols(t *testing.T) {
	path := writeTempConfig(t, "config.yaml", `forwards:
  - listen_port: 53
    target_host: 10.0.0.1
    target_port: 53
  - protocol: udp
    listen_port: 53
    target_host: 10.0.0.1
    target_port: 53
`)
	if _, err := loadConfig(path); err != nil {
		t.Fatalf("tcp and udp on the same port should be allowed: %v", err)
	}
}

func TestStripYAMLComment(t *testing.T) {
	tests := map[string]string{
		"key: value # comment": "key: value",
		"key: 'a # b'":         "key: 'a # b'",
		`key: "a # b" # c`:     `key: "a # b"`,
		"key: a#b":             "key: a#b",
		"# whole line":         "",
	}
	for in, want := range tests {
		if got := stripYAMLComment(in); got != want {
			t.Errorf("stripYAMLComment(%q) = %q, want %q", in, got, want)
		}
	}
}
