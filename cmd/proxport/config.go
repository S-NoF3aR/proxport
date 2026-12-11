package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultListenAddress   = "0.0.0.0"
	defaultDialTimeout     = 5 * time.Second
	defaultShutdownTimeout = 10 * time.Second
	defaultUDPIdleTimeout  = 60 * time.Second
	defaultUDPMaxSessions  = 4096
	defaultMaxConnections  = 4096
	defaultMaxConnsPerIP   = 64
	defaultTCPIdleTimeout  = time.Hour

	defaultProxmoxTLSCertFile = "/etc/pve/local/pveproxy-ssl.pem"
	defaultProxmoxTLSKeyFile  = "/etc/pve/local/pveproxy-ssl.key"
)

type Config struct {
	ListenAddress   string        `json:"listen_address"`
	DialTimeout     Duration      `json:"dial_timeout"`
	ShutdownTimeout Duration      `json:"shutdown_timeout"`
	UDPIdleTimeout  Duration      `json:"udp_idle_timeout"`
	UDPMaxSessions  int           `json:"udp_max_sessions"`
	MaxConnections  int           `json:"max_connections"`
	MaxConnsPerIP   int           `json:"max_connections_per_ip"`
	TCPIdleTimeout  Duration      `json:"tcp_idle_timeout"`
	Forwards        []ForwardRule `json:"forwards"`
}

type ForwardRule struct {
	Name        string `json:"name"`
	Protocol    string `json:"protocol"`
	ListenPort  int    `json:"listen_port"`
	TargetHost  string `json:"target_host"`
	TargetPort  int    `json:"target_port"`
	TLSEnabled  bool   `json:"tls"`
	TLSCertFile string `json:"tls_cert_file"`
	TLSKeyFile  string `json:"tls_key_file"`

	// ProxyProtocol sends a PROXY protocol header ("v1" or "v2") to the
	// backend so it can see the real client address.
	ProxyProtocol string `json:"proxy_protocol"`
}

// Duration accepts Go duration strings such as "5s" or "1m30s" in JSON.
type Duration struct {
	time.Duration
}

func (d *Duration) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("duration must be a string such as \"5s\": %w", err)
	}

	parsed, err := time.ParseDuration(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", raw, err)
	}

	d.Duration = parsed
	return nil
}

func (rule ForwardRule) hasTLS() bool {
	return rule.TLSEnabled || rule.TLSCertFile != "" || rule.TLSKeyFile != ""
}

func (rule ForwardRule) displayName() string {
	if name := strings.TrimSpace(rule.Name); name != "" {
		return name
	}
	return fmt.Sprintf("%s-%d", normalizedProtocol(rule.Protocol), rule.ListenPort)
}

func (rule ForwardRule) targetAddress() string {
	return net.JoinHostPort(rule.TargetHost, strconv.Itoa(rule.TargetPort))
}

func normalizedProtocol(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "tcp"
	}
	return value
}

func loadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}

	var cfg Config
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&cfg); err != nil {
			return Config{}, fmt.Errorf("parse JSON config: %w", err)
		}
	default:
		cfg, err = parseYAMLConfig(data)
		if err != nil {
			return Config{}, fmt.Errorf("parse YAML config: %w", err)
		}
	}

	applyDefaults(&cfg)
	if err := validateConfig(&cfg); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func applyDefaults(cfg *Config) {
	if strings.TrimSpace(cfg.ListenAddress) == "" {
		cfg.ListenAddress = defaultListenAddress
	}
	if cfg.DialTimeout.Duration == 0 {
		cfg.DialTimeout.Duration = defaultDialTimeout
	}
	if cfg.ShutdownTimeout.Duration == 0 {
		cfg.ShutdownTimeout.Duration = defaultShutdownTimeout
	}
	if cfg.UDPIdleTimeout.Duration == 0 {
		cfg.UDPIdleTimeout.Duration = defaultUDPIdleTimeout
	}
	if cfg.UDPMaxSessions == 0 {
		cfg.UDPMaxSessions = defaultUDPMaxSessions
	}
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = defaultMaxConnections
	}
	if cfg.MaxConnsPerIP == 0 {
		cfg.MaxConnsPerIP = defaultMaxConnsPerIP
	}
	if cfg.TCPIdleTimeout.Duration == 0 {
		cfg.TCPIdleTimeout.Duration = defaultTCPIdleTimeout
	}
}

func validateConfig(cfg *Config) error {
	if net.ParseIP(cfg.ListenAddress) == nil {
		return fmt.Errorf("listen_address must be a valid IP address, got %q", cfg.ListenAddress)
	}
	if cfg.DialTimeout.Duration < 0 || cfg.ShutdownTimeout.Duration < 0 ||
		cfg.UDPIdleTimeout.Duration < 0 || cfg.TCPIdleTimeout.Duration < 0 {
		return errors.New("timeouts must not be negative")
	}
	if cfg.UDPMaxSessions < 0 || cfg.MaxConnections < 0 || cfg.MaxConnsPerIP < 0 {
		return errors.New("udp_max_sessions, max_connections and max_connections_per_ip must not be negative")
	}
	if len(cfg.Forwards) == 0 {
		return errors.New("config must contain at least one forward rule")
	}

	usedPorts := map[string]string{}
	for i := range cfg.Forwards {
		rule := &cfg.Forwards[i]
		rule.Name = strings.TrimSpace(rule.Name)
		rule.Protocol = normalizedProtocol(rule.Protocol)
		label := fmt.Sprintf("forwards[%d] (%s)", i, rule.displayName())

		if rule.Protocol != "tcp" && rule.Protocol != "udp" {
			return fmt.Errorf("%s: protocol must be tcp or udp, got %q", label, rule.Protocol)
		}
		if rule.ListenPort < 1 || rule.ListenPort > 65535 {
			return fmt.Errorf("%s: listen_port must be between 1 and 65535", label)
		}
		if rule.TargetPort < 1 || rule.TargetPort > 65535 {
			return fmt.Errorf("%s: target_port must be between 1 and 65535", label)
		}
		if net.ParseIP(rule.TargetHost) == nil {
			return fmt.Errorf("%s: target_host must be a valid IP address, got %q", label, rule.TargetHost)
		}
		rule.ProxyProtocol = strings.ToLower(strings.TrimSpace(rule.ProxyProtocol))
		switch rule.ProxyProtocol {
		case "", "v1", "v2":
		default:
			return fmt.Errorf("%s: proxy_protocol must be v1 or v2, got %q", label, rule.ProxyProtocol)
		}
		if rule.ProxyProtocol != "" && rule.Protocol != "tcp" {
			return fmt.Errorf("%s: proxy_protocol is only supported for tcp rules", label)
		}
		if rule.hasTLS() {
			if rule.Protocol != "tcp" {
				return fmt.Errorf("%s: TLS termination is only supported for tcp rules", label)
			}
			if rule.TLSCertFile == "" {
				rule.TLSCertFile = defaultProxmoxTLSCertFile
			}
			if rule.TLSKeyFile == "" {
				rule.TLSKeyFile = defaultProxmoxTLSKeyFile
			}
		}

		portKey := fmt.Sprintf("%s/%d", rule.Protocol, rule.ListenPort)
		if previous, exists := usedPorts[portKey]; exists {
			return fmt.Errorf("%s listen_port %d is used by both %q and %q", rule.Protocol, rule.ListenPort, previous, rule.displayName())
		}
		usedPorts[portKey] = rule.displayName()
	}

	return nil
}

// parseYAMLConfig understands the small YAML subset proxport needs: top-level
// scalar keys plus a "forwards" block sequence of flat mappings. It keeps the
// binary dependency-free.
func parseYAMLConfig(data []byte) (Config, error) {
	var cfg Config
	var current *ForwardRule
	inForwards := false
	itemIndent := -1 // column of the "-" for forward entries
	fieldIndent := -1

	for index, rawLine := range strings.Split(string(data), "\n") {
		lineNumber := index + 1
		line := stripYAMLComment(strings.TrimRight(rawLine, "\r"))
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed == "---" {
			continue
		}
		if strings.HasPrefix(strings.TrimLeft(line, " "), "\t") {
			return Config{}, fmt.Errorf("line %d: tabs are not allowed for indentation", lineNumber)
		}

		indent := len(line) - len(strings.TrimLeft(line, " "))

		if trimmed == "-" || strings.HasPrefix(trimmed, "- ") {
			if !inForwards {
				return Config{}, fmt.Errorf("line %d: list items are only valid under forwards", lineNumber)
			}
			if itemIndent == -1 {
				itemIndent = indent
			} else if indent != itemIndent {
				return Config{}, fmt.Errorf("line %d: forward entries must all use the same indentation", lineNumber)
			}

			cfg.Forwards = append(cfg.Forwards, ForwardRule{})
			current = &cfg.Forwards[len(cfg.Forwards)-1]

			rest := trimmed[1:]
			remainder := strings.TrimLeft(rest, " ")
			if remainder == "" {
				fieldIndent = -1 // learned from the next line
				continue
			}
			fieldIndent = indent + 1 + (len(rest) - len(remainder))

			key, value, err := splitYAMLKeyValue(remainder, lineNumber)
			if err != nil {
				return Config{}, err
			}
			if err := assignForwardField(current, key, value, lineNumber); err != nil {
				return Config{}, err
			}
			continue
		}

		key, value, err := splitYAMLKeyValue(trimmed, lineNumber)
		if err != nil {
			return Config{}, err
		}

		if indent == 0 {
			current = nil
			inForwards = false
			if key == "forwards" {
				if value == "[]" {
					continue
				}
				if value != "" {
					return Config{}, fmt.Errorf("line %d: forwards must be a block list", lineNumber)
				}
				inForwards = true
				itemIndent = -1
				continue
			}
			if value == "" {
				return Config{}, fmt.Errorf("line %d: %s needs a value", lineNumber, key)
			}
			if err := assignConfigField(&cfg, key, value, lineNumber); err != nil {
				return Config{}, err
			}
			continue
		}

		if current == nil {
			return Config{}, fmt.Errorf("line %d: unexpected indented field %q", lineNumber, key)
		}
		if fieldIndent == -1 && indent > itemIndent {
			fieldIndent = indent
		}
		if indent != fieldIndent {
			return Config{}, fmt.Errorf("line %d: field %q is not aligned with the other fields of this forward entry", lineNumber, key)
		}
		if err := assignForwardField(current, key, value, lineNumber); err != nil {
			return Config{}, err
		}
	}

	return cfg, nil
}

// stripYAMLComment removes a trailing "# comment" that is not inside quotes.
func stripYAMLComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return strings.TrimRight(line[:i], " \t")
		}
	}
	return line
}

func splitYAMLKeyValue(line string, lineNumber int) (string, string, error) {
	key, value, found := strings.Cut(line, ":")
	if !found {
		return "", "", fmt.Errorf("line %d: expected \"key: value\"", lineNumber)
	}

	key = strings.TrimSpace(key)
	if key == "" {
		return "", "", fmt.Errorf("line %d: empty key", lineNumber)
	}

	return key, unquoteYAMLValue(strings.TrimSpace(value)), nil
}

func unquoteYAMLValue(value string) string {
	if len(value) >= 2 {
		first, last := value[0], value[len(value)-1]
		if (first == '"' || first == '\'') && first == last {
			return value[1 : len(value)-1]
		}
	}
	return value
}

func assignConfigField(cfg *Config, key, value string, lineNumber int) error {
	parseDuration := func(target *Duration) error {
		duration, err := time.ParseDuration(value)
		if err != nil {
			return fmt.Errorf("line %d: invalid %s %q: %w", lineNumber, key, value, err)
		}
		target.Duration = duration
		return nil
	}
	parseInt := func(target *int) error {
		n, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("line %d: invalid %s %q", lineNumber, key, value)
		}
		*target = n
		return nil
	}

	switch key {
	case "listen_address":
		cfg.ListenAddress = value
	case "dial_timeout":
		return parseDuration(&cfg.DialTimeout)
	case "shutdown_timeout":
		return parseDuration(&cfg.ShutdownTimeout)
	case "udp_idle_timeout":
		return parseDuration(&cfg.UDPIdleTimeout)
	case "tcp_idle_timeout":
		return parseDuration(&cfg.TCPIdleTimeout)
	case "udp_max_sessions":
		return parseInt(&cfg.UDPMaxSessions)
	case "max_connections":
		return parseInt(&cfg.MaxConnections)
	case "max_connections_per_ip":
		return parseInt(&cfg.MaxConnsPerIP)
	default:
		return fmt.Errorf("line %d: unknown config key %q", lineNumber, key)
	}
	return nil
}

func assignForwardField(rule *ForwardRule, key, value string, lineNumber int) error {
	parsePort := func(target *int) error {
		port, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("line %d: invalid %s %q", lineNumber, key, value)
		}
		*target = port
		return nil
	}

	switch key {
	case "name":
		rule.Name = value
	case "protocol":
		rule.Protocol = normalizedProtocol(value)
	case "listen_port":
		return parsePort(&rule.ListenPort)
	case "target_host":
		rule.TargetHost = value
	case "target_port":
		return parsePort(&rule.TargetPort)
	case "tls":
		enabled, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("line %d: invalid tls %q (use true or false)", lineNumber, value)
		}
		rule.TLSEnabled = enabled
	case "tls_cert_file":
		rule.TLSCertFile = value
	case "tls_key_file":
		rule.TLSKeyFile = value
	case "proxy_protocol":
		rule.ProxyProtocol = value
	default:
		return fmt.Errorf("line %d: unknown forward key %q", lineNumber, key)
	}
	return nil
}
