# proxport

`proxport` is a small, dependency-free Go daemon for a Proxmox host that has the public IP address. It listens on selected TCP or UDP ports on the host and forwards traffic to services running on VMs behind that host.

## What it does

- Listens on one or more TCP or UDP ports on the Proxmox host
- Forwards each incoming connection to a configured VM IP and port
- Can terminate TLS/HTTPS on the Proxmox host and forward plain TCP to a VM
- Uses a simple YAML config file
- Reloads renewed TLS certificates automatically (for example Proxmox ACME renewals)
- Logs startup, connections (with bytes transferred), failures, and disconnects
- Shuts down cleanly on `SIGTERM` and `Ctrl+C`: stops accepting, lets open connections finish for `shutdown_timeout`, then closes the rest

This is a user-space TCP/UDP proxy, not an iptables/nftables NAT helper. That makes it easier to understand, deploy, and run as a normal service.

## Project layout

```text
cmd/proxport/
  main.go      flags and startup
  app.go       lifecycle and graceful shutdown
  config.go    config loading, YAML subset parser, validation
  tcp.go       TCP forwarding and TLS termination
  certs.go     certificate loading and automatic reload
  udp.go       UDP forwarding with per-client sessions
  *_test.go    tests
config.example.yaml
```

## Build

```bash
go build -o proxport ./cmd/proxport
```

For a Linux Proxmox host from another machine (static binary):

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o proxport ./cmd/proxport
```

Run the tests with:

```bash
go test -race ./...
```

## Releases

GitHub Actions builds release artifacts automatically when you push a tag that starts with `v`, for example:

```bash
git tag v0.1.0
git push origin v0.1.0
```

Each release includes packaged binaries for Linux `amd64`, Linux `arm64`, and Windows `amd64`, plus a `checksums.txt` file.

Tag only commits that are already on `main`: the release workflow refuses tags that point anywhere else.

## Dependency updates

Dependabot checks Go modules and GitHub Actions weekly, waiting 3 days after a release before proposing it. Minor and patch updates are grouped into one PR per ecosystem, approved by the `Dependabot auto-merge` workflow and merged automatically once CI passes. Major updates get their own PR and wait for a manual review. The `go` version in `go.mod` is not updated by Dependabot; bump it when a Go release reaches end of life.

## Config

Copy `config.example.yaml` to `config.yaml` and adjust the VM addresses and ports.

Example:

```yaml
listen_address: 0.0.0.0
dial_timeout: 5s
forwards:
  - name: ssh-vm-101
    protocol: tcp
    listen_port: 2222
    target_host: 192.168.100.101
    target_port: 22
  - name: https-vm-102
    protocol: tcp
    listen_port: 443
    target_host: 192.168.100.102
    target_port: 80
    tls: true
  - name: game-vm-103
    protocol: udp
    listen_port: 27015
    target_host: 192.168.100.103
    target_port: 27015
```

Fields:

- `listen_address`: IP to bind on the Proxmox host, usually `0.0.0.0` (`::` for IPv4 and IPv6)
- `dial_timeout`: Timeout while connecting to the VM service, default `5s`
- `shutdown_timeout`: How long open connections may finish after a shutdown signal, default `10s`
- `udp_idle_timeout`: UDP sessions without traffic for this long are closed, default `60s`
- `udp_max_sessions`: Maximum concurrent UDP clients per rule, default `4096`; packets from new clients are dropped beyond that
- `forwards[].name`: Friendly log label
- `forwards[].protocol`: `tcp` or `udp`, defaults to `tcp`
- `forwards[].listen_port`: Public port opened on the Proxmox host
- `forwards[].target_host`: VM IP address reachable from the host
- `forwards[].target_port`: Port on the VM service
- `forwards[].tls`: `true` enables TLS termination on TCP rules
- `forwards[].tls_cert_file`: Optional certificate chain override for TLS termination on TCP rules
- `forwards[].tls_key_file`: Optional private key override for TLS termination on TCP rules

Setting `tls_cert_file` or `tls_key_file` also enables TLS for that rule.

The config format is a small YAML subset: top-level `key: value` pairs and a `forwards` list of flat mappings. Comments (`# ...`) and quoted values are supported; anchors, flow mappings, and multi-line strings are not. Unknown keys are rejected so typos are caught at startup.

## TLS termination

For HTTPS termination, configure the public rule as TCP and set `tls: true`. Clients connect to proxport using HTTPS, but proxport forwards decrypted plain HTTP/TCP traffic to the VM.

By default, TLS rules use the Proxmox host certificate files:

- Certificate: `/etc/pve/local/pveproxy-ssl.pem`
- Private key: `/etc/pve/local/pveproxy-ssl.key`

Example:

```yaml
- name: app-https
  protocol: tcp
  listen_port: 443
  target_host: 192.168.100.102
  target_port: 80
  tls: true
```

If you do not want to use the Proxmox certificate, set `tls_cert_file` and `tls_key_file` to custom paths on that rule.

TLS termination is only supported for TCP rules. The backend service does not need HTTPS in this setup.

The proxport process must be able to read both certificate files. They are loaded at startup, so a missing or broken certificate stops proxport from starting. After that, proxport checks the files for changes about once a minute and loads renewed certificates without a restart. If a changed certificate cannot be loaded (for example while it is being written), the previous one stays in use and the reload is retried.

proxport completes the TLS handshake (10 second limit) before it connects to the VM, so port scanners and failed handshakes never reach the backend.

## Run

```bash
./proxport ./config.yaml
```

If no argument is given, the app looks for `config.yaml` in the current directory. JSON is still accepted when you pass a `.json` file explicitly.

Other flags:

```bash
./proxport -check ./config.yaml   # validate the config and exit
./proxport -version               # print the version
```

## systemd service example

```ini
[Unit]
Description=TCP port forwarder for Proxmox VMs
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/proxport
ExecStartPre=/opt/proxport/proxport -check /opt/proxport/config.yaml
ExecStart=/opt/proxport/proxport /opt/proxport/config.yaml
Restart=on-failure
RestartSec=3
User=root
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

`root` is commonly needed when binding ports below `1024` such as `80` or `443`, and for reading the Proxmox private key in `/etc/pve/local`.

## Notes for Proxmox

- Make sure the Proxmox firewall allows the listening ports.
- Make sure the host can route to the VM IP addresses.
- This proxy supports both TCP and UDP forwarding.
- UDP forwarding keeps temporary per-client sessions so reply packets from the VM are routed back to the correct internet client.
- The VM sees connections coming from the Proxmox host's internal IP, not the client's IP. Client addresses are in proxport's log.
- Don't use `listen_port: 8006` (the Proxmox web UI) or other ports already used on the host.
