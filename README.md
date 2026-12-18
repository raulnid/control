# Control — Ultra-Lightweight Device Fleet & Map Dashboard

A minimalist, Notion-inspired "Find My" web dashboard and ultra-lightweight Rust device agent connected over persistent **full-duplex HTTP streaming**.

## Architecture (3 Parts)

1. **`agent/` (`control-agent`)** — Single-threaded Rust daemon (`tokio` `current_thread`, direct Linux `/proc` & `/sys` reads, zero bloat) that holds a single persistent NDJSON HTTP streaming connection (`POST /api/v1/agent/stream`, HTTP/1.1 chunked or HTTP/2) to the API server.
   - Reports: Local IP, Wi-Fi SSID / Ethernet interface, MAC address, subnet/broadcast, Battery % & wattage (when present), Hardware GPS (`gpsd`) / OS location (`GeoClue2`) with IP geolocation fallback, and its own exact RSS footprint.
   - Executes: Instant `shutdown`, `reboot`, `suspend`, on-demand `locate`, and **Wake-on-LAN (WoL) relay** for sleeping/powered-off devices on the same LAN.
2. **`api/` (`control-api`)** — Single-threaded Rust Axum streaming hub.
   - Maintains live full-duplex HTTP streams to agents, persists offline device state atomically in `data/devices.json`, streams real-time updates to browsers over SSE (`GET /api/v1/events`), and relays Wake-on-LAN magic packets via the best online peer agent on the same subnet + local LAN broadcast.
   - Optionally serves the built Web UI (`--static-dir ./ui/dist`) or runs standalone.
3. **`ui/` (`control-ui`)** — Clean Notion-style React + Tailwind + Framer Motion + MapLibre GL web app with light/dark Positron maps, animated device pins, inline renaming, icon picker, click-to-pin map overrides, and safe inline power confirmations.

## Quick Start (Local)

### 1. Build Release Binaries & Web UI
```bash
cargo build --release --workspace
npm --prefix ui install
npm --prefix ui run build
```

### 2. Start the API + Web UI
```bash
./target/release/control-api --bind 0.0.0.0:8080 --static-dir ./ui/dist
```
*(Pass `--demo` if you want sample devices seeded when `data/devices.json` is empty.)*

Open `http://localhost:8080` in your browser.

### 3. Start the Agent on a Linux Device
```bash
./target/release/control-agent --server http://127.0.0.1:8080
```
*(Pass `--dry-run-power` while testing if you don't want Shutdown/Reboot commands to actually power off your dev machine!)*

## Installing `control-agent` on Linux Devices

### Option A — One-line Remote Install (Recommended)
`control-api` automatically serves `/install.sh` (pre-configured with your server URL) and the compiled `control-agent` binary:

```bash
# Standard install (laptops, servers, Pis)
curl -fsSL http://your-server:8080/install.sh | sudo bash

# Desktops: also enable Wake-on-LAN persistently (ethtool + udev rule)
curl -fsSL http://your-server:8080/install.sh | sudo bash -s -- --enable-wol

# Uninstall cleanly
curl -fsSL http://your-server:8080/install.sh | sudo bash -s -- --uninstall
```

### Option B — Local Repo Install
```bash
sudo ./scripts/install-agent.sh --server http://your-server:8080
```

## Installing `control-api` + Web UI on a Linux Server

### Option A — Bare-Metal / VM (`systemd`)
```bash
cargo build --release --workspace
npm --prefix ui run build
sudo ./scripts/install-server.sh --bind 0.0.0.0:8080
```

### Option B — Container / Kubernetes Cluster
```bash
docker build -f deploy/Dockerfile -t control:latest .
docker run -d -p 8080:8080 -v control-data:/data control:latest
```

## Ready for Next Step: `step-ca` mTLS

Both `control-api` and `control-agent` already ship with `rustls` mTLS hooks ready for your `step-ca` cluster certificates:

- **API Server (`control-api`)**:
  - `--tls-cert /path/to/server.crt` (`CONTROL_TLS_CERT`)
  - `--tls-key /path/to/server.key` (`CONTROL_TLS_KEY`)
  - `--tls-client-ca /path/to/root_ca.crt` (`CONTROL_TLS_CLIENT_CA`) — enforces client mTLS!
- **Device Agent (`control-agent`)**:
  - `--server https://control.yourdomain`
  - `--http2` (negotiates native HTTP/2 streaming via ALPN `h2`)
  - `--tls-cert /path/to/device.crt` (`CONTROL_TLS_CERT`)
  - `--tls-key /path/to/device.key` (`CONTROL_TLS_KEY`)
  - `--tls-ca /path/to/root_ca.crt` (`CONTROL_TLS_CA`)
