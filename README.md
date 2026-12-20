# Control

[![CI](https://github.com/raulnid/control/actions/workflows/ci.yaml/badge.svg)](https://github.com/raulnid/control/actions/workflows/ci.yaml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A lightweight, self-hosted "Find My" map and remote power dashboard for Linux machines — built with a **zero-Tokio, zero-Serde Rust agent (~1.8 MiB RAM)**, a single-threaded Axum streaming hub, and a clean MapLibre + React UI.

<img width="860" height="494" alt="control-demo" src="https://github.com/user-attachments/assets/af501024-9f1c-449e-ac7a-6b8843cdb789" />


> **Heads up:** I built this primarily for my own homelab and personal Linux machines. That's why it leans into opinionated things I already run — like `step-ca` for mTLS device certificates, `systemd` on the nodes, and a Kaniko `Jenkinsfile` for my cluster. That said, everything is self-contained, documented, and MIT-licensed, so if you want to spin it up yourself or borrow parts of it, go for it.

---

## Why I built it

I wanted a single map where I could check on my desktop, VPS, and homelab servers — see where they are, what network/VPN they're on, CPU/temp/RAM/disk/battery, wake a powered-off PC over Wake-on-LAN, or hard-reboot a frozen box — **without** installing a 60–150 MB Go/Node/Python agent on every machine.

So I split it into three tiny pieces:

```mermaid
flowchart LR
    subgraph Devices["Linux Devices (control-agent)"]
        A1["Desktop / Laptop<br/>~1.8 MiB RSS · mlockall"]
        A2["Homelab / VPS<br/>Zero-fork SysRq · WoL relay"]
    end

    subgraph Server["Control Server (control-api · ~4 MiB RSS)"]
        MTLS["Agent Listener :8443<br/>Strict step-ca mTLS<br/>Full-duplex HTTP/1.1 NDJSON"]
        REST["UI & REST Listener :8080<br/>Static UI + SSE /api/v1/events<br/>(behind SSO / reverse proxy)"]
        STORE[("devices.json<br/>Debounced atomic flush")]
        MTLS <--> STORE
        REST <--> STORE
    end

    subgraph Browser["Web UI (React + MapLibre GL)"]
        UI["Interactive Map & Inspector<br/>Live SSE updates · Pin on map"]
    end

    A1 <-->|"1 persistent mTLS stream"| MTLS
    A2 <-->|"1 persistent mTLS stream"| MTLS
    REST <-->|"SSE + REST"| UI
```

---

## Measured Footprint

Numbers from release builds (`opt-level = "z"`, fat LTO, single codegen unit, stripped):

| Component | Binary / Bundle Size | Live RAM (RSS) | Dependencies / Notes |
| :--- | ---: | ---: | :--- |
| **`control-agent`** (static musl) | **~1.5 MB** | **~1.8 MiB** | 3 crates: `rustls`, `rustls-pemfile`, `libc` (no Tokio, no Hyper, no Serde) |
| **`control-api`** (static musl) | **~2.4 MB** | **~4.1 MiB** | Single-threaded `tokio` (`current_thread`) + Axum + `rustls` |
| **Container image** (`FROM scratch`) | **~15 MB** | **~4.1 MiB** | Bundles `control-api`, built Web UI, and pre-compiled `control-agent` |
| **`control-ui`** (Vite code-split) | **80 KB** gzip core | — | `maplibre-gl` (284 KB gz) & `framer-motion` (45 KB gz) split into immutable chunks |

*(On glibc Linux, `control-agent` sits around ~3.0 MiB RSS because of `libc.so.6` + `ld-linux`; the static musl build installed by the container/CI runs at ~1.8 MiB RSS even with `mlockall` enabled.)*

---

## Key Engineering Choices

- **Zero-async Linux agent (`agent/`)** — Instead of pulling in Tokio, Hyper, and Serde, the agent runs a single blocking `libc::poll()` loop over synchronous `rustls` + HTTP/1.1 chunked NDJSON streaming. Telemetry reads `/proc` and `/sys` into stack buffers, caches sysfs paths via `OnceLock`, queries IPv4 + VPN addresses in a single `getifaddrs()` pass, hashes quantized snapshots with zero-allocation FNV-1a to skip duplicate sends, and writes each chunk in a single syscall from a reusable scratch buffer.
- **Built to survive crashing hosts** — Passing `--watchdog` to the installer pins the agent's pages in physical RAM (`mlockall`), marks it OOM-immune (`OOMScoreAdjust=-1000`, `Nice=-20`, realtime I/O), enables `kernel.panic = 10` + a 30s systemd hardware watchdog, and powers the UI's **Force Reboot / Force Off** actions using zero-fork `/proc/sysrq-trigger` (`s` → `u` → `b`/`o`) + `reboot(2)`.
- **No `step-cli` required on devices** — Enrolling a machine against `step-ca` and renewing its 30-day client certificate every 12h uses pure `openssl` + `curl` against `/1.0/sign` and `/1.0/renew`.
- **Ed25519-signed OTA self-updates with canary soak & automatic rollback** — `control-api` only pushes binaries with a detached Ed25519 `.sig` file (signed offline via `control-api --sign-binary`, keeping the private key off the server). Flagging any device as a **Canary** holds fleet rollout until an online canary soaks healthy for 5 minutes. The agent fails closed without a pinned Ed25519 pubkey (`--ota-pubkey`), verifies signature (`ring`) + ELF magic + SHA-256, runs a pre-flight `--self-check`, backs up to `.prev`, and automatically rolls back if it crash-loops or fails to receive `ServerFrame::Ack` within 60s.
- **PostgreSQL mTLS persistence, audit log, 24h sparklines, & Prometheus `/metrics`** — Optional pure-Rust `tokio-postgres` + `rustls` mTLS (`verify-full` + client certs) stores devices, 7-day telemetry samples (powering 24h CPU/temp sparklines), an immutable actor-tagged audit log, and instant certificate revocations (with zero-DB JSON fallback for local/demo runs). Dedicated `--metrics-bind` exposes Prometheus metrics including per-device cert expiry and temps.
- **Layered geolocation** — Hardware GPS (`gpsd`) → `GeoClue2` → Wi-Fi BSSID positioning via [BeaconDB](https://beacondb.net/) over HTTPS → HTTPS IP fallback (`get.geojs.io`), plus click-on-map manual pins for wired servers.
- **Wake-on-LAN relay** — Waking a sleeping desktop automatically picks the best online peer agent on the same subnet/SSID to relay the 102-byte magic packet (plus a direct LAN broadcast fallback from the server).

---

## Security Model

- **Split listeners + proxy-auth enforcement (`--agent-bind`, `--require-auth-header`)** — The browser UI/REST port (`:8080`) has `/api/v1/agent/stream` disabled, sits behind your reverse proxy / SSO (e.g. Authentik, Authelia), and can enforce the proxy-injected identity header (`--require-auth-header X-authentik-username` + optional `--allowed-users`) so bypassing the proxy returns `401`/`403` instead of handing out power control. Agents connect exclusively to the dedicated mTLS listener (`:8443`).
- **Cryptographic mTLS device identity, X.509 EKU/Issuer checks, & instant revocation** — On mTLS connections, `control-api` parses the verified leaf certificate with `x509-parser` (verifying `clientAuth` EKU, optional `--allowed-issuer`, Subject CN/SAN, serial, and expiry), derives the authoritative `device_id` directly from `<label>.<device-domain>`, persists ownership across restarts, and supports one-click **Revoke** (persisted deny-list + immediate live-stream disconnect).
- **No shell injection or wildcard CORS** — `Host`/`X-Forwarded-Host` headers injected into `/install.sh` are validated against a strict character allowlist; CORS is same-origin by default (`--cors-origin` is opt-in); CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, 64 KiB frame/body caps, 10s TLS handshake timeouts, and a 1024-connection semaphore are enforced out of the box.
- **All external traffic over TLS** — Control streams, signed OTA binary downloads (refuses plaintext HTTP from remote hosts), Wi-Fi WPS lookups, and IP geolocation fallback all require HTTPS.
- **Hardened runtime** — `control-api` runs as non-root (`65532:65532`) in a `FROM scratch` container (or a `ProtectSystem=strict` systemd unit); `control-agent` runs with `NoNewPrivileges=yes`, `ProtectSystem=strict` (scoped `ReadWritePaths`), `PrivateTmp`, `ProtectHome`, `ProtectKernelModules`, `ProtectControlGroups`, `RestrictNamespaces`, `LockPersonality`, and `MemoryDenyWriteExecute`.

---

## Try It Locally (30 Seconds)

### Option 1: Docker Compose (instant demo)
Starts the full stack with `--demo` sample devices pre-loaded on `http://localhost:8080`:

```bash
docker compose up --build
```

### Option 2: From Source (Rust + Node)
```bash
# 1. Build the Rust workspace & Web UI
cargo build --release --workspace
npm --prefix ui ci
npm --prefix ui run build

# 2. Run the API + UI server (drop --demo once you connect real devices)
./target/release/control-api --bind 127.0.0.1:8080 --static-dir ./ui/dist --demo

# 3. Connect your own Linux machine in another terminal (--dry-run-power keeps it safe while testing)
./target/release/control-agent --server http://127.0.0.1:8080 --dry-run-power
```

Open **http://localhost:8080**.

---

## Deploying on Your Own Machines

### Installing `control-agent` on Linux (`systemd`)
`control-api` serves `/install.sh` pre-filled with your server URL and streams the pre-built musl binary from `/downloads/`:

```bash
# Quick LAN install (no mTLS)
curl -fsSL http://your-server:8080/install.sh | sudo bash -s -- --enable-wol

# Production mTLS install with step-ca + crash recovery watchdog
curl -fsSL https://control.example.com/install.sh | sudo bash -s -- \
  --step-token <ONE_TIME_TOKEN> \
  --step-ca-url https://ca.example.com \
  --enable-wol --watchdog

# Clean uninstall (removes binary, certs, timers, and systemd unit)
curl -fsSL https://control.example.com/install.sh | sudo bash -s -- --uninstall
```

### Running `control-api` with Split mTLS (`step-ca`)
```bash
./control-api \
  --bind 0.0.0.0:8080 \
  --agent-bind 0.0.0.0:8443 \
  --agent-url https://agent.control.example.com \
  --public-url https://control.example.com \
  --step-ca-url https://ca.example.com \
  --device-domain devices.example.com \
  --require-auth-header X-authentik-username \
  --allowed-users youruser \
  --tls-cert /etc/control-tls/tls.crt \
  --tls-key /etc/control-tls/tls.key \
  --tls-client-ca /etc/control-ca/ca.crt \
  --static-dir /ui/dist \
  --binaries-dir /binaries \
  --data-dir /data
```

All flags also accept `CONTROL_*` environment variables (run `control-api --help` or `control-agent --help` for the full list). For bare-metal Linux servers, `sudo ./scripts/install-server.sh` installs a dedicated `control` user and hardened systemd service.

---

## Project Layout

```text
├── agent/          # Zero-Tokio Linux daemon (poll + sync rustls + /proc & /sys)
├── api/            # Single-threaded Axum hub, mTLS verifier, SSE fanout, OTA binary server
├── shared/         # Wire protocol types, MAC/WoL helpers, streaming SHA-256
├── ui/             # React 19 + TypeScript + Tailwind v4 + Framer Motion + MapLibre GL
├── scripts/        # Linux systemd installers for agent & server
├── deploy/         # FROM scratch Dockerfiles & systemd unit
├── docker-compose.yml
└── Jenkinsfile     # Personal homelab Kaniko + GitOps pipeline (GitHub Actions CI is in .github/)
```

---

## Development & Tests

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
npm --prefix ui run build
```

## License

[MIT](LICENSE)
