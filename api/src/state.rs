use bytes::Bytes;
use control_shared::{
    AgentFootprint, BatteryInfo, BatteryStatus, ConnectionKind, DeviceKind, DeviceRecord,
    LocationInfo, LocationSource, NetworkInfo, ServerFrame, Sha256, TelemetryPayload, UiEvent,
    build_wol_packet, is_valid_coords, is_valid_device_id, parse_mac,
};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc};

/// Hard ceiling on tracked devices to bound memory even if an enrolled client misbehaves.
pub const MAX_DEVICES: usize = 512;

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct AgentConn {
    pub conn_id: u64,
    pub tx: mpsc::Sender<Bytes>,
}

pub struct AgentBinaryInfo {
    pub path: PathBuf,
    pub sha256: String,
    /// Optional 64-byte Ed25519 signature (128 hex chars) read from `<binary>.sig` over the raw SHA-256 digest.
    pub signature: Option<String>,
}

pub struct AppState {
    pub started_at: Instant,
    store_path: PathBuf,
    pub binaries_dir: Option<PathBuf>,
    /// Cached `arch -> AgentBinaryInfo` scanned from `binaries_dir` at startup.
    pub agent_binaries: HashMap<String, AgentBinaryInfo>,
    pub agent_url: Option<String>,
    pub public_url: Option<String>,
    pub step_ca_url: Option<String>,
    pub device_domain: Option<String>,
    pub tls_enabled: bool,
    devices: RwLock<HashMap<String, DeviceRecord>>,
    connections: RwLock<HashMap<String, AgentConn>>,
    /// Maps `device_id -> mTLS certificate subject` (persisted via `DeviceRecord.cert_subject`).
    cert_owners: RwLock<HashMap<String, String>>,
    last_update_push: RwLock<HashMap<String, Instant>>,
    /// Pre-serialized SSE lines (`data: {...}\n\n`) shared zero-copy across all connected browsers.
    pub ui_tx: broadcast::Sender<Bytes>,
    dirty: AtomicBool,
    next_id: AtomicU64,
}

pub struct AppConfigMeta {
    pub data_dir: PathBuf,
    pub binaries_dir: Option<PathBuf>,
    pub agent_url: Option<String>,
    pub public_url: Option<String>,
    pub step_ca_url: Option<String>,
    pub device_domain: Option<String>,
    pub tls_enabled: bool,
    pub seed_demo: bool,
}

impl AppState {
    pub fn new(meta: AppConfigMeta) -> Arc<Self> {
        let _ = fs::create_dir_all(&meta.data_dir);
        let store_path = meta.data_dir.join("devices.json");

        let mut loaded: HashMap<String, DeviceRecord> = fs::read_to_string(&store_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<DeviceRecord>>(&s).ok())
            .map(|list| {
                list.into_iter()
                    .take(MAX_DEVICES)
                    .map(|mut d| {
                        // On fresh API boot, all persisted devices start offline until their agent reconnects.
                        d.online = false;
                        (d.id.clone(), d)
                    })
                    .collect()
            })
            .unwrap_or_default();

        if meta.seed_demo && loaded.is_empty() {
            for dev in demo_devices() {
                loaded.insert(dev.id.clone(), dev);
            }
        }

        // Restore persisted mTLS ownership from devices.json so restarts never reopen a hijack window.
        let mut loaded_owners: HashMap<String, String> = HashMap::new();
        for dev in loaded.values() {
            if let Some(ref subj) = dev.cert_subject {
                loaded_owners.insert(dev.id.clone(), subj.clone());
            }
        }

        let agent_binaries = meta
            .binaries_dir
            .as_deref()
            .map(scan_agent_binaries)
            .unwrap_or_default();
        for (arch, info) in &agent_binaries {
            eprintln!(
                "[control-api] agent binary ready: arch={arch} sha256={}.. signed={} ({})",
                &info.sha256[..8],
                info.signature.is_some(),
                info.path.display()
            );
        }

        let (ui_tx, _) = broadcast::channel(256);

        let state = Arc::new(Self {
            started_at: Instant::now(),
            store_path,
            binaries_dir: meta.binaries_dir,
            agent_binaries,
            agent_url: meta.agent_url,
            public_url: meta.public_url,
            step_ca_url: meta.step_ca_url,
            device_domain: meta.device_domain,
            tls_enabled: meta.tls_enabled,
            devices: RwLock::new(loaded),
            connections: RwLock::new(HashMap::new()),
            cert_owners: RwLock::new(loaded_owners),
            last_update_push: RwLock::new(HashMap::new()),
            ui_tx,
            dirty: AtomicBool::new(false),
            next_id: AtomicU64::new(1),
        });

        state.flush_now();
        state
    }

    pub fn next_seq_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn next_command_id(&self) -> String {
        format!("cmd-{}", self.next_seq_id())
    }

    pub fn device_count(&self) -> usize {
        self.devices.read().unwrap().len()
    }

    pub fn list_devices(&self) -> Vec<DeviceRecord> {
        let guard = self.devices.read().unwrap();
        let mut list: Vec<DeviceRecord> = guard.values().cloned().collect();
        list.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        list
    }

    pub fn get_device(&self, id: &str) -> Option<DeviceRecord> {
        self.devices.read().unwrap().get(id).cloned()
    }

    pub fn connected_count(&self) -> usize {
        self.connections.read().unwrap().len()
    }

    /// Check & record mTLS certificate subject ownership for a `device_id`.
    /// Prevents one enrolled device certificate from spoofing or hijacking another device's ID.
    pub fn claim_device_ownership(
        &self,
        device_id: &str,
        peer_subject: &str,
    ) -> Result<(), String> {
        let mut owners = self.cert_owners.write().unwrap();
        if let Some(existing) = owners.get(device_id) {
            if existing != peer_subject {
                return Err(format!(
                    "mTLS subject '{peer_subject}' is not authorized for device '{device_id}'"
                ));
            }
        } else {
            owners.insert(device_id.to_string(), peer_subject.to_string());
        }
        Ok(())
    }

    pub fn register_connection(&self, device_id: &str, conn_id: u64, tx: mpsc::Sender<Bytes>) {
        self.connections
            .write()
            .unwrap()
            .insert(device_id.to_string(), AgentConn { conn_id, tx });
    }

    pub fn upsert_telemetry(
        &self,
        mut payload: TelemetryPayload,
        cert_subject: Option<&str>,
    ) -> Result<DeviceRecord, String> {
        if !is_valid_device_id(&payload.device_id) {
            return Err("invalid device_id".to_string());
        }
        sanitize_telemetry(&mut payload);

        let now = now_unix_secs();
        let update_available =
            self.has_newer_binary(&payload.arch, payload.binary_sha256.as_deref());

        let (record, owner_changed) = {
            let mut guard = self.devices.write().unwrap();
            if !guard.contains_key(&payload.device_id) && guard.len() >= MAX_DEVICES {
                return Err(format!("device limit ({MAX_DEVICES}) reached"));
            }
            let mut owner_changed = false;
            let entry = guard
                .entry(payload.device_id.clone())
                .or_insert_with(|| DeviceRecord {
                    id: payload.device_id.clone(),
                    cert_subject: cert_subject.map(ToOwned::to_owned),
                    name: payload.hostname.clone(),
                    hostname: payload.hostname.clone(),
                    kind: payload.default_kind,
                    os: payload.os.clone(),
                    arch: payload.arch.clone(),
                    agent_version: payload.agent_version.clone(),
                    binary_sha256: payload.binary_sha256.clone(),
                    update_available,
                    kernel: payload.kernel.clone(),
                    model: payload.model.clone(),
                    online: true,
                    last_seen: now,
                    network: payload.network.clone(),
                    battery: payload.battery.clone(),
                    auto_location: payload.location.clone(),
                    pinned_location: None,
                    footprint: payload.footprint.clone(),
                });

            if let Some(subj) = cert_subject
                && entry.cert_subject.as_deref() != Some(subj)
            {
                entry.cert_subject = Some(subj.to_string());
                owner_changed = true;
            }
            entry.hostname = payload.hostname;
            entry.os = payload.os;
            entry.arch = payload.arch;
            entry.agent_version = payload.agent_version;
            if payload.binary_sha256.is_some() {
                entry.binary_sha256 = payload.binary_sha256;
            }
            entry.update_available = update_available;
            if payload.kernel.is_some() {
                entry.kernel = payload.kernel;
            }
            if payload.model.is_some() {
                entry.model = payload.model;
            }
            entry.online = true;
            entry.last_seen = now;
            if payload.network.is_some() {
                entry.network = payload.network;
            }
            entry.battery = payload.battery;
            if payload.location.is_some() {
                entry.auto_location = payload.location;
            }
            if payload.footprint.is_some() {
                entry.footprint = payload.footprint;
            }
            (entry.clone(), owner_changed)
        };

        if owner_changed {
            self.flush_now();
        } else {
            self.mark_dirty();
        }
        self.broadcast_ui(&UiEvent::DeviceUpdated {
            device: Box::new(record.clone()),
        });
        Ok(record)
    }

    pub fn has_newer_binary(&self, arch: &str, agent_sha256: Option<&str>) -> bool {
        let Some(info) = self.agent_binaries.get(arch) else {
            return false;
        };
        if info.signature.is_none() {
            return false;
        }
        match agent_sha256 {
            Some(sha) => !sha.eq_ignore_ascii_case(&info.sha256),
            None => true,
        }
    }

    /// Build a `ServerFrame::SelfUpdate` if a newer *signed* binary exists for `arch` and cooldown elapsed.
    pub fn maybe_build_auto_update(
        &self,
        device_id: &str,
        arch: &str,
        agent_sha256: Option<&str>,
    ) -> Option<ServerFrame> {
        let info = self.agent_binaries.get(arch)?;
        let sig = info.signature.as_ref()?;
        if agent_sha256.is_some_and(|s| s.eq_ignore_ascii_case(&info.sha256)) {
            return None;
        }
        {
            let mut pushes = self.last_update_push.write().unwrap();
            if pushes
                .get(device_id)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(600))
            {
                return None;
            }
            pushes.insert(device_id.to_string(), Instant::now());
        }
        Some(ServerFrame::SelfUpdate {
            command_id: self.next_command_id(),
            path: format!("/api/v1/agent/binary/{arch}"),
            sha256: info.sha256.clone(),
            signature: Some(sig.clone()),
        })
    }

    pub async fn dispatch_manual_update(
        &self,
        device_id: &str,
    ) -> Result<(String, String), String> {
        let dev = self
            .get_device(device_id)
            .ok_or_else(|| format!("device '{device_id}' not found"))?;
        let info = self
            .agent_binaries
            .get(&dev.arch)
            .ok_or_else(|| format!("no server binary available for arch '{}'", dev.arch))?;
        let sig = info.signature.as_ref().ok_or_else(|| {
            format!(
                "server binary for arch '{}' is not signed (missing {}.sig)",
                dev.arch,
                info.path.display()
            )
        })?;
        let command_id = self.next_command_id();
        let frame = ServerFrame::SelfUpdate {
            command_id: command_id.clone(),
            path: format!("/api/v1/agent/binary/{}", dev.arch),
            sha256: info.sha256.clone(),
            signature: Some(sig.clone()),
        };
        self.send_frame(device_id, &frame).await?;
        Ok((
            command_id,
            format!(
                "pushed signed self-update ({}..) to {}",
                &info.sha256[..8],
                dev.name
            ),
        ))
    }

    pub fn record_heartbeat(&self, device_id: &str, rss_kib: u64) {
        let now = now_unix_secs();
        let updated = {
            let mut guard = self.devices.write().unwrap();
            if let Some(dev) = guard.get_mut(device_id) {
                dev.online = true;
                dev.last_seen = now;
                if let Some(fp) = dev.footprint.as_mut() {
                    fp.rss_kib = rss_kib;
                }
                Some(dev.clone())
            } else {
                None
            }
        };
        if let Some(device) = updated {
            self.broadcast_ui(&UiEvent::DeviceUpdated {
                device: Box::new(device),
            });
        }
    }

    pub fn mark_offline(&self, device_id: &str, conn_id: u64) {
        {
            let mut conns = self.connections.write().unwrap();
            if conns.get(device_id).is_some_and(|c| c.conn_id == conn_id) {
                conns.remove(device_id);
            } else {
                return;
            }
        }

        let updated = {
            let mut guard = self.devices.write().unwrap();
            if let Some(dev) = guard.get_mut(device_id) {
                dev.online = false;
                dev.last_seen = now_unix_secs();
                Some(dev.clone())
            } else {
                None
            }
        };

        if let Some(device) = updated {
            self.mark_dirty();
            self.broadcast_ui(&UiEvent::DeviceUpdated {
                device: Box::new(device),
            });
        }
    }

    pub fn update_device_metadata(
        &self,
        device_id: &str,
        name: Option<String>,
        kind: Option<DeviceKind>,
        pinned_location: Option<Option<LocationInfo>>,
    ) -> Option<DeviceRecord> {
        let updated = {
            let mut guard = self.devices.write().unwrap();
            let dev = guard.get_mut(device_id)?;
            if let Some(n) = name {
                let trimmed = clamp_str(n.trim(), 64);
                if !trimmed.is_empty() {
                    dev.name = trimmed;
                }
            }
            if let Some(k) = kind {
                dev.kind = k;
            }
            if let Some(pin_opt) = pinned_location {
                dev.pinned_location = pin_opt;
            }
            dev.clone()
        };

        self.flush_now();
        self.broadcast_ui(&UiEvent::DeviceUpdated {
            device: Box::new(updated.clone()),
        });
        Some(updated)
    }

    pub fn delete_device(&self, device_id: &str) -> bool {
        self.connections.write().unwrap().remove(device_id);
        self.cert_owners.write().unwrap().remove(device_id);
        self.last_update_push.write().unwrap().remove(device_id);
        let existed = self.devices.write().unwrap().remove(device_id).is_some();
        if existed {
            self.flush_now();
            self.broadcast_ui(&UiEvent::DeviceRemoved {
                device_id: device_id.to_string(),
            });
        }
        existed
    }

    pub async fn send_frame(&self, device_id: &str, frame: &ServerFrame) -> Result<(), String> {
        let tx = {
            let conns = self.connections.read().unwrap();
            conns
                .get(device_id)
                .map(|c| c.tx.clone())
                .ok_or_else(|| format!("device '{device_id}' is currently offline"))?
        };
        let mut buf = serde_json::to_vec(frame).map_err(|e| format!("serialize frame: {e}"))?;
        buf.push(b'\n');
        tx.send(Bytes::from(buf))
            .await
            .map_err(|_| format!("device '{device_id}' stream closed"))
    }

    pub fn emit_command_ack(
        &self,
        device_id: String,
        command_id: String,
        ok: bool,
        message: String,
    ) {
        self.broadcast_ui(&UiEvent::CommandAck {
            device_id,
            command_id,
            ok,
            message: clamp_str(&message, 256),
        });
    }

    /// Serialize a UI event once into an SSE frame and fan out zero-copy `Bytes` to all subscribers.
    fn broadcast_ui(&self, event: &UiEvent) {
        if self.ui_tx.receiver_count() == 0 {
            return;
        }
        if let Ok(frame) = encode_sse_frame(event) {
            let _ = self.ui_tx.send(frame);
        }
    }

    /// Wake an offline device using WoL via:
    /// 1) Best online peer agent on the same subnet/SSID (or explicit relay_device_id), AND
    /// 2) Direct UDP broadcast from this API server as local-LAN fallback.
    pub async fn dispatch_wol(
        &self,
        target_id: &str,
        preferred_relay_id: Option<&str>,
    ) -> Result<(String, String), String> {
        let target = self
            .get_device(target_id)
            .ok_or_else(|| format!("device '{target_id}' not found"))?;
        let net = target.network.as_ref().ok_or_else(|| {
            "device has no recorded network/MAC address for Wake-on-LAN".to_string()
        })?;
        let mac = net
            .mac_address
            .clone()
            .ok_or_else(|| "device has no recorded MAC address for Wake-on-LAN".to_string())?;
        let broadcast_ip = net.broadcast_ip.clone();
        let command_id = self.next_command_id();

        let relay_candidate = self.pick_wol_relay(target_id, net, preferred_relay_id);
        let mut notes: Vec<String> = Vec::new();

        if let Some((relay_id, relay_name)) = relay_candidate {
            let frame = ServerFrame::WakeOnLan {
                command_id: command_id.clone(),
                mac_address: mac.clone(),
                broadcast_ip: broadcast_ip.clone(),
            };
            if self.send_frame(&relay_id, &frame).await.is_ok() {
                notes.push(format!("relayed via {relay_name}"));
            }
        }

        if send_local_wol(&mac, broadcast_ip.as_deref()).is_ok() {
            notes.push("sent from API server LAN".to_string());
        }

        if notes.is_empty() {
            return Err("could not send Wake-on-LAN packet via relay or server".to_string());
        }

        Ok((
            command_id,
            format!("Wake-on-LAN magic packet for {mac} ({})", notes.join(" + ")),
        ))
    }

    fn pick_wol_relay(
        &self,
        target_id: &str,
        target_net: &NetworkInfo,
        preferred_relay_id: Option<&str>,
    ) -> Option<(String, String)> {
        let conns = self.connections.read().unwrap();
        let devices = self.devices.read().unwrap();

        if let Some(pref) = preferred_relay_id
            && pref != target_id
            && conns.contains_key(pref)
        {
            let name = devices
                .get(pref)
                .map(|d| d.name.clone())
                .unwrap_or_else(|| pref.to_string());
            return Some((pref.to_string(), name));
        }

        // Score online peers: +10 same subnet_prefix, +5 same Wi-Fi SSID, +1 any online peer
        let mut best: Option<(u8, String, String)> = None;
        for peer_id in conns.keys() {
            if peer_id == target_id {
                continue;
            }
            let Some(peer) = devices.get(peer_id) else {
                continue;
            };
            let mut score = 1u8;
            if let Some(pnet) = &peer.network {
                if pnet.subnet_prefix.is_some() && pnet.subnet_prefix == target_net.subnet_prefix {
                    score += 10;
                }
                if pnet.ssid.is_some() && pnet.ssid == target_net.ssid {
                    score += 5;
                }
            }
            if best.as_ref().is_none_or(|(s, _, _)| score > *s) {
                best = Some((score, peer.id.clone(), peer.name.clone()));
            }
        }

        best.map(|(_, id, name)| (id, name))
    }

    fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    /// Flush state to disk only if marked dirty (invoked periodically by background flusher).
    pub fn flush_if_dirty(&self) {
        if self.dirty.swap(false, Ordering::AcqRel) {
            self.write_store();
        }
    }

    /// Immediately flush state to disk (used on metadata edits, deletes, startup, and shutdown).
    pub fn flush_now(&self) {
        self.dirty.store(false, Ordering::Release);
        self.write_store();
    }

    fn write_store(&self) {
        let list = self.list_devices();
        let Ok(json) = serde_json::to_vec(&list) else {
            return;
        };
        let tmp = self.store_path.with_extension("json.tmp");
        if fs::write(&tmp, json).is_ok() {
            let _ = fs::rename(&tmp, &self.store_path);
        }
    }
}

pub fn encode_sse_frame(event: &UiEvent) -> Result<Bytes, serde_json::Error> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"data: ");
    serde_json::to_writer(&mut buf, event)?;
    buf.extend_from_slice(b"\n\n");
    Ok(Bytes::from(buf))
}

fn clamp_str(s: &str, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

fn sanitize_telemetry(p: &mut TelemetryPayload) {
    p.hostname = clamp_str(p.hostname.trim(), 64);
    if p.hostname.is_empty() {
        p.hostname = p.device_id.clone();
    }
    p.os = clamp_str(p.os.trim(), 96);
    p.arch = clamp_str(p.arch.trim(), 24);
    p.agent_version = clamp_str(p.agent_version.trim(), 32);
    if let Some(ref mut k) = p.kernel {
        *k = clamp_str(k.trim(), 64);
    }
    if let Some(ref mut m) = p.model {
        *m = clamp_str(m.trim(), 96);
    }
    if let Some(ref mut n) = p.network {
        n.local_ip = clamp_str(n.local_ip.trim(), 64);
        n.interface = clamp_str(n.interface.trim(), 32);
        if let Some(ref mut ssid) = n.ssid {
            *ssid = clamp_str(ssid.trim(), 64);
        }
        if let Some(ref mut vpn) = n.vpn_ip {
            *vpn = clamp_str(vpn.trim(), 64);
        }
    }
    if let Some(ref mut loc) = p.location {
        if !is_valid_coords(loc.lat, loc.lng) {
            p.location = None;
        } else if let Some(ref mut lbl) = loc.label {
            *lbl = clamp_str(lbl.trim(), 128);
        }
    }
}

fn scan_agent_binaries(dir: &Path) -> HashMap<String, AgentBinaryInfo> {
    let mut map = HashMap::new();
    for arch in ["x86_64", "aarch64"] {
        let named = dir.join(format!("control-agent-linux-{arch}"));
        let candidate = if named.is_file() {
            Some(named)
        } else if arch == std::env::consts::ARCH && dir.join("control-agent").is_file() {
            Some(dir.join("control-agent"))
        } else {
            None
        };
        if let Some(path) = candidate
            && let Some(sha256) = file_sha256(&path)
        {
            let sig_path = PathBuf::from(format!("{}.sig", path.display()));
            let signature = fs::read_to_string(&sig_path)
                .ok()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| s.len() == 128 && s.bytes().all(|b| b.is_ascii_hexdigit()));
            map.insert(
                arch.to_string(),
                AgentBinaryInfo {
                    path,
                    sha256,
                    signature,
                },
            );
        }
    }
    map
}

fn file_sha256(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize_hex())
}

fn is_safe_wol_target(ip: Ipv4Addr) -> bool {
    ip == Ipv4Addr::BROADCAST || ip.is_private() || ip.is_link_local()
}

fn send_local_wol(mac_str: &str, broadcast_ip: Option<&str>) -> Result<(), String> {
    let mac = parse_mac(mac_str).map_err(|e| e.to_string())?;
    let packet = build_wol_packet(mac);
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_broadcast(true).map_err(|e| e.to_string())?;

    if let Some(bcast) = broadcast_ip
        && let Ok(ip) = bcast.parse::<Ipv4Addr>()
        && is_safe_wol_target(ip)
    {
        let _ = sock.send_to(&packet, SocketAddrV4::new(ip, 9));
    }
    sock.send_to(&packet, SocketAddrV4::new(Ipv4Addr::BROADCAST, 9))
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn server_rss_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
        fs::read_to_string("/proc/self/statm")
            .ok()
            .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
            .map(|pages| (pages * page_size) / 1024)
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Optional sample devices when started with `--demo`.
fn demo_devices() -> Vec<DeviceRecord> {
    let now = now_unix_secs();
    vec![
        DeviceRecord {
            id: "demo-workstation".to_string(),
            cert_subject: None,
            name: "Desk Rig".to_string(),
            hostname: "desk-rig".to_string(),
            kind: DeviceKind::Desktop,
            os: "Arch Linux".to_string(),
            arch: "x86_64".to_string(),
            agent_version: "0.1.0".to_string(),
            binary_sha256: None,
            update_available: false,
            kernel: Some("6.12.4-arch1-1".to_string()),
            model: Some("Custom Workstation".to_string()),
            online: false,
            last_seen: now.saturating_sub(1840),
            network: Some(NetworkInfo {
                local_ip: "192.168.1.42".to_string(),
                interface: "enp6s0".to_string(),
                connection_kind: ConnectionKind::Ethernet,
                ssid: None,
                mac_address: Some("D8:BB:C1:4A:90:12".to_string()),
                broadcast_ip: Some("192.168.1.255".to_string()),
                subnet_prefix: Some("192.168.1.0/24".to_string()),
                vpn_ip: None,
            }),
            battery: None,
            auto_location: Some(LocationInfo {
                lat: 40.4168,
                lng: -3.7038,
                accuracy_m: Some(120.0),
                label: Some("Home Office".to_string()),
                source: LocationSource::IpGeo,
                updated_at: now.saturating_sub(1840),
            }),
            pinned_location: None,
            footprint: Some(AgentFootprint {
                rss_kib: 1180,
                uptime_secs: 43200,
                load_avg_1m: Some(0.42),
                cpu_percent: Some(12.4),
                temp_celsius: Some(44.0),
                mem_used_mib: Some(6400),
                mem_total_mib: Some(32768),
                disk_used_gib: Some(184.2),
                disk_total_gib: Some(1000.0),
            }),
        },
        DeviceRecord {
            id: "demo-thinkpad".to_string(),
            cert_subject: None,
            name: "ThinkPad X1".to_string(),
            hostname: "thinkpad-x1".to_string(),
            kind: DeviceKind::Laptop,
            os: "Fedora Workstation 43".to_string(),
            arch: "x86_64".to_string(),
            agent_version: "0.1.0".to_string(),
            binary_sha256: None,
            update_available: false,
            kernel: Some("6.12.1-300.fc43".to_string()),
            model: Some("ThinkPad X1 Carbon Gen 11".to_string()),
            online: true,
            last_seen: now,
            network: Some(NetworkInfo {
                local_ip: "192.168.1.88".to_string(),
                interface: "wlp0s20f3".to_string(),
                connection_kind: ConnectionKind::Wifi,
                ssid: Some("Studio-5G".to_string()),
                mac_address: Some("AC:12:03:9F:2B:77".to_string()),
                broadcast_ip: Some("192.168.1.255".to_string()),
                subnet_prefix: Some("192.168.1.0/24".to_string()),
                vpn_ip: Some("10.8.0.4 (wg0)".to_string()),
            }),
            battery: Some(BatteryInfo {
                percent: 82,
                status: BatteryStatus::Discharging,
                power_watts: Some(8.4),
            }),
            auto_location: Some(LocationInfo {
                lat: 40.4245,
                lng: -3.6885,
                accuracy_m: Some(25.0),
                label: Some("Retiro Café, Madrid".to_string()),
                source: LocationSource::WifiWps,
                updated_at: now,
            }),
            pinned_location: None,
            footprint: Some(AgentFootprint {
                rss_kib: 1120,
                uptime_secs: 9820,
                load_avg_1m: Some(0.28),
                cpu_percent: Some(8.2),
                temp_celsius: Some(41.5),
                mem_used_mib: Some(4820),
                mem_total_mib: Some(16384),
                disk_used_gib: Some(96.4),
                disk_total_gib: Some(512.0),
            }),
        },
        DeviceRecord {
            id: "demo-homelab".to_string(),
            cert_subject: None,
            name: "K3s Node 01".to_string(),
            hostname: "k3s-node-01".to_string(),
            kind: DeviceKind::Server,
            os: "Ubuntu 24.04.3 LTS".to_string(),
            arch: "x86_64".to_string(),
            agent_version: "0.1.0".to_string(),
            binary_sha256: None,
            update_available: false,
            kernel: Some("6.8.0-51-generic".to_string()),
            model: Some("OptiPlex 7080 Micro".to_string()),
            online: true,
            last_seen: now,
            network: Some(NetworkInfo {
                local_ip: "192.168.1.10".to_string(),
                interface: "eth0".to_string(),
                connection_kind: ConnectionKind::Ethernet,
                ssid: None,
                mac_address: Some("B4:96:91:22:01:FE".to_string()),
                broadcast_ip: Some("192.168.1.255".to_string()),
                subnet_prefix: Some("192.168.1.0/24".to_string()),
                vpn_ip: None,
            }),
            battery: None,
            auto_location: Some(LocationInfo {
                lat: 40.4141,
                lng: -3.7082,
                accuracy_m: Some(15.0),
                label: Some("Rack Closet".to_string()),
                source: LocationSource::Manual,
                updated_at: now,
            }),
            pinned_location: None,
            footprint: Some(AgentFootprint {
                rss_kib: 1090,
                uptime_secs: 1842300,
                load_avg_1m: Some(0.19),
                cpu_percent: Some(6.5),
                temp_celsius: Some(39.0),
                mem_used_mib: Some(3120),
                mem_total_mib: Some(16384),
                disk_used_gib: Some(34.8),
                disk_total_gib: Some(256.0),
            }),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_ownership_persists_across_restarts() {
        let dir = std::env::temp_dir().join(format!(
            "control-state-persist-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = fs::remove_dir_all(&dir);

        let meta = || AppConfigMeta {
            data_dir: dir.clone(),
            binaries_dir: None,
            agent_url: None,
            public_url: None,
            step_ca_url: None,
            device_domain: Some("devices.example.com".into()),
            tls_enabled: true,
            seed_demo: false,
        };

        let st1 = AppState::new(meta());
        st1.claim_device_ownership("node1", "node1.devices.example.com")
            .unwrap();
        st1.upsert_telemetry(
            TelemetryPayload {
                device_id: "node1".into(),
                hostname: "node1".into(),
                os: "Arch Linux".into(),
                arch: "x86_64".into(),
                agent_version: "0.1.0".into(),
                binary_sha256: None,
                kernel: None,
                model: None,
                default_kind: DeviceKind::Server,
                network: None,
                battery: None,
                location: None,
                footprint: None,
                timestamp: now_unix_secs(),
            },
            Some("node1.devices.example.com"),
        )
        .unwrap();
        st1.flush_now();

        // Simulate full API pod restart: reload from the same data_dir
        let st2 = AppState::new(meta());
        assert!(
            st2.claim_device_ownership("node1", "node1.devices.example.com")
                .is_ok()
        );
        assert!(
            st2.claim_device_ownership("node1", "attacker.devices.example.com")
                .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
