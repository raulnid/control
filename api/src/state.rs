use crate::db::Db;
use crate::tls::PeerIdentity;
use bytes::Bytes;
use control_shared::{
    AgentFootprint, AuditEntry, BatteryInfo, BatteryStatus, ConnectionKind, DeviceKind,
    DeviceRecord, LocationInfo, LocationSource, NetworkInfo, RevokedCert, ServerFrame, Sha256,
    TelemetryPayload, TelemetrySample, UiEvent, build_wol_packet, is_valid_coords,
    is_valid_device_id, parse_mac,
};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc, oneshot};

/// Hard ceiling on tracked devices to bound memory even if an enrolled client misbehaves.
pub const MAX_DEVICES: usize = 512;
const MAX_MEM_HISTORY_PER_DEVICE: usize = 1440; // 24h at 1 sample/min
const MAX_MEM_AUDIT_ENTRIES: usize = 500;
const SAMPLE_INTERVAL_SECS: u64 = 60;

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct AgentConn {
    pub conn_id: u64,
    pub tx: mpsc::Sender<Bytes>,
    pub kick_tx: Option<oneshot::Sender<()>>,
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
    revoked_path: PathBuf,
    db: Option<Arc<Db>>,
    pub binaries_dir: Option<PathBuf>,
    /// Cached `arch -> AgentBinaryInfo` scanned from `binaries_dir` at startup.
    pub agent_binaries: HashMap<String, AgentBinaryInfo>,
    pub agent_url: Option<String>,
    pub public_url: Option<String>,
    pub step_ca_url: Option<String>,
    pub device_domain: Option<String>,
    pub allowed_issuer: Option<String>,
    pub auth_header_name: Option<String>,
    pub tls_enabled: bool,
    canary_soak: Duration,
    devices: RwLock<HashMap<String, DeviceRecord>>,
    connections: RwLock<HashMap<String, AgentConn>>,
    /// Maps `device_id -> mTLS certificate subject` (persisted via `DeviceRecord.cert_subject`).
    cert_owners: RwLock<HashMap<String, String>>,
    /// Persisted certificate revocation set keyed by subject (and checked by serial too).
    revoked: RwLock<HashMap<String, RevokedCert>>,
    /// In-memory telemetry history ring buffer (mirrored to Postgres when enabled).
    history: RwLock<HashMap<String, VecDeque<TelemetrySample>>>,
    last_sample_ts: RwLock<HashMap<String, u64>>,
    /// In-memory audit log ring buffer (mirrored to Postgres when enabled).
    audit: RwLock<VecDeque<AuditEntry>>,
    last_update_push: RwLock<HashMap<String, Instant>>,
    /// Tracks `(arch, sha256) -> Instant` when a canary first came online running `sha256`.
    canary_soak_started: RwLock<HashMap<(String, String), Instant>>,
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
    pub allowed_issuer: Option<String>,
    pub auth_header_name: Option<String>,
    pub canary_soak_secs: u64,
    pub tls_enabled: bool,
    pub seed_demo: bool,
    pub db: Option<Arc<Db>>,
    pub initial_devices: Option<Vec<DeviceRecord>>,
    pub initial_revoked: Option<Vec<RevokedCert>>,
}

impl AppState {
    pub fn new(meta: AppConfigMeta) -> Arc<Self> {
        let _ = fs::create_dir_all(&meta.data_dir);
        let store_path = meta.data_dir.join("devices.json");
        let revoked_path = meta.data_dir.join("revoked.json");

        let device_list: Vec<DeviceRecord> = if let Some(from_db) = meta.initial_devices {
            from_db
        } else {
            fs::read_to_string(&store_path)
                .ok()
                .and_then(|s| serde_json::from_str::<Vec<DeviceRecord>>(&s).ok())
                .unwrap_or_default()
        };

        let mut loaded: HashMap<String, DeviceRecord> = device_list
            .into_iter()
            .take(MAX_DEVICES)
            .map(|mut d| {
                // On fresh API boot, all persisted devices start offline until their agent reconnects.
                d.online = false;
                (d.id.clone(), d)
            })
            .collect();

        if meta.seed_demo && loaded.is_empty() {
            for dev in demo_devices() {
                loaded.insert(dev.id.clone(), dev);
            }
        }

        let revoked_list: Vec<RevokedCert> = if let Some(from_db) = meta.initial_revoked {
            from_db
        } else {
            fs::read_to_string(&revoked_path)
                .ok()
                .and_then(|s| serde_json::from_str::<Vec<RevokedCert>>(&s).ok())
                .unwrap_or_default()
        };
        let loaded_revoked: HashMap<String, RevokedCert> = revoked_list
            .into_iter()
            .map(|r| (r.subject.clone(), r))
            .collect();

        // Restore persisted mTLS ownership from devices so restarts never reopen a hijack window.
        let mut loaded_owners: HashMap<String, String> = HashMap::new();
        for dev in loaded.values_mut() {
            if let Some(ref subj) = dev.cert_subject {
                loaded_owners.insert(dev.id.clone(), subj.clone());
                if loaded_revoked.contains_key(subj) {
                    dev.revoked = true;
                }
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
            revoked_path,
            db: meta.db,
            binaries_dir: meta.binaries_dir,
            agent_binaries,
            agent_url: meta.agent_url,
            public_url: meta.public_url,
            step_ca_url: meta.step_ca_url,
            device_domain: meta.device_domain,
            allowed_issuer: meta.allowed_issuer,
            auth_header_name: meta.auth_header_name,
            tls_enabled: meta.tls_enabled,
            canary_soak: Duration::from_secs(meta.canary_soak_secs),
            devices: RwLock::new(loaded),
            connections: RwLock::new(HashMap::new()),
            cert_owners: RwLock::new(loaded_owners),
            revoked: RwLock::new(loaded_revoked),
            history: RwLock::new(HashMap::new()),
            last_sample_ts: RwLock::new(HashMap::new()),
            audit: RwLock::new(VecDeque::with_capacity(64)),
            last_update_push: RwLock::new(HashMap::new()),
            canary_soak_started: RwLock::new(HashMap::new()),
            ui_tx,
            dirty: AtomicBool::new(false),
            next_id: AtomicU64::new(1),
        });

        state.flush_now();
        state
    }

    pub fn has_db(&self) -> bool {
        self.db.is_some()
    }

    pub fn db(&self) -> Option<Arc<Db>> {
        self.db.clone()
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

    /// Check whether a verified mTLS peer certificate (subject or serial) is revoked.
    pub fn is_peer_revoked(&self, peer: &PeerIdentity) -> bool {
        let guard = self.revoked.read().unwrap();
        if guard.contains_key(&peer.subject) {
            return true;
        }
        if let Some(ref ser) = peer.serial_hex
            && guard
                .values()
                .any(|r| r.serial.as_deref() == Some(ser.as_str()))
        {
            return true;
        }
        false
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

    pub fn register_connection(
        &self,
        device_id: &str,
        conn_id: u64,
        tx: mpsc::Sender<Bytes>,
        kick_tx: oneshot::Sender<()>,
    ) {
        let mut conns = self.connections.write().unwrap();
        if let Some(mut old) = conns.insert(
            device_id.to_string(),
            AgentConn {
                conn_id,
                tx,
                kick_tx: Some(kick_tx),
            },
        ) && let Some(k) = old.kick_tx.take()
        {
            let _ = k.send(());
        }
    }

    pub fn upsert_telemetry(
        &self,
        mut payload: TelemetryPayload,
        peer: Option<&PeerIdentity>,
    ) -> Result<DeviceRecord, String> {
        if !is_valid_device_id(&payload.device_id) {
            return Err("invalid device_id".to_string());
        }
        sanitize_telemetry(&mut payload);

        let now = now_unix_secs();
        let update_available =
            self.has_newer_binary(&payload.arch, payload.binary_sha256.as_deref());

        let (record, owner_changed, is_canary) = {
            let mut guard = self.devices.write().unwrap();
            if !guard.contains_key(&payload.device_id) && guard.len() >= MAX_DEVICES {
                return Err(format!("device limit ({MAX_DEVICES}) reached"));
            }
            let mut owner_changed = false;
            let entry = guard
                .entry(payload.device_id.clone())
                .or_insert_with(|| DeviceRecord {
                    id: payload.device_id.clone(),
                    cert_subject: peer.map(|p| p.subject.clone()),
                    cert_serial: peer.and_then(|p| p.serial_hex.clone()),
                    cert_issuer: peer.and_then(|p| p.issuer.clone()),
                    cert_not_after: peer.and_then(|p| p.not_after),
                    revoked: false,
                    canary: false,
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

            if let Some(p) = peer {
                if entry.cert_subject.as_deref() != Some(p.subject.as_str()) {
                    entry.cert_subject = Some(p.subject.clone());
                    owner_changed = true;
                }
                if p.serial_hex.is_some() {
                    entry.cert_serial = p.serial_hex.clone();
                }
                if p.issuer.is_some() {
                    entry.cert_issuer = p.issuer.clone();
                }
                if p.not_after.is_some() {
                    entry.cert_not_after = p.not_after;
                }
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
            (entry.clone(), owner_changed, entry.canary)
        };

        // Track canary soak start when a canary device runs the latest server binary
        if is_canary
            && let Some(ref sha) = record.binary_sha256
            && let Some(info) = self.agent_binaries.get(&record.arch)
            && sha.eq_ignore_ascii_case(&info.sha256)
        {
            let mut soak = self.canary_soak_started.write().unwrap();
            soak.entry((record.arch.clone(), info.sha256.clone()))
                .or_insert_with(Instant::now);
        }

        // Record throttled time-series telemetry sample (max 1/min per device)
        self.maybe_record_sample(&record, now);

        if owner_changed {
            self.flush_now();
        } else {
            self.mark_dirty();
        }
        self.persist_device_async(&record);
        self.broadcast_ui(&UiEvent::DeviceUpdated {
            device: Box::new(record.clone()),
        });
        Ok(record)
    }

    fn maybe_record_sample(&self, dev: &DeviceRecord, now: u64) {
        let should_sample = {
            let mut last = self.last_sample_ts.write().unwrap();
            let prev = last.get(&dev.id).copied().unwrap_or(0);
            if now.saturating_sub(prev) >= SAMPLE_INTERVAL_SECS {
                last.insert(dev.id.clone(), now);
                true
            } else {
                false
            }
        };
        if !should_sample {
            return;
        }
        let loc = dev.effective_location();
        let sample = TelemetrySample {
            ts: now,
            cpu_percent: dev.footprint.as_ref().and_then(|f| f.cpu_percent),
            temp_celsius: dev.footprint.as_ref().and_then(|f| f.temp_celsius),
            mem_used_mib: dev.footprint.as_ref().and_then(|f| f.mem_used_mib),
            mem_total_mib: dev.footprint.as_ref().and_then(|f| f.mem_total_mib),
            battery_percent: dev.battery.as_ref().map(|b| b.percent),
            rss_kib: dev.footprint.as_ref().map(|f| f.rss_kib),
            lat: loc.map(|l| l.lat),
            lng: loc.map(|l| l.lng),
        };
        {
            let mut hist = self.history.write().unwrap();
            let q = hist
                .entry(dev.id.clone())
                .or_insert_with(|| VecDeque::with_capacity(64));
            if q.len() >= MAX_MEM_HISTORY_PER_DEVICE {
                q.pop_front();
            }
            q.push_back(sample.clone());
        }
        if let Some(db) = self.db.clone() {
            let dev_id = dev.id.clone();
            tokio::spawn(async move {
                if let Err(e) = db.insert_telemetry_sample(&dev_id, &sample).await {
                    eprintln!("[control-api] db sample insert error: {e}");
                }
            });
        }
    }

    pub async fn get_history(&self, device_id: &str, hours: u64) -> Vec<TelemetrySample> {
        let hours = hours.clamp(1, 168);
        let since = now_unix_secs().saturating_sub(hours * 3600);
        if let Some(ref db) = self.db
            && let Ok(rows) = db.query_history(device_id, since, 2000).await
        {
            return rows;
        }
        let hist = self.history.read().unwrap();
        hist.get(device_id)
            .map(|q| q.iter().filter(|s| s.ts >= since).cloned().collect())
            .unwrap_or_default()
    }

    pub fn record_audit(
        &self,
        actor: String,
        device_id: String,
        action: String,
        command_id: Option<String>,
        ok: Option<bool>,
        message: String,
    ) {
        let entry = AuditEntry {
            id: self.next_seq_id(),
            ts: now_unix_secs(),
            actor: clamp_str(&actor, 64),
            device_id: clamp_str(&device_id, 64),
            action: clamp_str(&action, 48),
            command_id,
            ok,
            message: clamp_str(&message, 256),
        };
        {
            let mut log = self.audit.write().unwrap();
            if log.len() >= MAX_MEM_AUDIT_ENTRIES {
                log.pop_back();
            }
            log.push_front(entry.clone());
        }
        if let Some(db) = self.db.clone() {
            tokio::spawn(async move {
                if let Err(e) = db.insert_audit(&entry).await {
                    eprintln!("[control-api] db audit insert error: {e}");
                }
            });
        }
    }

    pub async fn get_audit(&self, device_id: Option<&str>, limit: usize) -> Vec<AuditEntry> {
        let limit = limit.clamp(1, 200);
        if let Some(ref db) = self.db
            && let Ok(rows) = db.query_audit(device_id, limit as i64).await
        {
            return rows;
        }
        let log = self.audit.read().unwrap();
        log.iter()
            .filter(|e| device_id.is_none_or(|d| e.device_id == d))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Revoke a device's mTLS certificate immediately: persists the revocation, marks the device
    /// revoked, and kicks any live agent stream within milliseconds.
    pub fn revoke_device(
        &self,
        device_id: &str,
        actor: &str,
        reason: Option<String>,
    ) -> Result<DeviceRecord, String> {
        let (updated, rev) = {
            let mut guard = self.devices.write().unwrap();
            let dev = guard
                .get_mut(device_id)
                .ok_or_else(|| format!("device '{device_id}' not found"))?;
            let subject = dev
                .cert_subject
                .clone()
                .ok_or_else(|| format!("device '{device_id}' has no mTLS certificate to revoke"))?;
            dev.revoked = true;
            dev.online = false;
            let rev = RevokedCert {
                subject,
                serial: dev.cert_serial.clone(),
                revoked_by: actor.to_string(),
                revoked_at: now_unix_secs(),
                reason: reason.map(|r| clamp_str(&r, 128)).filter(|s| !s.is_empty()),
            };
            (dev.clone(), rev)
        };

        self.revoked
            .write()
            .unwrap()
            .insert(rev.subject.clone(), rev.clone());

        // Immediately disconnect any live agent stream for this device
        if let Some(mut conn) = self.connections.write().unwrap().remove(device_id)
            && let Some(kick) = conn.kick_tx.take()
        {
            let _ = kick.send(());
        }

        self.flush_now();
        self.persist_device_async(&updated);
        if let Some(db) = self.db.clone() {
            let rev_db = rev.clone();
            tokio::spawn(async move {
                if let Err(e) = db.upsert_revoked(&rev_db).await {
                    eprintln!("[control-api] db revoke insert error: {e}");
                }
            });
        }
        self.record_audit(
            actor.to_string(),
            device_id.to_string(),
            "revoke_cert".to_string(),
            None,
            Some(true),
            format!(
                "revoked certificate '{}'{}",
                rev.subject,
                rev.reason
                    .as_deref()
                    .map(|r| format!(" ({r})"))
                    .unwrap_or_default()
            ),
        );
        self.broadcast_ui(&UiEvent::DeviceUpdated {
            device: Box::new(updated.clone()),
        });
        Ok(updated)
    }

    pub fn unrevoke_device(&self, device_id: &str, actor: &str) -> Result<DeviceRecord, String> {
        let (updated, subject) = {
            let mut guard = self.devices.write().unwrap();
            let dev = guard
                .get_mut(device_id)
                .ok_or_else(|| format!("device '{device_id}' not found"))?;
            let subject = dev.cert_subject.clone().unwrap_or_default();
            dev.revoked = false;
            (dev.clone(), subject)
        };

        if !subject.is_empty() {
            self.revoked.write().unwrap().remove(&subject);
            if let Some(db) = self.db.clone() {
                let subj = subject.clone();
                tokio::spawn(async move {
                    if let Err(e) = db.remove_revoked(&subj).await {
                        eprintln!("[control-api] db unrevoke error: {e}");
                    }
                });
            }
        }
        self.flush_now();
        self.persist_device_async(&updated);
        self.record_audit(
            actor.to_string(),
            device_id.to_string(),
            "unrevoke_cert".to_string(),
            None,
            Some(true),
            format!("restored certificate '{subject}'"),
        );
        self.broadcast_ui(&UiEvent::DeviceUpdated {
            device: Box::new(updated.clone()),
        });
        Ok(updated)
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

    /// Check whether a signed update for `arch` is eligible for automatic rollout to `device_id`.
    /// When at least one device of `arch` is marked `canary: true`, non-canary devices wait until
    /// an online canary has soaked on `server_sha` for `self.canary_soak`.
    fn is_ota_promoted_for_device(&self, device_id: &str, arch: &str, server_sha: &str) -> bool {
        let devices = self.devices.read().unwrap();
        let mut has_canary_for_arch = false;
        let mut device_is_canary = false;
        let mut canary_healthy_on_new = false;

        for dev in devices.values() {
            if dev.arch == arch && dev.canary && !dev.revoked {
                has_canary_for_arch = true;
                if dev.id == device_id {
                    device_is_canary = true;
                }
                if dev.online
                    && dev
                        .binary_sha256
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(server_sha))
                {
                    canary_healthy_on_new = true;
                }
            }
        }

        if !has_canary_for_arch || device_is_canary {
            return true;
        }
        if !canary_healthy_on_new {
            return false;
        }
        let soak = self.canary_soak_started.read().unwrap();
        soak.get(&(arch.to_string(), server_sha.to_string()))
            .is_some_and(|t| t.elapsed() >= self.canary_soak)
    }

    /// Build a `ServerFrame::SelfUpdate` if a newer *signed* binary exists for `arch`,
    /// canary soak (if any canaries exist) has passed, and cooldown elapsed.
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
        if !self.is_ota_promoted_for_device(device_id, arch, &info.sha256) {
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
            self.maybe_record_sample(&device, now);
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
            self.persist_device_async(&device);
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
        canary: Option<bool>,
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
            if let Some(c) = canary {
                dev.canary = c;
            }
            dev.clone()
        };

        self.flush_now();
        self.persist_device_async(&updated);
        self.broadcast_ui(&UiEvent::DeviceUpdated {
            device: Box::new(updated.clone()),
        });
        Some(updated)
    }

    pub fn delete_device(&self, device_id: &str, actor: &str) -> bool {
        if let Some(mut conn) = self.connections.write().unwrap().remove(device_id)
            && let Some(kick) = conn.kick_tx.take()
        {
            let _ = kick.send(());
        }
        self.cert_owners.write().unwrap().remove(device_id);
        self.last_update_push.write().unwrap().remove(device_id);
        self.history.write().unwrap().remove(device_id);
        self.last_sample_ts.write().unwrap().remove(device_id);
        let existed = self.devices.write().unwrap().remove(device_id).is_some();
        if existed {
            self.flush_now();
            if let Some(db) = self.db.clone() {
                let id = device_id.to_string();
                tokio::spawn(async move {
                    if let Err(e) = db.delete_device(&id).await {
                        eprintln!("[control-api] db delete error: {e}");
                    }
                });
            }
            self.record_audit(
                actor.to_string(),
                device_id.to_string(),
                "delete_device".to_string(),
                None,
                Some(true),
                "removed device record".to_string(),
            );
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
        let clamped = clamp_str(&message, 256);
        {
            let mut log = self.audit.write().unwrap();
            if let Some(ent) = log
                .iter_mut()
                .find(|e| e.command_id.as_deref() == Some(command_id.as_str()))
            {
                ent.ok = Some(ok);
                ent.message = clamped.clone();
            }
        }
        if let Some(db) = self.db.clone() {
            let cid = command_id.clone();
            let msg = clamped.clone();
            tokio::spawn(async move {
                if let Err(e) = db.update_audit_ack(&cid, ok, &msg).await {
                    eprintln!("[control-api] db audit ack error: {e}");
                }
            });
        }
        self.broadcast_ui(&UiEvent::CommandAck {
            device_id,
            command_id,
            ok,
            message: clamped,
        });
    }

    fn persist_device_async(&self, dev: &DeviceRecord) {
        if let Some(db) = self.db.clone() {
            let dev_clone = dev.clone();
            tokio::spawn(async move {
                if let Err(e) = db.upsert_device(&dev_clone).await {
                    eprintln!("[control-api] db upsert device error: {e}");
                }
            });
        }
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
        if self.db.is_some() {
            return;
        }
        let list = self.list_devices();
        if let Ok(json) = serde_json::to_vec(&list) {
            let tmp = self.store_path.with_extension("json.tmp");
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(&tmp, &self.store_path);
            }
        }
        let rev_list: Vec<RevokedCert> = self.revoked.read().unwrap().values().cloned().collect();
        if let Ok(json) = serde_json::to_vec(&rev_list) {
            let tmp = self.revoked_path.with_extension("json.tmp");
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(&tmp, &self.revoked_path);
            }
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
            cert_serial: None,
            cert_issuer: None,
            cert_not_after: None,
            revoked: false,
            canary: false,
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
            cert_serial: None,
            cert_issuer: None,
            cert_not_after: None,
            revoked: false,
            canary: false,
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
            cert_serial: None,
            cert_issuer: None,
            cert_not_after: None,
            revoked: false,
            canary: true,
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

    fn mk_peer(cn: &str, serial: &str) -> PeerIdentity {
        PeerIdentity {
            cn: Some(cn.into()),
            subject: cn.into(),
            serial_hex: Some(serial.into()),
            issuer: Some("Homelab CA".into()),
            not_after: Some(now_unix_secs() + 86400 * 30),
            dns_sans: vec![cn.into()],
            client_auth_eku: true,
        }
    }

    fn mk_telemetry(id: &str, sha: Option<&str>) -> TelemetryPayload {
        TelemetryPayload {
            device_id: id.into(),
            hostname: id.into(),
            os: "Arch Linux".into(),
            arch: "x86_64".into(),
            agent_version: "0.1.0".into(),
            binary_sha256: sha.map(ToOwned::to_owned),
            kernel: None,
            model: None,
            default_kind: DeviceKind::Server,
            network: None,
            battery: None,
            location: None,
            footprint: Some(AgentFootprint {
                rss_kib: 1700,
                uptime_secs: 60,
                load_avg_1m: Some(0.1),
                cpu_percent: Some(12.0),
                temp_celsius: Some(41.0),
                mem_used_mib: Some(2048),
                mem_total_mib: Some(8192),
                disk_used_gib: Some(20.0),
                disk_total_gib: Some(100.0),
            }),
            timestamp: now_unix_secs(),
        }
    }

    #[test]
    fn cert_ownership_and_revocation_persist_across_restarts() {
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
            allowed_issuer: None,
            auth_header_name: None,
            canary_soak_secs: 300,
            tls_enabled: true,
            seed_demo: false,
            db: None,
            initial_devices: None,
            initial_revoked: None,
        };

        let peer = mk_peer("node1.devices.example.com", "aa:11");
        let st1 = AppState::new(meta());
        st1.claim_device_ownership("node1", &peer.subject).unwrap();
        st1.upsert_telemetry(mk_telemetry("node1", None), Some(&peer))
            .unwrap();
        st1.revoke_device("node1", "raulnid", Some("lost laptop".into()))
            .unwrap();

        // Simulate full API pod restart: reload from the same data_dir
        let st2 = AppState::new(meta());
        assert!(st2.claim_device_ownership("node1", &peer.subject).is_ok());
        assert!(
            st2.claim_device_ownership("node1", "attacker.devices.example.com")
                .is_err()
        );
        assert!(st2.is_peer_revoked(&peer));
        assert!(st2.get_device("node1").unwrap().revoked);

        // Unrevoke restores access
        st2.unrevoke_device("node1", "raulnid").unwrap();
        assert!(!st2.is_peer_revoked(&peer));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn canary_blocks_fleet_rollout_until_soak_completes() {
        let dir = std::env::temp_dir().join(format!(
            "control-canary-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        let bin_dir = dir.join("bins");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join("control-agent-linux-x86_64");
        fs::write(&bin_path, b"fake-signed-binary").unwrap();
        fs::write(format!("{}.sig", bin_path.display()), "a".repeat(128)).unwrap();

        let st = AppState::new(AppConfigMeta {
            data_dir: dir.clone(),
            binaries_dir: Some(bin_dir),
            agent_url: None,
            public_url: None,
            step_ca_url: None,
            device_domain: None,
            allowed_issuer: None,
            auth_header_name: None,
            canary_soak_secs: 0, // instant soak once canary runs new binary
            tls_enabled: false,
            seed_demo: false,
            db: None,
            initial_devices: None,
            initial_revoked: None,
        });

        let new_sha = st.agent_binaries["x86_64"].sha256.clone();
        st.upsert_telemetry(mk_telemetry("node1", Some("oldsha")), None)
            .unwrap();
        st.upsert_telemetry(mk_telemetry("node2", Some("oldsha")), None)
            .unwrap();
        st.update_device_metadata("node1", None, None, None, Some(true))
            .unwrap();

        // Canary gets the update, non-canary is held back while canary is still on oldsha
        assert!(
            st.maybe_build_auto_update("node1", "x86_64", Some("oldsha"))
                .is_some()
        );
        assert!(
            st.maybe_build_auto_update("node2", "x86_64", Some("oldsha"))
                .is_none()
        );

        // Once canary checks in healthy on new_sha, fleet rollout unlocks!
        st.upsert_telemetry(mk_telemetry("node1", Some(&new_sha)), None)
            .unwrap();
        assert!(
            st.maybe_build_auto_update("node2", "x86_64", Some("oldsha"))
                .is_some()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
