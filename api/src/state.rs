use crate::db::Db;
use crate::tls::PeerIdentity;
use bytes::Bytes;
use control_shared::{
    AgentFootprint, AuditEntry, BatteryInfo, BatteryStatus, ConnectionKind, DeviceKind,
    DeviceRecord, LocationInfo, LocationSource, NetworkInfo, RevokedCert, ServerFrame, Sha256,
    TelemetryPayload, TelemetrySample, UiEvent, build_wol_packet, is_valid_coords,
    is_valid_device_id, parse_mac,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::de::DeserializeOwned;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, broadcast, mpsc, oneshot};

/// Hard ceiling on tracked devices to bound memory even if an enrolled client misbehaves.
pub const MAX_DEVICES: usize = 512;
const MAX_MEM_HISTORY_PER_DEVICE: usize = 1440; // 24h at 1 sample/min
const MAX_MEM_AUDIT_ENTRIES: usize = 500;
const SAMPLE_INTERVAL_SECS: u64 = 60;
const PENDING_COMMAND_TTL: Duration = Duration::from_secs(900);
const MAX_PENDING_COMMANDS: usize = 4096;
/// Samples kept for retry while Postgres is unreachable (10 min for a full fleet).
const MAX_QUEUED_DB_SAMPLES: usize = MAX_DEVICES * 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    NotFound(String),
    BadRequest(String),
    Persistence(String),
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(m) | Self::BadRequest(m) | Self::Persistence(m) => f.write_str(m),
        }
    }
}

struct PendingCommand {
    responder_device_id: String,
    audit_device_id: String,
    created_at: Instant,
}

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
    pub ota_pubkey: Option<String>,
    pub auth_header_name: Option<String>,
    pub tls_enabled: bool,
    pub require_mtls: bool,
    canary_soak: Duration,
    devices: RwLock<HashMap<String, DeviceRecord>>,
    connections: RwLock<HashMap<String, AgentConn>>,
    /// Maps `device_id -> mTLS certificate subject` (persisted via `DeviceRecord.cert_subject`).
    cert_owners: RwLock<HashMap<String, String>>,
    /// Persisted certificate revocation set keyed by subject (and checked by serial too).
    revoked: RwLock<HashMap<String, RevokedCert>>,
    /// In-memory telemetry history ring buffer (mirrored to Postgres when enabled).
    history: RwLock<HashMap<String, VecDeque<TelemetrySample>>>,
    /// In-memory audit log ring buffer (mirrored to Postgres when enabled).
    audit: RwLock<VecDeque<AuditEntry>>,
    /// Tracks outstanding commands (`command_id -> PendingCommand`) so agents can only ack their own.
    pending_commands: RwLock<HashMap<String, PendingCommand>>,
    last_update_push: RwLock<HashMap<String, Instant>>,
    /// Per-canary continuous online soak clock: `device_id -> (running_sha256, online_since)`.
    /// Cleared immediately on disconnect, rollback, revocation, or demotion.
    canary_soak_started: RwLock<HashMap<String, (String, Instant)>>,
    /// Tracks latest OTA sha256 pushed to a canary (`device_id -> sha256`) to detect rollbacks on reconnect.
    canary_pushed_sha: RwLock<HashMap<String, String>>,
    /// `(arch, sha256)` pairs where a canary rolled back — auto fleet promotion is halted.
    canary_rolled_back: RwLock<HashSet<(String, String)>>,
    /// Pre-serialized SSE lines (`data: {...}\n\n`) shared zero-copy across all connected browsers.
    pub ui_tx: broadcast::Sender<Bytes>,
    dirty: AtomicBool,
    /// Device rows (updated or deleted) and samples waiting for the next Postgres batch.
    db_dirty: Mutex<HashSet<String>>,
    db_samples: Mutex<Vec<(String, TelemetrySample)>>,
    /// Held during local JSON store writes so concurrent flushes never race on temp files.
    store_write_lock: Mutex<()>,
    /// Held for a whole batch: one writer at a time, so an older row can never overwrite a newer one.
    db_writer: tokio::sync::Mutex<()>,
    /// Wakes the flusher early for edits that should not wait for the next tick.
    pub db_wake: Notify,
    next_id: AtomicU64,
    rng: SystemRandom,
}

pub struct AppConfigMeta {
    pub data_dir: PathBuf,
    pub binaries_dir: Option<PathBuf>,
    pub agent_url: Option<String>,
    pub public_url: Option<String>,
    pub step_ca_url: Option<String>,
    pub device_domain: Option<String>,
    pub allowed_issuer: Option<String>,
    pub ota_pubkey: Option<String>,
    pub auth_header_name: Option<String>,
    pub canary_soak_secs: u64,
    pub tls_enabled: bool,
    pub require_mtls: bool,
    pub seed_demo: bool,
    pub db: Option<Arc<Db>>,
    pub initial_devices: Option<Vec<DeviceRecord>>,
    pub initial_revoked: Option<Vec<RevokedCert>>,
}

/// Strictly load a JSON array store from disk.
/// Missing file (`NotFound`) yields an empty `Vec`; any read error or corrupt JSON fails startup
/// so we never silently drop revocations/ownership or overwrite a corrupt store.
pub fn load_json_store<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>, String> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("failed to read {}: {e}", path.display())),
    };
    serde_json::from_str::<Vec<T>>(&raw)
        .map_err(|e| format!("corrupt JSON store {}: {e}", path.display()))
}

impl AppState {
    pub fn new(meta: AppConfigMeta) -> Result<Arc<Self>, String> {
        if meta.db.is_none() {
            fs::create_dir_all(&meta.data_dir).map_err(|e| {
                format!(
                    "failed to create data directory {}: {e}",
                    meta.data_dir.display()
                )
            })?;
        }
        let store_path = meta.data_dir.join("devices.json");
        let revoked_path = meta.data_dir.join("revoked.json");

        let device_list: Vec<DeviceRecord> = if let Some(from_db) = meta.initial_devices {
            from_db
        } else {
            load_json_store(&store_path)?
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

        let seeded_demo = meta.seed_demo && loaded.is_empty();
        if seeded_demo {
            for dev in demo_devices() {
                loaded.insert(dev.id.clone(), dev);
            }
        }

        let revoked_list: Vec<RevokedCert> = if let Some(from_db) = meta.initial_revoked {
            from_db
        } else {
            load_json_store(&revoked_path)?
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

        // Fall back to `<binaries_dir>/ota.pub` if `--ota-pubkey` wasn't explicitly set.
        let ota_pubkey = meta
            .ota_pubkey
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| control_shared::is_valid_sha256_hex(s))
            .or_else(|| {
                meta.binaries_dir
                    .as_deref()
                    .and_then(|dir| fs::read_to_string(dir.join("ota.pub")).ok())
                    .map(|s| {
                        s.trim()
                            .strip_prefix("OTA_PUBKEY=")
                            .unwrap_or(s.trim())
                            .trim()
                            .to_ascii_lowercase()
                    })
                    .filter(|s| control_shared::is_valid_sha256_hex(s))
            });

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
            ota_pubkey,
            auth_header_name: meta.auth_header_name,
            tls_enabled: meta.tls_enabled,
            require_mtls: meta.require_mtls,
            canary_soak: Duration::from_secs(meta.canary_soak_secs),
            devices: RwLock::new(loaded),
            connections: RwLock::new(HashMap::new()),
            cert_owners: RwLock::new(loaded_owners),
            revoked: RwLock::new(loaded_revoked),
            history: RwLock::new(HashMap::new()),
            audit: RwLock::new(VecDeque::with_capacity(64)),
            pending_commands: RwLock::new(HashMap::new()),
            last_update_push: RwLock::new(HashMap::new()),
            canary_soak_started: RwLock::new(HashMap::new()),
            canary_pushed_sha: RwLock::new(HashMap::new()),
            canary_rolled_back: RwLock::new(HashSet::new()),
            ui_tx,
            dirty: AtomicBool::new(false),
            db_dirty: Mutex::new(HashSet::new()),
            db_samples: Mutex::new(Vec::new()),
            store_write_lock: Mutex::new(()),
            db_writer: tokio::sync::Mutex::new(()),
            db_wake: Notify::new(),
            next_id: AtomicU64::new(1),
            rng: SystemRandom::new(),
        });

        // Only write to disk on fresh boot if demo devices were seeded or store files do not exist yet.
        if seeded_demo || (state.db.is_none() && !state.store_path.exists()) {
            state.flush_now()?;
        }
        Ok(state)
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

    /// Generate a globally unique, unguessable command ID (`cmd-<32-hex>`) that never collides across restarts.
    pub fn next_command_id(&self) -> String {
        let mut bytes = [0u8; 16];
        if self.rng.fill(&mut bytes).is_err() {
            let now = now_unix_secs();
            let seq = self.next_seq_id();
            return format!("cmd-{now:016x}{seq:016x}");
        }
        let mut out = String::with_capacity(36);
        out.push_str("cmd-");
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    /// Record an in-flight command so ONLY `responder_device_id` may acknowledge `command_id` once.
    pub fn register_pending_command(
        &self,
        command_id: &str,
        responder_device_id: &str,
        audit_device_id: &str,
    ) {
        let mut pending = self.pending_commands.write().unwrap();
        if pending.len() >= MAX_PENDING_COMMANDS {
            pending.retain(|_, v| v.created_at.elapsed() < PENDING_COMMAND_TTL);
        }
        pending.insert(
            command_id.to_string(),
            PendingCommand {
                responder_device_id: responder_device_id.to_string(),
                audit_device_id: audit_device_id.to_string(),
                created_at: Instant::now(),
            },
        );
    }

    pub fn device_count(&self) -> usize {
        self.devices.read().unwrap().len()
    }

    /// Run `f` over all devices (online first, then by name) without cloning them.
    pub fn with_devices<R>(&self, f: impl FnOnce(&[&DeviceRecord]) -> R) -> R {
        let guard = self.devices.read().unwrap();
        let mut list: Vec<&DeviceRecord> = guard.values().collect();
        list.sort_by_cached_key(|d| (!d.online, d.name.to_lowercase()));
        f(&list)
    }

    pub fn snapshot_frame(&self) -> Result<Bytes, serde_json::Error> {
        self.with_devices(|devices| encode_sse_frame(&UiEvent::Snapshot { devices }))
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
    ) -> Result<(), String> {
        if !is_valid_device_id(&payload.device_id) {
            return Err("invalid device_id".to_string());
        }
        sanitize_telemetry(&mut payload);

        let now = now_unix_secs();
        let update_available =
            self.has_newer_binary(&payload.arch, payload.binary_sha256.as_deref());

        let device_id = payload.device_id.clone();
        let (is_new, owner_changed) = {
            let mut guard = self.devices.write().unwrap();
            let is_new = !guard.contains_key(&device_id);
            if is_new && guard.len() >= MAX_DEVICES {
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

            // Track per-canary continuous soak & detect rollbacks so broken binaries never promote to fleet.
            if entry.canary
                && let Some(info) = self.agent_binaries.get(&entry.arch)
            {
                let running_new = entry
                    .binary_sha256
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&info.sha256));
                if running_new {
                    let mut soak = self.canary_soak_started.write().unwrap();
                    let keep_existing = soak
                        .get(&entry.id)
                        .is_some_and(|(sha, _)| sha.eq_ignore_ascii_case(&info.sha256));
                    if !keep_existing {
                        soak.insert(entry.id.clone(), (info.sha256.clone(), Instant::now()));
                    }
                    self.canary_pushed_sha.write().unwrap().remove(&entry.id);
                } else {
                    let prev_soaked_new = self
                        .canary_soak_started
                        .write()
                        .unwrap()
                        .remove(&entry.id)
                        .is_some_and(|(sha, _)| sha.eq_ignore_ascii_case(&info.sha256));
                    let prev_pushed_new = self
                        .canary_pushed_sha
                        .write()
                        .unwrap()
                        .remove(&entry.id)
                        .is_some_and(|sha| sha.eq_ignore_ascii_case(&info.sha256));
                    if (prev_soaked_new || prev_pushed_new) && entry.binary_sha256.is_some() {
                        eprintln!(
                            "[control-api] canary '{}' rolled back from {}.. — halting automatic fleet rollout for arch={}",
                            entry.id,
                            &info.sha256[..8],
                            entry.arch
                        );
                        self.canary_rolled_back
                            .write()
                            .unwrap()
                            .insert((entry.arch.clone(), info.sha256.clone()));
                    }
                }
            }

            // Record throttled time-series telemetry sample (max 1/min per device)
            self.maybe_record_sample(entry, now);
            self.broadcast_ui(&UiEvent::DeviceUpdated { device: entry });
            (is_new, owner_changed)
        };

        if owner_changed {
            if let Err(e) = self.flush_now() {
                eprintln!("[control-api] failed to flush ownership update: {e}");
                self.mark_dirty();
            }
        } else {
            self.mark_dirty();
        }
        // Certificate ownership must survive a crash, so new or re-owned devices are written right away.
        self.persist_device(&device_id, is_new || owner_changed);
        Ok(())
    }

    fn maybe_record_sample(&self, dev: &DeviceRecord, now: u64) {
        let mut hist = self.history.write().unwrap();
        if hist
            .get(&dev.id)
            .and_then(VecDeque::back)
            .is_some_and(|last| now.saturating_sub(last.ts) < SAMPLE_INTERVAL_SECS)
        {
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
        if self.db.is_some() {
            self.db_samples
                .lock()
                .unwrap()
                .push((dev.id.clone(), sample.clone()));
        }
        let q = hist
            .entry(dev.id.clone())
            .or_insert_with(|| VecDeque::with_capacity(64));
        if q.len() >= MAX_MEM_HISTORY_PER_DEVICE {
            q.pop_front();
        }
        q.push_back(sample);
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

    /// Revoke a device's mTLS certificate durably: persists to Postgres or atomic JSON store FIRST,
    /// reverting in-memory state and returning `StateError::Persistence` if storage fails so we never
    /// falsely report success on a non-durable revocation.
    pub async fn revoke_device(
        &self,
        device_id: &str,
        actor: &str,
        reason: Option<String>,
    ) -> Result<DeviceRecord, StateError> {
        let (updated, rev, prev_revoked, prev_online, prev_rev_entry) = {
            let mut guard = self.devices.write().unwrap();
            let dev = guard
                .get_mut(device_id)
                .ok_or_else(|| StateError::NotFound(format!("device '{device_id}' not found")))?;
            let subject = dev.cert_subject.clone().ok_or_else(|| {
                StateError::BadRequest(format!(
                    "device '{device_id}' has no mTLS certificate to revoke"
                ))
            })?;
            let prev_revoked = dev.revoked;
            let prev_online = dev.online;
            dev.revoked = true;
            dev.online = false;
            let rev = RevokedCert {
                subject: subject.clone(),
                serial: dev.cert_serial.clone(),
                revoked_by: actor.to_string(),
                revoked_at: now_unix_secs(),
                reason: reason.map(|r| clamp_str(&r, 128)).filter(|s| !s.is_empty()),
            };
            let prev_rev_entry = self.revoked.write().unwrap().insert(subject, rev.clone());
            (dev.clone(), rev, prev_revoked, prev_online, prev_rev_entry)
        };

        let persist_res: Result<(), String> = if let Some(ref db) = self.db {
            let _writer = self.db_writer.lock().await;
            match db.upsert_revoked(&rev).await {
                Ok(()) => match serde_json::to_value([&updated]) {
                    Ok(rows) => db.sync_devices(&rows, &[]).await,
                    Err(e) => Err(format!("serialize device: {e}")),
                },
                Err(e) => Err(e),
            }
        } else {
            self.flush_now()
        };

        if let Err(e) = persist_res {
            {
                let mut guard = self.devices.write().unwrap();
                if let Some(dev) = guard.get_mut(device_id) {
                    dev.revoked = prev_revoked;
                    dev.online = prev_online;
                }
            }
            {
                let mut rev_guard = self.revoked.write().unwrap();
                match prev_rev_entry {
                    Some(prev) => {
                        rev_guard.insert(rev.subject.clone(), prev);
                    }
                    None => {
                        rev_guard.remove(&rev.subject);
                    }
                }
            }
            return Err(StateError::Persistence(format!(
                "failed to durably persist certificate revocation: {e}"
            )));
        }

        // Durable persistence succeeded — now disconnect live agent stream and clear canary soak.
        self.canary_soak_started.write().unwrap().remove(device_id);
        self.canary_pushed_sha.write().unwrap().remove(device_id);
        if let Some(mut conn) = self.connections.write().unwrap().remove(device_id)
            && let Some(kick) = conn.kick_tx.take()
        {
            let _ = kick.send(());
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
        self.broadcast_ui(&UiEvent::DeviceUpdated { device: &updated });
        Ok(updated)
    }

    pub async fn unrevoke_device(
        &self,
        device_id: &str,
        actor: &str,
    ) -> Result<DeviceRecord, StateError> {
        let (updated, subject, prev_revoked, prev_rev_entry) = {
            let mut guard = self.devices.write().unwrap();
            let dev = guard
                .get_mut(device_id)
                .ok_or_else(|| StateError::NotFound(format!("device '{device_id}' not found")))?;
            let subject = dev.cert_subject.clone().unwrap_or_default();
            let prev_revoked = dev.revoked;
            dev.revoked = false;
            let prev_rev_entry = if !subject.is_empty() {
                self.revoked.write().unwrap().remove(&subject)
            } else {
                None
            };
            (dev.clone(), subject, prev_revoked, prev_rev_entry)
        };

        let persist_res: Result<(), String> = if let Some(ref db) = self.db {
            let _writer = self.db_writer.lock().await;
            let rm_res = if !subject.is_empty() {
                db.remove_revoked(&subject).await
            } else {
                Ok(())
            };
            match rm_res {
                Ok(()) => match serde_json::to_value([&updated]) {
                    Ok(rows) => db.sync_devices(&rows, &[]).await,
                    Err(e) => Err(format!("serialize device: {e}")),
                },
                Err(e) => Err(e),
            }
        } else {
            self.flush_now()
        };

        if let Err(e) = persist_res {
            {
                let mut guard = self.devices.write().unwrap();
                if let Some(dev) = guard.get_mut(device_id) {
                    dev.revoked = prev_revoked;
                }
            }
            if let Some(prev) = prev_rev_entry {
                self.revoked.write().unwrap().insert(subject, prev);
            }
            return Err(StateError::Persistence(format!(
                "failed to durably persist certificate restore: {e}"
            )));
        }

        self.record_audit(
            actor.to_string(),
            device_id.to_string(),
            "unrevoke_cert".to_string(),
            None,
            Some(true),
            format!("restored certificate '{subject}'"),
        );
        self.broadcast_ui(&UiEvent::DeviceUpdated { device: &updated });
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
    /// When at least one non-revoked device of `arch` is marked `canary: true`:
    /// - Canary devices receive the update immediately.
    /// - If any canary rolled back from `server_sha`, automatic fleet promotion is halted.
    /// - Otherwise, non-canary devices wait until an **online** canary has continuously soaked on
    ///   `server_sha` for at least `self.canary_soak`.
    fn is_ota_promoted_for_device(&self, device_id: &str, arch: &str, server_sha: &str) -> bool {
        let devices = self.devices.read().unwrap();
        let soak = self.canary_soak_started.read().unwrap();
        let rolled_back = self.canary_rolled_back.read().unwrap();

        let mut has_canary_for_arch = false;
        let mut device_is_canary = false;
        let mut soaked_canary_online = false;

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
                    && soak.get(&dev.id).is_some_and(|(sha, started)| {
                        sha.eq_ignore_ascii_case(server_sha)
                            && started.elapsed() >= self.canary_soak
                    })
                {
                    soaked_canary_online = true;
                }
            }
        }

        if !has_canary_for_arch || device_is_canary {
            return true;
        }
        if rolled_back.contains(&(arch.to_string(), server_sha.to_string())) {
            return false;
        }
        soaked_canary_online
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
        let is_canary = self
            .devices
            .read()
            .unwrap()
            .get(device_id)
            .is_some_and(|d| d.canary);
        if is_canary {
            self.canary_pushed_sha
                .write()
                .unwrap()
                .insert(device_id.to_string(), info.sha256.clone());
        }
        let command_id = self.next_command_id();
        self.register_pending_command(&command_id, device_id, device_id);
        Some(ServerFrame::SelfUpdate {
            command_id,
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
        self.register_pending_command(&command_id, device_id, device_id);
        if let Err(e) = self.send_frame(device_id, &frame).await {
            self.pending_commands.write().unwrap().remove(&command_id);
            return Err(e);
        }
        if dev.canary {
            self.canary_pushed_sha
                .write()
                .unwrap()
                .insert(device_id.to_string(), info.sha256.clone());
        }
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
        let mut guard = self.devices.write().unwrap();
        let Some(dev) = guard.get_mut(device_id) else {
            return;
        };
        let was_online = std::mem::replace(&mut dev.online, true);
        dev.last_seen = now;
        if let Some(fp) = dev.footprint.as_mut() {
            fp.rss_kib = rss_kib;
        }
        self.maybe_record_sample(dev, now);
        self.broadcast_ui(&if was_online {
            UiEvent::DeviceHeartbeat {
                device_id,
                last_seen: now,
                rss_kib,
            }
        } else {
            UiEvent::DeviceUpdated { device: dev }
        });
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

        // Reset canary soak clock when a canary disconnects so offline time never counts as soak.
        self.canary_soak_started.write().unwrap().remove(device_id);

        if let Some(dev) = self.devices.write().unwrap().get_mut(device_id) {
            dev.online = false;
            dev.last_seen = now_unix_secs();
            self.mark_dirty();
            self.persist_device(device_id, false);
            self.broadcast_ui(&UiEvent::DeviceUpdated { device: dev });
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
                if !c {
                    self.canary_soak_started.write().unwrap().remove(device_id);
                    self.canary_pushed_sha.write().unwrap().remove(device_id);
                }
            }
            dev.clone()
        };

        if let Err(e) = self.flush_now() {
            eprintln!("[control-api] failed to flush metadata update: {e}");
            self.mark_dirty();
        }
        self.persist_device(device_id, true);
        self.broadcast_ui(&UiEvent::DeviceUpdated { device: &updated });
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
        self.canary_soak_started.write().unwrap().remove(device_id);
        self.canary_pushed_sha.write().unwrap().remove(device_id);
        self.history.write().unwrap().remove(device_id);
        let existed = self.devices.write().unwrap().remove(device_id).is_some();
        if existed {
            if let Err(e) = self.flush_now() {
                eprintln!("[control-api] failed to flush delete: {e}");
                self.mark_dirty();
            }
            self.persist_device(device_id, true);
            self.record_audit(
                actor.to_string(),
                device_id.to_string(),
                "delete_device".to_string(),
                None,
                Some(true),
                "removed device record".to_string(),
            );
            self.broadcast_ui(&UiEvent::DeviceRemoved { device_id });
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

    /// Process a `CommandResult` from `sender_device_id`.
    /// Rejects unknown, replayed, or cross-device `command_id`s so one agent can never tamper
    /// with another device's audit log entry.
    pub fn emit_command_ack(
        &self,
        sender_device_id: String,
        command_id: String,
        ok: bool,
        message: String,
    ) -> bool {
        let pending = {
            let mut map = self.pending_commands.write().unwrap();
            map.retain(|_, v| v.created_at.elapsed() < PENDING_COMMAND_TTL);
            let authorized = map
                .get(&command_id)
                .is_some_and(|p| p.responder_device_id == sender_device_id);
            if !authorized {
                eprintln!(
                    "[control-api] rejected unauthorized/unknown command ack from '{}' for '{}'",
                    sender_device_id, command_id
                );
                return false;
            }
            map.remove(&command_id).unwrap()
        };

        let clamped = clamp_str(&message, 256);
        let audit_dev = pending.audit_device_id;
        {
            let mut log = self.audit.write().unwrap();
            if let Some(ent) = log.iter_mut().find(|e| {
                e.command_id.as_deref() == Some(command_id.as_str())
                    && e.device_id == audit_dev
                    && e.ok.is_none()
            }) {
                ent.ok = Some(ok);
                ent.message = clamped.clone();
            }
        }
        if let Some(db) = self.db.clone() {
            let cid = command_id.clone();
            let dev = audit_dev.clone();
            let msg = clamped.clone();
            tokio::spawn(async move {
                if let Err(e) = db.update_audit_ack(&cid, &dev, ok, &msg).await {
                    eprintln!("[control-api] db audit ack error: {e}");
                }
            });
        }
        self.broadcast_ui(&UiEvent::CommandAck {
            device_id: &audit_dev,
            command_id: &command_id,
            ok,
            message: &clamped,
        });
        true
    }

    /// Queue a device row for the next Postgres batch; `urgent` starts that batch now.
    fn persist_device(&self, device_id: &str, urgent: bool) {
        if self.db.is_none() {
            return;
        }
        self.db_dirty.lock().unwrap().insert(device_id.to_string());
        if urgent {
            self.db_wake.notify_one();
        }
    }

    /// Write everything queued for Postgres: one statement for samples, one for changed devices.
    pub async fn flush_db(&self) {
        let Some(db) = &self.db else { return };
        let _writer = self.db_writer.lock().await;

        // Samples go first so that a delete queued below also removes the device's last samples.
        let samples = std::mem::take(&mut *self.db_samples.lock().unwrap());
        if let Err(e) = db.insert_telemetry_samples(&samples).await {
            eprintln!("[control-api] db sample insert error: {e}");
            let mut queue = self.db_samples.lock().unwrap();
            if queue.len() + samples.len() <= MAX_QUEUED_DB_SAMPLES {
                queue.extend(samples);
            }
        }

        let ids = std::mem::take(&mut *self.db_dirty.lock().unwrap());
        // Serialized under the lock into an owned value so no guard is held across the await.
        let (rows, deleted) = {
            let devices = self.devices.read().unwrap();
            let (live, deleted): (Vec<&String>, Vec<&String>) =
                ids.iter().partition(|id| devices.contains_key(*id));
            let live: Vec<&DeviceRecord> = live.into_iter().map(|id| &devices[id]).collect();
            (serde_json::to_value(live), deleted)
        };
        let result = match rows {
            Ok(rows) => db.sync_devices(&rows, &deleted).await,
            Err(e) => Err(format!("serialize devices: {e}")),
        };
        if let Err(e) = result {
            eprintln!("[control-api] db device sync error: {e}");
            self.db_dirty.lock().unwrap().extend(ids);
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
            self.register_pending_command(&command_id, &relay_id, target_id);
            if self.send_frame(&relay_id, &frame).await.is_ok() {
                notes.push(format!("relayed via {relay_name}"));
            } else {
                self.pending_commands.write().unwrap().remove(&command_id);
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
    /// On write failure, re-arms `dirty` so the next tick retries instead of silently losing state.
    pub fn flush_if_dirty(&self) {
        if self.dirty.swap(false, Ordering::AcqRel)
            && let Err(e) = self.write_store()
        {
            eprintln!("[control-api] store flush failed (will retry): {e}");
            self.dirty.store(true, Ordering::Release);
        }
    }

    /// Immediately flush state to disk, returning an error if atomic persistence fails.
    pub fn flush_now(&self) -> Result<(), String> {
        self.dirty.store(false, Ordering::Release);
        self.write_store()
    }

    fn write_store(&self) -> Result<(), String> {
        if self.db.is_some() {
            return Ok(());
        }
        let _guard = self.store_write_lock.lock().unwrap();
        let devices_json = self
            .with_devices(|list| serde_json::to_vec(list))
            .map_err(|e| format!("serialize devices store: {e}"))?;
        atomic_write_file(&self.store_path, &devices_json)?;

        let rev_list: Vec<RevokedCert> = self.revoked.read().unwrap().values().cloned().collect();
        let rev_json =
            serde_json::to_vec(&rev_list).map_err(|e| format!("serialize revoked store: {e}"))?;
        atomic_write_file(&self.revoked_path, &rev_json)?;
        Ok(())
    }
}

pub fn atomic_write_file(path: &Path, data: &[u8]) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("store.json");
    let tmp = path.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    let res = (|| -> io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write {}: {e}", tmp.display()));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), path.display())
    })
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
    if let Some(ref mut sha) = p.binary_sha256 {
        *sha = clamp_str(sha.trim(), 64);
    }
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
        // Control characters matter here too: a NUL in any field makes Postgres reject the whole batch.
        for field in [
            &mut n.vpn_ip,
            &mut n.mac_address,
            &mut n.broadcast_ip,
            &mut n.subnet_prefix,
        ]
        .into_iter()
        .flatten()
        {
            *field = clamp_str(field.trim(), 64);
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

    fn tmp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "control-state-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn base_meta(dir: PathBuf) -> AppConfigMeta {
        AppConfigMeta {
            data_dir: dir,
            binaries_dir: None,
            agent_url: None,
            public_url: None,
            step_ca_url: None,
            device_domain: Some("devices.example.com".into()),
            allowed_issuer: None,
            ota_pubkey: None,
            auth_header_name: None,
            canary_soak_secs: 300,
            tls_enabled: true,
            require_mtls: true,
            seed_demo: false,
            db: None,
            initial_devices: None,
            initial_revoked: None,
        }
    }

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
            network: Some(NetworkInfo {
                local_ip: "192.168.1.50".into(),
                interface: "eth0".into(),
                connection_kind: ConnectionKind::Ethernet,
                ssid: None,
                mac_address: Some("D8:BB:C1:4A:90:12".into()),
                broadcast_ip: Some("192.168.1.255".into()),
                subnet_prefix: Some("192.168.1.0/24".into()),
                vpn_ip: None,
            }),
            battery: None,
            location: Some(LocationInfo {
                lat: 40.4168,
                lng: -3.7038,
                accuracy_m: Some(25.0),
                label: Some("Home".into()),
                source: LocationSource::Manual,
                updated_at: now_unix_secs(),
            }),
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

    // --- StateError::fmt & now_unix_secs (2 tests each) ---
    #[test]
    fn state_error_display_and_now_unix_secs() {
        assert_eq!(StateError::NotFound("x".into()).to_string(), "x");
        assert_eq!(StateError::BadRequest("y".into()).to_string(), "y");
        assert_eq!(StateError::Persistence("z".into()).to_string(), "z");
        let t1 = now_unix_secs();
        let t2 = now_unix_secs();
        assert!(t1 > 1_700_000_000 && t2 >= t1);
    }

    // --- load_json_store & AppState::new fail-closed on corrupt JSON (C4: 3 tests) ---
    #[test]
    fn load_json_store_returns_empty_for_missing_and_parses_valid() {
        let dir = tmp_dir("json-ok");
        let missing = dir.join("missing.json");
        assert!(
            load_json_store::<DeviceRecord>(&missing)
                .unwrap()
                .is_empty()
        );

        let revs = vec![RevokedCert {
            subject: "n1.devices.example.com".into(),
            serial: Some("aa".into()),
            revoked_by: "admin".into(),
            revoked_at: 100,
            reason: None,
        }];
        let p = dir.join("revoked.json");
        fs::write(&p, serde_json::to_vec(&revs).unwrap()).unwrap();
        assert_eq!(load_json_store::<RevokedCert>(&p).unwrap().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn app_state_new_fails_closed_on_corrupt_json_without_overwriting_c4() {
        let dir = tmp_dir("corrupt");
        let devs_path = dir.join("devices.json");
        fs::write(&devs_path, b"{corrupt json!!!").unwrap();

        let err = AppState::new(base_meta(dir.clone())).err().unwrap();
        assert!(err.contains("corrupt JSON"));
        // File MUST NOT be overwritten with []
        assert_eq!(fs::read(&devs_path).unwrap(), b"{corrupt json!!!");

        // Same for corrupt revoked.json!
        fs::write(&devs_path, b"[]").unwrap();
        let rev_path = dir.join("revoked.json");
        fs::write(&rev_path, b"not-json").unwrap();
        assert!(AppState::new(base_meta(dir.clone())).is_err());
        assert_eq!(fs::read(&rev_path).unwrap(), b"not-json");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn app_state_new_seeds_demo_and_reads_ota_pub_file_c6() {
        let dir = tmp_dir("demo-otapub");
        let bin_dir = dir.join("bins");
        fs::create_dir_all(&bin_dir).unwrap();
        let pub_hex = "ab".repeat(32);
        fs::write(bin_dir.join("ota.pub"), format!("OTA_PUBKEY={pub_hex}\n")).unwrap();

        let mut m = base_meta(dir.clone());
        m.seed_demo = true;
        m.binaries_dir = Some(bin_dir);
        let st = AppState::new(m).unwrap();
        assert_eq!(st.device_count(), 3);
        assert_eq!(st.ota_pubkey.as_deref(), Some(pub_hex.as_str()));
        assert!(!st.has_db());
        assert!(st.db().is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    // --- next_seq_id, next_command_id (C9: 2 tests) ---
    #[test]
    fn next_seq_id_monotonic_and_command_id_is_random_unique_c9() {
        let dir = tmp_dir("ids");
        let st = AppState::new(base_meta(dir.clone())).unwrap();
        assert_eq!(st.next_seq_id(), 1);
        assert_eq!(st.next_seq_id(), 2);

        let c1 = st.next_command_id();
        let c2 = st.next_command_id();
        assert!(c1.starts_with("cmd-") && c1.len() == 36);
        assert_ne!(c1, c2);
        assert_ne!(c1, "cmd-1");
        let _ = fs::remove_dir_all(&dir);
    }

    // --- register_pending_command & emit_command_ack (C9: 3 tests) ---
    #[tokio::test]
    async fn emit_command_ack_blocks_cross_device_tampering_and_replay_c9() {
        let dir = tmp_dir("ack-c9");
        let st = AppState::new(base_meta(dir.clone())).unwrap();
        let cid = st.next_command_id();
        st.register_pending_command(&cid, "node1", "node1");
        st.record_audit(
            "alice".into(),
            "node1".into(),
            "reboot".into(),
            Some(cid.clone()),
            None,
            "dispatched".into(),
        );

        // Attacker node2 cannot ack node1's command!
        assert!(!st.emit_command_ack("node2".into(), cid.clone(), false, "forged".into()));
        let entries = st.get_audit(Some("node1"), 10).await;
        assert_eq!(entries[0].ok, None);
        assert_eq!(entries[0].message, "dispatched");

        // Unknown command_id rejected
        assert!(!st.emit_command_ack("node1".into(), "cmd-unknown".into(), true, "nope".into()));

        // Legitimate node1 acks once -> succeeds
        assert!(st.emit_command_ack("node1".into(), cid.clone(), true, "rebooting".into()));
        let entries2 = st.get_audit(Some("node1"), 10).await;
        assert_eq!(entries2[0].ok, Some(true));
        assert_eq!(entries2[0].message, "rebooting");

        // Replay by node1 after finalization is rejected!
        assert!(!st.emit_command_ack("node1".into(), cid, false, "rewritten".into()));
        let entries3 = st.get_audit(Some("node1"), 10).await;
        assert_eq!(entries3[0].ok, Some(true));
        assert_eq!(entries3[0].message, "rebooting");
        let _ = fs::remove_dir_all(&dir);
    }

    // --- revoke_device & unrevoke_device persistence & rollback on error (C5: 3 tests) ---
    #[tokio::test]
    async fn cert_ownership_and_revocation_persist_across_restarts() {
        let dir = tmp_dir("persist");
        let peer = mk_peer("node1.devices.example.com", "aa:11");
        let st1 = AppState::new(base_meta(dir.clone())).unwrap();
        st1.claim_device_ownership("node1", &peer.subject).unwrap();
        st1.upsert_telemetry(mk_telemetry("node1", None), Some(&peer))
            .unwrap();

        let (tx, _rx) = mpsc::channel(4);
        let (ktx, krx) = oneshot::channel();
        st1.register_connection("node1", 1, tx, ktx);
        assert_eq!(st1.connected_count(), 1);

        st1.revoke_device("node1", "raulnid", Some("lost laptop".into()))
            .await
            .unwrap();
        // Live stream was kicked immediately
        assert!(krx.await.is_ok());

        // Simulate full API pod restart: reload from the same data_dir
        let st2 = AppState::new(base_meta(dir.clone())).unwrap();
        assert!(st2.claim_device_ownership("node1", &peer.subject).is_ok());
        assert!(
            st2.claim_device_ownership("node1", "attacker.devices.example.com")
                .is_err()
        );
        assert!(st2.is_peer_revoked(&peer));
        // Also revoked by serial match even if subject differed
        let same_serial = mk_peer("other.devices.example.com", "aa:11");
        assert!(st2.is_peer_revoked(&same_serial));
        assert!(st2.get_device("node1").unwrap().revoked);

        // Unrevoke restores access
        st2.unrevoke_device("node1", "raulnid").await.unwrap();
        assert!(!st2.is_peer_revoked(&peer));
        assert!(!st2.get_device("node1").unwrap().revoked);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn revoke_and_unrevoke_fail_and_revert_memory_when_store_unwritable_c5() {
        let dir = tmp_dir("persist-fail");
        let peer = mk_peer("node1.devices.example.com", "bb:22");
        let st = AppState::new(base_meta(dir.clone())).unwrap();
        st.upsert_telemetry(mk_telemetry("node1", None), Some(&peer))
            .unwrap();

        // Replace revoked.json with a directory so atomic rename fails!
        let _ = fs::remove_file(dir.join("revoked.json"));
        fs::create_dir(dir.join("revoked.json")).unwrap();

        let err = st.revoke_device("node1", "alice", None).await.unwrap_err();
        assert!(matches!(err, StateError::Persistence(_)));
        // In-memory state was reverted cleanly
        assert!(!st.is_peer_revoked(&peer));
        assert!(!st.get_device("node1").unwrap().revoked);

        // Fix path, revoke cleanly, then break path and verify unrevoke also reverts on failure
        fs::remove_dir(dir.join("revoked.json")).unwrap();
        st.revoke_device("node1", "alice", None).await.unwrap();
        fs::remove_file(dir.join("revoked.json")).unwrap();
        fs::create_dir(dir.join("revoked.json")).unwrap();
        let err2 = st.unrevoke_device("node1", "alice").await.unwrap_err();
        assert!(matches!(err2, StateError::Persistence(_)));
        assert!(st.is_peer_revoked(&peer));
        assert!(st.get_device("node1").unwrap().revoked);

        // NotFound & BadRequest error variants
        assert!(matches!(
            st.revoke_device("missing", "alice", None).await,
            Err(StateError::NotFound(_))
        ));
        st.upsert_telemetry(mk_telemetry("nocert", None), None)
            .unwrap();
        assert!(matches!(
            st.revoke_device("nocert", "alice", None).await,
            Err(StateError::BadRequest(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    // --- Canary soak, offline reset, and rollback halt (C12: 3 tests) ---
    #[test]
    fn canary_blocks_fleet_rollout_until_soak_completes() {
        let dir = tmp_dir("canary-ok");
        let bin_dir = dir.join("bins");
        fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join("control-agent-linux-x86_64");
        fs::write(&bin_path, b"fake-signed-binary").unwrap();
        fs::write(format!("{}.sig", bin_path.display()), "a".repeat(128)).unwrap();

        let mut m = base_meta(dir.clone());
        m.binaries_dir = Some(bin_dir);
        m.canary_soak_secs = 0;
        let st = AppState::new(m).unwrap();

        let new_sha = st.agent_binaries["x86_64"].sha256.clone();
        assert!(st.has_newer_binary("x86_64", Some("oldsha")));
        assert!(!st.has_newer_binary("x86_64", Some(&new_sha)));
        assert!(!st.has_newer_binary("mips", None));

        st.upsert_telemetry(mk_telemetry("node1", Some("oldsha")), None)
            .unwrap();
        st.upsert_telemetry(mk_telemetry("node2", Some("oldsha")), None)
            .unwrap();
        st.update_device_metadata("node1", None, None, None, Some(true))
            .unwrap();

        assert!(
            st.maybe_build_auto_update("node1", "x86_64", Some("oldsha"))
                .is_some()
        );
        assert!(
            st.maybe_build_auto_update("node2", "x86_64", Some("oldsha"))
                .is_none()
        );

        st.upsert_telemetry(mk_telemetry("node1", Some(&new_sha)), None)
            .unwrap();
        assert!(
            st.maybe_build_auto_update("node2", "x86_64", Some("oldsha"))
                .is_some()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn canary_rollback_halts_fleet_rollout_and_disconnect_resets_soak_c12() {
        let dir = tmp_dir("canary-rb");
        let bin_dir = dir.join("bins");
        fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join("control-agent-linux-x86_64");
        fs::write(&bin_path, b"broken-signed-binary").unwrap();
        fs::write(format!("{}.sig", bin_path.display()), "b".repeat(128)).unwrap();

        let mut m = base_meta(dir.clone());
        m.binaries_dir = Some(bin_dir);
        m.canary_soak_secs = 60;
        let st = AppState::new(m).unwrap();
        let new_sha = st.agent_binaries["x86_64"].sha256.clone();

        st.upsert_telemetry(mk_telemetry("c1", Some("oldsha")), None)
            .unwrap();
        st.upsert_telemetry(mk_telemetry("c2", Some(&new_sha)), None)
            .unwrap();
        st.upsert_telemetry(mk_telemetry("fleet1", Some("oldsha")), None)
            .unwrap();
        st.update_device_metadata("c1", None, None, None, Some(true))
            .unwrap();
        st.update_device_metadata("c2", None, None, None, Some(true))
            .unwrap();

        // Register c2 connection and disconnect -> soak entry MUST be cleared!
        let (tx, _rx) = mpsc::channel(4);
        let (ktx, _krx) = oneshot::channel();
        st.register_connection("c2", 10, tx, ktx);
        st.upsert_telemetry(mk_telemetry("c2", Some(&new_sha)), None)
            .unwrap();
        assert!(st.canary_soak_started.read().unwrap().contains_key("c2"));
        st.mark_offline("c2", 10);
        assert!(!st.canary_soak_started.read().unwrap().contains_key("c2"));

        // Push to c1, then c1 reconnects still on oldsha (rolled back!) -> fleet rollout HALTED!
        assert!(
            st.maybe_build_auto_update("c1", "x86_64", Some("oldsha"))
                .is_some()
        );
        st.upsert_telemetry(mk_telemetry("c1", Some("oldsha")), None)
            .unwrap();
        assert!(
            st.canary_rolled_back
                .read()
                .unwrap()
                .contains(&("x86_64".to_string(), new_sha.clone()))
        );
        assert!(!st.is_ota_promoted_for_device("fleet1", "x86_64", &new_sha));
        let _ = fs::remove_dir_all(&dir);
    }

    // --- dispatch_manual_update, send_frame, record_heartbeat, mark_offline, update_device_metadata, delete_device (2+ tests each) ---
    #[tokio::test]
    async fn device_lifecycle_heartbeat_metadata_update_and_delete() {
        let dir = tmp_dir("lifecycle");
        let bin_dir = dir.join("bins");
        fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join("control-agent-linux-x86_64");
        fs::write(&bin_path, b"signed-bin").unwrap();
        fs::write(format!("{}.sig", bin_path.display()), "c".repeat(128)).unwrap();

        let mut m = base_meta(dir.clone());
        m.binaries_dir = Some(bin_dir);
        let st = AppState::new(m).unwrap();
        let mut ui_rx = st.ui_tx.subscribe();

        st.upsert_telemetry(mk_telemetry("n1", Some("old")), None)
            .unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        let (ktx, krx) = oneshot::channel();
        st.register_connection("n1", 42, tx, ktx);

        // Heartbeat updates rss & emits UI event
        st.record_heartbeat("n1", 2048);
        assert_eq!(
            st.get_device("n1").unwrap().footprint.unwrap().rss_kib,
            2048
        );
        st.record_heartbeat("nonexistent", 100); // safe no-op

        // History recorded
        let hist = st.get_history("n1", 24).await;
        assert_eq!(hist.len(), 1);
        assert!(st.get_history("missing", 24).await.is_empty());

        // Snapshot frame encodes valid SSE line
        let snap = st.snapshot_frame().unwrap();
        assert!(snap.starts_with(b"data: "));
        assert!(snap.ends_with(b"\n\n"));

        // Manual update dispatches signed frame
        let (cid, msg) = st.dispatch_manual_update("n1").await.unwrap();
        assert!(cid.starts_with("cmd-"));
        assert!(msg.contains("signed self-update"));
        let sent = rx.recv().await.unwrap();
        assert!(std::str::from_utf8(&sent).unwrap().contains("self_update"));
        assert!(st.dispatch_manual_update("missing").await.is_err());

        // Metadata update
        let patched = st
            .update_device_metadata(
                "n1",
                Some("Renamed".into()),
                Some(DeviceKind::Laptop),
                Some(None),
                Some(false),
            )
            .unwrap();
        assert_eq!(patched.name, "Renamed");
        assert_eq!(patched.kind, DeviceKind::Laptop);
        assert!(
            st.update_device_metadata("missing", None, None, None, None)
                .is_none()
        );

        // Wrong conn_id does not mark offline; matching conn_id does
        st.mark_offline("n1", 999);
        assert!(st.get_device("n1").unwrap().online);

        // Delete kicks active connection and removes device
        assert!(st.delete_device("n1", "alice"));
        assert!(krx.await.is_ok());
        assert!(!st.delete_device("n1", "alice"));
        assert!(ui_rx.try_recv().is_ok());

        // flush_db no-op when db is None; flush_if_dirty cleans dirty flag
        st.flush_db().await;
        st.mark_dirty();
        st.flush_if_dirty();
        assert!(!st.dirty.load(Ordering::Acquire));

        let _ = fs::remove_dir_all(&dir);
    }

    // --- dispatch_wol & pick_wol_relay & is_safe_wol_target & send_local_wol (2+ tests each) ---
    #[tokio::test]
    async fn wol_relay_selection_prefers_same_subnet_and_dispatches() {
        let dir = tmp_dir("wol");
        let st = AppState::new(base_meta(dir.clone())).unwrap();
        st.upsert_telemetry(mk_telemetry("target", None), None)
            .unwrap();
        st.upsert_telemetry(mk_telemetry("peer1", None), None)
            .unwrap();

        let (tx, mut rx) = mpsc::channel(8);
        let (ktx, _krx) = oneshot::channel();
        st.register_connection("peer1", 1, tx, ktx);

        let target_net = st.get_device("target").unwrap().network.unwrap();
        let picked = st.pick_wol_relay("target", &target_net, None).unwrap();
        assert_eq!(picked.0, "peer1");
        let picked_pref = st
            .pick_wol_relay("target", &target_net, Some("peer1"))
            .unwrap();
        assert_eq!(picked_pref.0, "peer1");

        let (cid, msg) = st.dispatch_wol("target", None).await.unwrap();
        assert!(cid.starts_with("cmd-"));
        assert!(msg.contains("relayed via"));
        let sent = rx.recv().await.unwrap();
        assert!(std::str::from_utf8(&sent).unwrap().contains("wake_on_lan"));

        assert!(st.dispatch_wol("missing", None).await.is_err());

        assert!(is_safe_wol_target(Ipv4Addr::BROADCAST));
        assert!(is_safe_wol_target(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(!is_safe_wol_target(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_safe_wol_target(Ipv4Addr::LOCALHOST));

        assert!(send_local_wol("00:00:00:00:00:00", None).is_err());
        let _ = send_local_wol("D8:BB:C1:4A:90:12", Some("192.168.1.255"));

        let _ = fs::remove_dir_all(&dir);
    }

    // --- helpers: atomic_write_file, encode_sse_frame, clamp_str, sanitize_telemetry, scan_agent_binaries, file_sha256, server_rss_kib, demo_devices (2+ tests each) ---
    #[test]
    fn storage_and_sanitization_helpers_behave_safely() {
        let dir = tmp_dir("helpers");
        let f = dir.join("test.json");
        atomic_write_file(&f, b"[1,2]").unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"[1,2]");
        assert!(atomic_write_file(&dir.join("no_parent/x.json"), b"[]").is_err());

        assert_eq!(clamp_str("a\0b\ncdef", 4), "abcd");
        assert_eq!(clamp_str("ok", 10), "ok");

        let mut bad = mk_telemetry("dev1", None);
        bad.hostname = "  \0\n ".into();
        bad.location = Some(LocationInfo {
            lat: 999.0,
            lng: 0.0,
            accuracy_m: None,
            label: None,
            source: LocationSource::IpGeo,
            updated_at: 1,
        });
        bad.network.as_mut().unwrap().mac_address = Some("AA:BB\0:CC".into());
        sanitize_telemetry(&mut bad);
        assert_eq!(bad.hostname, "dev1");
        assert!(bad.location.is_none());
        assert_eq!(
            bad.network.unwrap().mac_address.as_deref(),
            Some("AA:BB:CC")
        );

        let sha = file_sha256(&f).unwrap();
        assert_eq!(sha.len(), 64);
        assert!(file_sha256(&dir.join("missing")).is_none());

        let empty_bins = scan_agent_binaries(&dir);
        assert!(empty_bins.is_empty());

        let sse = encode_sse_frame(&UiEvent::DeviceRemoved { device_id: "d1" }).unwrap();
        assert!(
            std::str::from_utf8(&sse)
                .unwrap()
                .contains("device_removed")
        );

        assert!(server_rss_kib() > 0 || !cfg!(target_os = "linux"));
        let demos = demo_devices();
        assert_eq!(demos.len(), 3);
        assert!(demos.iter().any(|d| d.canary));

        let _ = fs::remove_dir_all(&dir);
    }
}
