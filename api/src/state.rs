use bytes::Bytes;
use control_shared::{
    AgentFootprint, BatteryInfo, BatteryStatus, ConnectionKind, DeviceKind, DeviceRecord,
    LocationInfo, LocationSource, NetworkInfo, ServerFrame, TelemetryPayload, UiEvent,
    build_wol_packet, parse_mac,
};
use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc};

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

pub struct AppState {
    pub started_at: Instant,
    store_path: PathBuf,
    pub binaries_dir: Option<PathBuf>,
    pub agent_url: Option<String>,
    pub tls_enabled: bool,
    devices: RwLock<HashMap<String, DeviceRecord>>,
    connections: RwLock<HashMap<String, AgentConn>>,
    pub ui_tx: broadcast::Sender<UiEvent>,
    next_id: AtomicU64,
}

impl AppState {
    pub fn new(
        data_dir: PathBuf,
        binaries_dir: Option<PathBuf>,
        agent_url: Option<String>,
        tls_enabled: bool,
        seed_demo: bool,
    ) -> Arc<Self> {
        let _ = fs::create_dir_all(&data_dir);
        let store_path = data_dir.join("devices.json");

        let mut loaded: HashMap<String, DeviceRecord> = fs::read_to_string(&store_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<DeviceRecord>>(&s).ok())
            .map(|list| {
                list.into_iter()
                    .map(|mut d| {
                        // On fresh API boot, all persisted devices start offline until their agent reconnects.
                        d.online = false;
                        (d.id.clone(), d)
                    })
                    .collect()
            })
            .unwrap_or_default();

        if seed_demo && loaded.is_empty() {
            for dev in demo_devices() {
                loaded.insert(dev.id.clone(), dev);
            }
        }

        let (ui_tx, _) = broadcast::channel(256);

        let state = Arc::new(Self {
            started_at: Instant::now(),
            store_path,
            binaries_dir,
            agent_url,
            tls_enabled,
            devices: RwLock::new(loaded),
            connections: RwLock::new(HashMap::new()),
            ui_tx,
            next_id: AtomicU64::new(1),
        });

        state.persist();
        state
    }

    pub fn next_seq_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn next_command_id(&self) -> String {
        format!("cmd-{}", self.next_seq_id())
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

    pub fn register_connection(
        &self,
        device_id: &str,
        conn_id: u64,
        tx: mpsc::Sender<Bytes>,
    ) {
        self.connections
            .write()
            .unwrap()
            .insert(device_id.to_string(), AgentConn { conn_id, tx });
    }

    pub fn upsert_telemetry(&self, payload: TelemetryPayload) -> DeviceRecord {
        let now = now_unix_secs();
        let record = {
            let mut guard = self.devices.write().unwrap();
            let entry = guard
                .entry(payload.device_id.clone())
                .or_insert_with(|| DeviceRecord {
                    id: payload.device_id.clone(),
                    name: payload.hostname.clone(),
                    hostname: payload.hostname.clone(),
                    kind: payload.default_kind,
                    os: payload.os.clone(),
                    arch: payload.arch.clone(),
                    agent_version: payload.agent_version.clone(),
                    online: true,
                    last_seen: now,
                    network: payload.network.clone(),
                    battery: payload.battery.clone(),
                    auto_location: payload.location.clone(),
                    pinned_location: None,
                    footprint: payload.footprint.clone(),
                });

            entry.hostname = payload.hostname;
            entry.os = payload.os;
            entry.arch = payload.arch;
            entry.agent_version = payload.agent_version;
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
            entry.clone()
        };

        self.persist();
        let _ = self.ui_tx.send(UiEvent::DeviceUpdated {
            device: record.clone(),
        });
        record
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
            let _ = self.ui_tx.send(UiEvent::DeviceUpdated { device });
        }
    }

    pub fn mark_offline(&self, device_id: &str, conn_id: u64) {
        {
            let mut conns = self.connections.write().unwrap();
            if conns
                .get(device_id)
                .is_some_and(|c| c.conn_id == conn_id)
            {
                conns.remove(device_id);
            } else {
                // Newer connection already replaced this one; don't mark offline!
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
            self.persist();
            let _ = self.ui_tx.send(UiEvent::DeviceUpdated { device });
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
                let trimmed = n.trim();
                if !trimmed.is_empty() {
                    dev.name = trimmed.to_string();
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

        self.persist();
        let _ = self.ui_tx.send(UiEvent::DeviceUpdated {
            device: updated.clone(),
        });
        Some(updated)
    }

    pub fn delete_device(&self, device_id: &str) -> bool {
        self.connections.write().unwrap().remove(device_id);
        let existed = self.devices.write().unwrap().remove(device_id).is_some();
        if existed {
            self.persist();
            let _ = self.ui_tx.send(UiEvent::DeviceRemoved {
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

    pub fn emit_command_ack(&self, device_id: String, command_id: String, ok: bool, message: String) {
        let _ = self.ui_tx.send(UiEvent::CommandAck {
            device_id,
            command_id,
            ok,
            message,
        });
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
        let net = target
            .network
            .as_ref()
            .ok_or_else(|| "device has no recorded network/MAC address for Wake-on-LAN".to_string())?;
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

        // Also fire directly from API server in case API sits on the same LAN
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

        if let Some(pref) = preferred_relay_id {
            if pref != target_id && conns.contains_key(pref) {
                let name = devices
                    .get(pref)
                    .map(|d| d.name.clone())
                    .unwrap_or_else(|| pref.to_string());
                return Some((pref.to_string(), name));
            }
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

    fn persist(&self) {
        let list = self.list_devices();
        let Ok(json) = serde_json::to_vec_pretty(&list) else {
            return;
        };
        let tmp = self.store_path.with_extension("json.tmp");
        if fs::write(&tmp, json).is_ok() {
            let _ = fs::rename(&tmp, &self.store_path);
        }
    }
}

fn send_local_wol(mac_str: &str, broadcast_ip: Option<&str>) -> Result<(), String> {
    let mac = parse_mac(mac_str).map_err(|e| e.to_string())?;
    let packet = build_wol_packet(mac);
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_broadcast(true).map_err(|e| e.to_string())?;

    if let Some(bcast) = broadcast_ip {
        if let Ok(ip) = bcast.parse::<Ipv4Addr>() {
            let _ = sock.send_to(&packet, SocketAddrV4::new(ip, 9));
        }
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
            name: "Desk Rig".to_string(),
            hostname: "desk-rig".to_string(),
            kind: DeviceKind::Desktop,
            os: "Arch Linux".to_string(),
            arch: "x86_64".to_string(),
            agent_version: "0.1.0".to_string(),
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
                rss_kib: 2480,
                uptime_secs: 43200,
                load_avg_1m: Some(0.42),
            }),
        },
        DeviceRecord {
            id: "demo-thinkpad".to_string(),
            name: "ThinkPad X1".to_string(),
            hostname: "thinkpad-x1".to_string(),
            kind: DeviceKind::Laptop,
            os: "Fedora Workstation 43".to_string(),
            arch: "x86_64".to_string(),
            agent_version: "0.1.0".to_string(),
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
                source: LocationSource::OsLocation,
                updated_at: now,
            }),
            pinned_location: None,
            footprint: Some(AgentFootprint {
                rss_kib: 2310,
                uptime_secs: 9820,
                load_avg_1m: Some(0.28),
            }),
        },
        DeviceRecord {
            id: "demo-homelab".to_string(),
            name: "K3s Node 01".to_string(),
            hostname: "k3s-node-01".to_string(),
            kind: DeviceKind::Server,
            os: "Debian GNU/Linux 13".to_string(),
            arch: "x86_64".to_string(),
            agent_version: "0.1.0".to_string(),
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
                rss_kib: 2140,
                uptime_secs: 1842300,
                load_avg_1m: Some(0.19),
            }),
        },
    ]
}
