export type DeviceKind =
  | "desktop"
  | "laptop"
  | "server"
  | "sbc"
  | "phone"
  | "tablet"
  | "router";

export type ConnectionKind = "wifi" | "ethernet" | "cellular" | "unknown";

export interface NetworkInfo {
  local_ip: string;
  interface: string;
  connection_kind: ConnectionKind;
  ssid?: string;
  mac_address?: string;
  broadcast_ip?: string;
  subnet_prefix?: string;
  vpn_ip?: string;
}

export type BatteryStatus =
  | "charging"
  | "discharging"
  | "full"
  | "not_charging"
  | "unknown";

export interface BatteryInfo {
  percent: number;
  status: BatteryStatus;
  power_watts?: number;
}

export type LocationSource =
  | "gps"
  | "wifi_wps"
  | "os_location"
  | "ip_geo"
  | "manual";

export interface LocationInfo {
  lat: number;
  lng: number;
  accuracy_m?: number;
  label?: string;
  source: LocationSource;
  updated_at: number;
}

export interface AgentFootprint {
  rss_kib: number;
  uptime_secs: number;
  load_avg_1m?: number;
  cpu_percent?: number;
  temp_celsius?: number;
  mem_used_mib?: number;
  mem_total_mib?: number;
  disk_used_gib?: number;
  disk_total_gib?: number;
}

export interface DeviceRecord {
  id: string;
  cert_subject?: string;
  cert_serial?: string;
  cert_issuer?: string;
  cert_not_after?: number;
  revoked?: boolean;
  canary?: boolean;
  name: string;
  hostname: string;
  kind: DeviceKind;
  os: string;
  arch: string;
  agent_version: string;
  binary_sha256?: string;
  update_available?: boolean;
  kernel?: string;
  model?: string;
  online: boolean;
  last_seen: number;
  network?: NetworkInfo;
  battery?: BatteryInfo;
  auto_location?: LocationInfo;
  pinned_location?: LocationInfo;
  footprint?: AgentFootprint;
}

export type HistoryRangeHours = 1 | 6 | 24 | 72 | 168;

export interface TelemetrySample {
  ts: number;
  cpu_percent?: number;
  temp_celsius?: number;
  mem_used_mib?: number;
  mem_total_mib?: number;
  battery_percent?: number;
  rss_kib?: number;
  lat?: number;
  lng?: number;
}

export interface TrailPoint {
  lat: number;
  lng: number;
  firstTs: number;
  lastTs: number;
  count: number;
  cpu_percent?: number;
  temp_celsius?: number;
  battery_percent?: number;
}

export interface AuditEntry {
  id: number;
  ts: number;
  actor: string;
  device_id: string;
  action: string;
  command_id?: string;
  ok?: boolean;
  message: string;
}

export type PowerAction =
  | "wake"
  | "shutdown"
  | "reboot"
  | "suspend"
  | "force_shutdown"
  | "force_reboot";

export type UiEvent =
  | { type: "snapshot"; devices: DeviceRecord[] }
  | { type: "device_updated"; device: DeviceRecord }
  | {
      type: "device_heartbeat";
      device_id: string;
      last_seen: number;
      rss_kib: number;
    }
  | { type: "device_removed"; device_id: string }
  | {
      type: "command_ack";
      device_id: string;
      command_id: string;
      ok: boolean;
      message: string;
    };

export interface HealthInfo {
  ok: boolean;
  version: string;
  uptime_secs: number;
  devices_total: number;
  agents_connected: number;
  server_rss_kib: number;
  step_ca_url?: string;
  device_domain?: string;
}

export interface ToastItem {
  id: string;
  tone: "neutral" | "success" | "error";
  text: string;
}
