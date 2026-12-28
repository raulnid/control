import type {
  DeviceKind,
  DeviceRecord,
  LocationInfo,
  LocationSource,
  PowerAction,
  UiEvent,
} from "./types";

export function effectiveLocation(device: DeviceRecord): LocationInfo | undefined {
  return device.pinned_location ?? device.auto_location;
}

export function isDeviceEffectivelyOnline(
  device: Pick<DeviceRecord, "online">,
  serverConnected: boolean
): boolean {
  return serverConnected && device.online;
}

export function shouldClearPendingPowerConfirm(
  pending: PowerAction | "delete" | "revoke" | null,
  prevOnline: boolean,
  nextOnline: boolean,
  serverConnected: boolean
): boolean {
  if (!pending) return false;
  if (!serverConnected) return true;
  if (pending === "delete" || pending === "revoke") return false;
  return !nextOnline || prevOnline !== nextOnline;
}

export function applyUiEvent(
  prev: DeviceRecord[],
  event: UiEvent
): {
  devices: DeviceRecord[];
  removedId?: string;
  ack?: { device_id: string; command_id: string; ok: boolean; message: string };
} {
  if (event.type === "snapshot") {
    return { devices: sortDevices(event.devices) };
  }
  if (event.type === "device_updated") {
    const idx = prev.findIndex((d) => d.id === event.device.id);
    const next =
      idx >= 0
        ? prev.map((d) => (d.id === event.device.id ? event.device : d))
        : [...prev, event.device];
    return { devices: sortDevices(next) };
  }
  if (event.type === "device_heartbeat") {
    const next = prev.map((d) =>
      d.id === event.device_id
        ? {
            ...d,
            online: true,
            last_seen: event.last_seen,
            footprint: d.footprint
              ? { ...d.footprint, rss_kib: event.rss_kib }
              : d.footprint,
          }
        : d
    );
    return { devices: next };
  }
  if (event.type === "device_removed") {
    return {
      devices: prev.filter((d) => d.id !== event.device_id),
      removedId: event.device_id,
    };
  }
  return {
    devices: prev,
    ack: {
      device_id: event.device_id,
      command_id: event.command_id,
      ok: event.ok,
      message: event.message,
    },
  };
}

export function formatRelativeTime(unixSecs: number, nowMs = Date.now()): string {
  const diff = Math.max(0, Math.floor(nowMs / 1000) - unixSecs);
  if (diff < 12) return "Just now";
  if (diff < 60) return `${diff}s ago`;
  const mins = Math.floor(diff / 60);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

export function formatUptime(secs: number): string {
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  const hours = Math.floor(mins / 60);
  const days = Math.floor(hours / 24);
  if (days > 0) return `${days}d ${hours % 24}h`;
  if (hours > 0) return `${hours}h ${mins % 60}m`;
  return `${mins}m`;
}

export function formatRss(kib: number): string {
  if (kib < 1024) return `${kib} KB`;
  return `${(kib / 1024).toFixed(1)} MB`;
}

export function locationSourceLabel(source: LocationSource): string {
  switch (source) {
    case "gps":
      return "GPS";
    case "wifi_wps":
      return "Wi-Fi WPS";
    case "os_location":
      return "OS Location";
    case "ip_geo":
      return "IP Geo";
    case "manual":
      return "Pinned";
  }
}

export function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function createGeoCircle(
  lng: number,
  lat: number,
  radiusMeters: number,
  steps = 64
): GeoJSON.Feature<GeoJSON.Polygon> {
  const km = Math.min(Math.max(radiusMeters, 0), 8000) / 1000;
  const coords: [number, number][] = [];
  const cosLat = Math.max(Math.cos((lat * Math.PI) / 180), 0.01);
  const distanceX = km / (111.32 * cosLat);
  const distanceY = km / 110.574;

  for (let i = 0; i <= steps; i++) {
    const theta = (i / steps) * (2 * Math.PI);
    coords.push([lng + distanceX * Math.cos(theta), lat + distanceY * Math.sin(theta)]);
  }
  return {
    type: "Feature",
    properties: {},
    geometry: {
      type: "Polygon",
      coordinates: [coords],
    },
  };
}

export function getOpticalPadding(
  sidebarOpen: boolean,
  inspectorOpen: boolean,
  viewportWidth = typeof window !== "undefined" ? window.innerWidth : 1280
) {
  if (viewportWidth < 1024) return { top: 48, bottom: 48, left: 24, right: 24 };
  return {
    top: 56,
    bottom: 56,
    left: sidebarOpen ? 356 : 56,
    right: inspectorOpen ? 380 : 56,
  };
}

export const DEVICE_KINDS: { value: DeviceKind; label: string }[] = [
  { value: "laptop", label: "Laptop" },
  { value: "desktop", label: "Desktop" },
  { value: "server", label: "Server" },
  { value: "sbc", label: "Mini / Pi" },
  { value: "phone", label: "Phone" },
  { value: "tablet", label: "Tablet" },
  { value: "router", label: "Router" },
];

export function sortDevices(devices: DeviceRecord[]): DeviceRecord[] {
  return [...devices].sort((a, b) => {
    if (a.online !== b.online) return a.online ? -1 : 1;
    return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
  });
}
