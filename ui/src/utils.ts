import type { DeviceKind, DeviceRecord, LocationInfo, LocationSource } from "./types";

export function effectiveLocation(device: DeviceRecord): LocationInfo | undefined {
  return device.pinned_location ?? device.auto_location;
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
