import type {
  DeviceKind,
  DeviceRecord,
  HistoryRangeHours,
  LocationInfo,
  LocationSource,
  PowerAction,
  TelemetrySample,
  TrailPoint,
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

export const HISTORY_RANGES: { hours: HistoryRangeHours; label: string }[] = [
  { hours: 1, label: "1h" },
  { hours: 6, label: "6h" },
  { hours: 24, label: "24h" },
  { hours: 72, label: "3d" },
  { hours: 168, label: "7d" },
];

export function historyRangeLabel(hours: HistoryRangeHours): string {
  return HISTORY_RANGES.find((r) => r.hours === hours)?.label ?? `${hours}h`;
}

export function haversineMeters(
  lat1: number,
  lng1: number,
  lat2: number,
  lng2: number
): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLng = toRad(lng2 - lng1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLng / 2) ** 2;
  return 2 * 6_371_000 * Math.atan2(Math.sqrt(a), Math.sqrt(Math.max(0, 1 - a)));
}

export function extractLocationTrail(
  samples: TelemetrySample[],
  minStepMeters = 15
): TrailPoint[] {
  const valid = samples
    .filter(
      (s): s is TelemetrySample & { lat: number; lng: number } =>
        typeof s.lat === "number" &&
        typeof s.lng === "number" &&
        Number.isFinite(s.lat) &&
        Number.isFinite(s.lng) &&
        s.lat >= -90 &&
        s.lat <= 90 &&
        s.lng >= -180 &&
        s.lng <= 180
    )
    .sort((a, b) => a.ts - b.ts);

  const points: TrailPoint[] = [];
  for (const s of valid) {
    const prev = points[points.length - 1];
    if (prev && haversineMeters(prev.lat, prev.lng, s.lat, s.lng) < minStepMeters) {
      prev.lastTs = Math.max(prev.lastTs, s.ts);
      prev.count += 1;
      if (s.cpu_percent !== undefined) prev.cpu_percent = s.cpu_percent;
      if (s.temp_celsius !== undefined) prev.temp_celsius = s.temp_celsius;
      if (s.battery_percent !== undefined) prev.battery_percent = s.battery_percent;
      continue;
    }
    points.push({
      lat: s.lat,
      lng: s.lng,
      firstTs: s.ts,
      lastTs: s.ts,
      count: 1,
      cpu_percent: s.cpu_percent,
      temp_celsius: s.temp_celsius,
      battery_percent: s.battery_percent,
    });
  }
  return points;
}

export function trailDistanceMeters(points: TrailPoint[]): number {
  let total = 0;
  for (let i = 1; i < points.length; i++) {
    total += haversineMeters(
      points[i - 1].lat,
      points[i - 1].lng,
      points[i].lat,
      points[i].lng
    );
  }
  return total;
}

export function formatDistance(meters: number): string {
  if (!Number.isFinite(meters) || meters <= 0) return "0 m";
  if (meters < 1000) return `${Math.round(meters)} m`;
  const km = meters / 1000;
  if (km < 10) return `${km.toFixed(1)} km`;
  return `${Math.round(km)} km`;
}

export function formatSampleTimestamp(
  unixSecs: number,
  hours: HistoryRangeHours
): string {
  const d = new Date(unixSecs * 1000);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  if (hours <= 24) {
    return `${hh}:${mm}`;
  }
  const months = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
  ];
  return `${months[d.getMonth()]} ${d.getDate()} · ${hh}:${mm}`;
}

export function buildTrailGeoJson(
  points: TrailPoint[],
  activeIndex: number | null
): {
  segments: GeoJSON.FeatureCollection<GeoJSON.LineString>;
  stops: GeoJSON.FeatureCollection<GeoJSON.Point>;
  active: GeoJSON.FeatureCollection<GeoJSON.Point>;
} {
  if (points.length < 2) {
    return {
      segments: { type: "FeatureCollection", features: [] },
      stops: { type: "FeatureCollection", features: [] },
      active: { type: "FeatureCollection", features: [] },
    };
  }

  const segCount = points.length - 1;
  const segments: GeoJSON.Feature<GeoJSON.LineString>[] = [];
  for (let i = 0; i < segCount; i++) {
    segments.push({
      type: "Feature",
      properties: {
        index: i,
        progress: (i + 1) / segCount,
      },
      geometry: {
        type: "LineString",
        coordinates: [
          [points[i].lng, points[i].lat],
          [points[i + 1].lng, points[i + 1].lat],
        ],
      },
    });
  }

  const stops: GeoJSON.Feature<GeoJSON.Point>[] = points.map((pt, i) => ({
    type: "Feature",
    properties: {
      index: i,
      firstTs: pt.firstTs,
      lastTs: pt.lastTs,
      dwellSecs: Math.max(0, pt.lastTs - pt.firstTs),
      isStart: i === 0 ? 1 : 0,
      isEnd: i === points.length - 1 ? 1 : 0,
      progress: i / segCount,
    },
    geometry: {
      type: "Point",
      coordinates: [pt.lng, pt.lat],
    },
  }));

  const activeFeatures: GeoJSON.Feature<GeoJSON.Point>[] =
    activeIndex !== null && activeIndex >= 0 && activeIndex < points.length
      ? [
          {
            type: "Feature",
            properties: { index: activeIndex },
            geometry: {
              type: "Point",
              coordinates: [points[activeIndex].lng, points[activeIndex].lat],
            },
          },
        ]
      : [];

  return {
    segments: { type: "FeatureCollection", features: segments },
    stops: { type: "FeatureCollection", features: stops },
    active: { type: "FeatureCollection", features: activeFeatures },
  };
}

export const MAX_CLIENT_HISTORY = 2400;

export function appendLiveTelemetrySample(
  history: TelemetrySample[],
  device: DeviceRecord,
  hours: HistoryRangeHours
): TelemetrySample[] {
  const cutoff = device.last_seen - hours * 3600;
  const hasExpired = history.some((s) => s.ts < cutoff);
  const base = hasExpired ? history.filter((s) => s.ts >= cutoff) : history;
  const loc = effectiveLocation(device);
  const last = base[base.length - 1];

  const minIntervalSecs =
    hours <= 6 ? 60 : hours <= 24 ? 60 : hours <= 72 ? 180 : 300;
  const moveIntervalSecs = hours <= 6 ? 10 : 60;

  if (last) {
    if (device.last_seen <= last.ts) {
      return base.length > MAX_CLIENT_HISTORY
        ? base.slice(-MAX_CLIENT_HISTORY)
        : base;
    }
    const elapsed = device.last_seen - last.ts;
    const moved =
      loc !== undefined &&
      (last.lat === undefined ||
        last.lng === undefined ||
        haversineMeters(last.lat, last.lng, loc.lat, loc.lng) >= 15);
    if (elapsed < minIntervalSecs && !(moved && elapsed >= moveIntervalSecs)) {
      return base.length > MAX_CLIENT_HISTORY
        ? base.slice(-MAX_CLIENT_HISTORY)
        : base;
    }
  }

  const nextSample: TelemetrySample = {
    ts: device.last_seen,
    cpu_percent: device.footprint?.cpu_percent,
    temp_celsius: device.footprint?.temp_celsius,
    mem_used_mib: device.footprint?.mem_used_mib,
    mem_total_mib: device.footprint?.mem_total_mib,
    battery_percent: device.battery?.percent,
    rss_kib: device.footprint?.rss_kib,
    lat: loc?.lat,
    lng: loc?.lng,
  };
  const next = [...base, nextSample];
  return next.length > MAX_CLIENT_HISTORY
    ? next.slice(-MAX_CLIENT_HISTORY)
    : next;
}

export function sortDevices(devices: DeviceRecord[]): DeviceRecord[] {
  return [...devices].sort((a, b) => {
    if (a.online !== b.online) return a.online ? -1 : 1;
    return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
  });
}
