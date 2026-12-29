import test from "node:test";
import assert from "node:assert/strict";
import {
  HISTORY_RANGES,
  MAX_CLIENT_HISTORY,
  appendLiveTelemetrySample,
  applyUiEvent,
  buildTrailGeoJson,
  createGeoCircle,
  effectiveLocation,
  escapeHtml,
  extractLocationTrail,
  formatDistance,
  formatRelativeTime,
  formatRss,
  formatSampleTimestamp,
  formatUptime,
  getOpticalPadding,
  haversineMeters,
  historyRangeLabel,
  isDeviceEffectivelyOnline,
  locationSourceLabel,
  shouldClearPendingPowerConfirm,
  sortDevices,
  trailDistanceMeters,
} from "../src/utils";
import type {
  DeviceRecord,
  HistoryRangeHours,
  TelemetrySample,
  TrailPoint,
} from "../src/types";

function mkDevice(overrides: Partial<DeviceRecord> = {}): DeviceRecord {
  return {
    id: "dev-1",
    name: "Alpha",
    hostname: "alpha",
    kind: "server",
    os: "Arch Linux",
    arch: "x86_64",
    agent_version: "0.1.0",
    online: true,
    last_seen: 1000,
    footprint: { rss_kib: 1500, uptime_secs: 3600 },
    ...overrides,
  };
}

// --- effectiveLocation (2 tests) ---
test("effectiveLocation prefers pinned_location over auto_location", () => {
  const dev = mkDevice({
    auto_location: { lat: 1, lng: 2, source: "ip_geo", updated_at: 1 },
    pinned_location: { lat: 40.4, lng: -3.7, source: "manual", updated_at: 2 },
  });
  assert.equal(effectiveLocation(dev)?.source, "manual");
  assert.equal(effectiveLocation(dev)?.lat, 40.4);
});

test("effectiveLocation falls back to auto_location or undefined", () => {
  const autoOnly = mkDevice({
    auto_location: { lat: 10, lng: 20, source: "gps", updated_at: 1 },
  });
  assert.equal(effectiveLocation(autoOnly)?.source, "gps");
  assert.equal(effectiveLocation(mkDevice()), undefined);
});

// --- isDeviceEffectivelyOnline (C17: 2 tests) ---
test("isDeviceEffectivelyOnline requires BOTH serverConnected and device.online", () => {
  assert.equal(isDeviceEffectivelyOnline(mkDevice({ online: true }), true), true);
  assert.equal(isDeviceEffectivelyOnline(mkDevice({ online: false }), true), false);
});

test("isDeviceEffectivelyOnline returns false when browser is disconnected from server (C17)", () => {
  assert.equal(isDeviceEffectivelyOnline(mkDevice({ online: true }), false), false);
  assert.equal(isDeviceEffectivelyOnline(mkDevice({ online: false }), false), false);
});

// --- shouldClearPendingPowerConfirm (C17: 3 tests) ---
test("shouldClearPendingPowerConfirm disarms Force Off when device drops or reconnects (C17)", () => {
  assert.equal(shouldClearPendingPowerConfirm("force_shutdown", true, false, true), true);
  assert.equal(shouldClearPendingPowerConfirm("force_shutdown", false, true, true), true);
  assert.equal(shouldClearPendingPowerConfirm("reboot", true, true, false), true);
});

test("shouldClearPendingPowerConfirm stays armed while device stays online and connected", () => {
  assert.equal(shouldClearPendingPowerConfirm("force_shutdown", true, true, true), false);
  assert.equal(shouldClearPendingPowerConfirm(null, true, false, false), false);
});

test("shouldClearPendingPowerConfirm preserves non-power delete/revoke only while connected", () => {
  assert.equal(shouldClearPendingPowerConfirm("delete", true, false, true), false);
  assert.equal(shouldClearPendingPowerConfirm("revoke", true, false, true), false);
  assert.equal(shouldClearPendingPowerConfirm("revoke", true, true, false), true);
});

// --- applyUiEvent (3 tests) ---
test("applyUiEvent applies snapshot, device_updated, and device_removed", () => {
  const d1 = mkDevice({ id: "b", name: "Beta", online: false });
  const d2 = mkDevice({ id: "a", name: "Alpha", online: true });
  const s1 = applyUiEvent([], { type: "snapshot", devices: [d1, d2] });
  assert.deepEqual(
    s1.devices.map((d) => d.id),
    ["a", "b"]
  );

  const s2 = applyUiEvent(s1.devices, {
    type: "device_updated",
    device: { ...d1, online: true },
  });
  assert.equal(s2.devices.find((d) => d.id === "b")?.online, true);

  const s3 = applyUiEvent(s2.devices, { type: "device_removed", device_id: "a" });
  assert.equal(s3.removedId, "a");
  assert.deepEqual(
    s3.devices.map((d) => d.id),
    ["b"]
  );
});

test("applyUiEvent updates heartbeat and surfaces command_ack", () => {
  const base = [mkDevice({ id: "n1", online: false, last_seen: 10 })];
  const hb = applyUiEvent(base, {
    type: "device_heartbeat",
    device_id: "n1",
    last_seen: 250,
    rss_kib: 1850,
  });
  assert.equal(hb.devices[0].online, true);
  assert.equal(hb.devices[0].last_seen, 250);
  assert.equal(hb.devices[0].footprint?.rss_kib, 1850);

  const ack = applyUiEvent(hb.devices, {
    type: "command_ack",
    device_id: "n1",
    command_id: "cmd-1",
    ok: true,
    message: "ok",
  });
  assert.deepEqual(ack.ack, {
    device_id: "n1",
    command_id: "cmd-1",
    ok: true,
    message: "ok",
  });
});

// --- formatRelativeTime (2 tests) ---
test("formatRelativeTime formats seconds, minutes, hours, and days", () => {
  const now = 1_000_000 * 1000;
  assert.equal(formatRelativeTime(1_000_000 - 5, now), "Just now");
  assert.equal(formatRelativeTime(1_000_000 - 45, now), "45s ago");
  assert.equal(formatRelativeTime(1_000_000 - 180, now), "3m ago");
  assert.equal(formatRelativeTime(1_000_000 - 7200, now), "2h ago");
  assert.equal(formatRelativeTime(1_000_000 - 172800, now), "2d ago");
});

test("formatRelativeTime clamps future timestamps to Just now", () => {
  assert.equal(formatRelativeTime(2_000_000, 1_000_000 * 1000), "Just now");
});

// --- formatUptime (2 tests) ---
test("formatUptime formats seconds and minutes", () => {
  assert.equal(formatUptime(42), "42s");
  assert.equal(formatUptime(120), "2m");
});

test("formatUptime formats hours and days", () => {
  assert.equal(formatUptime(3660), "1h 1m");
  assert.equal(formatUptime(90000), "1d 1h");
});

// --- formatRss (2 tests) ---
test("formatRss formats KiB values below 1 MiB as KB", () => {
  assert.equal(formatRss(512), "512 KB");
  assert.equal(formatRss(1023), "1023 KB");
});

test("formatRss formats >= 1024 KiB as MB with one decimal", () => {
  assert.equal(formatRss(1024), "1.0 MB");
  assert.equal(formatRss(1843), "1.8 MB");
});

// --- locationSourceLabel (2 tests) ---
test("locationSourceLabel maps hardware and network sources", () => {
  assert.equal(locationSourceLabel("gps"), "GPS");
  assert.equal(locationSourceLabel("wifi_wps"), "Wi-Fi WPS");
  assert.equal(locationSourceLabel("os_location"), "OS Location");
});

test("locationSourceLabel maps fallback and manual sources", () => {
  assert.equal(locationSourceLabel("ip_geo"), "IP Geo");
  assert.equal(locationSourceLabel("manual"), "Pinned");
});

// --- escapeHtml (2 tests) ---
test("escapeHtml escapes all five HTML metacharacters", () => {
  assert.equal(
    escapeHtml(`<script>"a" & 'b'</script>`),
    "&lt;script&gt;&quot;a&quot; &amp; &#39;b&#39;&lt;/script&gt;"
  );
});

test("escapeHtml leaves safe text untouched", () => {
  assert.equal(escapeHtml("ThinkPad X1 (Home)"), "ThinkPad X1 (Home)");
});

// --- createGeoCircle (2 tests) ---
test("createGeoCircle generates a closed GeoJSON Polygon with steps+1 vertices", () => {
  const poly = createGeoCircle(-3.7038, 40.4168, 500, 16);
  assert.equal(poly.geometry.type, "Polygon");
  const ring = poly.geometry.coordinates[0];
  assert.equal(ring.length, 17);
  assert.ok(Math.abs(ring[0][0] - ring[16][0]) < 1e-9);
  assert.ok(Math.abs(ring[0][1] - ring[16][1]) < 1e-9);
});

test("createGeoCircle clamps huge radius to 8000m and survives near-polar latitudes", () => {
  const big = createGeoCircle(0, 89.9, 500_000, 8);
  const capped = createGeoCircle(0, 89.9, 8000, 8);
  assert.deepEqual(big.geometry.coordinates, capped.geometry.coordinates);
});

// --- getOpticalPadding (2 tests) ---
test("getOpticalPadding uses compact margins on narrow screens", () => {
  assert.deepEqual(getOpticalPadding(true, true, 768), {
    top: 48,
    bottom: 48,
    left: 24,
    right: 24,
  });
});

test("getOpticalPadding adjusts left/right offsets for sidebar and inspector on desktop", () => {
  assert.deepEqual(getOpticalPadding(true, true, 1440), {
    top: 56,
    bottom: 56,
    left: 356,
    right: 380,
  });
  assert.deepEqual(getOpticalPadding(false, false, 1440), {
    top: 56,
    bottom: 56,
    left: 56,
    right: 56,
  });
});

// --- sortDevices (2 tests) ---
test("sortDevices places online devices before offline devices", () => {
  const sorted = sortDevices([
    mkDevice({ id: "1", name: "Aardvark", online: false }),
    mkDevice({ id: "2", name: "Zebra", online: true }),
  ]);
  assert.deepEqual(
    sorted.map((d) => d.id),
    ["2", "1"]
  );
});

test("sortDevices sorts alphabetically case-insensitively without mutating input", () => {
  const input = [
    mkDevice({ id: "1", name: "zeta", online: true }),
    mkDevice({ id: "2", name: "Alpha", online: true }),
  ];
  const sorted = sortDevices(input);
  assert.deepEqual(
    sorted.map((d) => d.id),
    ["2", "1"]
  );
  assert.equal(input[0].id, "1");
});

// --- historyRangeLabel (2 tests) ---
test("historyRangeLabel returns human labels for all preset ranges", () => {
  assert.equal(HISTORY_RANGES.length, 5);
  assert.equal(historyRangeLabel(1), "1h");
  assert.equal(historyRangeLabel(6), "6h");
  assert.equal(historyRangeLabel(24), "24h");
  assert.equal(historyRangeLabel(72), "3d");
  assert.equal(historyRangeLabel(168), "7d");
});

test("historyRangeLabel falls back to '<hours>h' for non-preset values", () => {
  assert.equal(historyRangeLabel(12 as HistoryRangeHours), "12h");
  assert.equal(historyRangeLabel(48 as HistoryRangeHours), "48h");
});

// --- haversineMeters (3 tests) ---
test("haversineMeters returns zero for identical coordinates", () => {
  assert.equal(haversineMeters(0, 0, 0, 0), 0);
  assert.equal(haversineMeters(40.4168, -3.7038, 40.4168, -3.7038), 0);
});

test("haversineMeters approximates ~111.2 km per degree of latitude symmetrically", () => {
  const oneDeg = haversineMeters(0, 0, 1, 0);
  assert.ok(oneDeg > 111_000 && oneDeg < 111_400, `unexpected 1 deg lat: ${oneDeg}`);
  assert.equal(oneDeg, haversineMeters(1, 0, 0, 0));
});

test("haversineMeters computes known city-to-city distance accurately", () => {
  // Madrid (Sol) -> Barcelona (Plaça de Catalunya) is ~504.6 km great-circle
  const madridToBcn = haversineMeters(40.4168, -3.7038, 41.3874, 2.1686);
  assert.ok(
    madridToBcn > 500_000 && madridToBcn < 510_000,
    `unexpected Madrid->Barcelona distance: ${madridToBcn}`
  );
});

// --- extractLocationTrail (3 tests) ---
test("extractLocationTrail collapses stationary jitter within minStepMeters and preserves dwell", () => {
  const samples: TelemetrySample[] = [
    {
      ts: 1000,
      lat: 40.4168,
      lng: -3.7038,
      cpu_percent: 12,
      temp_celsius: 40,
      battery_percent: 90,
    },
    // ~5.5 m away (< 15 m default) -> collapsed into stop 0
    {
      ts: 1060,
      lat: 40.41685,
      lng: -3.7038,
      cpu_percent: 18,
    },
    // ~5.5 m back (< 15 m from anchor) -> still collapsed, updates lastTs and count
    {
      ts: 1120,
      lat: 40.41681,
      lng: -3.70382,
      battery_percent: 87,
    },
    // ~556 m north -> new stop
    {
      ts: 1200,
      lat: 40.4218,
      lng: -3.7038,
      cpu_percent: 30,
      temp_celsius: 47,
      battery_percent: 85,
    },
  ];

  const trail = extractLocationTrail(samples);
  assert.equal(trail.length, 2);
  assert.deepEqual(trail[0], {
    lat: 40.4168,
    lng: -3.7038,
    firstTs: 1000,
    lastTs: 1120,
    count: 3,
    cpu_percent: 18,
    temp_celsius: 40,
    battery_percent: 87,
  });
  assert.equal(trail[1].lat, 40.4218);
  assert.equal(trail[1].firstTs, 1200);
  assert.equal(trail[1].lastTs, 1200);
  assert.equal(trail[1].count, 1);
});

test("extractLocationTrail filters invalid, NaN, Infinite, and out-of-range coordinates", () => {
  const samples: TelemetrySample[] = [
    { ts: 100 }, // missing coords
    { ts: 110, lat: Number.NaN, lng: -3.7 },
    { ts: 120, lat: 40.4, lng: Number.POSITIVE_INFINITY },
    { ts: 130, lat: 90.1, lng: 0 },
    { ts: 140, lat: -90.1, lng: 0 },
    { ts: 150, lat: 0, lng: 180.1 },
    { ts: 160, lat: 0, lng: -180.1 },
    { ts: 170, lat: -90, lng: -180 },
    { ts: 180, lat: 90, lng: 180 },
  ];

  const trail = extractLocationTrail(samples);
  assert.equal(trail.length, 2);
  assert.equal(trail[0].lat, -90);
  assert.equal(trail[0].lng, -180);
  assert.equal(trail[1].lat, 90);
  assert.equal(trail[1].lng, 180);
});

test("extractLocationTrail sorts unsorted samples chronologically without mutating input", () => {
  const input: TelemetrySample[] = [
    { ts: 300, lat: 40.43, lng: -3.7 },
    { ts: 100, lat: 40.41, lng: -3.7 },
    { ts: 200, lat: 40.42, lng: -3.7 },
  ];
  const trail = extractLocationTrail(input, 50);
  assert.deepEqual(
    trail.map((p) => p.firstTs),
    [100, 200, 300]
  );
  // Original array order untouched
  assert.equal(input[0].ts, 300);
});

// --- trailDistanceMeters (2 tests) ---
test("trailDistanceMeters returns 0 for empty and single-point trails", () => {
  assert.equal(trailDistanceMeters([]), 0);
  assert.equal(
    trailDistanceMeters([
      { lat: 40.4168, lng: -3.7038, firstTs: 100, lastTs: 200, count: 2 },
    ]),
    0
  );
});

test("trailDistanceMeters sums multi-leg path distance including return legs", () => {
  const pts: TrailPoint[] = [
    { lat: 40.4168, lng: -3.7038, firstTs: 100, lastTs: 100, count: 1 },
    { lat: 40.4268, lng: -3.7038, firstTs: 200, lastTs: 200, count: 1 },
    { lat: 40.4168, lng: -3.7038, firstTs: 300, lastTs: 300, count: 1 },
  ];
  const leg = haversineMeters(40.4168, -3.7038, 40.4268, -3.7038);
  assert.ok(Math.abs(trailDistanceMeters(pts) - 2 * leg) < 1e-6);
});

// --- formatDistance (3 tests) ---
test("formatDistance returns '0 m' for non-positive or non-finite values", () => {
  assert.equal(formatDistance(0), "0 m");
  assert.equal(formatDistance(-42), "0 m");
  assert.equal(formatDistance(Number.NaN), "0 m");
  assert.equal(formatDistance(Number.POSITIVE_INFINITY), "0 m");
});

test("formatDistance renders sub-kilometer values as rounded meters", () => {
  assert.equal(formatDistance(14.6), "15 m");
  assert.equal(formatDistance(999.4), "999 m");
});

test("formatDistance renders fractional km below 10 km and rounded km at 10 km+", () => {
  assert.equal(formatDistance(1000), "1.0 km");
  assert.equal(formatDistance(2460), "2.5 km");
  assert.equal(formatDistance(9940), "9.9 km");
  assert.equal(formatDistance(10_000), "10 km");
  assert.equal(formatDistance(42_700), "43 km");
});

// --- formatSampleTimestamp (2 tests) ---
test("formatSampleTimestamp formats <=24h ranges as HH:MM", () => {
  const morning = Math.floor(new Date(2026, 2, 15, 7, 5, 0).getTime() / 1000);
  const night = Math.floor(new Date(2026, 11, 3, 23, 45, 0).getTime() / 1000);
  assert.equal(formatSampleTimestamp(morning, 1), "07:05");
  assert.equal(formatSampleTimestamp(morning, 6), "07:05");
  assert.equal(formatSampleTimestamp(night, 24), "23:45");
});

test("formatSampleTimestamp formats >24h ranges as 'Mon DD · HH:MM'", () => {
  const morning = Math.floor(new Date(2026, 2, 15, 7, 5, 0).getTime() / 1000);
  const night = Math.floor(new Date(2026, 11, 3, 23, 45, 0).getTime() / 1000);
  assert.equal(formatSampleTimestamp(morning, 72), "Mar 15 · 07:05");
  assert.equal(formatSampleTimestamp(night, 168), "Dec 3 · 23:45");
});

// --- buildTrailGeoJson (3 tests) ---
test("buildTrailGeoJson returns empty FeatureCollections for fewer than 2 points", () => {
  const empty = buildTrailGeoJson([], 0);
  assert.equal(empty.segments.features.length, 0);
  assert.equal(empty.stops.features.length, 0);
  assert.equal(empty.active.features.length, 0);

  const single = buildTrailGeoJson(
    [{ lat: 40.4168, lng: -3.7038, firstTs: 100, lastTs: 200, count: 2 }],
    0
  );
  assert.equal(single.segments.features.length, 0);
  assert.equal(single.stops.features.length, 0);
  assert.equal(single.active.features.length, 0);
});

test("buildTrailGeoJson constructs N-1 segments with increasing progress and N stops with metadata", () => {
  const points: TrailPoint[] = [
    { lat: 40.41, lng: -3.7, firstTs: 100, lastTs: 400, count: 4 },
    { lat: 40.42, lng: -3.69, firstTs: 500, lastTs: 500, count: 1 },
    { lat: 40.43, lng: -3.68, firstTs: 600, lastTs: 900, count: 3 },
  ];
  const geo = buildTrailGeoJson(points, 1);

  assert.equal(geo.segments.features.length, 2);
  assert.deepEqual(geo.segments.features[0].geometry.coordinates, [
    [-3.7, 40.41],
    [-3.69, 40.42],
  ]);
  assert.equal(geo.segments.features[0].properties?.progress, 0.5);
  assert.equal(geo.segments.features[1].properties?.progress, 1);
  assert.ok(
    (geo.segments.features[1].properties?.progress as number) >
      (geo.segments.features[0].properties?.progress as number)
  );

  assert.equal(geo.stops.features.length, 3);
  assert.deepEqual(geo.stops.features[0].properties, {
    index: 0,
    firstTs: 100,
    lastTs: 400,
    dwellSecs: 300,
    isStart: 1,
    isEnd: 0,
    progress: 0,
  });
  assert.deepEqual(geo.stops.features[1].properties, {
    index: 1,
    firstTs: 500,
    lastTs: 500,
    dwellSecs: 0,
    isStart: 0,
    isEnd: 0,
    progress: 0.5,
  });
  assert.deepEqual(geo.stops.features[2].properties, {
    index: 2,
    firstTs: 600,
    lastTs: 900,
    dwellSecs: 300,
    isStart: 0,
    isEnd: 1,
    progress: 1,
  });

  assert.equal(geo.active.features.length, 1);
  assert.equal(geo.active.features[0].properties?.index, 1);
  assert.deepEqual(geo.active.features[0].geometry.coordinates, [-3.69, 40.42]);
});

test("buildTrailGeoJson emits empty active collection when activeIndex is null or out of bounds", () => {
  const points: TrailPoint[] = [
    { lat: 40.41, lng: -3.7, firstTs: 100, lastTs: 100, count: 1 },
    { lat: 40.42, lng: -3.69, firstTs: 200, lastTs: 200, count: 1 },
  ];
  assert.equal(buildTrailGeoJson(points, null).active.features.length, 0);
  assert.equal(buildTrailGeoJson(points, -1).active.features.length, 0);
  assert.equal(buildTrailGeoJson(points, 2).active.features.length, 0);
});

// --- appendLiveTelemetrySample (3 tests) ---
test("appendLiveTelemetrySample prunes out-of-window samples and appends using effectiveLocation", () => {
  const now = 10_000;
  const history: TelemetrySample[] = [
    { ts: now - 3601, cpu_percent: 5 }, // outside 1h window -> pruned
    { ts: now - 3600, cpu_percent: 10 }, // exact cutoff -> kept
    { ts: now - 60, cpu_percent: 20, lat: 40.4168, lng: -3.7038 },
  ];
  const dev = mkDevice({
    last_seen: now,
    auto_location: { lat: 1, lng: 2, source: "ip_geo", updated_at: now },
    pinned_location: { lat: 40.4168, lng: -3.7038, source: "manual", updated_at: now },
    battery: { percent: 76, status: "discharging" },
    footprint: {
      rss_kib: 1600,
      uptime_secs: 500,
      cpu_percent: 25,
      temp_celsius: 44,
      mem_used_mib: 4096,
      mem_total_mib: 16384,
    },
  });

  const next = appendLiveTelemetrySample(history, dev, 1);
  assert.equal(history.length, 3); // does not mutate input
  assert.equal(next.length, 3);
  assert.equal(next[0].ts, now - 3600);
  assert.deepEqual(next[2], {
    ts: now,
    cpu_percent: 25,
    temp_celsius: 44,
    mem_used_mib: 4096,
    mem_total_mib: 16384,
    battery_percent: 76,
    rss_kib: 1600,
    lat: 40.4168,
    lng: -3.7038,
  });
});

test("appendLiveTelemetrySample appends early on <=6h when moved >=15m after >=10s or acquiring a fix", () => {
  const base: TelemetrySample[] = [
    { ts: 10_000, lat: 40.4168, lng: -3.7038, cpu_percent: 10 },
  ];
  // ~55 m north after 10s (< 60s) on <=6h window -> appended
  const movedDev = mkDevice({
    last_seen: 10_010,
    auto_location: { lat: 40.4173, lng: -3.7038, source: "gps", updated_at: 10_010 },
  });
  const afterMove = appendLiveTelemetrySample(base, movedDev, 6);
  assert.equal(afterMove.length, 2);
  assert.equal(afterMove[1].ts, 10_010);
  assert.equal(afterMove[1].lat, 40.4173);

  // Previous sample had no coords -> acquiring first fix after 12s appends on <=6h
  const noCoords: TelemetrySample[] = [{ ts: 10_000, cpu_percent: 10 }];
  const fixDev = mkDevice({
    last_seen: 10_012,
    auto_location: { lat: 40.4168, lng: -3.7038, source: "wifi_wps", updated_at: 10_012 },
  });
  const afterFix = appendLiveTelemetrySample(noCoords, fixDev, 1);
  assert.equal(afterFix.length, 2);
  assert.equal(afterFix[1].lat, 40.4168);
});

test("appendLiveTelemetrySample preserves reference equality on no-op updates", () => {
  const base: TelemetrySample[] = [
    { ts: 10_000, lat: 40.4168, lng: -3.7038, cpu_percent: 10 },
  ];

  // Duplicate timestamp -> returns exact same array reference
  const dup = appendLiveTelemetrySample(
    base,
    mkDevice({
      last_seen: 10_000,
      auto_location: { lat: 40.5, lng: -3.7, source: "gps", updated_at: 10_000 },
    }),
    6
  );
  assert.strictEqual(dup, base);

  // Older timestamp -> returns exact same array reference
  const older = appendLiveTelemetrySample(
    base,
    mkDevice({
      last_seen: 9990,
      auto_location: { lat: 40.5, lng: -3.7, source: "gps", updated_at: 9990 },
    }),
    6
  );
  assert.strictEqual(older, base);

  // Stationary update at +59s -> returns exact same array reference
  const stationary = appendLiveTelemetrySample(
    base,
    mkDevice({
      last_seen: 10_059,
      auto_location: { lat: 40.41682, lng: -3.7038, source: "gps", updated_at: 10_059 },
    }),
    6
  );
  assert.strictEqual(stationary, base);

  // Large move but only 9s elapsed -> returns exact same array reference
  const tooFast = appendLiveTelemetrySample(
    base,
    mkDevice({
      last_seen: 10_009,
      auto_location: { lat: 40.42, lng: -3.7038, source: "gps", updated_at: 10_009 },
    }),
    6
  );
  assert.strictEqual(tooFast, base);
});

test("appendLiveTelemetrySample matches multi-day bucket cadence and caps at 2400 samples", () => {
  const base: TelemetrySample[] = [
    { ts: 1_000_000, lat: 40.4168, lng: -3.7038, cpu_percent: 10 },
  ];

  // On 24h (>6h), moving after 30s (<60s) is throttled and preserves reference identity
  const move24Early = appendLiveTelemetrySample(
    base,
    mkDevice({
      last_seen: 1_000_030,
      auto_location: { lat: 40.42, lng: -3.7038, source: "gps", updated_at: 1_000_030 },
    }),
    24
  );
  assert.strictEqual(move24Early, base);

  // On 72h, stationary at +179s is throttled, +180s appends, moved at +60s appends
  const stat72Early = appendLiveTelemetrySample(
    base,
    mkDevice({
      last_seen: 1_000_179,
      auto_location: { lat: 40.4168, lng: -3.7038, source: "gps", updated_at: 1_000_179 },
    }),
    72
  );
  assert.strictEqual(stat72Early, base);
  const stat72Ok = appendLiveTelemetrySample(
    base,
    mkDevice({
      last_seen: 1_000_180,
      auto_location: { lat: 40.4168, lng: -3.7038, source: "gps", updated_at: 1_000_180 },
    }),
    72
  );
  assert.equal(stat72Ok.length, 2);
  const move72Ok = appendLiveTelemetrySample(
    base,
    mkDevice({
      last_seen: 1_000_060,
      auto_location: { lat: 40.42, lng: -3.7038, source: "gps", updated_at: 1_000_060 },
    }),
    72
  );
  assert.equal(move72Ok.length, 2);

  // On 168h (7d), stationary requires >=300s while moved requires >=60s
  const stat168Early = appendLiveTelemetrySample(
    base,
    mkDevice({
      last_seen: 1_000_299,
      auto_location: { lat: 40.4168, lng: -3.7038, source: "gps", updated_at: 1_000_299 },
    }),
    168
  );
  assert.strictEqual(stat168Early, base);
  const stat168Ok = appendLiveTelemetrySample(
    base,
    mkDevice({
      last_seen: 1_000_300,
      auto_location: { lat: 40.4168, lng: -3.7038, source: "gps", updated_at: 1_000_300 },
    }),
    168
  );
  assert.equal(stat168Ok.length, 2);

  // Cap output to MAX_CLIENT_HISTORY (2400) latest samples
  const full: TelemetrySample[] = Array.from(
    { length: MAX_CLIENT_HISTORY },
    (_, i) => ({ ts: 2_000_000 + i * 60, cpu_percent: 10 })
  );
  const nextTs = full[MAX_CLIENT_HISTORY - 1].ts + 300;
  const capped = appendLiveTelemetrySample(
    full,
    mkDevice({ last_seen: nextTs }),
    168
  );
  assert.equal(capped.length, MAX_CLIENT_HISTORY);
  assert.equal(capped[0].ts, 2_000_000 + 60);
  assert.equal(capped[MAX_CLIENT_HISTORY - 1].ts, nextTs);
});
