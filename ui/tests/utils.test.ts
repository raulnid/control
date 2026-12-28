import test from "node:test";
import assert from "node:assert/strict";
import {
  applyUiEvent,
  createGeoCircle,
  effectiveLocation,
  escapeHtml,
  formatRelativeTime,
  formatRss,
  formatUptime,
  getOpticalPadding,
  isDeviceEffectivelyOnline,
  locationSourceLabel,
  shouldClearPendingPowerConfirm,
  sortDevices,
} from "../src/utils";
import type { DeviceRecord } from "../src/types";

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
