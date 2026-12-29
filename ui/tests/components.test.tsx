import test from "node:test";
import assert from "node:assert/strict";
import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { DeviceIcon, deviceKindSvg } from "../src/components/DeviceIcon";
import { AddDeviceModal } from "../src/components/AddDeviceModal";
import { AuditModal } from "../src/components/AuditModal";
import { Sidebar } from "../src/components/Sidebar";
import { DeviceInspector } from "../src/components/DeviceInspector";
import { MapCanvas, updatePinElement } from "../src/components/MapCanvas";
import { TrailTimelineBar } from "../src/components/TrailTimelineBar";
import { App } from "../src/App";
import { formatDistance, trailDistanceMeters } from "../src/utils";
import type {
  DeviceKind,
  DeviceRecord,
  TelemetrySample,
  TrailPoint,
} from "../src/types";

function sampleDevice(overrides: Partial<DeviceRecord> = {}): DeviceRecord {
  return {
    id: "node1",
    cert_subject: "node1.devices.example.com",
    cert_not_after: Math.floor(Date.now() / 1000) + 86400 * 20,
    revoked: false,
    canary: false,
    name: "Node 1",
    hostname: "node1",
    kind: "server",
    os: "Arch Linux",
    arch: "x86_64",
    agent_version: "0.1.0",
    online: true,
    last_seen: Math.floor(Date.now() / 1000),
    network: {
      local_ip: "192.168.1.10",
      interface: "eth0",
      connection_kind: "ethernet",
      mac_address: "D8:BB:C1:4A:90:12",
    },
    battery: { percent: 85, status: "charging", power_watts: 12.5 },
    footprint: {
      rss_kib: 1800,
      uptime_secs: 7200,
      cpu_percent: 15,
      temp_celsius: 44,
      mem_used_mib: 2048,
      mem_total_mib: 16384,
      disk_used_gib: 50,
      disk_total_gib: 256,
    },
    auto_location: {
      lat: 40.4168,
      lng: -3.7038,
      accuracy_m: 30,
      label: "Lab",
      source: "manual",
      updated_at: 1000,
    },
    ...overrides,
  };
}

// --- DeviceIcon (2 tests) ---
test("DeviceIcon renders an SVG for every DeviceKind", () => {
  const kinds: DeviceKind[] = ["laptop", "desktop", "server", "sbc", "phone", "tablet", "router"];
  for (const kind of kinds) {
    const html = renderToStaticMarkup(React.createElement(DeviceIcon, { kind }));
    assert.ok(html.includes("<svg"), `missing svg for ${kind}`);
  }
});

test("DeviceIcon applies custom className", () => {
  const html = renderToStaticMarkup(
    React.createElement(DeviceIcon, { kind: "laptop", className: "w-9 h-9 custom-cls" })
  );
  assert.ok(html.includes("custom-cls"));
});

// --- deviceKindSvg (2 tests) ---
test("deviceKindSvg produces valid SVG markup for all kinds", () => {
  const kinds: DeviceKind[] = ["laptop", "desktop", "server", "sbc", "phone", "tablet", "router"];
  for (const kind of kinds) {
    const svg = deviceKindSvg(kind);
    assert.ok(svg.startsWith("<svg "));
    assert.ok(svg.endsWith("</svg>"));
  }
});

test("deviceKindSvg returns distinct icons for different device kinds", () => {
  assert.notEqual(deviceKindSvg("laptop"), deviceKindSvg("server"));
  assert.notEqual(deviceKindSvg("phone"), deviceKindSvg("router"));
});

// --- AddDeviceModal (2 tests) ---
test("AddDeviceModal renders configured device_domain from health", () => {
  const html = renderToStaticMarkup(
    React.createElement(AddDeviceModal, {
      health: {
        ok: true,
        version: "0.1.0",
        uptime_secs: 10,
        devices_total: 1,
        agents_connected: 1,
        server_rss_kib: 3000,
        step_ca_url: "https://ca.xzr.es",
        device_domain: "devices.xzr.es",
      },
      onClose: () => {},
    })
  );
  assert.ok(html.includes("devices.xzr.es"));
  assert.ok(!html.includes("--step-ca-url https://ca.example.com"));
});

test("AddDeviceModal falls back to example placeholders when health is null", () => {
  const html = renderToStaticMarkup(
    React.createElement(AddDeviceModal, { health: null, onClose: () => {} })
  );
  assert.ok(html.includes("devices.example.com"));
  assert.ok(html.includes("--step-ca-url https://ca.example.com"));
});

// --- AuditModal (C18: 2 tests) ---
test("AuditModal renders header and refresh/close controls without showing premature empty text", () => {
  const html = renderToStaticMarkup(
    React.createElement(AuditModal, { onClose: () => {} })
  );
  assert.ok(html.includes("Audit Log"));
  // While loading=true on initial render, MUST NOT flash "No audit events recorded yet."
  assert.ok(!html.includes("No audit events recorded yet."));
});

test("AuditModal does not execute fetch synchronously during SSR render", () => {
  let called = 0;
  const orig = globalThis.fetch;
  globalThis.fetch = (() => {
    called += 1;
    return Promise.resolve(new Response("[]", { status: 200 }));
  }) as typeof fetch;
  try {
    renderToStaticMarkup(React.createElement(AuditModal, { onClose: () => {} }));
    assert.equal(called, 0);
  } finally {
    globalThis.fetch = orig;
  }
});

// --- Sidebar (C17: 2 tests) ---
test("Sidebar shows online counts when server is connected", () => {
  const html = renderToStaticMarkup(
    React.createElement(Sidebar, {
      devices: [sampleDevice()],
      selectedId: "node1",
      connected: true,
      health: null,
      dark: false,
      collapsed: false,
      nowMs: Date.now(),
      onSelect: () => {},
      onToggleCollapse: () => {},
      onToggleTheme: () => {},
      onOpenAdd: () => {},
      onOpenAudit: () => {},
    })
  );
  assert.ok(html.includes("1 of 1 online"));
  assert.ok(html.includes("Node 1"));
});

test("Sidebar marks devices stale and 0 online when disconnected from server (C17)", () => {
  const html = renderToStaticMarkup(
    React.createElement(Sidebar, {
      devices: [sampleDevice({ online: true })],
      selectedId: null,
      connected: false,
      health: null,
      dark: true,
      collapsed: false,
      nowMs: Date.now(),
      onSelect: () => {},
      onToggleCollapse: () => {},
      onToggleTheme: () => {},
      onOpenAdd: () => {},
      onOpenAudit: () => {},
    })
  );
  assert.ok(html.includes("Reconnecting (stale)..."));
  assert.ok(html.includes("Stale"));
  assert.ok(!html.includes("1 of 1 online"));
});

// --- DeviceInspector (C17: 3 tests) ---
test("DeviceInspector renders power controls, resources, battery, and cert status when online & connected", () => {
  const dev = sampleDevice();
  const html = renderToStaticMarkup(
    React.createElement(DeviceInspector, {
      device: dev,
      allDevices: [dev],
      serverConnected: true,
      nowMs: Date.now(),
      pinning: false,
      onClose: () => {},
      onRename: async () => {},
      onChangeKind: async () => {},
      onPower: async () => {},
      onLocate: async () => {},
      onUpdateAgent: async () => {},
      onToggleCanary: async () => {},
      onRevoke: async () => {},
      onUnrevoke: async () => {},
      onStartPin: () => {},
      onClearPin: async () => {},
      onDelete: async () => {},
      onFocusMap: () => {},
      onCopy: () => {},
    })
  );
  assert.ok(html.includes("Online · mTLS Stream"));
  assert.ok(html.includes("Force Off"));
  assert.ok(html.includes("Battery"));
  assert.ok(html.includes("Resources"));
  assert.ok(html.includes("mTLS Cert"));
});

test("DeviceInspector disables power actions and flags stale status when server disconnected (C17)", () => {
  const dev = sampleDevice({ online: true });
  const html = renderToStaticMarkup(
    React.createElement(DeviceInspector, {
      device: dev,
      allDevices: [dev],
      serverConnected: false,
      nowMs: Date.now(),
      pinning: false,
      onClose: () => {},
      onRename: async () => {},
      onChangeKind: async () => {},
      onPower: async () => {},
      onLocate: async () => {},
      onUpdateAgent: async () => {},
      onToggleCanary: async () => {},
      onRevoke: async () => {},
      onUnrevoke: async () => {},
      onStartPin: () => {},
      onClearPin: async () => {},
      onDelete: async () => {},
      onFocusMap: () => {},
      onCopy: () => {},
    })
  );
  assert.ok(html.includes("Reconnecting · status stale"));
  assert.ok(html.includes("Power controls are disabled"));
  assert.ok(!html.includes("Force Off"));
});

test("DeviceInspector renders Wake PC when offline and null when no device selected", () => {
  const off = sampleDevice({ online: false });
  const html = renderToStaticMarkup(
    React.createElement(DeviceInspector, {
      device: off,
      allDevices: [off],
      serverConnected: true,
      nowMs: Date.now(),
      pinning: false,
      onClose: () => {},
      onRename: async () => {},
      onChangeKind: async () => {},
      onPower: async () => {},
      onLocate: async () => {},
      onUpdateAgent: async () => {},
      onToggleCanary: async () => {},
      onRevoke: async () => {},
      onUnrevoke: async () => {},
      onStartPin: () => {},
      onClearPin: async () => {},
      onDelete: async () => {},
      onFocusMap: () => {},
      onCopy: () => {},
    })
  );
  assert.ok(html.includes("Wake PC (WoL)"));

  const empty = renderToStaticMarkup(
    React.createElement(DeviceInspector, {
      device: null,
      allDevices: [],
      serverConnected: true,
      nowMs: Date.now(),
      pinning: false,
      onClose: () => {},
      onRename: async () => {},
      onChangeKind: async () => {},
      onPower: async () => {},
      onLocate: async () => {},
      onUpdateAgent: async () => {},
      onToggleCanary: async () => {},
      onRevoke: async () => {},
      onUnrevoke: async () => {},
      onStartPin: () => {},
      onClearPin: async () => {},
      onDelete: async () => {},
      onFocusMap: () => {},
      onCopy: () => {},
    })
  );
  assert.equal(empty, "");
});

test("DeviceInspector renders history range selector, 7d sparklines, and Trail + Fit controls", () => {
  const dev = sampleDevice();
  const baseTs = 1_700_000_000;
  const history: TelemetrySample[] = [
    {
      ts: baseTs,
      cpu_percent: 18,
      temp_celsius: 41,
      mem_used_mib: 4096,
      mem_total_mib: 16384,
      battery_percent: 90,
      lat: 40.4168,
      lng: -3.7038,
    },
    {
      ts: baseTs + 3600,
      cpu_percent: 32,
      temp_celsius: 48,
      mem_used_mib: 6144,
      mem_total_mib: 16384,
      battery_percent: 74,
      lat: 40.4245,
      lng: -3.6885,
    },
  ];
  const trailPoints: TrailPoint[] = [
    { lat: 40.4168, lng: -3.7038, firstTs: baseTs, lastTs: baseTs + 600, count: 2 },
    { lat: 40.4245, lng: -3.6885, firstTs: baseTs + 3600, lastTs: baseTs + 3600, count: 1 },
  ];

  const baseProps = {
    device: dev,
    allDevices: [dev],
    serverConnected: true,
    nowMs: (baseTs + 3700) * 1000,
    pinning: false,
    history,
    historyHours: 168 as const,
    historyLoading: false,
    trailPoints,
    showTrail: true,
    onChangeHistoryHours: () => {},
    onToggleTrail: () => {},
    onFitTrail: () => {},
    onClose: () => {},
    onRename: async () => {},
    onChangeKind: async () => {},
    onPower: async () => {},
    onLocate: async () => {},
    onUpdateAgent: async () => {},
    onToggleCanary: async () => {},
    onRevoke: async () => {},
    onUnrevoke: async () => {},
    onStartPin: () => {},
    onClearPin: async () => {},
    onDelete: async () => {},
    onFocusMap: () => {},
    onCopy: () => {},
  };

  const html = renderToStaticMarkup(React.createElement(DeviceInspector, baseProps));
  for (const label of ["1h", "6h", "24h", "3d", "7d"]) {
    assert.ok(html.includes(`>${label}</button>`), `missing preset ${label}`);
  }
  assert.match(html, /aria-pressed="true"[^>]*>7d<\/button>/);
  assert.match(html, /aria-pressed="false"[^>]*>24h<\/button>/);
  assert.ok(html.includes("CPU 7d"));
  assert.ok(html.includes("Temp 7d"));
  assert.ok(html.includes("RAM 7d"));
  assert.ok(html.includes("Battery 7d"));
  assert.ok(html.includes("<polyline"));
  assert.ok(html.includes("Trail · "));
  assert.ok(html.includes(">Fit</span>"));

  // When showTrail is false, Trail button stays visible but Fit is omitted
  const htmlHiddenTrail = renderToStaticMarkup(
    React.createElement(DeviceInspector, { ...baseProps, showTrail: false })
  );
  assert.ok(htmlHiddenTrail.includes("Trail · "));
  assert.ok(!htmlHiddenTrail.includes(">Fit</span>"));
});

test("DeviceInspector renders loading state and empty/stationary states for selected history range", () => {
  const dev = sampleDevice();
  const baseProps = {
    device: dev,
    allDevices: [dev],
    serverConnected: true,
    nowMs: Date.now(),
    pinning: false,
    history: [] as TelemetrySample[],
    trailPoints: [] as TrailPoint[],
    showTrail: false,
    onClose: () => {},
    onRename: async () => {},
    onChangeKind: async () => {},
    onPower: async () => {},
    onLocate: async () => {},
    onUpdateAgent: async () => {},
    onToggleCanary: async () => {},
    onRevoke: async () => {},
    onUnrevoke: async () => {},
    onStartPin: () => {},
    onClearPin: async () => {},
    onDelete: async () => {},
    onFocusMap: () => {},
    onCopy: () => {},
  };

  const loadingHtml = renderToStaticMarkup(
    React.createElement(DeviceInspector, {
      ...baseProps,
      historyHours: 72,
      historyLoading: true,
    })
  );
  assert.match(loadingHtml, /aria-pressed="true"[^>]*>3d<\/button>/);
  assert.ok(loadingHtml.includes("Loading 3d history..."));
  assert.ok(loadingHtml.includes("Loading trail..."));
  assert.ok(!loadingHtml.includes("Stationary (3d)"));

  const emptyHtml = renderToStaticMarkup(
    React.createElement(DeviceInspector, {
      ...baseProps,
      historyHours: 168,
      historyLoading: false,
      trailPoints: [
        { lat: 40.4168, lng: -3.7038, firstTs: 1000, lastTs: 2000, count: 5 },
      ],
    })
  );
  assert.ok(emptyHtml.includes("No 7d telemetry samples yet"));
  assert.ok(emptyHtml.includes("Stationary (7d)"));
  assert.ok(!emptyHtml.includes("Trail · "));
});

// --- TrailTimelineBar (3 tests) ---
test("TrailTimelineBar returns empty markup when fewer than 2 trail points", () => {
  const empty = renderToStaticMarkup(
    React.createElement(TrailTimelineBar, {
      deviceName: "ThinkPad X1",
      trailPoints: [],
      historyHours: 168,
      activeIndex: 0,
      nowMs: 1_700_005_000_000,
      onChangeIndex: () => {},
      onFitTrail: () => {},
      onClose: () => {},
    })
  );
  assert.equal(empty, "");

  const single = renderToStaticMarkup(
    React.createElement(TrailTimelineBar, {
      deviceName: "ThinkPad X1",
      trailPoints: [
        { lat: 40.4168, lng: -3.7038, firstTs: 1_700_000_000, lastTs: 1_700_000_600, count: 3 },
      ],
      historyHours: 24,
      activeIndex: 0,
      nowMs: 1_700_005_000_000,
      onChangeIndex: () => {},
      onFitTrail: () => {},
      onClose: () => {},
    })
  );
  assert.equal(single, "");
});

test("TrailTimelineBar renders metadata, scrubber, dwell badge, telemetry badges, and coordinates", () => {
  const baseTs = 1_700_000_000;
  const trailPoints: TrailPoint[] = [
    {
      lat: 40.4168,
      lng: -3.7038,
      firstTs: baseTs,
      lastTs: baseTs + 1200,
      count: 3,
      temp_celsius: 41.2,
      battery_percent: 91,
    },
    {
      lat: 40.4228,
      lng: -3.6918,
      firstTs: baseTs + 3600,
      lastTs: baseTs + 9000, // 5400s dwell -> "1h 30m"
      count: 9,
      temp_celsius: 45.4,
      battery_percent: 78,
    },
    {
      lat: 40.4245,
      lng: -3.6885,
      firstTs: baseTs + 10_000,
      lastTs: baseTs + 10_030,
      count: 2,
    },
  ];
  const expectedDist = formatDistance(trailDistanceMeters(trailPoints));

  const html = renderToStaticMarkup(
    React.createElement(TrailTimelineBar, {
      deviceName: "ThinkPad X1",
      trailPoints,
      historyHours: 168,
      activeIndex: 1,
      nowMs: (baseTs + 10_500) * 1000,
      onChangeIndex: () => {},
      onFitTrail: () => {},
      onClose: () => {},
    })
  );

  assert.ok(html.includes("ThinkPad X1 Trail"));
  assert.ok(html.includes(">7d</span>"));
  assert.ok(html.includes(`3 stops · ${expectedDist}`));
  assert.ok(html.includes('aria-label="Fit entire trail on map"'));
  assert.ok(html.includes('aria-label="Hide location trail"'));
  assert.ok(html.includes('type="range"'));
  assert.ok(html.includes('min="0"'));
  assert.ok(html.includes('max="2"'));
  assert.ok(html.includes('value="1"'));
  assert.ok(html.includes("2/3"));
  assert.ok(html.includes("1h 30m"));
  assert.ok(html.includes("45°C"));
  assert.ok(html.includes("78%"));
  assert.ok(html.includes("40.4228, -3.6918"));
});

test("TrailTimelineBar clamps null and out-of-range activeIndex to latest stop", () => {
  const baseTs = 1_700_000_000;
  const trailPoints: TrailPoint[] = [
    {
      lat: 40.4168,
      lng: -3.7038,
      firstTs: baseTs,
      lastTs: baseTs + 3600,
      count: 5,
      temp_celsius: 40,
      battery_percent: 90,
    },
    {
      lat: 40.4378,
      lng: -3.713,
      firstTs: baseTs + 7200,
      lastTs: baseTs + 7230, // < 60s dwell -> no dwell badge
      count: 2,
    },
  ];

  for (const activeIndex of [null, -1, 99]) {
    const html = renderToStaticMarkup(
      React.createElement(TrailTimelineBar, {
        deviceName: "ThinkPad X1",
        trailPoints,
        historyHours: 24,
        activeIndex,
        nowMs: (baseTs + 7300) * 1000,
        onChangeIndex: () => {},
        onFitTrail: () => {},
        onClose: () => {},
      })
    );
    assert.ok(html.includes('max="1"'));
    assert.ok(html.includes('value="1"'));
    assert.ok(html.includes("2/2"));
    assert.ok(html.includes("40.4378, -3.7130"));
    assert.ok(!html.includes("°C"));
    assert.ok(!html.includes("1h 0m"));
  }
});

// --- MapCanvas & updatePinElement (C17: 4 tests) ---
test("MapCanvas renders full-viewport container for light and dark themes", () => {
  const light = renderToStaticMarkup(
    React.createElement(MapCanvas, {
      devices: [sampleDevice()],
      selectedId: "node1",
      serverConnected: true,
      sidebarOpen: true,
      dark: false,
      pinningDevice: null,
      onSelectDevice: () => {},
      onPinPicked: () => {},
      focusTrigger: 0,
    })
  );
  assert.ok(light.includes("fixed inset-0"));
  const dark = renderToStaticMarkup(
    React.createElement(MapCanvas, {
      devices: [],
      selectedId: null,
      serverConnected: false,
      sidebarOpen: false,
      dark: true,
      pinningDevice: null,
      onSelectDevice: () => {},
      onPinPicked: () => {},
      focusTrigger: 1,
    })
  );
  assert.ok(dark.includes("fixed inset-0"));
});

test("MapCanvas renders cleanly with active location trail props in light and dark modes", () => {
  const trailPoints: TrailPoint[] = [
    { lat: 40.4168, lng: -3.7038, firstTs: 1000, lastTs: 1600, count: 3 },
    { lat: 40.4245, lng: -3.6885, firstTs: 2000, lastTs: 2400, count: 2 },
  ];

  for (const dark of [false, true]) {
    const html = renderToStaticMarkup(
      React.createElement(MapCanvas, {
        devices: [sampleDevice()],
        selectedId: "node1",
        serverConnected: true,
        sidebarOpen: true,
        dark,
        pinningDevice: null,
        onSelectDevice: () => {},
        onPinPicked: () => {},
        focusTrigger: 0,
        trailPoints,
        showTrail: true,
        activeTrailIndex: 0,
        fitTrailTrigger: 1,
        onSelectTrailPoint: () => {},
      })
    );
    assert.ok(html.includes("fixed inset-0"));
  }
});

test("updatePinElement escapes HTML in device names and shows amber stale dot when disconnected (C17)", () => {
  const fakeEl = {
    dataset: {} as Record<string, string>,
    style: {} as Record<string, string>,
    innerHTML: "",
  } as unknown as HTMLElement;

  const dev = sampleDevice({ name: `<img src=x onerror=alert(1)>`, online: true });
  updatePinElement(fakeEl, dev, true, true);
  assert.ok(!fakeEl.innerHTML.includes("<img"));
  assert.ok(fakeEl.innerHTML.includes("&lt;img"));
  assert.ok(fakeEl.innerHTML.includes("pin-pulse"));
  assert.equal(fakeEl.style.zIndex, "30");

  // Disconnecting from server MUST remove green pulse and show amber dot
  updatePinElement(fakeEl, dev, false, false);
  assert.ok(!fakeEl.innerHTML.includes("pin-pulse"));
  assert.ok(fakeEl.innerHTML.includes("bg-[#FF9F0A]"));
  assert.equal(fakeEl.style.zIndex, "10");
});

// --- App (2 tests) ---
test("App renders disconnected banner and sidebar safely in light and dark modes", () => {
  const origLs = globalThis.localStorage;
  const origWin = globalThis.window;
  let storedTheme: string | null = "light";
  (globalThis as unknown as { localStorage: Storage }).localStorage = {
    getItem: () => storedTheme,
    setItem: (_k: string, v: string) => { storedTheme = v; },
    removeItem: () => {},
    clear: () => {},
    key: () => null,
    length: 0,
  };
  (globalThis as unknown as { window: Record<string, unknown> }).window = {
    matchMedia: () => ({ matches: false }),
    addEventListener: () => {},
    removeEventListener: () => {},
  };
  try {
    const htmlLight = renderToStaticMarkup(React.createElement(App));
    assert.ok(htmlLight.includes("Disconnected from server"));
    assert.ok(htmlLight.includes("Control"));

    storedTheme = "dark";
    const htmlDark = renderToStaticMarkup(React.createElement(App));
    assert.ok(htmlDark.includes("Control"));
  } finally {
    (globalThis as unknown as { localStorage: Storage }).localStorage = origLs;
    (globalThis as unknown as { window: Window & typeof globalThis }).window = origWin;
  }
});
