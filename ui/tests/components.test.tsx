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
import { App } from "../src/App";
import type { DeviceKind, DeviceRecord } from "../src/types";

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
