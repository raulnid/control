import test from "node:test";
import assert from "node:assert/strict";
import {
  deleteDevice,
  eventsUrl,
  fetchAuditLog,
  fetchDeviceHistory,
  fetchHealth,
  locateDevice,
  patchDevice,
  revokeDeviceCert,
  sendPowerCommand,
  triggerAgentUpdate,
  unrevokeDeviceCert,
} from "../src/api";

type FetchCall = { url: string; init?: RequestInit };

function mockFetch(
  status: number,
  body: unknown
): { calls: FetchCall[]; restore: () => void } {
  const calls: FetchCall[] = [];
  const orig = globalThis.fetch;
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(url), init });
    return new Response(body === undefined ? null : JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;
  return {
    calls,
    restore: () => {
      globalThis.fetch = orig;
    },
  };
}

// --- fetchHealth (2 tests) ---
test("fetchHealth returns parsed JSON on 200", async () => {
  const m = mockFetch(200, { ok: true, version: "0.1.0", uptime_secs: 5, devices_total: 1, agents_connected: 1, server_rss_kib: 4000 });
  try {
    const h = await fetchHealth();
    assert.equal(h.ok, true);
    assert.equal(m.calls[0].url, "/api/v1/health");
  } finally {
    m.restore();
  }
});

test("fetchHealth throws on HTTP error", async () => {
  const m = mockFetch(503, { error: "down" });
  try {
    await assert.rejects(() => fetchHealth(), /HTTP 503/);
  } finally {
    m.restore();
  }
});

// --- patchDevice (2 tests) ---
test("patchDevice sends PATCH with JSON and X-Control-CSRF header (C13)", async () => {
  const m = mockFetch(200, { id: "a/b", name: "New" });
  try {
    const res = await patchDevice("a/b", { name: "New", canary: true });
    assert.equal(res.name, "New");
    assert.equal(m.calls[0].url, "/api/v1/devices/a%2Fb");
    assert.equal(m.calls[0].init?.method, "PATCH");
    const hdrs = m.calls[0].init?.headers as Record<string, string>;
    assert.equal(hdrs["X-Control-CSRF"], "1");
    assert.equal(hdrs["Content-Type"], "application/json");
  } finally {
    m.restore();
  }
});

test("patchDevice throws server error message on failure", async () => {
  const m = mockFetch(400, { error: "invalid latitude/longitude" });
  try {
    await assert.rejects(() => patchDevice("n1", { pin_lat: 99, pin_lng: 0 }), /invalid latitude/);
  } finally {
    m.restore();
  }
});

// --- deleteDevice (2 tests) ---
test("deleteDevice sends DELETE with X-Control-CSRF header (C13)", async () => {
  const m = mockFetch(204, undefined);
  try {
    await deleteDevice("n1");
    assert.equal(m.calls[0].init?.method, "DELETE");
    const hdrs = m.calls[0].init?.headers as Record<string, string>;
    assert.equal(hdrs["X-Control-CSRF"], "1");
  } finally {
    m.restore();
  }
});

test("deleteDevice throws on 404", async () => {
  const m = mockFetch(404, { error: "not found" });
  try {
    await assert.rejects(() => deleteDevice("missing"), /HTTP 404/);
  } finally {
    m.restore();
  }
});

// --- sendPowerCommand (2 tests) ---
test("sendPowerCommand sends POST with action, optional relay, and CSRF header", async () => {
  const m = mockFetch(202, { ok: true, command_id: "cmd-1", message: "dispatched" });
  try {
    const res = await sendPowerCommand("n1", "wake", "relay1");
    assert.equal(res.ok, true);
    const hdrs = m.calls[0].init?.headers as Record<string, string>;
    assert.equal(hdrs["X-Control-CSRF"], "1");
    assert.deepEqual(JSON.parse(String(m.calls[0].init?.body)), {
      action: "wake",
      relay_device_id: "relay1",
    });
  } finally {
    m.restore();
  }
});

test("sendPowerCommand throws on 409 conflict", async () => {
  const m = mockFetch(409, { error: "device offline" });
  try {
    await assert.rejects(() => sendPowerCommand("n1", "reboot"), /device offline/);
  } finally {
    m.restore();
  }
});

// --- locateDevice (2 tests) ---
test("locateDevice sends POST with CSRF + JSON content type (C13)", async () => {
  const m = mockFetch(202, { ok: true, command_id: "cmd-2", message: "refreshed" });
  try {
    const res = await locateDevice("n1");
    assert.equal(res.ok, true);
    const hdrs = m.calls[0].init?.headers as Record<string, string>;
    assert.equal(hdrs["X-Control-CSRF"], "1");
    assert.equal(hdrs["Content-Type"], "application/json");
  } finally {
    m.restore();
  }
});

test("locateDevice throws on error response", async () => {
  const m = mockFetch(409, { error: "offline" });
  try {
    await assert.rejects(() => locateDevice("n1"), /offline/);
  } finally {
    m.restore();
  }
});

// --- triggerAgentUpdate (2 tests) ---
test("triggerAgentUpdate sends POST with CSRF + JSON headers (C13)", async () => {
  const m = mockFetch(202, { ok: true, command_id: "cmd-3", message: "updating" });
  try {
    const res = await triggerAgentUpdate("n1");
    assert.equal(res.command_id, "cmd-3");
    const hdrs = m.calls[0].init?.headers as Record<string, string>;
    assert.equal(hdrs["X-Control-CSRF"], "1");
  } finally {
    m.restore();
  }
});

test("triggerAgentUpdate throws when unsigned or offline", async () => {
  const m = mockFetch(409, { error: "not signed" });
  try {
    await assert.rejects(() => triggerAgentUpdate("n1"), /not signed/);
  } finally {
    m.restore();
  }
});

// --- fetchDeviceHistory (2 tests) ---
test("fetchDeviceHistory returns parsed samples array", async () => {
  const m = mockFetch(200, [{ ts: 100, cpu_percent: 22 }]);
  try {
    const rows = await fetchDeviceHistory("n1", 12);
    assert.equal(rows.length, 1);
    assert.equal(m.calls[0].url, "/api/v1/devices/n1/history?hours=12");
  } finally {
    m.restore();
  }
});

test("fetchDeviceHistory throws on HTTP error", async () => {
  const m = mockFetch(500, { error: "db error" });
  try {
    await assert.rejects(() => fetchDeviceHistory("n1"), /HTTP 500/);
  } finally {
    m.restore();
  }
});

// --- fetchAuditLog (C18: 2 tests) ---
test("fetchAuditLog returns entries with optional device_id filter", async () => {
  const m = mockFetch(200, [{ id: 1, ts: 100, actor: "raul", device_id: "n1", action: "reboot", message: "ok" }]);
  try {
    const rows = await fetchAuditLog(20, "n1");
    assert.equal(rows.length, 1);
    assert.equal(m.calls[0].url, "/api/v1/audit?limit=20&device_id=n1");
  } finally {
    m.restore();
  }
});

test("fetchAuditLog throws on HTTP error instead of returning empty array (C18)", async () => {
  const m = mockFetch(500, { error: "postgres unavailable" });
  try {
    await assert.rejects(() => fetchAuditLog(50), /postgres unavailable/);
  } finally {
    m.restore();
  }
});

// --- revokeDeviceCert (2 tests) ---
test("revokeDeviceCert sends POST with CSRF header and optional reason (C13)", async () => {
  const m = mockFetch(200, { id: "n1", revoked: true });
  try {
    const dev = await revokeDeviceCert("n1", "lost");
    assert.equal(dev.revoked, true);
    const hdrs = m.calls[0].init?.headers as Record<string, string>;
    assert.equal(hdrs["X-Control-CSRF"], "1");
    assert.deepEqual(JSON.parse(String(m.calls[0].init?.body)), { reason: "lost" });
  } finally {
    m.restore();
  }
});

test("revokeDeviceCert throws on persistence failure (C5)", async () => {
  const m = mockFetch(500, { error: "failed to durably persist" });
  try {
    await assert.rejects(() => revokeDeviceCert("n1"), /durably persist/);
  } finally {
    m.restore();
  }
});

// --- unrevokeDeviceCert (2 tests) ---
test("unrevokeDeviceCert sends POST with CSRF + JSON headers (C13)", async () => {
  const m = mockFetch(200, { id: "n1", revoked: false });
  try {
    const dev = await unrevokeDeviceCert("n1");
    assert.equal(dev.revoked, false);
    const hdrs = m.calls[0].init?.headers as Record<string, string>;
    assert.equal(hdrs["X-Control-CSRF"], "1");
    assert.equal(hdrs["Content-Type"], "application/json");
  } finally {
    m.restore();
  }
});

test("unrevokeDeviceCert throws on error response", async () => {
  const m = mockFetch(500, { error: "db write failed" });
  try {
    await assert.rejects(() => unrevokeDeviceCert("n1"), /db write failed/);
  } finally {
    m.restore();
  }
});

// --- eventsUrl (2 tests) ---
test("eventsUrl returns /api/v1/events path", () => {
  assert.equal(eventsUrl(), "/api/v1/events");
});

test("eventsUrl is stable across invocations", () => {
  assert.equal(eventsUrl(), eventsUrl());
});
