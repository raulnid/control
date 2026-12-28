import type {
  AuditEntry,
  DeviceKind,
  DeviceRecord,
  HealthInfo,
  PowerAction,
  TelemetrySample,
} from "./types";

const API_BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? "";

export const CSRF_HEADERS: Record<string, string> = {
  "X-Control-CSRF": "1",
};

export async function fetchHealth(): Promise<HealthInfo> {
  const res = await fetch(`${API_BASE}/api/v1/health`);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

export async function patchDevice(
  id: string,
  patch: {
    name?: string;
    kind?: DeviceKind;
    pin_lat?: number;
    pin_lng?: number;
    pin_label?: string;
    clear_pin?: boolean;
    canary?: boolean;
  }
): Promise<DeviceRecord> {
  const res = await fetch(`${API_BASE}/api/v1/devices/${encodeURIComponent(id)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json", ...CSRF_HEADERS },
    body: JSON.stringify(patch),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
    throw new Error(err.error ?? `HTTP ${res.status}`);
  }
  return res.json();
}

export async function deleteDevice(id: string): Promise<void> {
  const res = await fetch(`${API_BASE}/api/v1/devices/${encodeURIComponent(id)}`, {
    method: "DELETE",
    headers: { ...CSRF_HEADERS },
  });
  if (!res.ok) {
    throw new Error(`Delete failed (HTTP ${res.status})`);
  }
}

export async function sendPowerCommand(
  id: string,
  action: PowerAction,
  relayDeviceId?: string
): Promise<{ ok: boolean; command_id: string; message: string }> {
  const res = await fetch(`${API_BASE}/api/v1/devices/${encodeURIComponent(id)}/power`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...CSRF_HEADERS },
    body: JSON.stringify({
      action,
      ...(relayDeviceId ? { relay_device_id: relayDeviceId } : {}),
    }),
  });
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) {
    throw new Error(data.error ?? `Command failed (HTTP ${res.status})`);
  }
  return data;
}

export async function locateDevice(
  id: string
): Promise<{ ok: boolean; command_id: string; message: string }> {
  const res = await fetch(`${API_BASE}/api/v1/devices/${encodeURIComponent(id)}/locate`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...CSRF_HEADERS },
    body: "{}",
  });
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) {
    throw new Error(data.error ?? `Locate failed (HTTP ${res.status})`);
  }
  return data;
}

export async function triggerAgentUpdate(
  id: string
): Promise<{ ok: boolean; command_id: string; message: string }> {
  const res = await fetch(`${API_BASE}/api/v1/devices/${encodeURIComponent(id)}/update`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...CSRF_HEADERS },
    body: "{}",
  });
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) {
    throw new Error(data.error ?? `Update failed (HTTP ${res.status})`);
  }
  return data;
}

export async function fetchDeviceHistory(
  id: string,
  hours = 24
): Promise<TelemetrySample[]> {
  const res = await fetch(
    `${API_BASE}/api/v1/devices/${encodeURIComponent(id)}/history?hours=${hours}`
  );
  if (!res.ok) {
    throw new Error(`Failed to load telemetry history (HTTP ${res.status})`);
  }
  return res.json();
}

export async function fetchAuditLog(
  limit = 50,
  deviceId?: string
): Promise<AuditEntry[]> {
  const params = new URLSearchParams({ limit: String(limit) });
  if (deviceId) params.set("device_id", deviceId);
  const res = await fetch(`${API_BASE}/api/v1/audit?${params.toString()}`);
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
    throw new Error(err.error ?? `Failed to load audit log (HTTP ${res.status})`);
  }
  return res.json();
}

export async function revokeDeviceCert(
  id: string,
  reason?: string
): Promise<DeviceRecord> {
  const res = await fetch(`${API_BASE}/api/v1/devices/${encodeURIComponent(id)}/revoke`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...CSRF_HEADERS },
    body: JSON.stringify(reason ? { reason } : {}),
  });
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) {
    throw new Error(data.error ?? `Revoke failed (HTTP ${res.status})`);
  }
  return data;
}

export async function unrevokeDeviceCert(id: string): Promise<DeviceRecord> {
  const res = await fetch(`${API_BASE}/api/v1/devices/${encodeURIComponent(id)}/unrevoke`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...CSRF_HEADERS },
    body: "{}",
  });
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) {
    throw new Error(data.error ?? `Restore failed (HTTP ${res.status})`);
  }
  return data;
}

export function eventsUrl(): string {
  return `${API_BASE}/api/v1/events`;
}
