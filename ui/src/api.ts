import type { DeviceKind, DeviceRecord, HealthInfo, PowerAction } from "./types";

const API_BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? "";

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
  }
): Promise<DeviceRecord> {
  const res = await fetch(`${API_BASE}/api/v1/devices/${encodeURIComponent(id)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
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
    headers: { "Content-Type": "application/json" },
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
  });
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) {
    throw new Error(data.error ?? `Update failed (HTTP ${res.status})`);
  }
  return data;
}

export function eventsUrl(): string {
  return `${API_BASE}/api/v1/events`;
}
