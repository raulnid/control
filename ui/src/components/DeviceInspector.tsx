import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Activity,
  Battery,
  BatteryCharging,
  Check,
  Copy,
  Crosshair,
  EthernetPort,
  Globe,
  MapPin,
  MoonStar,
  Network,
  Pin,
  PinOff,
  Power,
  PowerOff,
  RotateCw,
  Trash2,
  Wifi,
  X,
  Zap,
} from "lucide-react";
import type { DeviceKind, DeviceRecord, PowerAction } from "../types";
import {
  DEVICE_KINDS,
  effectiveLocation,
  formatRelativeTime,
  formatRss,
  formatUptime,
  locationSourceLabel,
} from "../utils";
import { DeviceIcon } from "./DeviceIcon";

interface DeviceInspectorProps {
  device: DeviceRecord | null;
  allDevices: DeviceRecord[];
  nowMs: number;
  pinning: boolean;
  onClose: () => void;
  onRename: (id: string, name: string) => Promise<void>;
  onChangeKind: (id: string, kind: DeviceKind) => Promise<void>;
  onPower: (id: string, action: PowerAction) => Promise<void>;
  onLocate: (id: string) => Promise<void>;
  onStartPin: (device: DeviceRecord) => void;
  onClearPin: (id: string) => Promise<void>;
  onDelete: (id: string) => Promise<void>;
  onFocusMap: () => void;
  onCopy: (label: string, value: string) => void;
}

export function DeviceInspector({
  device,
  allDevices,
  nowMs,
  pinning,
  onClose,
  onRename,
  onChangeKind,
  onPower,
  onLocate,
  onStartPin,
  onClearPin,
  onDelete,
  onFocusMap,
  onCopy,
}: DeviceInspectorProps) {
  const [editingName, setEditingName] = useState(false);
  const [draftName, setDraftName] = useState("");
  const [iconMenuOpen, setIconMenuOpen] = useState(false);
  const [pendingConfirm, setPendingConfirm] = useState<
    PowerAction | "delete" | null
  >(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    setEditingName(false);
    setIconMenuOpen(false);
    setPendingConfirm(null);
    setBusyAction(null);
    if (device) {
      setDraftName(device.name);
    }
  }, [device?.id]);

  if (!device) return null;

  const loc = effectiveLocation(device);
  const hasMac = Boolean(device.network?.mac_address);

  // Determine if another online peer on same subnet can relay WoL
  const wolRelayPeer = allDevices.find(
    (other) =>
      other.id !== device.id &&
      other.online &&
      ((other.network?.subnet_prefix &&
        other.network.subnet_prefix === device.network?.subnet_prefix) ||
        (other.network?.ssid && other.network.ssid === device.network?.ssid))
  ) ?? allDevices.find((other) => other.id !== device.id && other.online);

  async function commitRename() {
    if (!device) return;
    setEditingName(false);
    const trimmed = draftName.trim();
    if (trimmed && trimmed !== device.name) {
      await onRename(device.id, trimmed);
    } else {
      setDraftName(device.name);
    }
  }

  async function triggerPower(action: PowerAction) {
    if (!device) return;
    setBusyAction(action);
    setPendingConfirm(null);
    try {
      await onPower(device.id, action);
    } finally {
      setBusyAction(null);
    }
  }

  async function triggerLocate() {
    if (!device) return;
    setBusyAction("locate");
    try {
      await onLocate(device.id);
    } finally {
      setBusyAction(null);
    }
  }

  async function triggerDelete() {
    if (!device) return;
    setBusyAction("delete");
    setPendingConfirm(null);
    try {
      await onDelete(device.id);
    } finally {
      setBusyAction(null);
    }
  }

  function handleCopy(key: string, label: string, value: string) {
    onCopy(label, value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1500);
  }

  return (
    <motion.aside
      key={device.id}
      initial={{ opacity: 0, x: 28, scale: 0.98 }}
      animate={{ opacity: 1, x: 0, scale: 1 }}
      exit={{ opacity: 0, x: 28, scale: 0.98 }}
      transition={{ type: "spring", stiffness: 360, damping: 32 }}
      className="fixed top-4 right-4 bottom-4 z-30 w-[356px] max-w-[calc(100vw-2rem)] flex flex-col rounded-2xl bg-white/94 dark:bg-[#202020]/94 backdrop-blur-xl border border-[#E6E5E0] dark:border-[#2F2F2D] shadow-[0_12px_40px_rgba(15,15,15,0.09)] dark:shadow-[0_12px_40px_rgba(0,0,0,0.48)] overflow-hidden"
    >
      {/* Top Header */}
      <div className="px-4 pt-4 pb-3.5 border-b border-[#EFEFED] dark:border-[#2A2A28]">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-3 min-w-0 flex-1">
            {/* Clickable Icon Picker */}
            <div className="relative">
              <button
                onClick={() => setIconMenuOpen((v) => !v)}
                title="Change device icon"
                className="w-11 h-11 rounded-2xl bg-[#F7F7F5] dark:bg-[#2A2A28] border border-[#E6E5E0] dark:border-[#363633] flex items-center justify-center text-[#1F1F1D] dark:text-[#EFEFED] hover:border-[#CBCAC4] dark:hover:border-[#4B4B47] transition-colors cursor-pointer"
              >
                <DeviceIcon kind={device.kind} className="w-5 h-5" />
              </button>

              <AnimatePresence>
                {iconMenuOpen && (
                  <motion.div
                    initial={{ opacity: 0, y: 6, scale: 0.96 }}
                    animate={{ opacity: 1, y: 0, scale: 1 }}
                    exit={{ opacity: 0, y: 6, scale: 0.96 }}
                    transition={{ duration: 0.14 }}
                    className="absolute left-0 top-13 z-50 w-44 p-1.5 rounded-xl bg-white dark:bg-[#262624] border border-[#E6E5E0] dark:border-[#383835] shadow-xl grid grid-cols-1 gap-0.5"
                  >
                    {DEVICE_KINDS.map((k) => (
                      <button
                        key={k.value}
                        onClick={async () => {
                          setIconMenuOpen(false);
                          if (k.value !== device.kind) {
                            await onChangeKind(device.id, k.value);
                          }
                        }}
                        className={`flex items-center gap-2.5 px-2.5 py-1.5 rounded-lg text-[12px] text-left transition-colors cursor-pointer ${
                          device.kind === k.value
                            ? "bg-[#F2F2EF] dark:bg-[#333330] font-medium text-[#1F1F1D] dark:text-[#EFEFED]"
                            : "text-[#555450] dark:text-[#A8A7A3] hover:bg-[#F7F7F5] dark:hover:bg-[#2F2F2C]"
                        }`}
                      >
                        <DeviceIcon kind={k.value} className="w-3.5 h-3.5" />
                        <span>{k.label}</span>
                      </button>
                    ))}
                  </motion.div>
                )}
              </AnimatePresence>
            </div>

            {/* Editable Notion-style Title */}
            <div className="min-w-0 flex-1">
              {editingName ? (
                <input
                  autoFocus
                  value={draftName}
                  onChange={(e) => setDraftName(e.target.value)}
                  onBlur={commitRename}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") commitRename();
                    if (e.key === "Escape") {
                      setDraftName(device.name);
                      setEditingName(false);
                    }
                  }}
                  className="w-full px-1.5 py-0.5 -ml-1.5 text-[15px] font-semibold tracking-[-0.015em] rounded-md bg-[#F7F7F5] dark:bg-[#2B2B29] text-[#1F1F1D] dark:text-[#EFEFED] outline-none ring-1 ring-[#D4D3CE] dark:ring-[#4A4A46]"
                />
              ) : (
                <button
                  onClick={() => {
                    setDraftName(device.name);
                    setEditingName(true);
                  }}
                  title="Click to rename"
                  className="text-left block w-full truncate text-[15px] font-semibold tracking-[-0.015em] text-[#1F1F1D] dark:text-[#EFEFED] hover:bg-[#F7F7F5] dark:hover:bg-[#2A2A28] px-1.5 py-0.5 -ml-1.5 rounded-md transition-colors cursor-text"
                >
                  {device.name}
                </button>
              )}

              <div className="mt-0.5 flex items-center gap-1.5 text-[11.5px] text-[#787774] dark:text-[#9B9A97]">
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    device.online
                      ? "bg-emerald-500"
                      : "bg-stone-400 dark:bg-stone-600"
                  }`}
                />
                <span>
                  {device.online
                    ? "Online · HTTP Stream"
                    : `Offline · ${formatRelativeTime(device.last_seen, nowMs)}`}
                </span>
              </div>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-[#787774] hover:bg-[#F2F2EF] dark:hover:bg-[#2C2C2A] transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Scrollable Body */}
      <div className="flex-1 overflow-y-auto notion-scroll px-4 py-3.5 space-y-4">
        {/* Power Control Dock */}
        <section className="space-y-2">
          <div className="text-[11px] font-medium uppercase tracking-[0.06em] text-[#8E8D89]">
            Power & Control
          </div>

          {!device.online ? (
            <div className="space-y-1.5">
              <button
                disabled={!hasMac || busyAction !== null}
                onClick={() => triggerPower("wake")}
                className="w-full py-2.5 px-3.5 rounded-xl bg-[#1F1F1D] dark:bg-[#EFEFED] text-white dark:text-[#191919] text-[13px] font-medium flex items-center justify-center gap-2 hover:opacity-92 disabled:opacity-40 transition-all shadow-xs cursor-pointer disabled:cursor-not-allowed"
              >
                <Power className="w-4 h-4" />
                <span>
                  {busyAction === "wake" ? "Sending Wake-on-LAN..." : "Wake PC (WoL)"}
                </span>
              </button>
              <p className="text-[11px] text-[#8E8D89] px-0.5">
                {!hasMac
                  ? "No MAC address recorded yet — connect agent once to enable Wake-on-LAN."
                  : wolRelayPeer
                    ? `Will relay magic packet via ${wolRelayPeer.name} + server LAN.`
                    : "Will broadcast magic packet from API server LAN."}
              </p>
            </div>
          ) : (
            <div className="space-y-1.5">
              <div className="grid grid-cols-4 gap-1.5">
                <ActionButton
                  icon={<Crosshair className="w-4 h-4" />}
                  label="Locate"
                  busy={busyAction === "locate"}
                  onClick={triggerLocate}
                />
                <ActionButton
                  icon={<MoonStar className="w-4 h-4" />}
                  label="Sleep"
                  busy={busyAction === "suspend"}
                  onClick={() => triggerPower("suspend")}
                />
                <ActionButton
                  icon={<RotateCw className="w-4 h-4" />}
                  label="Reboot"
                  busy={busyAction === "reboot"}
                  active={pendingConfirm === "reboot"}
                  onClick={() =>
                    setPendingConfirm(pendingConfirm === "reboot" ? null : "reboot")
                  }
                />
                <ActionButton
                  icon={<PowerOff className="w-4 h-4" />}
                  label="Shut down"
                  tone="danger"
                  busy={busyAction === "shutdown"}
                  active={pendingConfirm === "shutdown"}
                  onClick={() =>
                    setPendingConfirm(
                      pendingConfirm === "shutdown" ? null : "shutdown"
                    )
                  }
                />
              </div>

              {/* Emergency Kernel SysRq Row (works even if systemd/D-Bus/disk is frozen) */}
              <div className="grid grid-cols-2 gap-1.5">
                <button
                  disabled={busyAction !== null}
                  onClick={() =>
                    setPendingConfirm(
                      pendingConfirm === "force_reboot" ? null : "force_reboot"
                    )
                  }
                  title="Zero-fork kernel SysRq reboot (works when OS/systemd is frozen)"
                  className={`py-1.5 px-2.5 rounded-lg border text-[11px] font-medium flex items-center justify-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50 ${
                    pendingConfirm === "force_reboot"
                      ? "bg-amber-600 text-white border-amber-600"
                      : "bg-[#F7F7F5] dark:bg-[#252523] text-[#787774] dark:text-[#9B9A97] border-[#ECECE8] dark:border-[#30302E] hover:text-amber-700 dark:hover:text-amber-400 hover:border-amber-300/70 dark:hover:border-amber-900"
                  }`}
                >
                  <Zap className="w-3 h-3" />
                  <span>Force Reboot</span>
                </button>
                <button
                  disabled={busyAction !== null}
                  onClick={() =>
                    setPendingConfirm(
                      pendingConfirm === "force_shutdown" ? null : "force_shutdown"
                    )
                  }
                  title="Zero-fork kernel SysRq immediate poweroff"
                  className={`py-1.5 px-2.5 rounded-lg border text-[11px] font-medium flex items-center justify-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50 ${
                    pendingConfirm === "force_shutdown"
                      ? "bg-rose-600 text-white border-rose-600"
                      : "bg-[#F7F7F5] dark:bg-[#252523] text-[#787774] dark:text-[#9B9A97] border-[#ECECE8] dark:border-[#30302E] hover:text-rose-600 dark:hover:text-rose-400 hover:border-rose-300/70 dark:hover:border-rose-900"
                  }`}
                >
                  <Zap className="w-3 h-3" />
                  <span>Force Off</span>
                </button>
              </div>
            </div>
          )}

          {/* Inline Notion-style Confirmation Strip */}
          <AnimatePresence>
            {pendingConfirm && pendingConfirm !== "delete" && (
              <motion.div
                initial={{ opacity: 0, height: 0, y: -4 }}
                animate={{ opacity: 1, height: "auto", y: 0 }}
                exit={{ opacity: 0, height: 0, y: -4 }}
                transition={{ duration: 0.16 }}
                className="overflow-hidden"
              >
                <div className="mt-1 p-2.5 rounded-xl bg-rose-50/90 dark:bg-rose-950/35 border border-rose-200/80 dark:border-rose-900/60 flex items-center justify-between gap-2">
                  <span className="text-[12px] text-rose-800 dark:text-rose-200">
                    {pendingConfirm === "shutdown"
                      ? `Shut down ${device.name}?`
                      : pendingConfirm === "reboot"
                        ? `Reboot ${device.name}?`
                        : pendingConfirm === "force_reboot"
                          ? `Hard-reboot ${device.name} via kernel SysRq?`
                          : `Hard power-off ${device.name} via kernel SysRq?`}
                  </span>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      onClick={() => setPendingConfirm(null)}
                      className="px-2 py-1 text-[11.5px] rounded-lg text-[#555450] dark:text-[#C5C4C0] hover:bg-black/5 dark:hover:bg-white/10 cursor-pointer"
                    >
                      Cancel
                    </button>
                    <button
                      onClick={() => triggerPower(pendingConfirm)}
                      className="px-2.5 py-1 text-[11.5px] font-medium rounded-lg bg-rose-600 text-white hover:bg-rose-700 cursor-pointer"
                    >
                      Confirm
                    </button>
                  </div>
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </section>

        {/* Battery Card (only shown when device reports a battery) */}
        {device.battery && (
          <section className="p-3 rounded-xl bg-[#F7F7F5] dark:bg-[#262624] border border-[#ECECE8] dark:border-[#30302E] space-y-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-1.5 text-[12px] font-medium text-[#37352F] dark:text-[#E2E2DF]">
                {device.battery.status === "charging" ? (
                  <BatteryCharging className="w-4 h-4 text-emerald-500" />
                ) : (
                  <Battery className="w-4 h-4 text-[#787774]" />
                )}
                <span>Battery</span>
              </div>
              <div className="flex items-center gap-1.5">
                {device.battery.power_watts !== undefined &&
                  device.battery.power_watts > 0 && (
                    <span className="text-[11px] font-mono text-[#8E8D89]">
                      {device.battery.power_watts.toFixed(1)}W
                    </span>
                  )}
                <span className="text-[13px] font-semibold font-mono text-[#1F1F1D] dark:text-[#EFEFED]">
                  {device.battery.percent}%
                </span>
              </div>
            </div>
            <div className="h-1.5 w-full rounded-full bg-[#E5E4DF] dark:bg-[#353532] overflow-hidden">
              <motion.div
                initial={false}
                animate={{ width: `${device.battery.percent}%` }}
                transition={{ type: "spring", stiffness: 260, damping: 28 }}
                className={`h-full rounded-full ${
                  device.battery.status === "charging"
                    ? "bg-emerald-500"
                    : device.battery.percent <= 20
                      ? "bg-rose-500"
                      : "bg-[#1F1F1D] dark:bg-[#E5E5E2]"
                }`}
              />
            </div>
            <div className="text-[11px] text-[#787774] dark:text-[#9B9A97] capitalize">
              {device.battery.status.replace("_", " ")}
            </div>
          </section>
        )}

        {/* Notion Properties Table */}
        <section className="space-y-1">
          <div className="text-[11px] font-medium uppercase tracking-[0.06em] text-[#8E8D89] pb-1">
            Properties
          </div>

          <PropertyRow
            icon={<Globe className="w-3.5 h-3.5" />}
            label="Local IP"
            value={device.network?.local_ip ?? "—"}
            mono
            copyable={Boolean(device.network?.local_ip)}
            copied={copiedKey === "ip"}
            onCopy={() =>
              device.network?.local_ip &&
              handleCopy("ip", "Local IP", device.network.local_ip)
            }
          />

          <PropertyRow
            icon={
              device.network?.connection_kind === "wifi" ? (
                <Wifi className="w-3.5 h-3.5" />
              ) : (
                <EthernetPort className="w-3.5 h-3.5" />
              )
            }
            label="Network"
            value={
              device.network
                ? device.network.ssid
                  ? `${device.network.ssid} (${device.network.interface})`
                  : `${
                      device.network.connection_kind === "ethernet"
                        ? "Ethernet"
                        : device.network.connection_kind
                    } · ${device.network.interface}`
                : "—"
            }
          />

          <PropertyRow
            icon={<Network className="w-3.5 h-3.5" />}
            label="MAC"
            value={device.network?.mac_address ?? "—"}
            mono
            copyable={Boolean(device.network?.mac_address)}
            copied={copiedKey === "mac"}
            onCopy={() =>
              device.network?.mac_address &&
              handleCopy("mac", "MAC address", device.network.mac_address)
            }
          />

          <PropertyRow
            icon={<Activity className="w-3.5 h-3.5" />}
            label="Footprint"
            value={
              device.footprint
                ? `${formatRss(device.footprint.rss_kib)} RAM · up ${formatUptime(
                    device.footprint.uptime_secs
                  )}`
                : "—"
            }
            mono
          />

          <PropertyRow
            icon={<DeviceIcon kind={device.kind} className="w-3.5 h-3.5" />}
            label="System"
            value={`${device.os} (${device.arch})`}
          />
        </section>

        {/* Location Section */}
        <section className="p-3 rounded-xl bg-[#F7F7F5] dark:bg-[#262624] border border-[#ECECE8] dark:border-[#30302E] space-y-2.5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-1.5 text-[12px] font-medium text-[#37352F] dark:text-[#E2E2DF]">
              <MapPin className="w-3.5 h-3.5 text-[#787774]" />
              <span>Location</span>
            </div>
            {loc && (
              <span className="px-1.5 py-0.5 rounded-md text-[10px] font-medium bg-white dark:bg-[#32322F] border border-[#E6E5E0] dark:border-[#3F3F3C] text-[#555450] dark:text-[#C5C4C0]">
                {locationSourceLabel(loc.source)}
              </span>
            )}
          </div>

          {loc ? (
            <button
              onClick={onFocusMap}
              className="w-full text-left group cursor-pointer"
              title="Center map on device"
            >
              {loc.label && (
                <div className="text-[12.5px] font-medium text-[#1F1F1D] dark:text-[#EFEFED] group-hover:underline">
                  {loc.label}
                </div>
              )}
              <div className="text-[11px] font-mono text-[#787774] dark:text-[#9B9A97] mt-0.5">
                {loc.lat.toFixed(5)}, {loc.lng.toFixed(5)}
                {loc.accuracy_m !== undefined && loc.source !== "manual" && (
                  <span className="ml-1.5 opacity-75">
                    (±
                    {loc.accuracy_m >= 1000
                      ? `${(loc.accuracy_m / 1000).toFixed(1)}km`
                      : `${Math.round(loc.accuracy_m)}m`}
                    )
                  </span>
                )}
              </div>
            </button>
          ) : (
            <p className="text-[11.5px] text-[#8E8D89]">
              No coordinates reported yet. Pin it manually on the map or tap
              Locate.
            </p>
          )}

          <div className="flex items-center gap-1.5 pt-0.5">
            <button
              onClick={() => onStartPin(device)}
              className={`flex-1 py-1.5 px-2.5 rounded-lg text-[11.5px] font-medium flex items-center justify-center gap-1.5 border transition-colors cursor-pointer ${
                pinning
                  ? "bg-[#1F1F1D] text-white border-[#1F1F1D] dark:bg-[#EFEFED] dark:text-[#191919]"
                  : "bg-white dark:bg-[#2E2E2B] text-[#37352F] dark:text-[#E2E2DF] border-[#E2E1DC] dark:border-[#3D3D3A] hover:bg-[#F2F2EF] dark:hover:bg-[#353532]"
              }`}
            >
              <Pin className="w-3.5 h-3.5" />
              <span>{pinning ? "Click map to drop pin..." : "Pin on map"}</span>
            </button>

            {device.pinned_location && (
              <button
                onClick={() => onClearPin(device.id)}
                title="Revert to automatic GPS/IP location"
                className="py-1.5 px-2.5 rounded-lg text-[11.5px] font-medium flex items-center gap-1 bg-white dark:bg-[#2E2E2B] text-[#787774] dark:text-[#A8A7A3] border border-[#E2E1DC] dark:border-[#3D3D3A] hover:text-[#1F1F1D] dark:hover:text-white transition-colors cursor-pointer"
              >
                <PinOff className="w-3.5 h-3.5" />
                <span>Auto</span>
              </button>
            )}
          </div>
        </section>
      </div>

      {/* Footer: Device ID + Remove */}
      <div className="px-4 py-2.5 border-t border-[#EFEFED] dark:border-[#2A2A28] bg-[#FAFAF8]/70 dark:bg-[#1C1C1B]/70 flex items-center justify-between gap-2">
        <span className="text-[10.5px] font-mono text-[#8E8D89] truncate">
          {device.id}
        </span>

        {pendingConfirm === "delete" ? (
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              onClick={() => setPendingConfirm(null)}
              className="px-2 py-0.5 text-[11px] rounded-md text-[#787774] hover:bg-black/5 dark:hover:bg-white/10 cursor-pointer"
            >
              Cancel
            </button>
            <button
              onClick={triggerDelete}
              className="px-2 py-0.5 text-[11px] font-medium rounded-md bg-rose-600 text-white hover:bg-rose-700 cursor-pointer"
            >
              Remove
            </button>
          </div>
        ) : (
          <button
            onClick={() => setPendingConfirm("delete")}
            className="flex items-center gap-1 text-[11px] text-[#8E8D89] hover:text-rose-600 dark:hover:text-rose-400 transition-colors cursor-pointer"
          >
            <Trash2 className="w-3 h-3" />
            <span>Remove</span>
          </button>
        )}
      </div>
    </motion.aside>
  );
}

function ActionButton({
  icon,
  label,
  tone = "default",
  busy = false,
  active = false,
  onClick,
}: {
  icon: React.ReactNode;
  label: string;
  tone?: "default" | "danger";
  busy?: boolean;
  active?: boolean;
  onClick: () => void;
}) {
  const base =
    tone === "danger"
      ? active
        ? "bg-rose-600 text-white border-rose-600"
        : "bg-[#F7F7F5] dark:bg-[#272725] text-rose-600 dark:text-rose-400 border-[#ECECE8] dark:border-[#323230] hover:bg-rose-50 dark:hover:bg-rose-950/35 hover:border-rose-200 dark:hover:border-rose-900"
      : active
        ? "bg-[#1F1F1D] text-white border-[#1F1F1D] dark:bg-[#EFEFED] dark:text-[#191919]"
        : "bg-[#F7F7F5] dark:bg-[#272725] text-[#37352F] dark:text-[#E2E2DF] border-[#ECECE8] dark:border-[#323230] hover:bg-[#EFEFEC] dark:hover:bg-[#31312E]";

  return (
    <button
      disabled={busy}
      onClick={onClick}
      className={`py-2 px-1 rounded-xl border flex flex-col items-center justify-center gap-1 transition-all cursor-pointer disabled:opacity-50 ${base}`}
    >
      <span className={busy ? "animate-spin" : ""}>{icon}</span>
      <span className="text-[10.5px] font-medium leading-none">{label}</span>
    </button>
  );
}

function PropertyRow({
  icon,
  label,
  value,
  mono = false,
  copyable = false,
  copied = false,
  onCopy,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  mono?: boolean;
  copyable?: boolean;
  copied?: boolean;
  onCopy?: () => void;
}) {
  return (
    <div className="flex items-center justify-between gap-3 py-1.5 px-1.5 rounded-lg hover:bg-[#F7F7F5] dark:hover:bg-[#272725] transition-colors">
      <div className="flex items-center gap-2 text-[12px] text-[#787774] dark:text-[#9B9A97] shrink-0">
        {icon}
        <span>{label}</span>
      </div>

      {copyable ? (
        <button
          onClick={onCopy}
          title={`Copy ${label}`}
          className={`flex items-center gap-1.5 text-[12px] text-[#1F1F1D] dark:text-[#EFEFED] truncate hover:opacity-75 transition-opacity cursor-pointer ${
            mono ? "font-mono" : ""
          }`}
        >
          <span className="truncate">{value}</span>
          {copied ? (
            <Check className="w-3 h-3 text-emerald-500 shrink-0" />
          ) : (
            <Copy className="w-3 h-3 opacity-45 shrink-0" />
          )}
        </button>
      ) : (
        <span
          className={`text-[12px] text-[#1F1F1D] dark:text-[#EFEFED] truncate text-right ${
            mono ? "font-mono" : ""
          }`}
          title={value}
        >
          {value}
        </span>
      )}
    </div>
  );
}
