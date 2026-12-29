import { memo, useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Activity,
  ArrowUpCircle,
  Battery,
  BatteryCharging,
  Check,
  Copy,
  Cpu,
  Crosshair,
  EthernetPort,
  Globe,
  HardDrive,
  MapPin,
  Maximize2,
  MemoryStick,
  MoonStar,
  Network,
  Pin,
  PinOff,
  Power,
  PowerOff,
  RotateCw,
  Route,
  Shield,
  ShieldCheck,
  ShieldOff,
  Thermometer,
  Trash2,
  Wifi,
  X,
  Zap,
} from "lucide-react";
import type {
  DeviceKind,
  DeviceRecord,
  HistoryRangeHours,
  PowerAction,
  TelemetrySample,
  TrailPoint,
} from "../types";
import {
  DEVICE_KINDS,
  HISTORY_RANGES,
  effectiveLocation,
  formatDistance,
  formatRelativeTime,
  formatRss,
  formatUptime,
  historyRangeLabel,
  isDeviceEffectivelyOnline,
  locationSourceLabel,
  shouldClearPendingPowerConfirm,
  trailDistanceMeters,
} from "../utils";
import { DeviceIcon } from "./DeviceIcon";

const EMPTY_HISTORY: TelemetrySample[] = [];
const EMPTY_TRAIL: TrailPoint[] = [];

const APPLE_SPRING = {
  type: "spring" as const,
  stiffness: 420,
  damping: 36,
  mass: 0.85,
};

interface DeviceInspectorProps {
  device: DeviceRecord | null;
  allDevices: DeviceRecord[];
  serverConnected: boolean;
  nowMs: number;
  pinning: boolean;
  history?: TelemetrySample[];
  historyHours?: HistoryRangeHours;
  historyLoading?: boolean;
  trailPoints?: TrailPoint[];
  showTrail?: boolean;
  onChangeHistoryHours?: (hours: HistoryRangeHours) => void;
  onToggleTrail?: () => void;
  onFitTrail?: () => void;
  onClose: () => void;
  onRename: (id: string, name: string) => Promise<void>;
  onChangeKind: (id: string, kind: DeviceKind) => Promise<void>;
  onPower: (id: string, action: PowerAction) => Promise<void>;
  onLocate: (id: string) => Promise<void>;
  onUpdateAgent: (id: string) => Promise<void>;
  onToggleCanary: (id: string, next: boolean) => Promise<void>;
  onRevoke: (id: string) => Promise<void>;
  onUnrevoke: (id: string) => Promise<void>;
  onStartPin: (device: DeviceRecord) => void;
  onClearPin: (id: string) => Promise<void>;
  onDelete: (id: string) => Promise<void>;
  onFocusMap: () => void;
  onCopy: (label: string, value: string) => void;
}

export const DeviceInspector = memo(function DeviceInspector({
  device,
  allDevices,
  serverConnected,
  nowMs,
  pinning,
  history = EMPTY_HISTORY,
  historyHours = 24,
  historyLoading = false,
  trailPoints = EMPTY_TRAIL,
  showTrail = false,
  onChangeHistoryHours,
  onToggleTrail,
  onFitTrail,
  onClose,
  onRename,
  onChangeKind,
  onPower,
  onLocate,
  onUpdateAgent,
  onToggleCanary,
  onRevoke,
  onUnrevoke,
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
    PowerAction | "delete" | "revoke" | null
  >(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const prevOnlineRef = useRef<boolean>(device?.online ?? false);

  useEffect(() => {
    setEditingName(false);
    setIconMenuOpen(false);
    setPendingConfirm(null);
    setBusyAction(null);
    prevOnlineRef.current = device?.online ?? false;
    if (device) {
      setDraftName(device.name);
    }
  }, [device?.id]);

  // Disarm armed power confirmations if the device drops/reboots or server connection is lost.
  useEffect(() => {
    const nextOnline = device?.online ?? false;
    setPendingConfirm((cur) =>
      shouldClearPendingPowerConfirm(
        cur,
        prevOnlineRef.current,
        nextOnline,
        serverConnected
      )
        ? null
        : cur
    );
    prevOnlineRef.current = nextOnline;
  }, [device?.online, serverConnected]);

  // Auto-disarm any pending confirmation after 15 seconds so stale destructive prompts never linger.
  useEffect(() => {
    if (!pendingConfirm) return;
    const t = setTimeout(() => setPendingConfirm(null), 15_000);
    return () => clearTimeout(t);
  }, [pendingConfirm]);

  const fallbackMemTotal = device?.footprint?.mem_total_mib;
  const cpuSeries = useMemo(
    () =>
      history
        .map((s) => s.cpu_percent)
        .filter((v): v is number => v !== undefined),
    [history]
  );
  const tempSeries = useMemo(
    () =>
      history
        .map((s) => s.temp_celsius)
        .filter((v): v is number => v !== undefined),
    [history]
  );
  const ramSeries = useMemo(
    () =>
      history
        .map((s) => {
          const total = s.mem_total_mib ?? fallbackMemTotal;
          if (s.mem_used_mib === undefined || !total || total <= 0) {
            return undefined;
          }
          return Math.max(0, Math.min(100, (s.mem_used_mib / total) * 100));
        })
        .filter((v): v is number => v !== undefined),
    [history, fallbackMemTotal]
  );
  const batterySeries = useMemo(
    () =>
      history
        .map((s) => s.battery_percent)
        .filter((v): v is number => v !== undefined),
    [history]
  );
  const trailDistance = useMemo(
    () => (trailPoints.length >= 2 ? trailDistanceMeters(trailPoints) : 0),
    [trailPoints]
  );

  if (!device) return null;

  const effectivelyOnline = isDeviceEffectivelyOnline(device, serverConnected);
  const loc = effectiveLocation(device);
  const hasMac = Boolean(device.network?.mac_address);

  const wolRelayPeer =
    allDevices.find(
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

  async function triggerUpdate() {
    if (!device) return;
    setBusyAction("update");
    try {
      await onUpdateAgent(device.id);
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

  async function triggerRevoke() {
    if (!device) return;
    setBusyAction("revoke");
    setPendingConfirm(null);
    try {
      await onRevoke(device.id);
    } finally {
      setBusyAction(null);
    }
  }

  async function triggerUnrevoke() {
    if (!device) return;
    setBusyAction("unrevoke");
    try {
      await onUnrevoke(device.id);
    } finally {
      setBusyAction(null);
    }
  }

  const rangeLabel = historyRangeLabel(historyHours);
  const hasAnySparkline =
    cpuSeries.length >= 2 ||
    tempSeries.length >= 2 ||
    ramSeries.length >= 2 ||
    batterySeries.length >= 2;
  const hasResourceMetrics = Boolean(
    device.footprint &&
      (device.footprint.cpu_percent !== undefined ||
        device.footprint.mem_total_mib !== undefined ||
        device.footprint.disk_total_gib !== undefined ||
        device.footprint.temp_celsius !== undefined)
  );
  const hasTrail = trailPoints.length >= 2;
  const certDaysLeft =
    device.cert_not_after !== undefined
      ? Math.floor((device.cert_not_after * 1000 - nowMs) / 86_400_000)
      : null;

  function handleCopy(key: string, label: string, value: string) {
    onCopy(label, value);
    setCopiedKey(key);
    setTimeout(
      () => setCopiedKey((prev) => (prev === key ? null : prev)),
      1500
    );
  }

  return (
    <motion.aside
      initial={{ opacity: 0, x: 28, scale: 0.98 }}
      animate={{ opacity: 1, x: 0, scale: 1 }}
      exit={{ opacity: 0, x: 28, scale: 0.98 }}
      transition={APPLE_SPRING}
      className="fixed top-4 right-4 bottom-4 z-30 w-[356px] max-w-[calc(100vw-2rem)] flex flex-col rounded-[22px] apple-glass overflow-hidden"
    >
      {/* Keep outer frosted drawer anchored while smoothly cross-fading inner device content */}
      <motion.div
        key={device.id}
        initial={{ opacity: 0, y: 6 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}
        className="flex flex-col h-full min-h-0"
      >
        {/* Header */}
        <div className="px-4 pt-4 pb-3.5 border-b border-black/[0.055] dark:border-white/[0.07]">
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-3 min-w-0 flex-1">
              <div className="relative">
                <motion.button
                  whileTap={{ scale: 0.93 }}
                  onClick={() => setIconMenuOpen((v) => !v)}
                  title="Change device icon"
                  className="w-11 h-11 rounded-[13px] bg-white/90 dark:bg-[#2C2C2E] border border-black/[0.08] dark:border-white/[0.1] shadow-[0_1px_3px_rgba(0,0,0,0.06)] flex items-center justify-center text-[#1C1C1E] dark:text-[#F5F5F7] hover:border-black/[0.16] dark:hover:border-white/[0.2] transition-colors cursor-pointer"
                >
                  <DeviceIcon kind={device.kind} className="w-5 h-5" />
                </motion.button>

                <AnimatePresence>
                  {iconMenuOpen && (
                    <motion.div
                      initial={{ opacity: 0, y: 6, scale: 0.95 }}
                      animate={{ opacity: 1, y: 0, scale: 1 }}
                      exit={{ opacity: 0, y: 6, scale: 0.95 }}
                      transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
                      className="absolute left-0 top-13 z-50 w-44 p-1.5 rounded-[14px] apple-glass grid grid-cols-1 gap-0.5"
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
                          className={`flex items-center gap-2.5 px-2.5 py-1.5 rounded-[9px] text-[12px] text-left transition-colors cursor-pointer ${
                            device.kind === k.value
                              ? "bg-black/[0.07] dark:bg-white/[0.12] font-medium text-[#1C1C1E] dark:text-[#F5F5F7]"
                              : "text-[#636366] dark:text-[#AEAEB2] hover:bg-black/[0.04] dark:hover:bg-white/[0.07]"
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
                    className="w-full px-2 py-0.5 -ml-2 text-[15.5px] font-semibold tracking-[-0.02em] rounded-[8px] bg-black/[0.05] dark:bg-white/[0.1] text-[#1C1C1E] dark:text-[#F5F5F7] outline-none ring-1 ring-black/[0.14] dark:ring-white/[0.2]"
                  />
                ) : (
                  <button
                    onClick={() => {
                      setDraftName(device.name);
                      setEditingName(true);
                    }}
                    title="Click to rename"
                    className="text-left block w-full truncate text-[15.5px] font-semibold tracking-[-0.02em] text-[#1C1C1E] dark:text-[#F5F5F7] hover:bg-black/[0.045] dark:hover:bg-white/[0.07] px-2 py-0.5 -ml-2 rounded-[8px] transition-colors cursor-text"
                  >
                    {device.name}
                  </button>
                )}

                <div className="mt-0.5 flex items-center gap-1.5 text-[11.5px] text-[#8E8E93]">
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${
                      !serverConnected
                        ? "bg-[#FF9F0A] animate-pulse"
                        : effectivelyOnline
                          ? "bg-[#34C759]"
                          : "bg-[#AEAEB2] dark:bg-[#636366]"
                    }`}
                  />
                  <span>
                    {!serverConnected
                      ? "Reconnecting · status stale"
                      : effectivelyOnline
                        ? "Online · mTLS Stream"
                        : `Offline · ${formatRelativeTime(device.last_seen, nowMs)}`}
                  </span>
                </div>
              </div>
            </div>

            <motion.button
              whileTap={{ scale: 0.88 }}
              onClick={onClose}
              className="p-1.5 rounded-full bg-black/[0.05] dark:bg-white/[0.08] text-[#636366] dark:text-[#AEAEB2] hover:bg-black/[0.09] dark:hover:bg-white/[0.14] transition-colors cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </motion.button>
          </div>
        </div>

        {/* Scrollable Content (outer 22px - 12px px-3 = 10-12px concentric cards!) */}
        <div className="flex-1 overflow-y-auto apple-scroll px-3.5 py-3.5 space-y-3.5">
          {/* Power & Control Dock */}
          <section className="space-y-2">
            <div className="px-0.5 text-[10.5px] font-semibold uppercase tracking-[0.06em] text-[#8E8E93]">
              Power & Control
            </div>

            {!serverConnected ? (
              <div className="p-2.5 rounded-[12px] bg-[#FF9F0A]/12 border border-[#FF9F0A]/25 text-[11.5px] text-[#B45309] dark:text-[#FF9F0A]">
                Server connection lost. Power controls are disabled until reconnected.
              </div>
            ) : !effectivelyOnline ? (
              <div className="space-y-1.5">
                <motion.button
                  whileTap={{ scale: 0.98 }}
                  disabled={!hasMac || busyAction !== null}
                  onClick={() => triggerPower("wake")}
                  className="w-full py-2.5 px-3.5 rounded-[12px] bg-[#1C1C1E] dark:bg-[#F5F5F7] text-white dark:text-[#1C1C1E] text-[13px] font-medium tracking-[-0.01em] flex items-center justify-center gap-2 hover:opacity-92 disabled:opacity-40 transition-all shadow-xs cursor-pointer disabled:cursor-not-allowed"
                >
                  <Power className="w-4 h-4" />
                  <span>
                    {busyAction === "wake"
                      ? "Sending Wake-on-LAN..."
                      : "Wake PC (WoL)"}
                  </span>
                </motion.button>
                <p className="text-[11px] text-[#8E8E93] px-0.5">
                  {!hasMac
                    ? "No MAC address recorded yet — connect agent once to enable WoL."
                    : wolRelayPeer
                      ? `Will relay magic packet via ${wolRelayPeer.name} + server LAN.`
                      : "Will broadcast magic packet from server LAN."}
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
                      setPendingConfirm(
                        pendingConfirm === "reboot" ? null : "reboot"
                      )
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

                {/* Emergency Kernel SysRq Row */}
                <div className="grid grid-cols-2 gap-1.5">
                  <motion.button
                    whileTap={{ scale: 0.97 }}
                    disabled={busyAction !== null}
                    onClick={() =>
                      setPendingConfirm(
                        pendingConfirm === "force_reboot"
                          ? null
                          : "force_reboot"
                      )
                    }
                    title="Zero-fork kernel SysRq reboot (works when OS/systemd is frozen)"
                    className={`py-[7px] px-2.5 rounded-[10px] border text-[11px] font-medium flex items-center justify-center gap-1.5 transition-all cursor-pointer disabled:opacity-50 ${
                      pendingConfirm === "force_reboot"
                        ? "bg-[#FF9F0A] text-white border-[#FF9F0A]"
                        : "apple-surface text-[#636366] dark:text-[#AEAEB2] hover:text-[#D97706] dark:hover:text-[#FF9F0A]"
                    }`}
                  >
                    <Zap className="w-3 h-3" />
                    <span>Force Reboot</span>
                  </motion.button>
                  <motion.button
                    whileTap={{ scale: 0.97 }}
                    disabled={busyAction !== null}
                    onClick={() =>
                      setPendingConfirm(
                        pendingConfirm === "force_shutdown"
                          ? null
                          : "force_shutdown"
                      )
                    }
                    title="Zero-fork kernel SysRq immediate poweroff"
                    className={`py-[7px] px-2.5 rounded-[10px] border text-[11px] font-medium flex items-center justify-center gap-1.5 transition-all cursor-pointer disabled:opacity-50 ${
                      pendingConfirm === "force_shutdown"
                        ? "bg-[#FF3B30] text-white border-[#FF3B30]"
                        : "apple-surface text-[#636366] dark:text-[#AEAEB2] hover:text-[#FF3B30]"
                    }`}
                  >
                    <Zap className="w-3 h-3" />
                    <span>Force Off</span>
                  </motion.button>
                </div>
              </div>
            )}

            <AnimatePresence>
              {effectivelyOnline &&
                pendingConfirm &&
                pendingConfirm !== "delete" &&
                pendingConfirm !== "revoke" && (
                <motion.div
                  initial={{ opacity: 0, height: 0, y: -4 }}
                  animate={{ opacity: 1, height: "auto", y: 0 }}
                  exit={{ opacity: 0, height: 0, y: -4 }}
                  transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
                  className="overflow-hidden"
                >
                  <div className="mt-1 p-2.5 rounded-[12px] bg-[#FF3B30]/[0.09] dark:bg-[#FF3B30]/[0.16] border border-[#FF3B30]/25 flex items-center justify-between gap-2">
                    <span className="text-[12px] font-medium text-[#C81E1E] dark:text-[#FF6961]">
                      {pendingConfirm === "shutdown"
                        ? `Shut down ${device.name}?`
                        : pendingConfirm === "reboot"
                          ? `Reboot ${device.name}?`
                          : pendingConfirm === "force_reboot"
                            ? `Hard-reboot ${device.name} (SysRq)?`
                            : `Hard power-off ${device.name} (SysRq)?`}
                    </span>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        onClick={() => setPendingConfirm(null)}
                        className="px-2 py-1 text-[11.5px] rounded-[8px] text-[#636366] dark:text-[#D1D1D6] hover:bg-black/5 dark:hover:bg-white/10 cursor-pointer"
                      >
                        Cancel
                      </button>
                      <motion.button
                        whileTap={{ scale: 0.95 }}
                        onClick={() => triggerPower(pendingConfirm)}
                        className="px-2.5 py-1 text-[11.5px] font-medium rounded-[8px] bg-[#FF3B30] text-white hover:brightness-95 cursor-pointer"
                      >
                        Confirm
                      </motion.button>
                    </div>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </section>

          {/* Battery Card */}
          {device.battery && (
            <section className="p-3 rounded-[12px] apple-surface space-y-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-1.5 text-[12px] font-medium text-[#1C1C1E] dark:text-[#F5F5F7]">
                  {device.battery.status === "charging" ? (
                    <BatteryCharging className="w-4 h-4 text-[#34C759]" />
                  ) : (
                    <Battery className="w-4 h-4 text-[#8E8E93]" />
                  )}
                  <span>Battery</span>
                </div>
                <div className="flex items-center gap-1.5">
                  {device.battery.power_watts !== undefined &&
                    device.battery.power_watts > 0 && (
                      <span className="text-[11px] font-mono text-[#8E8E93]">
                        {device.battery.power_watts.toFixed(1)}W
                      </span>
                    )}
                  <span className="text-[13px] font-semibold font-mono text-[#1C1C1E] dark:text-[#F5F5F7]">
                    {device.battery.percent}%
                  </span>
                </div>
              </div>
              <div className="h-[5px] w-full rounded-full bg-black/[0.08] dark:bg-white/[0.1] overflow-hidden">
                <motion.div
                  initial={false}
                  animate={{ width: `${device.battery.percent}%` }}
                  transition={APPLE_SPRING}
                  className={`h-full rounded-full ${
                    device.battery.status === "charging"
                      ? "bg-[#34C759]"
                      : device.battery.percent <= 20
                        ? "bg-[#FF3B30]"
                        : "bg-[#1C1C1E] dark:bg-[#F5F5F7]"
                  }`}
                />
              </div>
              <div className="text-[11px] text-[#8E8E93] capitalize">
                {device.battery.status.replace("_", " ")}
              </div>
            </section>
          )}

          {/* Resources & Telemetry History Card */}
          <section className="p-3 rounded-[12px] apple-surface space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-[10.5px] font-semibold uppercase tracking-[0.06em] text-[#8E8E93]">
                {hasResourceMetrics ? "Resources" : "History"}
              </span>
              {device.footprint?.temp_celsius !== undefined && (
                <span
                  className={`flex items-center gap-1 text-[11px] font-mono ${
                    device.footprint.temp_celsius >= 80
                      ? "text-[#FF3B30]"
                      : device.footprint.temp_celsius >= 65
                        ? "text-[#FF9F0A]"
                        : "text-[#8E8E93]"
                  }`}
                >
                  <Thermometer className="w-3 h-3" />
                  {device.footprint.temp_celsius.toFixed(0)}°C
                </span>
              )}
            </div>

            {device.footprint?.cpu_percent !== undefined && (
              <ResourceBar
                icon={<Cpu className="w-3 h-3" />}
                label="CPU"
                percent={device.footprint.cpu_percent}
                value={`${device.footprint.cpu_percent.toFixed(0)}%${
                  device.footprint.load_avg_1m !== undefined
                    ? ` · ${device.footprint.load_avg_1m.toFixed(2)}`
                    : ""
                }`}
              />
            )}

            {device.footprint?.mem_used_mib !== undefined &&
              device.footprint.mem_total_mib !== undefined &&
              device.footprint.mem_total_mib > 0 && (
                <ResourceBar
                  icon={<MemoryStick className="w-3 h-3" />}
                  label="RAM"
                  percent={
                    (device.footprint.mem_used_mib /
                      device.footprint.mem_total_mib) *
                    100
                  }
                  value={`${(device.footprint.mem_used_mib / 1024).toFixed(1)} / ${(
                    device.footprint.mem_total_mib / 1024
                  ).toFixed(1)} GB`}
                />
              )}

            {device.footprint?.disk_used_gib !== undefined &&
              device.footprint.disk_total_gib !== undefined &&
              device.footprint.disk_total_gib > 0 && (
                <ResourceBar
                  icon={<HardDrive className="w-3 h-3" />}
                  label="Disk /"
                  percent={
                    (device.footprint.disk_used_gib /
                      device.footprint.disk_total_gib) *
                    100
                  }
                  value={`${device.footprint.disk_used_gib.toFixed(0)} / ${device.footprint.disk_total_gib.toFixed(0)} GB`}
                />
              )}

            <div
              className={
                hasResourceMetrics
                  ? "pt-2 border-t border-black/[0.05] dark:border-white/[0.06] space-y-2.5"
                  : "space-y-2.5"
              }
            >
              {/* Apple-style segmented history range picker */}
              <div
                role="group"
                aria-label="History time range"
                className="grid grid-cols-5 p-0.5 rounded-[9px] bg-black/[0.06] dark:bg-white/[0.07] border border-black/[0.04] dark:border-white/[0.06]"
              >
                {HISTORY_RANGES.map((range) => {
                  const active = range.hours === historyHours;
                  return (
                    <button
                      key={range.hours}
                      type="button"
                      aria-pressed={active}
                      onClick={() => onChangeHistoryHours?.(range.hours)}
                      className={`py-1 rounded-[7px] text-[10.5px] font-mono font-medium transition-all cursor-pointer ${
                        active
                          ? "bg-white dark:bg-[#3A3A3C] text-[#1C1C1E] dark:text-[#F5F5F7] shadow-[0_1px_3px_rgba(0,0,0,0.12),0_0.5px_1px_rgba(0,0,0,0.06)]"
                          : "text-[#636366] dark:text-[#AEAEB2] hover:text-[#1C1C1E] dark:hover:text-[#F5F5F7]"
                      }`}
                    >
                      {range.label}
                    </button>
                  );
                })}
              </div>

              {hasAnySparkline ? (
                <div className="grid grid-cols-2 gap-2.5">
                  {cpuSeries.length >= 2 && (
                    <Sparkline
                      label={`CPU ${rangeLabel}`}
                      values={cpuSeries}
                      minVal={0}
                      maxVal={100}
                      unit="%"
                      stroke="#34C759"
                    />
                  )}
                  {tempSeries.length >= 2 && (
                    <Sparkline
                      label={`Temp ${rangeLabel}`}
                      values={tempSeries}
                      unit="°C"
                      stroke="#FF9F0A"
                    />
                  )}
                  {ramSeries.length >= 2 && (
                    <Sparkline
                      label={`RAM ${rangeLabel}`}
                      values={ramSeries}
                      minVal={0}
                      maxVal={100}
                      unit="%"
                      stroke="#0A84FF"
                    />
                  )}
                  {batterySeries.length >= 2 && (
                    <Sparkline
                      label={`Battery ${rangeLabel}`}
                      values={batterySeries}
                      minVal={0}
                      maxVal={100}
                      unit="%"
                      stroke="#5E5CE6"
                    />
                  )}
                </div>
              ) : (
                <div className="py-1.5 text-center text-[11px] text-[#8E8E93]">
                  {historyLoading
                    ? `Loading ${rangeLabel} history...`
                    : `No ${rangeLabel} telemetry samples yet`}
                </div>
              )}
            </div>
          </section>

          {/* Properties Group (Apple Settings grouped card) */}
          <section className="space-y-1.5">
            <div className="px-0.5 text-[10.5px] font-semibold uppercase tracking-[0.06em] text-[#8E8E93]">
              Details
            </div>

            <div className="rounded-[12px] apple-surface divide-y divide-black/[0.045] dark:divide-white/[0.06] overflow-hidden">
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

              {device.network?.vpn_ip && (
                <PropertyRow
                  icon={<Shield className="w-3.5 h-3.5" />}
                  label="VPN IP"
                  value={device.network.vpn_ip}
                  mono
                  copyable
                  copied={copiedKey === "vpn"}
                  onCopy={() =>
                    device.network?.vpn_ip &&
                    handleCopy(
                      "vpn",
                      "VPN IP",
                      device.network.vpn_ip.split(" ")[0]
                    )
                  }
                />
              )}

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
                label="Agent"
                value={
                  device.footprint
                    ? `${formatRss(device.footprint.rss_kib)} · up ${formatUptime(
                        device.footprint.uptime_secs
                      )}`
                    : "—"
                }
                mono
              />

              {device.online && (
                <div className="flex items-center justify-between gap-2 py-2 px-3">
                  <div className="flex items-center gap-2 text-[12px] text-[#8E8E93]">
                    <ArrowUpCircle className="w-3.5 h-3.5" />
                    <span>Build</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {device.binary_sha256 && (
                      <span className="text-[11px] font-mono text-[#8E8E93]">
                        {device.binary_sha256.slice(0, 7)}
                      </span>
                    )}
                    {device.update_available ? (
                      <motion.button
                        whileTap={{ scale: 0.94 }}
                        disabled={busyAction !== null}
                        onClick={triggerUpdate}
                        className="px-2 py-0.5 rounded-full text-[10.5px] font-medium bg-[#FF9F0A]/15 text-[#B45309] dark:text-[#FF9F0A] border border-[#FF9F0A]/30 hover:bg-[#FF9F0A]/25 transition-colors cursor-pointer disabled:opacity-50"
                      >
                        {busyAction === "update" ? "Updating..." : "Update"}
                      </motion.button>
                    ) : (
                      <span className="px-2 py-0.5 rounded-full text-[10.5px] font-medium bg-[#34C759]/14 text-[#1E8E3E] dark:text-[#34C759]">
                        Up to date
                      </span>
                    )}
                  </div>
                </div>
              )}

              {device.cert_subject && (
                <div className="flex items-center justify-between gap-2 py-2 px-3">
                  <div className="flex items-center gap-2 text-[12px] text-[#8E8E93]">
                    {device.revoked ? (
                      <ShieldOff className="w-3.5 h-3.5 text-[#FF3B30]" />
                    ) : (
                      <ShieldCheck className="w-3.5 h-3.5 text-[#34C759]" />
                    )}
                    <span>mTLS Cert</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {device.revoked ? (
                      <>
                        <span className="px-2 py-0.5 rounded-full text-[10.5px] font-medium bg-[#FF3B30]/15 text-[#FF3B30]">
                          Revoked
                        </span>
                        <button
                          disabled={busyAction !== null}
                          onClick={triggerUnrevoke}
                          className="px-2 py-0.5 rounded-full text-[10.5px] font-medium bg-black/[0.06] dark:bg-white/[0.1] text-[#1C1C1E] dark:text-[#F5F5F7] hover:opacity-80 cursor-pointer"
                        >
                          Restore
                        </button>
                      </>
                    ) : (
                      <>
                        {certDaysLeft !== null && (
                          <span
                            className={`text-[11px] font-mono ${
                              certDaysLeft <= 3
                                ? "text-[#FF3B30]"
                                : certDaysLeft <= 7
                                  ? "text-[#FF9F0A]"
                                  : "text-[#8E8E93]"
                            }`}
                          >
                            {certDaysLeft <= 0 ? "Expired" : `${certDaysLeft}d left`}
                          </span>
                        )}
                        {pendingConfirm === "revoke" ? (
                          <span className="flex items-center gap-1">
                            <button
                              onClick={() => setPendingConfirm(null)}
                              className="px-1.5 py-0.5 rounded-[6px] text-[10.5px] text-[#8E8E93] hover:bg-black/5 dark:hover:bg-white/10 cursor-pointer"
                            >
                              Cancel
                            </button>
                            <button
                              disabled={busyAction !== null}
                              onClick={triggerRevoke}
                              className="px-2 py-0.5 rounded-[6px] text-[10.5px] font-medium bg-[#FF3B30] text-white cursor-pointer"
                            >
                              Revoke
                            </button>
                          </span>
                        ) : (
                          <button
                            onClick={() => setPendingConfirm("revoke")}
                            className="px-2 py-0.5 rounded-full text-[10.5px] font-medium text-[#8E8E93] hover:text-[#FF3B30] hover:bg-[#FF3B30]/10 transition-colors cursor-pointer"
                          >
                            Revoke
                          </button>
                        )}
                      </>
                    )}
                  </div>
                </div>
              )}

              <div className="flex items-center justify-between gap-2 py-2 px-3">
                <div className="flex items-center gap-2 text-[12px] text-[#8E8E93]">
                  <ArrowUpCircle className="w-3.5 h-3.5" />
                  <span>OTA Channel</span>
                </div>
                <button
                  onClick={() => onToggleCanary(device.id, !device.canary)}
                  title="Canary devices receive signed OTA updates first and must soak healthy before the rest of the fleet updates"
                  className={`px-2 py-0.5 rounded-full text-[10.5px] font-medium transition-colors cursor-pointer ${
                    device.canary
                      ? "bg-[#FF9F0A]/15 text-[#B45309] dark:text-[#FF9F0A] border border-[#FF9F0A]/30"
                      : "bg-black/[0.05] dark:bg-white/[0.08] text-[#636366] dark:text-[#AEAEB2]"
                  }`}
                >
                  {device.canary ? "Canary" : "Stable"}
                </button>
              </div>

              {device.model && (
                <PropertyRow
                  icon={<DeviceIcon kind={device.kind} className="w-3.5 h-3.5" />}
                  label="Hardware"
                  value={device.model}
                />
              )}

              <PropertyRow
                icon={<DeviceIcon kind={device.kind} className="w-3.5 h-3.5" />}
                label="System"
                value={
                  device.kernel
                    ? `${device.os} · ${device.kernel.split("-")[0]}`
                    : `${device.os} (${device.arch})`
                }
              />
            </div>
          </section>

          {/* Location Card */}
          <section className="p-3 rounded-[12px] apple-surface space-y-2.5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-1.5 text-[12px] font-medium text-[#1C1C1E] dark:text-[#F5F5F7]">
                <MapPin className="w-3.5 h-3.5 text-[#8E8E93]" />
                <span>Location</span>
              </div>
              {loc && (
                <span className="px-2 py-0.5 rounded-full text-[10px] font-medium bg-white/85 dark:bg-white/[0.1] border border-black/[0.06] dark:border-white/[0.08] text-[#636366] dark:text-[#D1D1D6]">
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
                  <div className="text-[12.5px] font-medium text-[#1C1C1E] dark:text-[#F5F5F7] group-hover:underline">
                    {loc.label}
                  </div>
                )}
                <div className="text-[11px] font-mono text-[#8E8E93] mt-0.5">
                  {loc.lat.toFixed(5)}, {loc.lng.toFixed(5)}
                  {loc.accuracy_m !== undefined && loc.source !== "manual" && (
                    <span className="ml-1.5 opacity-80">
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
              <p className="text-[11.5px] text-[#8E8E93]">
                No coordinates reported yet. Pin it manually or tap Locate.
              </p>
            )}

            {/* Outer card 12px - 12px p-3 -> inner buttons 8px concentric! */}
            <div className="space-y-1.5 pt-0.5">
              <div className="flex items-center gap-1.5">
                <motion.button
                  whileTap={{ scale: 0.97 }}
                  onClick={() => onStartPin(device)}
                  className={`flex-1 py-1.5 px-2.5 rounded-[8px] text-[11.5px] font-medium flex items-center justify-center gap-1.5 border transition-colors cursor-pointer ${
                    pinning
                      ? "bg-[#1C1C1E] text-white border-[#1C1C1E] dark:bg-[#F5F5F7] dark:text-[#1C1C1E]"
                      : "bg-white/90 dark:bg-white/[0.09] text-[#1C1C1E] dark:text-[#F5F5F7] border-black/[0.07] dark:border-white/[0.1] hover:bg-white dark:hover:bg-white/[0.14]"
                  }`}
                >
                  <Pin className="w-3.5 h-3.5" />
                  <span>{pinning ? "Click map to drop pin..." : "Pin on map"}</span>
                </motion.button>

                {device.pinned_location && (
                  <motion.button
                    whileTap={{ scale: 0.96 }}
                    onClick={() => onClearPin(device.id)}
                    title="Revert to automatic device location"
                    className="py-1.5 px-2.5 rounded-[8px] text-[11.5px] font-medium flex items-center gap-1 bg-white/90 dark:bg-white/[0.09] text-[#636366] dark:text-[#AEAEB2] border border-black/[0.07] dark:border-white/[0.1] hover:text-[#1C1C1E] dark:hover:text-white transition-colors cursor-pointer"
                  >
                    <PinOff className="w-3.5 h-3.5" />
                    <span>Auto</span>
                  </motion.button>
                )}
              </div>

              <div className="flex items-center gap-1.5">
                {hasTrail ? (
                  <>
                    <motion.button
                      whileTap={{ scale: 0.97 }}
                      type="button"
                      aria-pressed={showTrail}
                      onClick={() => onToggleTrail?.()}
                      title={
                        showTrail
                          ? `Hide ${rangeLabel} location trail (${trailPoints.length} stops)`
                          : `Show ${rangeLabel} location trail (${trailPoints.length} stops)`
                      }
                      className={`flex-1 py-1.5 px-2.5 rounded-[8px] text-[11.5px] font-medium flex items-center justify-center gap-1.5 border transition-colors cursor-pointer ${
                        showTrail
                          ? "bg-[#1C1C1E] text-white border-[#1C1C1E] dark:bg-[#F5F5F7] dark:text-[#1C1C1E]"
                          : "bg-white/90 dark:bg-white/[0.09] text-[#1C1C1E] dark:text-[#F5F5F7] border-black/[0.07] dark:border-white/[0.1] hover:bg-white dark:hover:bg-white/[0.14]"
                      }`}
                    >
                      <Route className="w-3.5 h-3.5 shrink-0" />
                      <span className="truncate">
                        Trail · {formatDistance(trailDistance)}
                      </span>
                    </motion.button>

                    {showTrail && (
                      <motion.button
                        whileTap={{ scale: 0.96 }}
                        type="button"
                        onClick={() => onFitTrail?.()}
                        title="Fit entire trail on map"
                        aria-label="Fit entire trail on map"
                        className="py-1.5 px-2.5 rounded-[8px] text-[11.5px] font-medium flex items-center gap-1 bg-white/90 dark:bg-white/[0.09] text-[#636366] dark:text-[#AEAEB2] border border-black/[0.07] dark:border-white/[0.1] hover:text-[#1C1C1E] dark:hover:text-white transition-colors cursor-pointer shrink-0"
                      >
                        <Maximize2 className="w-3.5 h-3.5" />
                        <span>Fit</span>
                      </motion.button>
                    )}
                  </>
                ) : (
                  <button
                    type="button"
                    disabled
                    className="flex-1 py-1.5 px-2.5 rounded-[8px] text-[11.5px] font-medium flex items-center justify-center gap-1.5 border border-black/[0.05] dark:border-white/[0.07] bg-black/[0.025] dark:bg-white/[0.03] text-[#8E8E93] cursor-default"
                  >
                    <Route className="w-3.5 h-3.5 shrink-0 opacity-60" />
                    <span>
                      {historyLoading
                        ? "Loading trail..."
                        : `Stationary (${rangeLabel})`}
                    </span>
                  </button>
                )}
              </div>
            </div>
          </section>
        </div>

        {/* Footer */}
        <div className="px-4 py-2.5 border-t border-black/[0.055] dark:border-white/[0.07] bg-black/[0.02] dark:bg-white/[0.02] flex items-center justify-between gap-2">
          <span className="text-[10.5px] font-mono text-[#8E8E93] truncate">
            {device.id}
          </span>

          {pendingConfirm === "delete" ? (
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                onClick={() => setPendingConfirm(null)}
                className="px-2 py-0.5 text-[11px] rounded-[7px] text-[#8E8E93] hover:bg-black/5 dark:hover:bg-white/10 cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={triggerDelete}
                className="px-2.5 py-0.5 text-[11px] font-medium rounded-[7px] bg-[#FF3B30] text-white hover:brightness-95 cursor-pointer"
              >
                Remove
              </button>
            </div>
          ) : (
            <button
              onClick={() => setPendingConfirm("delete")}
              className="flex items-center gap-1 text-[11px] text-[#8E8E93] hover:text-[#FF3B30] transition-colors cursor-pointer"
            >
              <Trash2 className="w-3 h-3" />
              <span>Remove</span>
            </button>
          )}
        </div>
      </motion.div>
    </motion.aside>
  );
});

function Sparkline({
  label,
  values,
  minVal,
  maxVal,
  unit,
  stroke,
}: {
  label: string;
  values: number[];
  minVal?: number;
  maxVal?: number;
  unit: string;
  stroke: string;
}) {
  let lo = minVal ?? Infinity;
  let hi = maxVal ?? -Infinity;
  if (minVal === undefined || maxVal === undefined) {
    for (const v of values) {
      if (minVal === undefined && v < lo) lo = v;
      if (maxVal === undefined && v > hi) hi = v;
    }
  }
  if (!Number.isFinite(lo)) lo = 0;
  if (!Number.isFinite(hi) || hi < lo + 1) hi = lo + 1;
  const w = 136;
  const h = 28;
  const step = values.length > 1 ? w / (values.length - 1) : w;
  const pts = values
    .map((v, i) => {
      const x = (i * step).toFixed(1);
      const y = (h - 2 - ((v - lo) / (hi - lo)) * (h - 4)).toFixed(1);
      return `${x},${y}`;
    })
    .join(" ");
  const latest = values[values.length - 1];

  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between text-[10.5px] text-[#8E8E93]">
        <span>{label}</span>
        <span className="font-mono text-[#1C1C1E] dark:text-[#E5E5EA]">
          {latest.toFixed(0)}
          {unit}
        </span>
      </div>
      <svg
        viewBox={`0 0 ${w} ${h}`}
        className="w-full h-7 overflow-visible"
        preserveAspectRatio="none"
      >
        <polyline
          fill="none"
          stroke={stroke}
          strokeWidth="1.6"
          strokeLinecap="round"
          strokeLinejoin="round"
          points={pts}
        />
      </svg>
    </div>
  );
}

function ResourceBar({
  icon,
  label,
  percent,
  value,
}: {
  icon: React.ReactNode;
  label: string;
  percent: number;
  value: string;
}) {
  const clamped = Math.max(0, Math.min(100, percent));
  const barColor =
    clamped >= 90
      ? "bg-[#FF3B30]"
      : clamped >= 75
        ? "bg-[#FF9F0A]"
        : "bg-[#1C1C1E] dark:bg-[#F5F5F7]";

  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between text-[11.5px]">
        <span className="flex items-center gap-1.5 text-[#8E8E93]">
          {icon}
          <span>{label}</span>
        </span>
        <span className="font-mono text-[11px] text-[#1C1C1E] dark:text-[#E5E5EA]">
          {value}
        </span>
      </div>
      <div className="h-[4px] w-full rounded-full bg-black/[0.08] dark:bg-white/[0.1] overflow-hidden">
        <motion.div
          initial={false}
          animate={{ width: `${clamped}%` }}
          transition={APPLE_SPRING}
          className={`h-full rounded-full ${barColor}`}
        />
      </div>
    </div>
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
        ? "bg-[#FF3B30] text-white border-[#FF3B30]"
        : "apple-surface text-[#FF3B30] hover:bg-[#FF3B30]/[0.09] hover:border-[#FF3B30]/25"
      : active
        ? "bg-[#1C1C1E] text-white border-[#1C1C1E] dark:bg-[#F5F5F7] dark:text-[#1C1C1E]"
        : "apple-surface text-[#1C1C1E] dark:text-[#F5F5F7] hover:bg-black/[0.075] dark:hover:bg-white/[0.11]";

  return (
    <motion.button
      whileTap={{ scale: 0.94 }}
      disabled={busy}
      onClick={onClick}
      className={`py-2.5 px-1 rounded-[12px] border flex flex-col items-center justify-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50 ${base}`}
    >
      <span className={busy ? "animate-spin" : ""}>{icon}</span>
      <span className="text-[10.5px] font-medium leading-none tracking-[-0.01em]">
        {label}
      </span>
    </motion.button>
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
    <div className="flex items-center justify-between gap-3 py-2 px-3 hover:bg-black/[0.025] dark:hover:bg-white/[0.03] transition-colors">
      <div className="flex items-center gap-2 text-[12px] text-[#8E8E93] shrink-0">
        {icon}
        <span>{label}</span>
      </div>

      {copyable ? (
        <button
          onClick={onCopy}
          title={`Copy ${label}`}
          className={`flex items-center gap-1.5 text-[12px] text-[#1C1C1E] dark:text-[#F5F5F7] truncate hover:opacity-75 transition-opacity cursor-pointer ${
            mono ? "font-mono" : ""
          }`}
        >
          <span className="truncate">{value}</span>
          {copied ? (
            <Check className="w-3 h-3 text-[#34C759] shrink-0" />
          ) : (
            <Copy className="w-3 h-3 opacity-40 shrink-0" />
          )}
        </button>
      ) : (
        <span
          className={`text-[12px] text-[#1C1C1E] dark:text-[#F5F5F7] truncate text-right ${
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
