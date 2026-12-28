import { memo, useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Battery,
  BatteryCharging,
  ChevronLeft,
  ChevronRight,
  Clock,
  EthernetPort,
  Moon,
  Plus,
  Search,
  Sun,
  Wifi,
  Zap,
} from "lucide-react";
import type { DeviceRecord, HealthInfo } from "../types";
import { formatRelativeTime, formatRss, isDeviceEffectivelyOnline } from "../utils";
import { DeviceIcon } from "./DeviceIcon";

type FilterTab = "all" | "online" | "offline";

const APPLE_SPRING = {
  type: "spring" as const,
  stiffness: 420,
  damping: 36,
  mass: 0.85,
};

interface SidebarProps {
  devices: DeviceRecord[];
  selectedId: string | null;
  connected: boolean;
  health: HealthInfo | null;
  dark: boolean;
  collapsed: boolean;
  nowMs: number;
  onSelect: (id: string) => void;
  onToggleCollapse: (next: boolean) => void;
  onToggleTheme: () => void;
  onOpenAdd: () => void;
  onOpenAudit: () => void;
}

export const Sidebar = memo(function Sidebar({
  devices,
  selectedId,
  connected,
  health,
  dark,
  collapsed,
  nowMs,
  onSelect,
  onToggleCollapse,
  onToggleTheme,
  onOpenAdd,
  onOpenAudit,
}: SidebarProps) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<FilterTab>("all");

  const onlineCount = useMemo(
    () => devices.filter((d) => isDeviceEffectivelyOnline(d, connected)).length,
    [devices, connected]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return devices.filter((d) => {
      const online = isDeviceEffectivelyOnline(d, connected);
      if (filter === "online" && !online) return false;
      if (filter === "offline" && online) return false;
      if (!q) return true;
      return (
        d.name.toLowerCase().includes(q) ||
        d.hostname.toLowerCase().includes(q) ||
        d.network?.local_ip.toLowerCase().includes(q) ||
        d.network?.ssid?.toLowerCase().includes(q) ||
        d.os.toLowerCase().includes(q)
      );
    });
  }, [devices, filter, query, connected]);

  return (
    <div className="fixed top-4 left-4 bottom-4 z-30 flex items-start pointer-events-none">
      <AnimatePresence mode="wait" initial={false}>
        {collapsed ? (
          <motion.button
            key="expand-btn"
            initial={{ opacity: 0, x: -14, scale: 0.96 }}
            animate={{ opacity: 1, x: 0, scale: 1 }}
            exit={{ opacity: 0, x: -14, scale: 0.96 }}
            whileTap={{ scale: 0.97 }}
            transition={APPLE_SPRING}
            onClick={() => onToggleCollapse(false)}
            className="pointer-events-auto apple-glass flex items-center gap-2.5 px-4 py-2.5 rounded-full text-[#1C1C1E] dark:text-[#F5F5F7] hover:brightness-[0.98] dark:hover:brightness-110 transition-all cursor-pointer"
          >
            <span
              className={`w-2 h-2 rounded-full ${
                connected ? "bg-[#34C759]" : "bg-[#FF9F0A] animate-pulse"
              }`}
            />
            <span className="text-[13px] font-medium tracking-[-0.01em]">
              Devices ({onlineCount}/{devices.length})
            </span>
            <ChevronRight className="w-4 h-4 text-[#8E8E93]" />
          </motion.button>
        ) : (
          <motion.aside
            key="sidebar-panel"
            initial={{ opacity: 0, x: -24, scale: 0.98 }}
            animate={{ opacity: 1, x: 0, scale: 1 }}
            exit={{ opacity: 0, x: -24, scale: 0.98 }}
            transition={APPLE_SPRING}
            className="pointer-events-auto apple-glass w-[332px] max-w-[calc(100vw-2rem)] max-h-full flex flex-col rounded-[22px] overflow-hidden"
          >
            {/* Header */}
            <div className="px-4 pt-3.5 pb-3 flex items-center justify-between border-b border-black/[0.055] dark:border-white/[0.07]">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-[10px] bg-[#1C1C1E] dark:bg-[#F5F5F7] text-white dark:text-[#1C1C1E] flex items-center justify-center shadow-xs">
                  <Zap className="w-4 h-4" strokeWidth={2.2} />
                </div>
                <div>
                  <h1 className="text-[14.5px] font-semibold tracking-[-0.02em] text-[#1C1C1E] dark:text-[#F5F5F7] leading-tight">
                    Control
                  </h1>
                  <div className="flex items-center gap-1.5 text-[11px] text-[#8E8E93]">
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${
                        connected
                          ? "bg-[#34C759]"
                          : "bg-[#FF9F0A] animate-pulse"
                      }`}
                    />
                    <span>
                      {connected
                        ? `${onlineCount} of ${devices.length} online`
                        : "Reconnecting (stale)..."}
                    </span>
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-0.5">
                <motion.button
                  whileTap={{ scale: 0.9 }}
                  onClick={onOpenAudit}
                  title="Audit log"
                  className="p-1.5 rounded-[9px] text-[#636366] dark:text-[#AEAEB2] hover:bg-black/[0.05] dark:hover:bg-white/[0.08] transition-colors cursor-pointer"
                >
                  <Clock className="w-4 h-4" />
                </motion.button>
                <motion.button
                  whileTap={{ scale: 0.9 }}
                  onClick={onOpenAdd}
                  title="Enroll a device"
                  className="p-1.5 rounded-[9px] text-[#636366] dark:text-[#AEAEB2] hover:bg-black/[0.05] dark:hover:bg-white/[0.08] transition-colors cursor-pointer"
                >
                  <Plus className="w-4 h-4" />
                </motion.button>
                <motion.button
                  whileTap={{ scale: 0.9 }}
                  onClick={onToggleTheme}
                  title={dark ? "Switch to light mode" : "Switch to dark mode"}
                  className="p-1.5 rounded-[9px] text-[#636366] dark:text-[#AEAEB2] hover:bg-black/[0.05] dark:hover:bg-white/[0.08] transition-colors cursor-pointer"
                >
                  {dark ? (
                    <Sun className="w-4 h-4" />
                  ) : (
                    <Moon className="w-4 h-4" />
                  )}
                </motion.button>
                <motion.button
                  whileTap={{ scale: 0.9 }}
                  onClick={() => onToggleCollapse(true)}
                  title="Collapse sidebar"
                  className="p-1.5 rounded-[9px] text-[#636366] dark:text-[#AEAEB2] hover:bg-black/[0.05] dark:hover:bg-white/[0.08] transition-colors cursor-pointer"
                >
                  <ChevronLeft className="w-4 h-4" />
                </motion.button>
              </div>
            </div>

            {/* Search + Concentric Apple Segmented Control */}
            <div className="px-3 pt-3 pb-2.5 space-y-2.5">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-[#8E8E93] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search devices, IP, Wi-Fi..."
                  className="w-full pl-8.5 pr-3 py-[7px] text-[12.5px] rounded-[10px] bg-black/[0.045] dark:bg-white/[0.07] border border-transparent focus:border-black/[0.12] dark:focus:border-white/[0.18] focus:bg-white/80 dark:focus:bg-white/[0.1] text-[#1C1C1E] dark:text-[#F5F5F7] placeholder:text-[#8E8E93] outline-none transition-all"
                />
              </div>

              {/* Outer radius 10px, padding 3px -> inner thumb 7px (concentric!) */}
              <div className="grid grid-cols-3 p-[3px] rounded-[10px] bg-black/[0.05] dark:bg-white/[0.075]">
                {(["all", "online", "offline"] as FilterTab[]).map((tab) => {
                  const active = filter === tab;
                  const count =
                    tab === "all"
                      ? devices.length
                      : tab === "online"
                        ? onlineCount
                        : devices.length - onlineCount;
                  return (
                    <button
                      key={tab}
                      onClick={() => setFilter(tab)}
                      className={`relative py-[5px] text-[11.5px] font-medium tracking-[-0.01em] rounded-[7px] transition-colors cursor-pointer ${
                        active
                          ? "text-[#1C1C1E] dark:text-[#F5F5F7]"
                          : "text-[#636366] dark:text-[#98989D] hover:text-[#1C1C1E] dark:hover:text-[#F5F5F7]"
                      }`}
                    >
                      {active && (
                        <motion.span
                          layoutId="sidebar-filter-pill"
                          transition={{
                            type: "spring",
                            stiffness: 500,
                            damping: 36,
                          }}
                          className="absolute inset-0 rounded-[7px] bg-white dark:bg-[#3A3A3C] shadow-[0_1px_3px_rgba(0,0,0,0.12),0_0.5px_1px_rgba(0,0,0,0.06)]"
                        />
                      )}
                      <span className="relative z-10 capitalize">
                        {tab}{" "}
                        <span className="opacity-55 font-mono text-[10.5px]">
                          {count}
                        </span>
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Device List (outer panel 22px - 10px padding = 12px concentric row radius!) */}
            <div className="flex-1 overflow-y-auto apple-scroll px-2.5 pb-2.5 space-y-0.5">
              {filtered.length === 0 ? (
                <div className="px-4 py-10 text-center">
                  <p className="text-[13px] font-medium text-[#1C1C1E] dark:text-[#E5E5EA]">
                    {devices.length === 0
                      ? "No devices enrolled yet"
                      : "No matching devices"}
                  </p>
                  <p className="mt-1 text-[11.5px] text-[#8E8E93]">
                    {devices.length === 0
                      ? "Enroll any Linux machine with a step-ca token to see it live."
                      : "Try clearing your search filter."}
                  </p>
                  {devices.length === 0 && (
                    <motion.button
                      whileTap={{ scale: 0.96 }}
                      onClick={onOpenAdd}
                      className="mt-3.5 px-3.5 py-1.5 text-[12px] font-medium rounded-full bg-[#1C1C1E] dark:bg-[#F5F5F7] text-white dark:text-[#1C1C1E] hover:opacity-90 transition-opacity cursor-pointer"
                    >
                      Enroll first device
                    </motion.button>
                  )}
                </div>
              ) : (
                filtered.map((device) => {
                  const isSelected = device.id === selectedId;
                  return (
                    <motion.button
                      key={device.id}
                      layout="position"
                      whileTap={{ scale: 0.985 }}
                      onClick={() => onSelect(device.id)}
                      className="relative w-full text-left px-2.5 py-2.5 rounded-[12px] flex items-center gap-3 cursor-pointer group transition-colors"
                    >
                      {isSelected ? (
                        <motion.span
                          layoutId="sidebar-selected-bg"
                          transition={{
                            type: "spring",
                            stiffness: 460,
                            damping: 36,
                          }}
                          className="absolute inset-0 rounded-[12px] bg-black/[0.065] dark:bg-white/[0.11] border border-black/[0.05] dark:border-white/[0.08]"
                        />
                      ) : (
                        <span className="absolute inset-0 rounded-[12px] bg-transparent group-hover:bg-black/[0.035] dark:group-hover:bg-white/[0.05] transition-colors" />
                      )}

                      <div
                        className={`relative z-10 w-9 h-9 rounded-[10px] flex items-center justify-center shrink-0 border transition-colors ${
                          isDeviceEffectivelyOnline(device, connected)
                            ? "bg-white/95 dark:bg-[#2C2C2E] border-black/[0.07] dark:border-white/[0.1] text-[#1C1C1E] dark:text-[#F5F5F7] shadow-[0_1px_2px_rgba(0,0,0,0.05)]"
                            : "bg-black/[0.03] dark:bg-white/[0.04] border-black/[0.05] dark:border-white/[0.06] text-[#8E8E93]"
                        }`}
                      >
                        <DeviceIcon kind={device.kind} className="w-4 h-4" />
                        <span
                          className={`absolute -top-0.5 -right-0.5 w-2.5 h-2.5 rounded-full ring-2 ring-white dark:ring-[#1C1C1E] ${
                            !connected
                              ? "bg-[#FF9F0A]"
                              : device.online
                                ? "bg-[#34C759]"
                                : "bg-[#C7C7CC] dark:bg-[#636366]"
                          }`}
                        />
                      </div>

                      <div className="relative z-10 min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[13px] font-medium tracking-[-0.01em] text-[#1C1C1E] dark:text-[#F5F5F7] truncate">
                            {device.name}
                          </span>
                          {device.battery && (
                            <span className="flex items-center gap-0.5 text-[11px] font-mono text-[#636366] dark:text-[#98989D] shrink-0">
                              {device.battery.status === "charging" ? (
                                <BatteryCharging className="w-3.5 h-3.5 text-[#34C759]" />
                              ) : (
                                <Battery
                                  className={`w-3.5 h-3.5 ${
                                    device.battery.percent <= 20
                                      ? "text-[#FF3B30]"
                                      : ""
                                  }`}
                                />
                              )}
                              {device.battery.percent}%
                            </span>
                          )}
                        </div>

                        <div className="mt-0.5 flex items-center justify-between gap-2 text-[11px] text-[#8E8E93]">
                          <span className="flex items-center gap-1 truncate">
                            {device.network?.connection_kind === "wifi" ? (
                              <Wifi className="w-3 h-3 shrink-0 opacity-80" />
                            ) : (
                              <EthernetPort className="w-3 h-3 shrink-0 opacity-80" />
                            )}
                            <span className="truncate">
                              {device.network?.ssid ??
                                device.network?.local_ip ??
                                "No network"}
                            </span>
                          </span>
                          <span className="shrink-0 text-[10.5px]">
                            {!connected
                              ? "Stale"
                              : device.online
                                ? device.footprint?.cpu_percent !== undefined
                                  ? `${Math.round(device.footprint.cpu_percent)}% CPU`
                                  : "Live"
                                : formatRelativeTime(device.last_seen, nowMs)}
                          </span>
                        </div>
                      </div>
                    </motion.button>
                  );
                })
              )}
            </div>

            {/* Subtle Footer */}
            <div className="px-4 py-2.5 border-t border-black/[0.055] dark:border-white/[0.07] bg-black/[0.02] dark:bg-white/[0.02] flex items-center justify-between text-[10.5px] text-[#8E8E93]">
              <span className="font-mono">
                API {health ? formatRss(health.server_rss_kib) : "—"}
              </span>
              <span>mTLS Stream · v{health?.version ?? "0.1.0"}</span>
            </div>
          </motion.aside>
        )}
      </AnimatePresence>
    </div>
  );
});
