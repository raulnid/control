import { useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Battery,
  BatteryCharging,
  ChevronLeft,
  ChevronRight,
  EthernetPort,
  Moon,
  Plus,
  Search,
  Sun,
  Wifi,
  Zap,
} from "lucide-react";
import type { DeviceRecord, HealthInfo } from "../types";
import { formatRelativeTime, formatRss } from "../utils";
import { DeviceIcon } from "./DeviceIcon";

type FilterTab = "all" | "online" | "offline";

interface SidebarProps {
  devices: DeviceRecord[];
  selectedId: string | null;
  connected: boolean;
  health: HealthInfo | null;
  dark: boolean;
  nowMs: number;
  onSelect: (id: string) => void;
  onToggleTheme: () => void;
  onOpenAdd: () => void;
}

export function Sidebar({
  devices,
  selectedId,
  connected,
  health,
  dark,
  nowMs,
  onSelect,
  onToggleTheme,
  onOpenAdd,
}: SidebarProps) {
  const [collapsed, setCollapsed] = useState(false);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<FilterTab>("all");

  const onlineCount = useMemo(
    () => devices.filter((d) => d.online).length,
    [devices]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return devices.filter((d) => {
      if (filter === "online" && !d.online) return false;
      if (filter === "offline" && d.online) return false;
      if (!q) return true;
      return (
        d.name.toLowerCase().includes(q) ||
        d.hostname.toLowerCase().includes(q) ||
        d.network?.local_ip.toLowerCase().includes(q) ||
        d.network?.ssid?.toLowerCase().includes(q) ||
        d.os.toLowerCase().includes(q)
      );
    });
  }, [devices, filter, query]);

  return (
    <div className="fixed top-4 left-4 bottom-4 z-30 flex items-start pointer-events-none">
      <AnimatePresence mode="wait" initial={false}>
        {collapsed ? (
          <motion.button
            key="expand-btn"
            initial={{ opacity: 0, x: -12, scale: 0.96 }}
            animate={{ opacity: 1, x: 0, scale: 1 }}
            exit={{ opacity: 0, x: -12, scale: 0.96 }}
            transition={{ type: "spring", stiffness: 420, damping: 32 }}
            onClick={() => setCollapsed(false)}
            className="pointer-events-auto flex items-center gap-2.5 px-3.5 py-2.5 rounded-2xl bg-white/92 dark:bg-[#202020]/92 backdrop-blur-xl border border-[#E6E5E0] dark:border-[#2F2F2D] shadow-[0_8px_30px_rgba(0,0,0,0.08)] dark:shadow-[0_8px_30px_rgba(0,0,0,0.45)] text-[#1F1F1D] dark:text-[#ECECEB] hover:bg-white dark:hover:bg-[#262624] transition-colors cursor-pointer"
          >
            <span
              className={`w-2 h-2 rounded-full ${
                connected ? "bg-emerald-500" : "bg-amber-400 animate-pulse"
              }`}
            />
            <span className="text-[13px] font-medium">
              Devices ({onlineCount}/{devices.length})
            </span>
            <ChevronRight className="w-4 h-4 text-[#787774]" />
          </motion.button>
        ) : (
          <motion.aside
            key="sidebar-panel"
            initial={{ opacity: 0, x: -24, scale: 0.98 }}
            animate={{ opacity: 1, x: 0, scale: 1 }}
            exit={{ opacity: 0, x: -24, scale: 0.98 }}
            transition={{ type: "spring", stiffness: 360, damping: 32 }}
            className="pointer-events-auto w-[332px] max-w-[calc(100vw-2rem)] max-h-full flex flex-col rounded-2xl bg-white/92 dark:bg-[#202020]/92 backdrop-blur-xl border border-[#E6E5E0] dark:border-[#2F2F2D] shadow-[0_12px_40px_rgba(15,15,15,0.08)] dark:shadow-[0_12px_40px_rgba(0,0,0,0.45)] overflow-hidden"
          >
            {/* Header */}
            <div className="px-4 pt-3.5 pb-3 flex items-center justify-between border-b border-[#EFEFED] dark:border-[#2A2A28]">
              <div className="flex items-center gap-2.5">
                <div className="w-7 h-7 rounded-lg bg-[#1F1F1D] dark:bg-[#EFEFED] text-white dark:text-[#191919] flex items-center justify-center shadow-xs">
                  <Zap className="w-3.5 h-3.5" strokeWidth={2.2} />
                </div>
                <div>
                  <h1 className="text-[14px] font-semibold tracking-[-0.015em] text-[#1F1F1D] dark:text-[#EFEFED] leading-tight">
                    Control
                  </h1>
                  <div className="flex items-center gap-1.5 text-[11px] text-[#787774] dark:text-[#9B9A97]">
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${
                        connected
                          ? "bg-emerald-500"
                          : "bg-amber-400 animate-pulse"
                      }`}
                    />
                    <span>
                      {connected
                        ? `${onlineCount} of ${devices.length} online`
                        : "Reconnecting stream..."}
                    </span>
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-1">
                <button
                  onClick={onOpenAdd}
                  title="Connect a device"
                  className="p-1.5 rounded-lg text-[#555450] dark:text-[#A8A7A3] hover:bg-[#F1F1EE] dark:hover:bg-[#2C2C2A] transition-colors cursor-pointer"
                >
                  <Plus className="w-4 h-4" />
                </button>
                <button
                  onClick={onToggleTheme}
                  title={dark ? "Switch to light mode" : "Switch to dark mode"}
                  className="p-1.5 rounded-lg text-[#555450] dark:text-[#A8A7A3] hover:bg-[#F1F1EE] dark:hover:bg-[#2C2C2A] transition-colors cursor-pointer"
                >
                  {dark ? (
                    <Sun className="w-4 h-4" />
                  ) : (
                    <Moon className="w-4 h-4" />
                  )}
                </button>
                <button
                  onClick={() => setCollapsed(true)}
                  title="Collapse sidebar"
                  className="p-1.5 rounded-lg text-[#555450] dark:text-[#A8A7A3] hover:bg-[#F1F1EE] dark:hover:bg-[#2C2C2A] transition-colors cursor-pointer"
                >
                  <ChevronLeft className="w-4 h-4" />
                </button>
              </div>
            </div>

            {/* Search + Filter */}
            <div className="px-3.5 pt-3 pb-2.5 space-y-2.5">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-[#9B9A97] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search name, IP, Wi-Fi..."
                  className="w-full pl-8 pr-3 py-1.5 text-[12.5px] rounded-lg bg-[#F7F7F5] dark:bg-[#272725] border border-transparent focus:border-[#D4D3CE] dark:focus:border-[#42423E] text-[#1F1F1D] dark:text-[#EFEFED] placeholder:text-[#9B9A97] outline-none transition-colors"
                />
              </div>

              <div className="grid grid-cols-3 p-0.5 rounded-lg bg-[#F4F4F1] dark:bg-[#262624]">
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
                      className={`relative py-1 text-[11.5px] font-medium rounded-md transition-colors cursor-pointer ${
                        active
                          ? "text-[#1F1F1D] dark:text-[#EFEFED]"
                          : "text-[#787774] dark:text-[#9B9A97] hover:text-[#37352F] dark:hover:text-[#D5D5D2]"
                      }`}
                    >
                      {active && (
                        <motion.span
                          layoutId="sidebar-filter-pill"
                          transition={{
                            type: "spring",
                            stiffness: 460,
                            damping: 34,
                          }}
                          className="absolute inset-0 rounded-md bg-white dark:bg-[#32322F] shadow-xs"
                        />
                      )}
                      <span className="relative z-10 capitalize">
                        {tab}{" "}
                        <span className="opacity-60 font-mono text-[10.5px]">
                          {count}
                        </span>
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Device List */}
            <div className="flex-1 overflow-y-auto notion-scroll px-2.5 pb-2.5 space-y-1">
              {filtered.length === 0 ? (
                <div className="px-4 py-10 text-center">
                  <p className="text-[13px] font-medium text-[#37352F] dark:text-[#D5D5D2]">
                    {devices.length === 0
                      ? "No devices connected yet"
                      : "No matching devices"}
                  </p>
                  <p className="mt-1 text-[11.5px] text-[#787774] dark:text-[#8E8D89]">
                    {devices.length === 0
                      ? "Start control-agent on any Linux machine to see it appear live."
                      : "Try clearing your search filter."}
                  </p>
                  {devices.length === 0 && (
                    <button
                      onClick={onOpenAdd}
                      className="mt-3 px-3 py-1.5 text-[12px] font-medium rounded-lg bg-[#1F1F1D] dark:bg-[#EFEFED] text-white dark:text-[#191919] hover:opacity-90 transition-opacity cursor-pointer"
                    >
                      Add first device
                    </button>
                  )}
                </div>
              ) : (
                filtered.map((device) => {
                  const isSelected = device.id === selectedId;
                  return (
                    <motion.button
                      key={device.id}
                      layout="position"
                      onClick={() => onSelect(device.id)}
                      className={`w-full text-left px-2.5 py-2.5 rounded-xl transition-all duration-150 flex items-center gap-3 cursor-pointer border ${
                        isSelected
                          ? "bg-[#F2F2EF] dark:bg-[#2C2C2A] border-[#E0DFDA] dark:border-[#3D3D3A]"
                          : "bg-transparent border-transparent hover:bg-[#F7F7F5] dark:hover:bg-[#272725]"
                      }`}
                    >
                      <div
                        className={`relative w-9 h-9 rounded-xl flex items-center justify-center shrink-0 border ${
                          device.online
                            ? "bg-white dark:bg-[#232321] border-[#E6E5E0] dark:border-[#363633] text-[#1F1F1D] dark:text-[#EFEFED]"
                            : "bg-[#F7F7F5] dark:bg-[#242422] border-[#ECECE8] dark:border-[#2F2F2D] text-[#9B9A97]"
                        }`}
                      >
                        <DeviceIcon kind={device.kind} className="w-4 h-4" />
                        <span
                          className={`absolute -top-0.5 -right-0.5 w-2.5 h-2.5 rounded-full ring-2 ring-white dark:ring-[#202020] ${
                            device.online
                              ? "bg-emerald-500"
                              : "bg-stone-300 dark:bg-stone-600"
                          }`}
                        />
                      </div>

                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[13px] font-medium text-[#1F1F1D] dark:text-[#EFEFED] truncate">
                            {device.name}
                          </span>
                          {device.battery && (
                            <span className="flex items-center gap-0.5 text-[11px] font-mono text-[#787774] dark:text-[#9B9A97] shrink-0">
                              {device.battery.status === "charging" ? (
                                <BatteryCharging className="w-3.5 h-3.5 text-emerald-500" />
                              ) : (
                                <Battery
                                  className={`w-3.5 h-3.5 ${
                                    device.battery.percent <= 20
                                      ? "text-rose-500"
                                      : ""
                                  }`}
                                />
                              )}
                              {device.battery.percent}%
                            </span>
                          )}
                        </div>

                        <div className="mt-0.5 flex items-center justify-between gap-2 text-[11px] text-[#787774] dark:text-[#8F8E8A]">
                          <span className="flex items-center gap-1 truncate">
                            {device.network?.connection_kind === "wifi" ? (
                              <Wifi className="w-3 h-3 shrink-0 opacity-75" />
                            ) : (
                              <EthernetPort className="w-3 h-3 shrink-0 opacity-75" />
                            )}
                            <span className="truncate">
                              {device.network?.ssid ??
                                device.network?.local_ip ??
                                "No network"}
                            </span>
                          </span>
                          <span className="shrink-0 text-[10.5px] opacity-80">
                            {device.online
                              ? "Live"
                              : formatRelativeTime(device.last_seen, nowMs)}
                          </span>
                        </div>
                      </div>
                    </motion.button>
                  );
                })
              )}
            </div>

            {/* Subtle Footprint Footer */}
            <div className="px-4 py-2 border-t border-[#EFEFED] dark:border-[#2A2A28] bg-[#FAFAF8]/70 dark:bg-[#1C1C1B]/70 flex items-center justify-between text-[10.5px] text-[#8E8D89]">
              <span className="font-mono">
                API {health ? formatRss(health.server_rss_kib) : "—"}
              </span>
              <span>HTTP Streaming · v{health?.version ?? "0.1.0"}</span>
            </div>
          </motion.aside>
        )}
      </AnimatePresence>
    </div>
  );
}
