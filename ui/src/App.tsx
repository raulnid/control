import { useCallback, useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { Pin, X } from "lucide-react";
import {
  deleteDevice,
  eventsUrl,
  fetchHealth,
  locateDevice,
  patchDevice,
  revokeDeviceCert,
  sendPowerCommand,
  triggerAgentUpdate,
  unrevokeDeviceCert,
} from "./api";
import { AddDeviceModal } from "./components/AddDeviceModal";
import { AuditModal } from "./components/AuditModal";
import { DeviceInspector } from "./components/DeviceInspector";
import { MapCanvas } from "./components/MapCanvas";
import { Sidebar } from "./components/Sidebar";
import type {
  DeviceKind,
  DeviceRecord,
  HealthInfo,
  PowerAction,
  ToastItem,
  UiEvent,
} from "./types";
import { applyUiEvent } from "./utils";

export function App() {
  const [devices, setDevices] = useState<DeviceRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [focusTrigger, setFocusTrigger] = useState(0);
  const [connected, setConnected] = useState(false);
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [pinningDevice, setPinningDevice] = useState<DeviceRecord | null>(null);
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [auditModalOpen, setAuditModalOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [dark, setDark] = useState<boolean>(() => {
    const saved = localStorage.getItem("control-theme");
    if (saved === "dark") return true;
    if (saved === "light") return false;
    return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
  });

  // Sync dark class on <html>
  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("control-theme", dark ? "dark" : "light");
  }, [dark]);

  const hasOffline = useMemo(() => devices.some((d) => !d.online), [devices]);

  // Tick relative timestamps only when at least one device is offline
  useEffect(() => {
    if (!hasOffline) return;
    setNowMs(Date.now());
    const id = setInterval(() => setNowMs(Date.now()), 10_000);
    return () => clearInterval(id);
  }, [hasOffline]);

  const pushToast = useCallback(
    (text: string, tone: ToastItem["tone"] = "neutral") => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      setToasts((prev) => [...prev.slice(-2), { id, tone, text }]);
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 3600);
    },
    []
  );

  // Poll lightweight health metric every 15s
  useEffect(() => {
    let active = true;
    const load = () => {
      fetchHealth()
        .then((h) => active && setHealth(h))
        .catch(() => {});
    };
    load();
    const id = setInterval(load, 15_000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, []);

  // Subscribe to real-time SSE stream from control-api
  useEffect(() => {
    let es: EventSource | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let disposed = false;

    function connect() {
      if (disposed) return;
      es = new EventSource(eventsUrl());

      es.onopen = () => {
        setConnected(true);
      };

      es.onmessage = (ev) => {
        try {
          const event = JSON.parse(ev.data) as UiEvent;
          if (event.type === "command_ack") {
            pushToast(event.message, event.ok ? "success" : "error");
            return;
          }
          setDevices((prev) => applyUiEvent(prev, event).devices);
          if (event.type === "device_removed") {
            setSelectedId((prev) => (prev === event.device_id ? null : prev));
          }
        } catch {
          // Ignore malformed event
        }
      };

      es.onerror = () => {
        setConnected(false);
        es?.close();
        if (!disposed) {
          retryTimer = setTimeout(connect, 2000);
        }
      };
    }

    connect();
    return () => {
      disposed = true;
      if (retryTimer) clearTimeout(retryTimer);
      es?.close();
    };
  }, [pushToast]);

  const selectedDevice = devices.find((d) => d.id === selectedId) ?? null;

  const handleSelectDevice = useCallback((id: string) => {
    setSelectedId(id);
    setFocusTrigger((n) => n + 1);
  }, []);

  const handleRename = useCallback(
    async (id: string, name: string) => {
      try {
        await patchDevice(id, { name });
        pushToast(`Renamed to "${name}"`, "success");
      } catch (e) {
        pushToast(e instanceof Error ? e.message : "Rename failed", "error");
      }
    },
    [pushToast]
  );

  const handleChangeKind = useCallback(
    async (id: string, kind: DeviceKind) => {
      try {
        await patchDevice(id, { kind });
      } catch (e) {
        pushToast(e instanceof Error ? e.message : "Update failed", "error");
      }
    },
    [pushToast]
  );

  const handlePower = useCallback(
    async (id: string, action: PowerAction) => {
      try {
        const res = await sendPowerCommand(id, action);
        pushToast(res.message, "success");
      } catch (e) {
        pushToast(e instanceof Error ? e.message : "Command failed", "error");
      }
    },
    [pushToast]
  );

  const handleLocate = useCallback(
    async (id: string) => {
      try {
        const res = await locateDevice(id);
        pushToast(res.message, "neutral");
      } catch (e) {
        pushToast(e instanceof Error ? e.message : "Locate failed", "error");
      }
    },
    [pushToast]
  );

  const handleUpdateAgent = useCallback(
    async (id: string) => {
      try {
        const res = await triggerAgentUpdate(id);
        pushToast(res.message, "success");
      } catch (e) {
        pushToast(e instanceof Error ? e.message : "Update failed", "error");
      }
    },
    [pushToast]
  );

  const handleToggleCanary = useCallback(
    async (id: string, canary: boolean) => {
      try {
        await patchDevice(id, { canary });
        pushToast(
          canary ? "Marked as OTA canary" : "Switched to stable OTA channel",
          "neutral"
        );
      } catch (e) {
        pushToast(e instanceof Error ? e.message : "Update failed", "error");
      }
    },
    [pushToast]
  );

  const handleRevoke = useCallback(
    async (id: string) => {
      try {
        await revokeDeviceCert(id);
        pushToast("Certificate revoked & agent disconnected", "success");
      } catch (e) {
        pushToast(e instanceof Error ? e.message : "Revoke failed", "error");
      }
    },
    [pushToast]
  );

  const handleUnrevoke = useCallback(
    async (id: string) => {
      try {
        await unrevokeDeviceCert(id);
        pushToast("Certificate restored", "success");
      } catch (e) {
        pushToast(e instanceof Error ? e.message : "Restore failed", "error");
      }
    },
    [pushToast]
  );

  const handlePinPicked = useCallback(
    async (lat: number, lng: number) => {
      if (!pinningDevice) return;
      const target = pinningDevice;
      setPinningDevice(null);
      try {
        await patchDevice(target.id, {
          pin_lat: lat,
          pin_lng: lng,
          pin_label: target.pinned_location?.label ?? "Pinned Location",
        });
        pushToast(`Pinned ${target.name} on map`, "success");
      } catch (e) {
        pushToast(e instanceof Error ? e.message : "Failed to pin", "error");
      }
    },
    [pinningDevice, pushToast]
  );

  const handleClearPin = useCallback(
    async (id: string) => {
      try {
        await patchDevice(id, { clear_pin: true });
        pushToast("Reverted to automatic device location", "neutral");
      } catch (e) {
        pushToast(e instanceof Error ? e.message : "Failed to clear pin", "error");
      }
    },
    [pushToast]
  );

  const handleDelete = useCallback(
    async (id: string) => {
      try {
        await deleteDevice(id);
        setSelectedId(null);
        pushToast("Device removed", "neutral");
      } catch (e) {
        pushToast(e instanceof Error ? e.message : "Remove failed", "error");
      }
    },
    [pushToast]
  );

  const handleCopy = useCallback(
    (label: string, value: string) => {
      navigator.clipboard?.writeText(value);
      pushToast(`Copied ${label}: ${value}`, "neutral");
    },
    [pushToast]
  );

  const handleToggleTheme = useCallback(() => setDark((d) => !d), []);
  const handleOpenAdd = useCallback(() => setAddModalOpen(true), []);
  const handleCloseAdd = useCallback(() => setAddModalOpen(false), []);
  const handleOpenAudit = useCallback(() => setAuditModalOpen(true), []);
  const handleCloseAudit = useCallback(() => setAuditModalOpen(false), []);
  const handleCloseInspector = useCallback(() => {
    setSelectedId(null);
    setPinningDevice(null);
  }, []);
  const handleStartPin = useCallback((dev: DeviceRecord) => {
    setPinningDevice((cur) => (cur?.id === dev.id ? null : dev));
  }, []);
  const handleFocusMap = useCallback(() => setFocusTrigger((n) => n + 1), []);

  return (
    <div className="relative w-full h-full overflow-hidden">
      {/* Full-viewport interactive Map */}
      <MapCanvas
        devices={devices}
        selectedId={selectedId}
        serverConnected={connected}
        sidebarOpen={!sidebarCollapsed}
        dark={dark}
        pinningDevice={pinningDevice}
        onSelectDevice={handleSelectDevice}
        onPinPicked={handlePinPicked}
        focusTrigger={focusTrigger}
      />

      {/* Disconnected Banner (prevents acting on stale online indicators) */}
      <AnimatePresence>
        {!connected && !pinningDevice && (
          <motion.div
            initial={{ opacity: 0, y: -16 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -16 }}
            transition={{ type: "spring", stiffness: 420, damping: 32 }}
            className="fixed top-4 left-1/2 -translate-x-1/2 z-40 px-4 py-2 rounded-full bg-[#FF9F0A] text-[#1C1C1E] shadow-xl flex items-center gap-2 text-[12.5px] font-semibold"
          >
            <span className="w-2 h-2 rounded-full bg-[#1C1C1E] animate-pulse" />
            <span>Disconnected from server · status may be stale</span>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Pin-on-Map Floating Banner */}
      <AnimatePresence>
        {pinningDevice && (
          <motion.div
            initial={{ opacity: 0, y: -16 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -16 }}
            transition={{ type: "spring", stiffness: 420, damping: 32 }}
            className="fixed top-4 left-1/2 -translate-x-1/2 z-40 px-4 py-2 rounded-full bg-[#1F1F1D] dark:bg-[#EFEFED] text-white dark:text-[#191919] shadow-xl flex items-center gap-2.5 text-[12.5px] font-medium"
          >
            <Pin className="w-3.5 h-3.5" />
            <span>Click anywhere on the map to pin {pinningDevice.name}</span>
            <button
              onClick={() => setPinningDevice(null)}
              className="ml-1 p-0.5 rounded-full hover:bg-white/15 dark:hover:bg-black/15 cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Left Floating Sidebar */}
      <Sidebar
        devices={devices}
        selectedId={selectedId}
        connected={connected}
        health={health}
        dark={dark}
        collapsed={sidebarCollapsed}
        nowMs={nowMs}
        onSelect={handleSelectDevice}
        onToggleCollapse={setSidebarCollapsed}
        onToggleTheme={handleToggleTheme}
        onOpenAdd={handleOpenAdd}
        onOpenAudit={handleOpenAudit}
      />

      {/* Right Floating Device Inspector */}
      <AnimatePresence>
        {selectedDevice && (
          <DeviceInspector
            device={selectedDevice}
            allDevices={devices}
            serverConnected={connected}
            nowMs={nowMs}
            pinning={pinningDevice?.id === selectedDevice.id}
            onClose={handleCloseInspector}
            onRename={handleRename}
            onChangeKind={handleChangeKind}
            onPower={handlePower}
            onLocate={handleLocate}
            onUpdateAgent={handleUpdateAgent}
            onToggleCanary={handleToggleCanary}
            onRevoke={handleRevoke}
            onUnrevoke={handleUnrevoke}
            onStartPin={handleStartPin}
            onClearPin={handleClearPin}
            onDelete={handleDelete}
            onFocusMap={handleFocusMap}
            onCopy={handleCopy}
          />
        )}
      </AnimatePresence>

      {/* Add Device Guide Modal */}
      <AnimatePresence>
        {addModalOpen && (
          <AddDeviceModal
            health={health}
            onClose={handleCloseAdd}
          />
        )}
      </AnimatePresence>

      {/* Audit Log Modal */}
      <AnimatePresence>
        {auditModalOpen && (
          <AuditModal onClose={handleCloseAudit} />
        )}
      </AnimatePresence>

      {/* Bottom Floating Notion-Style Toasts */}
      <div className="fixed bottom-5 left-1/2 -translate-x-1/2 z-50 flex flex-col items-center gap-2 pointer-events-none">
        <AnimatePresence>
          {toasts.map((toast) => (
            <motion.div
              key={toast.id}
              initial={{ opacity: 0, y: 12, scale: 0.96 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: 8, scale: 0.96 }}
              transition={{ type: "spring", stiffness: 420, damping: 30 }}
              className={`pointer-events-auto px-3.5 py-2 rounded-full text-[12.5px] font-medium shadow-lg backdrop-blur-md border ${
                toast.tone === "error"
                  ? "bg-rose-600/95 text-white border-rose-500"
                  : toast.tone === "success"
                    ? "bg-[#1F1F1D]/95 dark:bg-[#EFEFED]/95 text-white dark:text-[#191919] border-transparent"
                    : "bg-white/95 dark:bg-[#242422]/95 text-[#1F1F1D] dark:text-[#EFEFED] border-[#E6E5E0] dark:border-[#363633]"
              }`}
            >
              {toast.text}
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
    </div>
  );
}
export default App;
