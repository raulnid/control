import { useCallback, useEffect, useRef, useState } from "react";
import { motion } from "framer-motion";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  RefreshCw,
  ShieldAlert,
  X,
  XCircle,
} from "lucide-react";
import { fetchAuditLog } from "../api";
import type { AuditEntry } from "../types";
import { formatRelativeTime } from "../utils";

const APPLE_SPRING = {
  type: "spring" as const,
  stiffness: 420,
  damping: 36,
  mass: 0.85,
};

interface AuditModalProps {
  onClose: () => void;
}

export function AuditModal({ onClose }: AuditModalProps) {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const mountedRef = useRef(true);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const load = useCallback(() => {
    setLoading(true);
    setError(null);
    fetchAuditLog(60)
      .then((list) => {
        if (!mountedRef.current) return;
        setEntries(list);
        setNowMs(Date.now());
      })
      .catch((err) => {
        if (!mountedRef.current) return;
        setError(err instanceof Error ? err.message : "Failed to load audit log");
      })
      .finally(() => {
        if (mountedRef.current) setLoading(false);
      });
  }, []);

  // Load once on mount (never re-triggered by parent re-renders or onClose reference changes)
  useEffect(() => {
    mountedRef.current = true;
    load();
    return () => {
      mountedRef.current = false;
    };
  }, [load]);

  // Keyboard Escape handler kept separate so it never reloads audit data
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onCloseRef.current();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      onClick={onClose}
      className="fixed inset-0 z-50 bg-black/30 dark:bg-black/55 backdrop-blur-[4px] flex items-center justify-center p-4"
    >
      <motion.div
        initial={{ opacity: 0, scale: 0.95, y: 12 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        exit={{ opacity: 0, scale: 0.96, y: 10 }}
        transition={APPLE_SPRING}
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-xl max-h-[80vh] flex flex-col rounded-[22px] apple-glass overflow-hidden"
      >
        <div className="px-5 py-4 border-b border-black/[0.06] dark:border-white/[0.08] flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-[10px] bg-black/[0.06] dark:bg-white/[0.1] flex items-center justify-center text-[#1C1C1E] dark:text-[#F5F5F7]">
              <Clock className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-[15px] font-semibold tracking-[-0.02em] text-[#1C1C1E] dark:text-[#F5F5F7]">
                Audit Log
              </h2>
              <p className="text-[11.5px] text-[#8E8E93]">
                Power actions, Wake-on-LAN, OTA updates, and certificate revocations
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              onClick={load}
              title="Refresh"
              className="p-1.5 rounded-full bg-black/[0.05] dark:bg-white/[0.08] text-[#636366] dark:text-[#AEAEB2] hover:bg-black/[0.09] dark:hover:bg-white/[0.14] transition-colors cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            </button>
            <button
              onClick={onClose}
              className="p-1.5 rounded-full bg-black/[0.05] dark:bg-white/[0.08] text-[#636366] dark:text-[#AEAEB2] hover:bg-black/[0.09] dark:hover:bg-white/[0.14] transition-colors cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto apple-scroll p-3.5 space-y-1.5">
          {error ? (
            <div className="py-10 px-4 text-center space-y-3">
              <div className="inline-flex items-center justify-center w-9 h-9 rounded-full bg-[#FF3B30]/12 text-[#FF3B30]">
                <AlertTriangle className="w-4 h-4" />
              </div>
              <div className="space-y-1">
                <p className="text-[13px] font-medium text-[#1C1C1E] dark:text-[#F5F5F7]">
                  Could not load audit log
                </p>
                <p className="text-[11.5px] text-[#8E8E93]">{error}</p>
              </div>
              <button
                onClick={load}
                className="px-3.5 py-1.5 rounded-full text-[12px] font-medium bg-[#1C1C1E] dark:bg-[#F5F5F7] text-white dark:text-[#1C1C1E] hover:opacity-90 cursor-pointer"
              >
                Retry
              </button>
            </div>
          ) : !loading && entries.length === 0 ? (
            <div className="py-12 text-center text-[12.5px] text-[#8E8E93]">
              No audit events recorded yet.
            </div>
          ) : (
            entries.map((e) => (
              <div
                key={e.id}
                className="px-3 py-2.5 rounded-[12px] apple-surface flex items-start justify-between gap-3"
              >
                <div className="flex items-start gap-2.5 min-w-0">
                  <span className="mt-0.5 shrink-0">
                    {e.ok === true ? (
                      <CheckCircle2 className="w-4 h-4 text-[#34C759]" />
                    ) : e.ok === false ? (
                      <XCircle className="w-4 h-4 text-[#FF3B30]" />
                    ) : (
                      <ShieldAlert className="w-4 h-4 text-[#FF9F0A]" />
                    )}
                  </span>
                  <div className="min-w-0">
                    <div className="flex items-center flex-wrap gap-1.5 text-[12.5px]">
                      <span className="font-semibold text-[#1C1C1E] dark:text-[#F5F5F7]">
                        {e.actor}
                      </span>
                      <span className="px-1.5 py-0.5 rounded-[6px] text-[10.5px] font-mono bg-black/[0.06] dark:bg-white/[0.1] text-[#1C1C1E] dark:text-[#F5F5F7]">
                        {e.action}
                      </span>
                      <span className="font-mono text-[11.5px] text-[#636366] dark:text-[#AEAEB2]">
                        {e.device_id}
                      </span>
                    </div>
                    <p className="text-[11.5px] text-[#8E8E93] mt-0.5 break-words">
                      {e.message}
                    </p>
                  </div>
                </div>
                <span className="text-[11px] font-mono text-[#8E8E93] shrink-0 whitespace-nowrap">
                  {formatRelativeTime(e.ts, nowMs)}
                </span>
              </div>
            ))
          )}
        </div>
      </motion.div>
    </motion.div>
  );
}
