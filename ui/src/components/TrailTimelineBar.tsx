import { memo, useMemo } from "react";
import { motion } from "framer-motion";
import { Battery, Maximize2, Route, Thermometer, X } from "lucide-react";
import type { HistoryRangeHours, TrailPoint } from "../types";
import {
  formatDistance,
  formatRelativeTime,
  formatSampleTimestamp,
  formatUptime,
  historyRangeLabel,
  trailDistanceMeters,
} from "../utils";

const APPLE_SPRING = {
  type: "spring" as const,
  stiffness: 420,
  damping: 36,
  mass: 0.85,
};

interface TrailTimelineBarProps {
  deviceName: string;
  trailPoints: TrailPoint[];
  historyHours: HistoryRangeHours;
  activeIndex: number | null;
  nowMs: number;
  onChangeIndex: (index: number) => void;
  onFitTrail: () => void;
  onClose: () => void;
}

export const TrailTimelineBar = memo(function TrailTimelineBar({
  deviceName,
  trailPoints,
  historyHours,
  activeIndex,
  nowMs,
  onChangeIndex,
  onFitTrail,
  onClose,
}: TrailTimelineBarProps) {
  const totalDistance = useMemo(
    () => trailDistanceMeters(trailPoints),
    [trailPoints]
  );

  if (trailPoints.length < 2) return null;

  const clampedIdx =
    activeIndex !== null && activeIndex >= 0 && activeIndex < trailPoints.length
      ? activeIndex
      : trailPoints.length - 1;
  const point = trailPoints[clampedIdx];
  const dwellSecs = Math.max(0, point.lastTs - point.firstTs);

  return (
    <motion.div
      initial={{ opacity: 0, y: 18, scale: 0.97 }}
      animate={{ opacity: 1, y: 0, scale: 1 }}
      exit={{ opacity: 0, y: 14, scale: 0.97 }}
      transition={APPLE_SPRING}
      className="fixed bottom-4 left-1/2 -translate-x-1/2 z-30 w-[404px] max-w-[calc(100vw-2rem)] rounded-[18px] apple-glass px-3.5 py-2.5 space-y-2"
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <div className="w-6 h-6 rounded-[8px] apple-surface flex items-center justify-center text-[#1C1C1E] dark:text-[#F5F5F7] shrink-0">
            <Route className="w-3.5 h-3.5" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5 text-[12px] font-semibold tracking-[-0.01em] text-[#1C1C1E] dark:text-[#F5F5F7] truncate">
              <span className="truncate">{deviceName} Trail</span>
              <span className="px-1.5 py-[1px] rounded-full text-[10px] font-mono font-medium bg-black/[0.06] dark:bg-white/[0.1] text-[#636366] dark:text-[#AEAEB2] shrink-0">
                {historyRangeLabel(historyHours)}
              </span>
            </div>
            <div className="text-[10.5px] text-[#8E8E93] font-mono">
              {trailPoints.length} stops · {formatDistance(totalDistance)}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          <motion.button
            whileTap={{ scale: 0.92 }}
            type="button"
            onClick={onFitTrail}
            title="Fit entire trail on map"
            aria-label="Fit entire trail on map"
            className="p-1.5 rounded-full bg-black/[0.05] dark:bg-white/[0.08] text-[#636366] dark:text-[#AEAEB2] hover:bg-black/[0.09] dark:hover:bg-white/[0.14] transition-colors cursor-pointer"
          >
            <Maximize2 className="w-3.5 h-3.5" />
          </motion.button>
          <motion.button
            whileTap={{ scale: 0.92 }}
            type="button"
            onClick={onClose}
            title="Hide location trail"
            aria-label="Hide location trail"
            className="p-1.5 rounded-full bg-black/[0.05] dark:bg-white/[0.08] text-[#636366] dark:text-[#AEAEB2] hover:bg-black/[0.09] dark:hover:bg-white/[0.14] transition-colors cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </motion.button>
        </div>
      </div>

      <div className="flex items-center gap-2.5">
        <input
          type="range"
          min={0}
          max={trailPoints.length - 1}
          step={1}
          value={clampedIdx}
          aria-label="Scrub location trail"
          onChange={(e) => onChangeIndex(Number(e.target.value))}
          className="flex-1 h-1.5 rounded-full bg-black/[0.1] dark:bg-white/[0.15] accent-[#1C1C1E] dark:accent-[#F5F5F7] cursor-pointer"
        />
        <span className="text-[10.5px] font-mono text-[#8E8E93] shrink-0 w-10 text-right">
          {clampedIdx + 1}/{trailPoints.length}
        </span>
      </div>

      <div className="flex items-center justify-between gap-2 text-[11px] text-[#636366] dark:text-[#AEAEB2]">
        <div className="flex items-center gap-1.5 truncate">
          <span className="font-mono font-medium text-[#1C1C1E] dark:text-[#F5F5F7]">
            {formatSampleTimestamp(point.lastTs, historyHours)}
          </span>
          <span className="text-[#8E8E93]">
            ({formatRelativeTime(point.lastTs, nowMs)})
          </span>
          {dwellSecs >= 60 && (
            <span className="px-1.5 py-[1px] rounded-[6px] bg-black/[0.05] dark:bg-white/[0.08] text-[10px] font-mono text-[#636366] dark:text-[#AEAEB2]">
              {formatUptime(dwellSecs)}
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0 font-mono text-[10.5px] text-[#8E8E93]">
          {point.temp_celsius !== undefined && (
            <span className="flex items-center gap-0.5">
              <Thermometer className="w-3 h-3" />
              {point.temp_celsius.toFixed(0)}°C
            </span>
          )}
          {point.battery_percent !== undefined && (
            <span className="flex items-center gap-0.5">
              <Battery className="w-3 h-3" />
              {point.battery_percent}%
            </span>
          )}
          <span>
            {point.lat.toFixed(4)}, {point.lng.toFixed(4)}
          </span>
        </div>
      </div>
    </motion.div>
  );
});
