import { useEffect, useRef } from "react";
import maplibregl from "maplibre-gl";
import type { DeviceRecord } from "../types";
import { effectiveLocation } from "../utils";
import { deviceKindSvg } from "./DeviceIcon";

const LIGHT_STYLE =
  "https://basemaps.cartocdn.com/gl/positron-gl-style/style.json";
const DARK_STYLE =
  "https://basemaps.cartocdn.com/gl/dark-matter-gl-style/style.json";

interface MapCanvasProps {
  devices: DeviceRecord[];
  selectedId: string | null;
  dark: boolean;
  pinningDevice: DeviceRecord | null;
  onSelectDevice: (id: string) => void;
  onPinPicked: (lat: number, lng: number) => void;
  focusTrigger: number;
}

export function MapCanvas({
  devices,
  selectedId,
  dark,
  pinningDevice,
  onSelectDevice,
  onPinPicked,
  focusTrigger,
}: MapCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<maplibregl.Map | null>(null);
  const markersRef = useRef<Map<string, maplibregl.Marker>>(new Map());
  const hasFittedInitial = useRef(false);
  const prevDark = useRef(dark);

  // Refs for latest callbacks inside MapLibre event handlers
  const pinningRef = useRef(pinningDevice);
  pinningRef.current = pinningDevice;
  const onPinPickedRef = useRef(onPinPicked);
  onPinPickedRef.current = onPinPicked;
  const onSelectRef = useRef(onSelectDevice);
  onSelectRef.current = onSelectDevice;

  // Initialize MapLibre instance once
  useEffect(() => {
    if (!containerRef.current || mapRef.current) return;

    const map = new maplibregl.Map({
      container: containerRef.current,
      style: dark ? DARK_STYLE : LIGHT_STYLE,
      center: [2.0, 46.0],
      zoom: 3.4,
      pitchWithRotate: false,
      attributionControl: { compact: true },
    });

    map.addControl(
      new maplibregl.NavigationControl({ showCompass: false }),
      "bottom-right"
    );

    map.on("click", (e) => {
      if (pinningRef.current) {
        onPinPickedRef.current(
          Number(e.lngLat.lat.toFixed(6)),
          Number(e.lngLat.lng.toFixed(6))
        );
      }
    });

    mapRef.current = map;

    return () => {
      for (const m of markersRef.current.values()) {
        m.remove();
      }
      markersRef.current.clear();
      map.remove();
      mapRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Switch light/dark cartography smoothly
  useEffect(() => {
    const map = mapRef.current;
    if (!map || prevDark.current === dark) return;
    prevDark.current = dark;
    map.setStyle(dark ? DARK_STYLE : LIGHT_STYLE);
  }, [dark]);

  // Crosshair cursor during Pin-on-Map mode
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    map.getCanvas().style.cursor = pinningDevice ? "crosshair" : "";
  }, [pinningDevice]);

  // Sync device markers
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;

    const activeIds = new Set<string>();

    for (const device of devices) {
      const loc = effectiveLocation(device);
      if (!loc) continue;
      activeIds.add(device.id);

      const isSelected = device.id === selectedId;
      const existing = markersRef.current.get(device.id);
      if (existing) {
        existing.setLngLat([loc.lng, loc.lat]);
        updatePinElement(existing.getElement(), device, isSelected);
      } else {
        const el = createPinElement(device, isSelected, () => {
          onSelectRef.current(device.id);
        });
        const marker = new maplibregl.Marker({ element: el, anchor: "center" })
          .setLngLat([loc.lng, loc.lat])
          .addTo(map);
        markersRef.current.set(device.id, marker);
      }
    }

    // Remove markers for deleted or unlocated devices
    for (const [id, marker] of markersRef.current.entries()) {
      if (!activeIds.has(id)) {
        marker.remove();
        markersRef.current.delete(id);
      }
    }

    // Smooth initial fit to show all devices on first load
    if (!hasFittedInitial.current && activeIds.size > 0) {
      hasFittedInitial.current = true;
      const coords = devices
        .map(effectiveLocation)
        .filter((l): l is NonNullable<typeof l> => Boolean(l));

      if (coords.length === 1) {
        map.flyTo({
          center: [coords[0].lng, coords[0].lat],
          zoom: 13.2,
          duration: 1100,
          essential: true,
        });
      } else if (coords.length > 1) {
        const bounds = new maplibregl.LngLatBounds();
        for (const c of coords) bounds.extend([c.lng, c.lat]);
        map.fitBounds(bounds, {
          padding: { top: 96, bottom: 96, left: 370, right: 96 },
          maxZoom: 14.5,
          duration: 1100,
        });
      }
    }
  }, [devices, selectedId]);

  // Smooth flyTo whenever selectedId or focusTrigger changes
  useEffect(() => {
    const map = mapRef.current;
    if (!map || !selectedId) return;
    const dev = devices.find((d) => d.id === selectedId);
    const loc = dev ? effectiveLocation(dev) : undefined;
    if (!loc) return;

    map.flyTo({
      center: [loc.lng, loc.lat],
      zoom: Math.max(map.getZoom(), 14.2),
      duration: 950,
      curve: 1.35,
      essential: true,
    });
    // Only fly when user selects a device or triggers focus explicitly
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedId, focusTrigger]);

  return (
    <div
      ref={containerRef}
      className="fixed inset-0 w-full h-full bg-[#F2F1EE] dark:bg-[#161616]"
    />
  );
}

function createPinElement(
  device: DeviceRecord,
  isSelected: boolean,
  onClick: () => void
): HTMLDivElement {
  const root = document.createElement("div");
  root.className = "group relative flex flex-col items-center select-none";
  root.style.cursor = "pointer";
  root.addEventListener("click", (e) => {
    e.stopPropagation();
    onClick();
  });
  updatePinElement(root, device, isSelected);
  return root;
}

function updatePinElement(
  root: HTMLElement,
  device: DeviceRecord,
  isSelected: boolean
) {
  root.style.zIndex = isSelected ? "30" : device.online ? "20" : "10";

  const ringHtml = device.online
    ? `<span class="pin-pulse absolute inset-0 rounded-2xl bg-emerald-500/35 pointer-events-none"></span>`
    : "";

  const dotColor = device.online
    ? "bg-emerald-500 ring-2 ring-white dark:ring-[#202020]"
    : "bg-stone-400 dark:bg-stone-600 ring-2 ring-white dark:ring-[#202020]";

  const cardClasses = isSelected
    ? "scale-110 bg-[#1F1F1D] text-white dark:bg-[#F5F5F3] dark:text-[#191919] ring-4 ring-stone-900/15 dark:ring-white/15 shadow-xl"
    : device.online
      ? "bg-white/95 dark:bg-[#232321]/95 text-[#1F1F1D] dark:text-[#EFEFED] border border-[#E2E1DC] dark:border-[#363633] shadow-lg group-hover:scale-105"
      : "bg-white/85 dark:bg-[#232321]/80 text-[#787774] dark:text-[#8E8D89] border border-[#E6E5E0] dark:border-[#30302E] shadow-md group-hover:scale-105";

  const batHtml =
    device.battery !== undefined
      ? `<span class="ml-1 text-[10px] font-mono opacity-75">${device.battery.percent}%</span>`
      : "";

  const labelClasses = isSelected
    ? "opacity-100 translate-y-0"
    : "opacity-90 group-hover:opacity-100 translate-y-0";

  const safeName = escapeHtml(device.name);

  root.innerHTML = `
    <div class="relative flex items-center justify-center w-11 h-11">
      ${ringHtml}
      <div class="relative flex items-center justify-center w-10 h-10 rounded-2xl transition-all duration-200 ease-out backdrop-blur-md ${cardClasses}">
        ${deviceKindSvg(device.kind)}
        <span class="absolute -top-0.5 -right-0.5 w-2.5 h-2.5 rounded-full ${dotColor}"></span>
      </div>
    </div>
    <div class="mt-1 px-2 py-0.5 rounded-full text-[11px] font-medium tracking-[-0.01em] whitespace-nowrap transition-all duration-200 backdrop-blur-md bg-white/92 dark:bg-[#202020]/92 text-[#1F1F1D] dark:text-[#EFEFED] border border-[#E6E5E0] dark:border-[#323230] shadow-sm flex items-center ${labelClasses}">
      <span>${safeName}</span>${batHtml}
    </div>
  `;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
