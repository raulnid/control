import { memo, useEffect, useRef } from "react";
import maplibregl from "maplibre-gl";
import type { DeviceRecord } from "../types";
import { effectiveLocation } from "../utils";
import { deviceKindSvg } from "./DeviceIcon";

const LIGHT_STYLE =
  "https://basemaps.cartocdn.com/gl/positron-gl-style/style.json";
const DARK_STYLE =
  "https://basemaps.cartocdn.com/gl/dark-matter-gl-style/style.json";

const ACCURACY_SOURCE = "selected-accuracy-halo";
const ACCURACY_FILL = "selected-accuracy-fill";
const ACCURACY_STROKE = "selected-accuracy-stroke";

interface MapCanvasProps {
  devices: DeviceRecord[];
  selectedId: string | null;
  sidebarOpen: boolean;
  dark: boolean;
  pinningDevice: DeviceRecord | null;
  onSelectDevice: (id: string) => void;
  onPinPicked: (lat: number, lng: number) => void;
  focusTrigger: number;
}

export const MapCanvas = memo(function MapCanvas({
  devices,
  selectedId,
  sidebarOpen,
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

  const pinningRef = useRef(pinningDevice);
  pinningRef.current = pinningDevice;
  const onPinPickedRef = useRef(onPinPicked);
  onPinPickedRef.current = onPinPicked;
  const onSelectRef = useRef(onSelectDevice);
  onSelectRef.current = onSelectDevice;
  const devicesRef = useRef(devices);
  devicesRef.current = devices;
  const selectedIdRef = useRef(selectedId);
  selectedIdRef.current = selectedId;

  const syncAccuracyHalo = (map: maplibregl.Map) => {
    if (!map.isStyleLoaded()) return;

    const dev = devicesRef.current.find((d) => d.id === selectedIdRef.current);
    const loc = dev ? effectiveLocation(dev) : undefined;

    const emptyFc: GeoJSON.FeatureCollection = {
      type: "FeatureCollection",
      features: [],
    };

    const data: GeoJSON.FeatureCollection =
      loc && loc.accuracy_m && loc.accuracy_m > 10 && loc.source !== "manual"
        ? {
            type: "FeatureCollection",
            features: [createGeoCircle(loc.lng, loc.lat, loc.accuracy_m)],
          }
        : emptyFc;

    const existing = map.getSource(ACCURACY_SOURCE) as
      | maplibregl.GeoJSONSource
      | undefined;
    if (existing) {
      existing.setData(data);
    } else {
      map.addSource(ACCURACY_SOURCE, { type: "geojson", data });
      map.addLayer({
        id: ACCURACY_FILL,
        type: "fill",
        source: ACCURACY_SOURCE,
        paint: {
          "fill-color": dev?.online ? "#34C759" : "#007AFF",
          "fill-opacity": 0.1,
        },
      });
      map.addLayer({
        id: ACCURACY_STROKE,
        type: "line",
        source: ACCURACY_SOURCE,
        paint: {
          "line-color": dev?.online ? "#34C759" : "#007AFF",
          "line-opacity": 0.35,
          "line-width": 1.25,
        },
      });
    }

    if (map.getLayer(ACCURACY_FILL)) {
      const color = dev?.online ? "#34C759" : "#0A84FF";
      map.setPaintProperty(ACCURACY_FILL, "fill-color", color);
      map.setPaintProperty(ACCURACY_STROKE, "line-color", color);
    }
  };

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

    map.on("style.load", () => {
      syncAccuracyHalo(map);
    });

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

  useEffect(() => {
    const map = mapRef.current;
    if (!map || prevDark.current === dark) return;
    prevDark.current = dark;
    map.setStyle(dark ? DARK_STYLE : LIGHT_STYLE);
  }, [dark]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    map.getCanvas().style.cursor = pinningDevice ? "crosshair" : "";
  }, [pinningDevice]);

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

    for (const [id, marker] of markersRef.current.entries()) {
      if (!activeIds.has(id)) {
        marker.remove();
        markersRef.current.delete(id);
      }
    }

    syncAccuracyHalo(map);

    if (!hasFittedInitial.current && activeIds.size > 0) {
      hasFittedInitial.current = true;
      const coords = devices
        .map(effectiveLocation)
        .filter((l): l is NonNullable<typeof l> => Boolean(l));

      if (coords.length === 1) {
        map.flyTo({
          center: [coords[0].lng, coords[0].lat],
          zoom: 13.4,
          duration: 1200,
          curve: 1.42,
          padding: getOpticalPadding(sidebarOpen, Boolean(selectedId)),
          essential: true,
        });
      } else if (coords.length > 1) {
        const bounds = new maplibregl.LngLatBounds();
        for (const c of coords) bounds.extend([c.lng, c.lat]);
        map.fitBounds(bounds, {
          padding: { top: 96, bottom: 96, left: sidebarOpen ? 372 : 96, right: 96 },
          maxZoom: 14.5,
          duration: 1200,
        });
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [devices, selectedId]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map || !selectedId) return;
    const dev = devices.find((d) => d.id === selectedId);
    const loc = dev ? effectiveLocation(dev) : undefined;
    if (!loc) return;

    map.flyTo({
      center: [loc.lng, loc.lat],
      zoom: Math.max(map.getZoom(), 14.2),
      duration: 1050,
      curve: 1.42,
      padding: getOpticalPadding(sidebarOpen, true),
      essential: true,
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedId, focusTrigger]);

  return (
    <div
      ref={containerRef}
      className="fixed inset-0 w-full h-full bg-[#F2F2F7] dark:bg-[#111113]"
    />
  );
});

function getOpticalPadding(sidebarOpen: boolean, inspectorOpen: boolean) {
  const isWide = typeof window !== "undefined" && window.innerWidth >= 1024;
  if (!isWide) return { top: 48, bottom: 48, left: 24, right: 24 };
  return {
    top: 56,
    bottom: 56,
    left: sidebarOpen ? 356 : 56,
    right: inspectorOpen ? 380 : 56,
  };
}

function createGeoCircle(
  lng: number,
  lat: number,
  radiusMeters: number,
  steps = 64
): GeoJSON.Feature<GeoJSON.Polygon> {
  const km = Math.min(radiusMeters, 8000) / 1000;
  const coords: [number, number][] = [];
  const distanceX = km / (111.32 * Math.cos((lat * Math.PI) / 180));
  const distanceY = km / 110.574;

  for (let i = 0; i <= steps; i++) {
    const theta = (i / steps) * (2 * Math.PI);
    coords.push([lng + distanceX * Math.cos(theta), lat + distanceY * Math.sin(theta)]);
  }
  return {
    type: "Feature",
    properties: {},
    geometry: {
      type: "Polygon",
      coordinates: [coords],
    },
  };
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
  const sig = `${device.name}|${device.kind}|${device.online ? 1 : 0}|${isSelected ? 1 : 0}|${device.battery?.percent ?? ""}`;
  if (root.dataset.sig === sig) {
    return;
  }
  root.dataset.sig = sig;
  root.style.zIndex = isSelected ? "30" : device.online ? "20" : "10";

  const ringHtml = device.online
    ? `<span class="pin-pulse absolute inset-0 rounded-[15px] bg-[#34C759]/35 pointer-events-none"></span>`
    : "";

  const dotColor = device.online
    ? "bg-[#34C759] ring-2 ring-white dark:ring-[#1C1C1E]"
    : "bg-[#AEAEB2] dark:bg-[#636366] ring-2 ring-white dark:ring-[#1C1C1E]";

  const cardClasses = isSelected
    ? "scale-[1.12] bg-[#1C1C1E] text-white dark:bg-[#F2F2F7] dark:text-[#1C1C1E] ring-[5px] ring-black/10 dark:ring-white/15 shadow-[0_14px_30px_-6px_rgba(0,0,0,0.35)]"
    : device.online
      ? "bg-white/92 dark:bg-[#2C2C2E]/92 text-[#1C1C1E] dark:text-[#F5F5F7] border border-black/[0.08] dark:border-white/[0.12] shadow-[0_8px_22px_-4px_rgba(0,0,0,0.16)] group-hover:scale-[1.07]"
      : "bg-white/82 dark:bg-[#2C2C2E]/78 text-[#8E8E93] border border-black/[0.06] dark:border-white/[0.08] shadow-[0_6px_16px_-4px_rgba(0,0,0,0.12)] group-hover:scale-[1.06]";

  const batHtml =
    device.battery !== undefined
      ? `<span class="ml-1.5 text-[10px] font-mono opacity-65">${device.battery.percent}%</span>`
      : "";

  const safeName = escapeHtml(device.name);

  root.innerHTML = `
    <div class="relative flex items-center justify-center w-11 h-11">
      ${ringHtml}
      <div class="pin-card relative flex items-center justify-center w-[42px] h-[42px] rounded-[15px] backdrop-blur-xl ${cardClasses}">
        ${deviceKindSvg(device.kind)}
        <span class="absolute -top-0.5 -right-0.5 w-2.5 h-2.5 rounded-full ${dotColor}"></span>
      </div>
    </div>
    <div class="mt-1.5 px-2.5 py-[3px] rounded-full text-[11px] font-medium tracking-[-0.01em] whitespace-nowrap transition-all duration-200 backdrop-blur-xl bg-white/88 dark:bg-[#1C1C1E]/88 text-[#1C1C1E] dark:text-[#F5F5F7] border border-black/[0.07] dark:border-white/[0.1] shadow-[0_4px_12px_rgba(0,0,0,0.08)] flex items-center">
      <span>${safeName}</span>${batHtml}
    </div>
  `;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
