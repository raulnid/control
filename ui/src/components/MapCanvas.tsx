import { memo, useEffect, useRef } from "react";
import maplibregl from "maplibre-gl";
import type { DeviceRecord, TrailPoint } from "../types";
import {
  buildTrailGeoJson,
  createGeoCircle,
  effectiveLocation,
  escapeHtml,
  getOpticalPadding,
  isDeviceEffectivelyOnline,
} from "../utils";
import { deviceKindSvg } from "./DeviceIcon";

const LIGHT_STYLE =
  "https://basemaps.cartocdn.com/gl/positron-gl-style/style.json";
const DARK_STYLE =
  "https://basemaps.cartocdn.com/gl/dark-matter-gl-style/style.json";

const ACCURACY_SOURCE = "selected-accuracy-halo";
const ACCURACY_FILL = "selected-accuracy-fill";
const ACCURACY_STROKE = "selected-accuracy-stroke";

const TRAIL_SEGMENTS_SOURCE = "selected-trail-segments";
const TRAIL_STOPS_SOURCE = "selected-trail-stops";
const TRAIL_ACTIVE_SOURCE = "selected-trail-active";

const TRAIL_GLOW_LAYER = "selected-trail-glow";
const TRAIL_LINE_LAYER = "selected-trail-line";
const TRAIL_STOPS_LAYER = "selected-trail-stops-layer";
const TRAIL_ACTIVE_HALO_LAYER = "selected-trail-active-halo";
const TRAIL_ACTIVE_DOT_LAYER = "selected-trail-active-dot";

const EMPTY_TRAIL: TrailPoint[] = [];
const EMPTY_FC: GeoJSON.FeatureCollection = {
  type: "FeatureCollection",
  features: [],
};
const EMPTY_LINE_FC: GeoJSON.FeatureCollection<GeoJSON.LineString> = {
  type: "FeatureCollection",
  features: [],
};
const EMPTY_POINT_FC: GeoJSON.FeatureCollection<GeoJSON.Point> = {
  type: "FeatureCollection",
  features: [],
};

interface MapCanvasProps {
  devices: DeviceRecord[];
  selectedId: string | null;
  serverConnected: boolean;
  sidebarOpen: boolean;
  dark: boolean;
  pinningDevice: DeviceRecord | null;
  onSelectDevice: (id: string) => void;
  onPinPicked: (lat: number, lng: number) => void;
  focusTrigger: number;
  trailPoints?: TrailPoint[];
  showTrail?: boolean;
  activeTrailIndex?: number | null;
  fitTrailTrigger?: number;
  onSelectTrailPoint?: (index: number) => void;
}

export const MapCanvas = memo(function MapCanvas({
  devices,
  selectedId,
  serverConnected,
  sidebarOpen,
  dark,
  pinningDevice,
  onSelectDevice,
  onPinPicked,
  focusTrigger,
  trailPoints = EMPTY_TRAIL,
  showTrail = false,
  activeTrailIndex = null,
  fitTrailTrigger = 0,
  onSelectTrailPoint,
}: MapCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<maplibregl.Map | null>(null);
  const markersRef = useRef<Map<string, maplibregl.Marker>>(new Map());
  const hasFittedInitial = useRef(false);
  const styleReadyRef = useRef(false);
  const prevDark = useRef(dark);
  const prevFitTrailTrigger = useRef(fitTrailTrigger);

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
  const serverConnectedRef = useRef(serverConnected);
  serverConnectedRef.current = serverConnected;
  const darkRef = useRef(dark);
  darkRef.current = dark;
  const trailPointsRef = useRef(trailPoints);
  trailPointsRef.current = trailPoints;
  const showTrailRef = useRef(showTrail);
  showTrailRef.current = showTrail;
  const activeTrailIndexRef = useRef(activeTrailIndex);
  activeTrailIndexRef.current = activeTrailIndex;
  const onSelectTrailPointRef = useRef(onSelectTrailPoint);
  onSelectTrailPointRef.current = onSelectTrailPoint;

  const ensureStyleReady = (map: maplibregl.Map): boolean => {
    if (styleReadyRef.current) return true;
    if (!map.isStyleLoaded()) return false;
    styleReadyRef.current = true;
    return true;
  };

  const syncAccuracyHalo = (map: maplibregl.Map) => {
    if (!ensureStyleReady(map)) return;

    const dev = devicesRef.current.find((d) => d.id === selectedIdRef.current);
    const loc = dev ? effectiveLocation(dev) : undefined;
    const online = dev
      ? isDeviceEffectivelyOnline(dev, serverConnectedRef.current)
      : false;
    const color = online ? "#34C759" : "#0A84FF";

    const data: GeoJSON.FeatureCollection =
      loc && loc.accuracy_m && loc.accuracy_m > 10 && loc.source !== "manual"
        ? {
            type: "FeatureCollection",
            features: [createGeoCircle(loc.lng, loc.lat, loc.accuracy_m)],
          }
        : EMPTY_FC;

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
          "fill-color": color,
          "fill-opacity": 0.1,
        },
      });
      map.addLayer({
        id: ACCURACY_STROKE,
        type: "line",
        source: ACCURACY_SOURCE,
        paint: {
          "line-color": color,
          "line-opacity": 0.35,
          "line-width": 1.25,
        },
      });
    }

    if (map.getLayer(ACCURACY_FILL)) {
      map.setPaintProperty(ACCURACY_FILL, "fill-color", color);
      map.setPaintProperty(ACCURACY_STROKE, "line-color", color);
    }
  };

  const syncTrail = (map: maplibregl.Map) => {
    if (!ensureStyleReady(map)) return;

    const dev = devicesRef.current.find((d) => d.id === selectedIdRef.current);
    const pts = trailPointsRef.current;
    const visible = Boolean(dev) && showTrailRef.current && pts.length >= 2;

    const geo = visible
      ? buildTrailGeoJson(pts, activeTrailIndexRef.current)
      : {
          segments: EMPTY_LINE_FC,
          stops: EMPTY_POINT_FC,
          active: EMPTY_POINT_FC,
        };

    const online = dev
      ? isDeviceEffectivelyOnline(dev, serverConnectedRef.current)
      : false;
    const accent = online ? "#34C759" : "#0A84FF";
    const strokeBg = darkRef.current ? "#1C1C1E" : "#FFFFFF";

    const segSource = map.getSource(TRAIL_SEGMENTS_SOURCE) as
      | maplibregl.GeoJSONSource
      | undefined;
    if (segSource) {
      segSource.setData(geo.segments);
    } else {
      map.addSource(TRAIL_SEGMENTS_SOURCE, {
        type: "geojson",
        data: geo.segments,
      });
    }

    const stopsSource = map.getSource(TRAIL_STOPS_SOURCE) as
      | maplibregl.GeoJSONSource
      | undefined;
    if (stopsSource) {
      stopsSource.setData(geo.stops);
    } else {
      map.addSource(TRAIL_STOPS_SOURCE, {
        type: "geojson",
        data: geo.stops,
      });
    }

    const activeSource = map.getSource(TRAIL_ACTIVE_SOURCE) as
      | maplibregl.GeoJSONSource
      | undefined;
    if (activeSource) {
      activeSource.setData(geo.active);
    } else {
      map.addSource(TRAIL_ACTIVE_SOURCE, {
        type: "geojson",
        data: geo.active,
      });
    }

    if (!map.getLayer(TRAIL_GLOW_LAYER)) {
      map.addLayer({
        id: TRAIL_GLOW_LAYER,
        type: "line",
        source: TRAIL_SEGMENTS_SOURCE,
        layout: {
          "line-cap": "round",
          "line-join": "round",
        },
        paint: {
          "line-color": accent,
          "line-width": 8,
          "line-blur": 4,
          "line-opacity": [
            "interpolate",
            ["linear"],
            ["get", "progress"],
            0,
            0.08,
            1,
            0.24,
          ],
        },
      });
    } else {
      map.setPaintProperty(TRAIL_GLOW_LAYER, "line-color", accent);
    }

    if (!map.getLayer(TRAIL_LINE_LAYER)) {
      map.addLayer({
        id: TRAIL_LINE_LAYER,
        type: "line",
        source: TRAIL_SEGMENTS_SOURCE,
        layout: {
          "line-cap": "round",
          "line-join": "round",
        },
        paint: {
          "line-color": accent,
          "line-width": 2.75,
          "line-opacity": [
            "interpolate",
            ["linear"],
            ["get", "progress"],
            0,
            0.28,
            1,
            0.92,
          ],
        },
      });
    } else {
      map.setPaintProperty(TRAIL_LINE_LAYER, "line-color", accent);
    }

    const stopColorExpr: maplibregl.ExpressionSpecification = [
      "case",
      ["==", ["get", "isStart"], 1],
      strokeBg,
      accent,
    ];
    const stopStrokeColorExpr: maplibregl.ExpressionSpecification = [
      "case",
      ["==", ["get", "isStart"], 1],
      accent,
      strokeBg,
    ];

    if (!map.getLayer(TRAIL_STOPS_LAYER)) {
      map.addLayer({
        id: TRAIL_STOPS_LAYER,
        type: "circle",
        source: TRAIL_STOPS_SOURCE,
        paint: {
          "circle-radius": [
            "case",
            ["==", ["get", "isStart"], 1],
            5,
            3.25,
          ],
          "circle-color": stopColorExpr,
          "circle-stroke-color": stopStrokeColorExpr,
          "circle-stroke-width": [
            "case",
            ["==", ["get", "isStart"], 1],
            2.25,
            1.5,
          ],
          "circle-opacity": [
            "case",
            ["==", ["get", "isStart"], 1],
            0.95,
            ["interpolate", ["linear"], ["get", "progress"], 0, 0.45, 1, 0.92],
          ],
          "circle-stroke-opacity": [
            "case",
            ["==", ["get", "isStart"], 1],
            0.95,
            ["interpolate", ["linear"], ["get", "progress"], 0, 0.55, 1, 0.95],
          ],
        },
      });
    } else {
      map.setPaintProperty(TRAIL_STOPS_LAYER, "circle-color", stopColorExpr);
      map.setPaintProperty(
        TRAIL_STOPS_LAYER,
        "circle-stroke-color",
        stopStrokeColorExpr
      );
    }

    if (!map.getLayer(TRAIL_ACTIVE_HALO_LAYER)) {
      map.addLayer({
        id: TRAIL_ACTIVE_HALO_LAYER,
        type: "circle",
        source: TRAIL_ACTIVE_SOURCE,
        paint: {
          "circle-radius": 13,
          "circle-color": accent,
          "circle-opacity": 0.22,
          "circle-stroke-color": accent,
          "circle-stroke-width": 1.5,
          "circle-stroke-opacity": 0.55,
        },
      });
    } else {
      map.setPaintProperty(TRAIL_ACTIVE_HALO_LAYER, "circle-color", accent);
      map.setPaintProperty(
        TRAIL_ACTIVE_HALO_LAYER,
        "circle-stroke-color",
        accent
      );
    }

    if (!map.getLayer(TRAIL_ACTIVE_DOT_LAYER)) {
      map.addLayer({
        id: TRAIL_ACTIVE_DOT_LAYER,
        type: "circle",
        source: TRAIL_ACTIVE_SOURCE,
        paint: {
          "circle-radius": 6,
          "circle-color": accent,
          "circle-stroke-color": strokeBg,
          "circle-stroke-width": 2.5,
        },
      });
    } else {
      map.setPaintProperty(TRAIL_ACTIVE_DOT_LAYER, "circle-color", accent);
      map.setPaintProperty(
        TRAIL_ACTIVE_DOT_LAYER,
        "circle-stroke-color",
        strokeBg
      );
    }

    if (
      !visible &&
      !pinningRef.current &&
      map.getCanvas().style.cursor === "pointer"
    ) {
      map.getCanvas().style.cursor = "";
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
      styleReadyRef.current = true;
      syncAccuracyHalo(map);
      syncTrail(map);
    });

    map.on("error", () => {
      if (!styleReadyRef.current && map.isStyleLoaded()) {
        styleReadyRef.current = true;
        syncAccuracyHalo(map);
        syncTrail(map);
      }
    });

    map.on("click", (e) => {
      if (pinningRef.current) {
        onPinPickedRef.current(
          Number(e.lngLat.lat.toFixed(6)),
          Number(e.lngLat.lng.toFixed(6))
        );
      }
    });

    map.on("click", TRAIL_STOPS_LAYER, (e) => {
      if (pinningRef.current) return;
      const feat = e.features?.[0];
      const rawIdx = feat?.properties?.index;
      const idx = typeof rawIdx === "number" ? rawIdx : Number(rawIdx);
      if (Number.isInteger(idx) && idx >= 0) {
        onSelectTrailPointRef.current?.(idx);
      }
    });

    map.on("mouseenter", TRAIL_STOPS_LAYER, () => {
      if (!pinningRef.current) {
        map.getCanvas().style.cursor = "pointer";
      }
    });

    map.on("mouseleave", TRAIL_STOPS_LAYER, () => {
      map.getCanvas().style.cursor = pinningRef.current ? "crosshair" : "";
    });

    mapRef.current = map;

    return () => {
      styleReadyRef.current = false;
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
    styleReadyRef.current = false;
    map.setStyle(dark ? DARK_STYLE : LIGHT_STYLE);
  }, [dark]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    map.getCanvas().style.cursor = pinningDevice ? "crosshair" : "";
  }, [pinningDevice]);

  const selectedDev = selectedId
    ? devices.find((d) => d.id === selectedId)
    : undefined;
  const selectedHasDevice = Boolean(selectedDev);
  const selectedOnline = selectedDev
    ? isDeviceEffectivelyOnline(selectedDev, serverConnected)
    : false;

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
        updatePinElement(existing.getElement(), device, isSelected, serverConnected);
      } else {
        const el = createPinElement(device, isSelected, serverConnected, () => {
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
  }, [devices, selectedId, serverConnected]);

  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    syncTrail(map);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    trailPoints,
    showTrail,
    activeTrailIndex,
    selectedId,
    selectedHasDevice,
    selectedOnline,
    serverConnected,
    dark,
  ]);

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

  useEffect(() => {
    const map = mapRef.current;
    if (
      !map ||
      !showTrail ||
      activeTrailIndex === null ||
      activeTrailIndex < 0 ||
      activeTrailIndex >= trailPoints.length
    ) {
      return;
    }
    const pt = trailPoints[activeTrailIndex];
    if (!pt) return;

    const basePad = getOpticalPadding(sidebarOpen, Boolean(selectedId));
    const pad = {
      ...basePad,
      bottom: Math.max(basePad.bottom, 128),
    };
    const container = map.getContainer();
    const width = container?.clientWidth ?? 0;
    const height = container?.clientHeight ?? 0;
    const minX = pad.left;
    const maxX = width - pad.right;
    const minY = pad.top;
    const maxY = height - pad.bottom;

    let outsideSafeViewport: boolean;
    if (width > 0 && height > 0 && minX < maxX && minY < maxY) {
      const projected = map.project([pt.lng, pt.lat]);
      outsideSafeViewport =
        projected.x < minX ||
        projected.x > maxX ||
        projected.y < minY ||
        projected.y > maxY;
    } else {
      const bounds = map.getBounds();
      outsideSafeViewport = Boolean(
        bounds && !bounds.contains([pt.lng, pt.lat])
      );
    }

    if (outsideSafeViewport) {
      map.easeTo({
        center: [pt.lng, pt.lat],
        duration: 500,
        padding: pad,
        essential: true,
      });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTrailIndex, showTrail]);

  useEffect(() => {
    if (fitTrailTrigger <= prevFitTrailTrigger.current) {
      prevFitTrailTrigger.current = fitTrailTrigger;
      return;
    }
    prevFitTrailTrigger.current = fitTrailTrigger;

    const map = mapRef.current;
    if (!map || !showTrail || trailPoints.length < 2) return;

    const bounds = new maplibregl.LngLatBounds();
    for (const pt of trailPoints) {
      bounds.extend([pt.lng, pt.lat]);
    }
    const basePad = getOpticalPadding(sidebarOpen, Boolean(selectedId));
    map.fitBounds(bounds, {
      padding: {
        ...basePad,
        bottom: Math.max(basePad.bottom, 128),
      },
      maxZoom: 15.2,
      duration: 950,
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fitTrailTrigger]);

  return (
    <div
      ref={containerRef}
      className="fixed inset-0 w-full h-full bg-[#F2F2F7] dark:bg-[#111113]"
    />
  );
});

function createPinElement(
  device: DeviceRecord,
  isSelected: boolean,
  serverConnected: boolean,
  onClick: () => void
): HTMLDivElement {
  const root = document.createElement("div");
  root.className = "group relative flex flex-col items-center select-none";
  root.style.cursor = "pointer";
  root.addEventListener("click", (e) => {
    e.stopPropagation();
    onClick();
  });
  updatePinElement(root, device, isSelected, serverConnected);
  return root;
}

export function updatePinElement(
  root: HTMLElement,
  device: DeviceRecord,
  isSelected: boolean,
  serverConnected: boolean
) {
  const online = isDeviceEffectivelyOnline(device, serverConnected);
  const sig = `${device.name}|${device.kind}|${online ? 1 : 0}|${serverConnected ? 1 : 0}|${isSelected ? 1 : 0}|${device.battery?.percent ?? ""}`;
  if (root.dataset.sig === sig) {
    return;
  }
  root.dataset.sig = sig;
  root.style.zIndex = isSelected ? "30" : online ? "20" : "10";

  const ringHtml = online
    ? `<span class="pin-pulse absolute inset-0 rounded-[15px] bg-[#34C759]/35 pointer-events-none"></span>`
    : "";

  const dotColor = !serverConnected
    ? "bg-[#FF9F0A] ring-2 ring-white dark:ring-[#1C1C1E]"
    : online
      ? "bg-[#34C759] ring-2 ring-white dark:ring-[#1C1C1E]"
      : "bg-[#AEAEB2] dark:bg-[#636366] ring-2 ring-white dark:ring-[#1C1C1E]";

  const cardClasses = isSelected
    ? "scale-[1.12] bg-[#1C1C1E] text-white dark:bg-[#F2F2F7] dark:text-[#1C1C1E] ring-[5px] ring-black/10 dark:ring-white/15 shadow-[0_14px_30px_-6px_rgba(0,0,0,0.35)]"
    : online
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
