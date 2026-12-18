import {
  Cpu,
  Laptop,
  Monitor,
  Router,
  Server,
  Smartphone,
  Tablet,
} from "lucide-react";
import type { DeviceKind } from "../types";

interface Props {
  kind: DeviceKind;
  className?: string;
}

export function DeviceIcon({ kind, className = "w-4 h-4" }: Props) {
  switch (kind) {
    case "laptop":
      return <Laptop className={className} strokeWidth={1.75} />;
    case "desktop":
      return <Monitor className={className} strokeWidth={1.75} />;
    case "server":
      return <Server className={className} strokeWidth={1.75} />;
    case "sbc":
      return <Cpu className={className} strokeWidth={1.75} />;
    case "phone":
      return <Smartphone className={className} strokeWidth={1.75} />;
    case "tablet":
      return <Tablet className={className} strokeWidth={1.75} />;
    case "router":
      return <Router className={className} strokeWidth={1.75} />;
  }
}

/** Inline SVG markup used inside MapLibre DOM markers so pins render crisply without React portal overhead. */
export function deviceKindSvg(kind: DeviceKind): string {
  const attrs =
    'width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"';
  switch (kind) {
    case "laptop":
      return `<svg ${attrs}><path d="M20 16V7a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v9m16 0H4m16 0 1.28 2.55a1 1 0 0 1-.9 1.45H3.62a1 1 0 0 1-.9-1.45L4 16"/></svg>`;
    case "desktop":
      return `<svg ${attrs}><rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/></svg>`;
    case "server":
      return `<svg ${attrs}><rect width="20" height="8" x="2" y="2" rx="2" ry="2"/><rect width="20" height="8" x="2" y="14" rx="2" ry="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/></svg>`;
    case "sbc":
      return `<svg ${attrs}><rect width="16" height="16" x="4" y="4" rx="2"/><rect width="6" height="6" x="9" y="9" rx="1"/><path d="M15 2v2M15 20v2M2 15h2M2 9h2M20 15h2M20 9h2M9 2v2M9 20v2"/></svg>`;
    case "phone":
      return `<svg ${attrs}><rect width="14" height="20" x="5" y="2" rx="2" ry="2"/><path d="M12 18h.01"/></svg>`;
    case "tablet":
      return `<svg ${attrs}><rect width="16" height="20" x="4" y="2" rx="2" ry="2"/><line x1="12" x2="12.01" y1="18" y2="18"/></svg>`;
    case "router":
      return `<svg ${attrs}><rect width="20" height="8" x="2" y="14" rx="2"/><path d="M6.01 18H6M10.01 18H10M15 10v4M17.84 7.17a4 4 0 0 0-5.66 0M20.66 4.34a8 8 0 0 0-11.31 0"/></svg>`;
  }
}
