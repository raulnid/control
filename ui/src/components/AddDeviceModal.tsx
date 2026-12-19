import { useState } from "react";
import { motion } from "framer-motion";
import { Check, Copy, Terminal, X } from "lucide-react";
import type { HealthInfo } from "../types";

interface AddDeviceModalProps {
  health: HealthInfo | null;
  onClose: () => void;
}

type Mode = "mtls" | "local";

export function AddDeviceModal({ health, onClose }: AddDeviceModalProps) {
  const [mode, setMode] = useState<Mode>("mtls");
  const [copied, setCopied] = useState<string | null>(null);
  const origin =
    typeof window !== "undefined" ? window.location.origin : "http://localhost:8080";
  const domain = health?.device_domain ?? "devices.example.com";
  const caFlag = health?.step_ca_url ? "" : " --step-ca-url https://ca.example.com";

  const tokenCmd = `step ca token <hostname>.${domain} --provisioner devices`;
  const oneLineMtls = `curl -fsSL ${origin}/install.sh | sudo bash -s -- --step-token <TOKEN>${caFlag} --enable-wol`;
  const oneLineLocal = `curl -fsSL ${origin}/install.sh | sudo bash -s -- --enable-wol`;
  const uninstallCmd = `curl -fsSL ${origin}/install.sh | sudo bash -s -- --uninstall`;

  function copy(key: string, text: string) {
    navigator.clipboard?.writeText(text);
    setCopied(key);
    setTimeout(() => setCopied((v) => (v === key ? null : v)), 1500);
  }

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      onClick={onClose}
      className="fixed inset-0 z-50 bg-black/25 dark:bg-black/55 backdrop-blur-xs flex items-center justify-center p-4"
    >
      <motion.div
        initial={{ opacity: 0, scale: 0.96, y: 12 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        exit={{ opacity: 0, scale: 0.96, y: 12 }}
        transition={{ type: "spring", stiffness: 380, damping: 30 }}
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-lg rounded-[22px] apple-glass overflow-hidden"
      >
        <div className="px-5 py-4 border-b border-black/[0.055] dark:border-white/[0.07] flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-[10px] apple-surface flex items-center justify-center text-[#1C1C1E] dark:text-[#F5F5F7]">
              <Terminal className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-[14.5px] font-semibold tracking-[-0.02em] text-[#1C1C1E] dark:text-[#F5F5F7]">
                Enroll a Linux Device
              </h2>
              <p className="text-[11.5px] text-[#8E8E93]">
                Pure openssl + curl · auto-renewing mTLS cert · automatic updates
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-full bg-black/[0.05] dark:bg-white/[0.08] text-[#636366] dark:text-[#AEAEB2] hover:bg-black/[0.09] dark:hover:bg-white/[0.14] transition-colors cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          {/* Mode selector */}
          <div className="grid grid-cols-2 p-[3px] rounded-[10px] bg-black/[0.05] dark:bg-white/[0.075]">
            {(
              [
                ["mtls", "mTLS (step-ca)"],
                ["local", "Quick Start (LAN)"],
              ] as [Mode, string][]
            ).map(([value, label]) => {
              const active = mode === value;
              return (
                <button
                  key={value}
                  onClick={() => setMode(value)}
                  className={`relative py-[5px] text-[12px] font-medium rounded-[7px] transition-colors cursor-pointer ${
                    active
                      ? "bg-white dark:bg-[#3A3A3C] text-[#1C1C1E] dark:text-[#F5F5F7] shadow-[0_1px_3px_rgba(0,0,0,0.12)]"
                      : "text-[#636366] dark:text-[#98989D] hover:text-[#1C1C1E] dark:hover:text-[#F5F5F7]"
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>

          {mode === "mtls" ? (
            <>
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-[12px]">
                  <span className="font-medium text-[#37352F] dark:text-[#E2E2DF]">
                    1. Mint a one-time enrollment token
                  </span>
                  <button
                    onClick={() => copy("tok", tokenCmd)}
                    className="flex items-center gap-1 text-[11px] text-[#787774] hover:text-[#1F1F1D] dark:hover:text-white cursor-pointer"
                  >
                    {copied === "tok" ? (
                      <Check className="w-3 h-3 text-emerald-500" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                    <span>{copied === "tok" ? "Copied" : "Copy"}</span>
                  </button>
                </div>
                <pre className="p-3 rounded-xl bg-[#F7F7F5] dark:bg-[#191918] border border-[#ECECE8] dark:border-[#2E2E2C] text-[12px] font-mono text-[#1F1F1D] dark:text-[#E5E5E2] overflow-x-auto">
                  {tokenCmd}
                </pre>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-[12px]">
                  <span className="font-medium text-[#37352F] dark:text-[#E2E2DF]">
                    2. Install & enroll on the target Linux device
                  </span>
                  <button
                    onClick={() => copy("mtls", oneLineMtls)}
                    className="flex items-center gap-1 text-[11px] text-[#787774] hover:text-[#1F1F1D] dark:hover:text-white cursor-pointer"
                  >
                    {copied === "mtls" ? (
                      <Check className="w-3 h-3 text-emerald-500" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                    <span>{copied === "mtls" ? "Copied" : "Copy"}</span>
                  </button>
                </div>
                <pre className="p-3 rounded-xl bg-[#F7F7F5] dark:bg-[#191918] border border-[#ECECE8] dark:border-[#2E2E2C] text-[11.5px] font-mono text-[#1F1F1D] dark:text-[#E5E5E2] overflow-x-auto">
                  {oneLineMtls}
                </pre>
              </div>
            </>
          ) : (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[12px]">
                <span className="font-medium text-[#37352F] dark:text-[#E2E2DF]">
                  Install & connect directly (no mTLS)
                </span>
                <button
                  onClick={() => copy("local", oneLineLocal)}
                  className="flex items-center gap-1 text-[11px] text-[#787774] hover:text-[#1F1F1D] dark:hover:text-white cursor-pointer"
                >
                  {copied === "local" ? (
                    <Check className="w-3 h-3 text-emerald-500" />
                  ) : (
                    <Copy className="w-3 h-3" />
                  )}
                  <span>{copied === "local" ? "Copied" : "Copy"}</span>
                </button>
              </div>
              <pre className="p-3 rounded-xl bg-[#F7F7F5] dark:bg-[#191918] border border-[#ECECE8] dark:border-[#2E2E2C] text-[11.5px] font-mono text-[#1F1F1D] dark:text-[#E5E5E2] overflow-x-auto">
                {oneLineLocal}
              </pre>
            </div>
          )}

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[12px]">
              <span className="font-medium text-[#787774] dark:text-[#9B9A97]">
                Uninstall
              </span>
              <button
                onClick={() => copy("rm", uninstallCmd)}
                className="flex items-center gap-1 text-[11px] text-[#787774] hover:text-[#1F1F1D] dark:hover:text-white cursor-pointer"
              >
                {copied === "rm" ? (
                  <Check className="w-3 h-3 text-emerald-500" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>{copied === "rm" ? "Copied" : "Copy"}</span>
              </button>
            </div>
            <pre className="p-2.5 rounded-xl bg-[#F7F7F5] dark:bg-[#191918] border border-[#ECECE8] dark:border-[#2E2E2C] text-[11px] font-mono text-[#787774] dark:text-[#9B9A97] overflow-x-auto">
              {uninstallCmd}
            </pre>
          </div>

          <p className="text-[11.5px] text-[#787774] dark:text-[#9B9A97] leading-relaxed">
            Installs <span className="font-mono">/usr/local/bin/control-agent</span> and a
            hardened systemd unit. Add <span className="font-mono">--watchdog</span> on headless
            servers for RAM-locked OOM immunity and 30s hardware watchdog recovery.
          </p>
        </div>
      </motion.div>
    </motion.div>
  );
}
