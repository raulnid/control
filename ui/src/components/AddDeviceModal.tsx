import { useState } from "react";
import { motion } from "framer-motion";
import { Check, Copy, Terminal, X } from "lucide-react";

interface AddDeviceModalProps {
  onClose: () => void;
}

export function AddDeviceModal({ onClose }: AddDeviceModalProps) {
  const [copied, setCopied] = useState<string | null>(null);
  const origin =
    typeof window !== "undefined" ? window.location.origin : "http://localhost:8080";

  const oneLineInstall = `curl -fsSL ${origin}/install.sh | sudo bash`;
  const oneLineWithWol = `curl -fsSL ${origin}/install.sh | sudo bash -s -- --enable-wol`;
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
        className="w-full max-w-lg rounded-2xl bg-white dark:bg-[#202020] border border-[#E6E5E0] dark:border-[#323230] shadow-2xl overflow-hidden"
      >
        <div className="px-5 py-4 border-b border-[#EFEFED] dark:border-[#2B2B29] flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-7 h-7 rounded-lg bg-[#F7F7F5] dark:bg-[#2B2B29] border border-[#E6E5E0] dark:border-[#383835] flex items-center justify-center text-[#1F1F1D] dark:text-[#EFEFED]">
              <Terminal className="w-3.5 h-3.5" />
            </div>
            <div>
              <h2 className="text-[14px] font-semibold text-[#1F1F1D] dark:text-[#EFEFED]">
                Install on a Linux Device
              </h2>
              <p className="text-[11.5px] text-[#787774] dark:text-[#9B9A97]">
                Downloads the 2 MB Rust binary, sets up systemd, and connects live
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-[#787774] hover:bg-[#F2F2EF] dark:hover:bg-[#2C2C2A] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[12px]">
              <span className="font-medium text-[#37352F] dark:text-[#E2E2DF]">
                One-line installer (recommended)
              </span>
              <button
                onClick={() => copy("one", oneLineInstall)}
                className="flex items-center gap-1 text-[11px] text-[#787774] hover:text-[#1F1F1D] dark:hover:text-white cursor-pointer"
              >
                {copied === "one" ? (
                  <Check className="w-3 h-3 text-emerald-500" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>{copied === "one" ? "Copied" : "Copy"}</span>
              </button>
            </div>
            <pre className="p-3 rounded-xl bg-[#F7F7F5] dark:bg-[#191918] border border-[#ECECE8] dark:border-[#2E2E2C] text-[12px] font-mono text-[#1F1F1D] dark:text-[#E5E5E2] overflow-x-auto">
              {oneLineInstall}
            </pre>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[12px]">
              <span className="font-medium text-[#37352F] dark:text-[#E2E2DF]">
                With Wake-on-LAN auto-enabled (desktops)
              </span>
              <button
                onClick={() => copy("wol", oneLineWithWol)}
                className="flex items-center gap-1 text-[11px] text-[#787774] hover:text-[#1F1F1D] dark:hover:text-white cursor-pointer"
              >
                {copied === "wol" ? (
                  <Check className="w-3 h-3 text-emerald-500" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>{copied === "wol" ? "Copied" : "Copy"}</span>
              </button>
            </div>
            <pre className="p-3 rounded-xl bg-[#F7F7F5] dark:bg-[#191918] border border-[#ECECE8] dark:border-[#2E2E2C] text-[11.5px] font-mono text-[#1F1F1D] dark:text-[#E5E5E2] overflow-x-auto">
              {oneLineWithWol}
            </pre>
          </div>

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
            Installs <span className="font-mono">/usr/local/bin/control-agent</span>,{" "}
            <span className="font-mono">/etc/default/control-agent</span>, and a
            hardened <span className="font-mono">systemd</span> unit capped at
            16 MB RAM / 5% CPU.
          </p>
        </div>
      </motion.div>
    </motion.div>
  );
}
