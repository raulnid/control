import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const here = dirname(fileURLToPath(import.meta.url));
const cacheBase = resolve(here, "../node_modules/.cache");
mkdirSync(cacheBase, { recursive: true });
const outDir = mkdtempSync(join(cacheBase, "control-ui-tests-"));

const entryPoints = [
  resolve(here, "utils.test.ts"),
  resolve(here, "api.test.ts"),
  resolve(here, "components.test.tsx"),
];

try {
  await esbuild.build({
    entryPoints,
    outdir: outDir,
    bundle: true,
    format: "esm",
    platform: "node",
    jsx: "automatic",
    packages: "external",
    define: {
      "import.meta.env": JSON.stringify({ VITE_API_BASE: "" }),
    },
    outExtension: { ".js": ".mjs" },
  });

  const built = [
    join(outDir, "utils.test.mjs"),
    join(outDir, "api.test.mjs"),
    join(outDir, "components.test.mjs"),
  ];
  execFileSync(process.execPath, ["--test", ...built], { stdio: "inherit" });
} finally {
  rmSync(outDir, { recursive: true, force: true });
}
