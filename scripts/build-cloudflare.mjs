import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildPwa } from "./build-netlify.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const srcStatic = path.join(root, "netlify", "public");
const distDir = path.join(root, "dist");

await fs.rm(distDir, { recursive: true, force: true });
await fs.mkdir(distDir, { recursive: true });

await buildPwa({
  outDir: distDir,
  apiEndpoint: "/api/crm",
});

const staticFiles = [
  "manifest.webmanifest",
  "pwa-runtime.js",
  "sw.js",
  "_headers",
];

for (const file of staticFiles) {
  await fs.copyFile(path.join(srcStatic, file), path.join(distDir, file));
}

await fs.cp(path.join(srcStatic, "icons"), path.join(distDir, "icons"), { recursive: true });
console.log("Built Cloudflare Pages bundle at dist/");
