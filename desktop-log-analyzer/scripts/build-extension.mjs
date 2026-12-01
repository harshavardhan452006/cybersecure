import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '..');
const srcDir = path.join(projectRoot, 'browser-extension');
const outDir = path.join(projectRoot, 'dist-extension');

if (!fs.existsSync(srcDir)) {
  throw new Error(`Extension source folder not found: ${srcDir}`);
}

const manifestPath = path.join(srcDir, 'manifest.json');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

if (manifest.manifest_version !== 3) {
  throw new Error(`Expected manifest_version 3, got ${manifest.manifest_version}`);
}

const requiredFiles = new Set([
  'manifest.json',
  manifest.background?.service_worker,
  manifest.action?.default_popup,
  'popup.js',
  'popup.css',
]);

for (const iconPath of Object.values(manifest.icons || {})) {
  requiredFiles.add(iconPath);
}
for (const iconPath of Object.values(manifest.action?.default_icon || {})) {
  requiredFiles.add(iconPath);
}
for (const cs of manifest.content_scripts || []) {
  for (const js of cs.js || []) requiredFiles.add(js);
  for (const css of cs.css || []) requiredFiles.add(css);
}

for (const rel of requiredFiles) {
  if (!rel) continue;
  const full = path.join(srcDir, rel);
  if (!fs.existsSync(full)) {
    throw new Error(`Missing required extension file referenced by manifest: ${full}`);
  }
  if (rel.endsWith('.js')) {
    execFileSync(process.execPath, ['--check', full], { stdio: 'inherit' });
  }
}

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });

for (const rel of requiredFiles) {
  if (!rel) continue;
  const srcFile = path.join(srcDir, rel);
  const dstFile = path.join(outDir, rel);
  fs.mkdirSync(path.dirname(dstFile), { recursive: true });
  fs.copyFileSync(srcFile, dstFile);
}

console.log(`Built CyberSecur MV3 extension cleanly:`);
console.log(`  Source: ${srcDir}`);
console.log(`  Output: ${outDir}`);
console.log(`  Files:  ${Array.from(requiredFiles).filter(Boolean).sort().join(', ')}`);
