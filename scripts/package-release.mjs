import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { resolve } from 'node:path';

const rootDir = process.cwd();
const distDir = resolve(rootDir, 'dist');
const manifestPath = resolve(distDir, 'manifest.json');

if (!existsSync(manifestPath)) {
  console.error('ERROR: dist/manifest.json missing. Run "npm run build" first.');
  process.exit(1);
}

const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
const version = manifest.version;
if (typeof version !== 'string' || !/^\d+\.\d+\.\d+/.test(version)) {
  console.error(`ERROR: Invalid manifest version "${String(version)}".`);
  process.exit(1);
}

const releaseDir = resolve(rootDir, 'release');
mkdirSync(releaseDir, { recursive: true });

const zipFileName = `phishguard-v${version}.zip`;
const zipPath = resolve(releaseDir, zipFileName);

if (existsSync(zipPath)) {
  rmSync(zipPath);
}

// Package only production artifacts from dist/, excluding OS metadata & maps.
execFileSync(
  'zip',
  ['-r', '-q', zipPath, '.', '-x', '*.DS_Store', '*.map', '*.test.*', '*.spec.*'],
  { cwd: distDir, stdio: 'inherit' },
);

const listing = execFileSync('unzip', ['-Z1', zipPath], { encoding: 'utf8' })
  .split(/\r?\n/)
  .map((line) => line.trim())
  .filter(Boolean);

const requiredEntries = [
  'manifest.json',
  '_locales/en/messages.json',
  'background.js',
  'content.js',
  'popup.html',
  'dashboard.html',
  'options.html',
  'icons/icon-16.png',
  'icons/icon-32.png',
  'icons/icon-48.png',
  'icons/icon-128.png',
];

for (const req of requiredEntries) {
  if (!listing.includes(req)) {
    console.error(`ERROR: Release archive missing required file "${req}".`);
    process.exit(1);
  }
}

const prohibitedEntry = listing.find(
  (entry) =>
    entry.startsWith('tests/') ||
    entry.startsWith('node_modules/') ||
    entry.includes('.env') ||
    entry.includes('.test.') ||
    entry.includes('.spec.') ||
    entry.endsWith('.map'),
);

if (prohibitedEntry) {
  console.error(`ERROR: Prohibited file inside release archive: "${prohibitedEntry}".`);
  process.exit(1);
}

const zipBytes = statSync(zipPath).size;
console.log(
  `Created verified release package: release/${zipFileName} (${zipBytes} bytes, ${listing.length} files)`,
);
