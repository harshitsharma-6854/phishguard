import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

const distDir = resolve(process.cwd(), 'dist');
const manifestPath = resolve(distDir, 'manifest.json');

if (!existsSync(manifestPath)) {
  console.error('ERROR: dist/manifest.json not found.');
  process.exit(1);
}

const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));

if (manifest.manifest_version !== 3) {
  console.error(`ERROR: Expected manifest_version 3, got ${manifest.manifest_version}.`);
  process.exit(1);
}

const forbiddenWildcardPermissions = new Set(['<all_urls>', '*://*/*', 'http://*/*', 'https://*/*']);
for (const permList of [
  manifest.permissions ?? [],
  manifest.host_permissions ?? [],
  manifest.optional_host_permissions ?? [],
]) {
  for (const item of permList) {
    if (forbiddenWildcardPermissions.has(item)) {
      console.error(`ERROR: Forbidden broad host permission in manifest: ${item}`);
      process.exit(1);
    }
  }
}

const referencedPaths = new Set();

if (manifest.icons) {
  for (const path of Object.values(manifest.icons)) {
    referencedPaths.add(path);
  }
}

if (manifest.action?.default_popup) {
  referencedPaths.add(manifest.action.default_popup);
}

if (manifest.action?.default_icon) {
  for (const path of Object.values(manifest.action.default_icon)) {
    referencedPaths.add(path);
  }
}

if (manifest.options_page) {
  referencedPaths.add(manifest.options_page);
}

if (manifest.background?.service_worker) {
  referencedPaths.add(manifest.background.service_worker);
}

if (Array.isArray(manifest.content_scripts)) {
  for (const entry of manifest.content_scripts) {
    if (Array.isArray(entry.js)) {
      entry.js.forEach((p) => referencedPaths.add(p));
    }
    if (Array.isArray(entry.css)) {
      entry.css.forEach((p) => referencedPaths.add(p));
    }
  }
}

// Verify dashboard.html exists as an internal extension page
referencedPaths.add('dashboard.html');

// Verify localization bundle when default_locale is declared
if (manifest.default_locale) {
  const localeRelPath = `_locales/${manifest.default_locale}/messages.json`;
  referencedPaths.add(localeRelPath);
  const localeAbsPath = resolve(distDir, localeRelPath);
  if (!existsSync(localeAbsPath)) {
    console.error(`ERROR: Missing default_locale messages catalog: ${localeRelPath}`);
    process.exit(1);
  }
  const localeMessages = JSON.parse(readFileSync(localeAbsPath, 'utf8'));
  const msgPattern = /__MSG_([A-Za-z0-9_@]+)__/g;
  const fieldsToInspect = [
    manifest.name,
    manifest.description,
    manifest.action?.default_title,
  ].filter((v) => typeof v === 'string');

  for (const field of fieldsToInspect) {
    for (const match of field.matchAll(msgPattern)) {
      const key = match[1];
      if (!localeMessages[key] || typeof localeMessages[key].message !== 'string' || !localeMessages[key].message.trim()) {
        console.error(`ERROR: Manifest references missing i18n key "__MSG_${key}__".`);
        process.exit(1);
      }
    }
  }
}

const missing = [];
for (const relPath of referencedPaths) {
  const absPath = resolve(distDir, relPath);
  if (!existsSync(absPath) || statSync(absPath).size === 0) {
    missing.push(relPath);
  }
}

if (missing.length > 0) {
  console.error('ERROR: Missing or empty extension artifacts:', missing);
  process.exit(1);
}

// Verify content.js is a self-contained classic script (no top-level ESM imports)
const contentJs = readFileSync(resolve(distDir, 'content.js'), 'utf8');
if (/^\s*import\s+/m.test(contentJs) || /^\s*export\s+/m.test(contentJs)) {
  console.error('ERROR: dist/content.js contains ES module import/export syntax.');
  process.exit(1);
}

// Ensure no dev/test files, source maps, or dotenv artifacts leaked into dist/
function collectRelativeFiles(dirPath, rootDir = dirPath) {
  const results = [];
  for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
    const full = join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectRelativeFiles(full, rootDir));
    } else {
      results.push(relative(rootDir, full));
    }
  }
  return results;
}

const distFiles = collectRelativeFiles(distDir);
const forbiddenDistFile = distFiles.find(
  (file) =>
    file.endsWith('.map') ||
    file.includes('.test.') ||
    file.includes('.spec.') ||
    file.startsWith('.env') ||
    file.startsWith('tests/') ||
    file.startsWith('fixtures/'),
);
if (forbiddenDistFile) {
  console.error(`ERROR: Forbidden dev/test artifact present in dist/: ${forbiddenDistFile}`);
  process.exit(1);
}

console.log(
  `Verified ${referencedPaths.size} manifest/extension files and ${distFiles.length} total dist/ artifacts:`,
  Array.from(referencedPaths).sort().join(', '),
);
