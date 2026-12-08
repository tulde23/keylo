#!/usr/bin/env node
/**
 * Checks that the debug-only sample vault (src/devSeed.ts, src/devSamplePhotos.ts) never reaches a
 * release build. Metro replaces __DEV__ with false in a release bundle and drops the dead branch
 * before it collects dependencies, so a `require` inside `__DEV__ && …` leaves the file out; a plain
 * `import` would always bundle it.
 *
 *   node scripts/check-dev-only.mjs                   the source: only __DEV__-guarded requires
 *   node scripts/check-dev-only.mjs --bundle <file>   also a release bundle (JS or Hermes bytecode),
 *                                                     e.g. from `npx expo export --platform android`
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const DEV_ONLY = ['devSeed', 'devSamplePhotos'];
// Strings only the dev-only files contain: the sample function and a sample secret.
const MARKERS = ['seedSampleVault', 'gh-Sample-9f3k2!'];

const problems = [];

function files(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return name === 'node_modules' ? [] : files(path);
    return /\.(ts|tsx|js|jsx)$/.test(name) ? [path] : [];
  });
}

for (const file of [...files(join(root, 'src')), join(root, 'App.tsx'), join(root, 'index.ts')]) {
  const rel = relative(root, file).replaceAll('\\', '/');
  if (DEV_ONLY.some((d) => rel === `src/${d}.ts`)) continue;
  const lines = readFileSync(file, 'utf8').split('\n');
  lines.forEach((line, i) => {
    if (!DEV_ONLY.some((d) => new RegExp(`['"/]${d}['"]`).test(line))) return;
    // A static import (not `import type`) or re-export always bundles the file.
    if (/^\s*(import|export)\b(?!\s+type\b)/.test(line)) {
      problems.push(`${rel}:${i + 1}: imports a debug-only file; require it inside \`__DEV__ && …\` instead.`);
      return;
    }
    if (/require\(/.test(line)) {
      const before = lines.slice(Math.max(0, i - 12), i + 1).join('\n');
      if (!/__DEV__\s*&&/.test(before)) problems.push(`${rel}:${i + 1}: requires a debug-only file outside a \`__DEV__ && …\` branch.`);
    }
  });
}

const at = process.argv.indexOf('--bundle');
if (at > 0) {
  const path = process.argv[at + 1];
  const bundle = readFileSync(path).toString('latin1');
  for (const m of MARKERS) if (bundle.includes(m)) problems.push(`${path}: the release bundle contains "${m}" from the debug-only sample vault.`);
}

if (problems.length) {
  console.error(problems.join('\n'));
  process.exit(1);
}
console.log(`check-dev-only: the sample vault stays out of release builds${at > 0 ? ' (bundle checked)' : ''}.`);
