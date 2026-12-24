// SPDX-License-Identifier: Apache-2.0
// Zero-hit isolation, secret/key hygiene, and manifest digest scanner for rails/.
import fs from 'node:fs';
import path from 'node:path';
import { computeManifestDigest } from './canonical.mjs';

const BUILTIN_FORBIDDEN = [
  new RegExp(["BEGIN [A-Z ]*", "PRIV", "ATE KEY"].join("")),
  new RegExp("doverlabs\\." + "org", "i"),
  /\/Users\/[A-Za-z0-9._-]+\//,
  /\/home\/[A-Za-z0-9._-]+\//,
  /[A-Z]:\\Users\\[A-Za-z0-9._-]+\\/,
];

const TEXT_EXTENSIONS = new Set([
  '.md', '.mjs', '.js', '.ts', '.json', '.sol', '.move', '.toml', '.txt', '.yaml', '.yml',
]);

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === 'target') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else if (TEXT_EXTENSIONS.has(path.extname(entry.name))) out.push(full);
  }
  return out;
}

export function scanRailsTree(railsDir, extraPatterns = []) {
  const patterns = [...BUILTIN_FORBIDDEN, ...extraPatterns];
  const hits = [];
  for (const file of walk(railsDir)) {
    if (path.basename(file) === 'opsec-scan.mjs') continue;
    const content = fs.readFileSync(file, 'utf8');
    for (const pattern of patterns) {
      if (pattern.test(content)) {
        hits.push({ file: path.relative(railsDir, file), pattern: pattern.source });
      }
    }
  }

  const manifestPath = path.join(railsDir, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const expectedDigest = computeManifestDigest(manifest);
  const digestOk = manifest.digestSha256 === expectedDigest;
  const invariantsOk =
    manifest.schema === 'dover.rail/1' &&
    manifest.capabilities?.readOnlyDefault === true &&
    manifest.capabilities?.unsignedOnly === true &&
    manifest.capabilities?.noSpendKeys === true &&
    manifest.capabilities?.inAppKeyGeneration === false &&
    manifest.capabilities?.writeRequiresApproval === true &&
    manifest.capabilities?.backgroundWork === 'none';

  return {
    ok: hits.length === 0 && digestOk && invariantsOk,
    hits,
    digestOk,
    expectedDigest,
    invariantsOk,
  };
}
