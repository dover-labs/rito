// SPDX-License-Identifier: Apache-2.0
// Zero-dependency local verification runner for Dover Labs opt-in rails (replaces remote CI).
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanRailsTree } from '../lib/opsec-scan.mjs';

const RAILS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TEST_FILE = path.join(RAILS_DIR, 'tests/rails.test.mjs');

const scan = scanRailsTree(RAILS_DIR);
if (!scan.ok) {
  process.stderr.write(`RAILS SCAN FAILED: ${JSON.stringify(scan)}\n`);
  process.exit(1);
}

execFileSync(process.execPath, ['--test', TEST_FILE], { stdio: 'inherit' });
process.stdout.write(`RAILS VERIFY OK (${path.basename(path.dirname(RAILS_DIR))}): manifest=${scan.expectedDigest.slice(0, 16)}... hits=0\n`);
