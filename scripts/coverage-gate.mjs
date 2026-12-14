// Conservative coverage gate for the TypeScript suites. Node's built-in test runner exposes
// --test-coverage-* thresholds; this runs the whole workspace suite (core, node, worker, web)
// with thresholds that can only be raised over time.
import { spawnSync } from 'node:child_process';

const files = [
  'apps/server-core/src/*.test.ts',
  'apps/server-node/src/*.test.ts',
  'apps/worker/src/*.test.ts',
  'apps/web/src/*.test.ts',
];
const args = [
  '--experimental-strip-types', '--test', '--experimental-test-coverage',
  '--test-coverage-lines=20',
  '--test-coverage-branches=30',
  '--test-coverage-functions=15',
  ...files,
];
const res = spawnSync(process.execPath, args, { stdio: 'inherit' });
process.exit(res.status ?? 1);
