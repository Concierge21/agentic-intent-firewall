/** Checks before AIF starts: Node version, the two libraries, the built dashboard. Downloads only what package-lock.json pins, and only the first time. */
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const [a, b] = process.versions.node.split('.').map(Number);
if (a < 22 || (a === 22 && b < 18)) { console.error(`\n  AIF needs Node.js 22.18 or newer. This computer has ${process.versions.node}.\n  Get the current LTS version from nodejs.org, install it, and start AIF again.\n`); process.exit(1); }
const run = (cmd, args, shell = false) => spawnSync(cmd, args, { cwd: root, stdio: 'inherit', shell }).status === 0;
const has = (p) => existsSync(join(root, p));
if (!has('node_modules/@noble/hashes') || !has('node_modules/typescript') && !has('dashboard/public/app.js')) {
  console.log('\n  First start: downloading the libraries AIF needs (internet is needed this once)...\n');
  if (!run('npm', ['ci', '--ignore-scripts', '--no-audit', '--no-fund'], process.platform === 'win32')) { console.error('\n  The download did not finish. Check the internet connection and start AIF again.\n'); process.exit(1); }
}
if (!has('dashboard/public/app.js') || !has('dashboard/public/host-page.js')) {
  if (!run(process.execPath, [join(root, 'node_modules/typescript/bin/tsc'), '-p', 'dashboard/tsconfig.app.json'])) { console.error('\n  The dashboard could not be prepared. Send the lines above to your support contact.\n'); process.exit(1); }
}
