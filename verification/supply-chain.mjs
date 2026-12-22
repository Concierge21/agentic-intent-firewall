/**
 * Supply-chain checks. usage: node verification/supply-chain.mjs [--offline] [--sbom <new file>]
 *  1 lockfile: every package pinned, from the public npm registry, with a SHA-512 hash; install scripts listed
 *  2 known vulnerabilities (npm audit) and 3 registry signatures and provenance (npm audit signatures); both need the network
 *  4 secrets: every version of every file ever committed on any branch or tag. Prints type and path, NEVER the value.
 * Exit 0 only when nothing is wrong. A check that could not run is UNCHECKED and also gives exit 1 (never "fine").
 */
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
const arg = (k) => { const i = process.argv.indexOf(k); return i < 0 ? undefined : process.argv[i + 1]; };
const offline = process.argv.includes('--offline'); let bad = 0;
const say = (state, name, detail) => { if (state !== 'OK') bad++; console.log(`${state.padEnd(9)} ${name}: ${detail}`); };
const run = (c, a, o = {}) => spawnSync(c, a, { encoding: 'utf8', maxBuffer: 1 << 30, ...o });

const lock = JSON.parse(fs.readFileSync('package-lock.json', 'utf8')); const pk = Object.entries(lock.packages).filter(([k]) => k);
const weak = pk.filter(([, p]) => !p.link && (!/^sha512-/.test(p.integrity ?? '') || !/^https:\/\/registry\.npmjs\.org\//.test(p.resolved ?? '')));
say(weak.length ? 'FAIL' : 'OK', 'lockfile', `${pk.length} packages, ${weak.length} without SHA-512 or from another source ${weak.map(([k]) => k).join(' ')}`);
const scripts = pk.filter(([, p]) => p.hasInstallScript).map(([k]) => k);
say(scripts.length ? 'REVIEW' : 'OK', 'install scripts', scripts.length ? scripts.join(' ') : 'none');

if (offline) { say('UNCHECKED', 'vulnerabilities', 'offline'); say('UNCHECKED', 'registry signatures', 'offline'); }
else {
  let v; try { v = JSON.parse(run('npm', ['audit', '--json']).stdout).metadata.vulnerabilities; } catch { /* reported below */ }
  say(!v ? 'UNCHECKED' : v.total ? 'FAIL' : 'OK', 'vulnerabilities', v ? JSON.stringify(v) : 'npm audit gave no answer');
  const s = run('npm', ['audit', 'signatures']); const txt = (s.stdout + s.stderr).trim().replace(/\s*\n\s*/g, '; ').slice(0, 400);
  say(s.status === 0 ? 'OK' : /invalid|missing/i.test(txt) ? 'FAIL' : 'UNCHECKED', 'registry signatures', txt);
}

const RULES = { privateKey: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----\s+[A-Za-z0-9+/=]{40}/, aws: /\bAKIA[0-9A-Z]{16}\b/, stripe: /\b[sr]k_live_[A-Za-z0-9]{20,}/, github: /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})/,
  slack: /\bxox[abprs]-[A-Za-z0-9-]{20,}/, google: /\bAIza[0-9A-Za-z_-]{35}\b/, anthropic: /\bsk-ant-[A-Za-z0-9_-]{30,}/, npm: /\bnpm_[A-Za-z0-9]{36}\b/, jwt: /\beyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/,
  aifAgentKey: /\baifk\.agt_[0-9a-f]{12,}\.[A-Za-z0-9_-]{43}\b/, aifAdminToken: /\baift\.tok_[0-9a-f]{18}\.[A-Za-z0-9_-]{43}\b/ };
/** Reviewed by hand: a public documentation example or an obviously synthetic value, bound to one exact file version. */
const REVIEWED = new Map(Object.entries(JSON.parse(fs.readFileSync(new URL('./secret-scan-reviewed.json', import.meta.url), 'utf8'))));
const objs = run('git', ['rev-list', '--objects', '--all']).stdout.split('\n').map((l) => [l.slice(0, 40), l.slice(41)]).filter(([h, p]) => h && p);
const types = run('git', ['cat-file', '--batch-check=%(objectname) %(objecttype)'], { input: objs.map(([h]) => h).join('\n') }).stdout.split('\n');
const blobs = objs.filter((_, i) => types[i]?.endsWith(' blob')); const hits = []; let reviewed = 0;
const buf = spawnSync('git', ['cat-file', '--batch'], { input: blobs.map(([h]) => h).join('\n'), maxBuffer: 1 << 30 }).stdout; let at = 0;
for (const [h, p] of blobs) {
  const nl = buf.indexOf(10, at); const size = Number(buf.toString('utf8', at, nl).split(' ')[2]); const text = buf.toString('latin1', nl + 1, nl + 1 + size); at = nl + 2 + size;
  for (const [t, re] of Object.entries(RULES)) if (re.test(text)) { if (REVIEWED.get(h)?.includes(t)) reviewed++; else hits.push(`${t} ${h.slice(0, 12)} ${p}`); }
}
say(!blobs.length || at !== buf.length ? 'UNCHECKED' : hits.length ? 'FAIL' : 'OK', 'secrets in history', `${blobs.length} file versions, ${hits.length} finding(s), ${reviewed} reviewed`); for (const h of hits) console.log('          ' + h);

if (arg('--sbom')) { const s = run('npm', ['sbom', '--sbom-format', 'cyclonedx']); fs.writeFileSync(arg('--sbom'), s.stdout, { flag: 'wx' }); say(s.status === 0 ? 'OK' : 'FAIL', 'software list (CycloneDX)', arg('--sbom')); }
process.exit(bad ? 1 : 0);
