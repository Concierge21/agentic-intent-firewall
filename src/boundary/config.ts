/**
 * The boundary: AIF's engine under an identity that no agent and no other program can use (docs/platform/BOUNDARY.md). Linux, started by root.
 * This file: the owner's settings, the two identities, and what has to be true of the computer before anything starts. Whatever is unclear stops the start.
 */
import fs from 'node:fs';
import path from 'node:path';

export class BoundaryError extends Error {}
const bad = (m: string): never => { throw new BoundaryError(m); };
export interface Identity { name: string; uid: number; gid: number }
export interface BoundaryConfig { engine: Identity; gate: Identity; home: string; settings: Record<string, string>; protectedDestinations: Array<{ address: string; port: number }> }
export interface Layout { home: string; state: string; bin: string; rooms: string; db: string; anchors: string; keys: string; signingKey: string; keyring: string; connectors: string; connectorsFile: string; run: string; socket: string; backups: string }
/** `home` belongs to root and only root can enter it. AIF's own account owns `state` inside, and reaches it only through the view the keeper makes. */
export const layout = (home: string): Layout => { const s = path.join(home, 'state'), at = (...x: string[]) => path.join(s, ...x);
  return { home, state: s, bin: path.join(home, 'bin'), rooms: path.join(home, 'rooms'), db: at('db', 'aif.db'), anchors: at('anchors'), keys: at('keys'), signingKey: at('keys', 'signing.key'), keyring: at('keys', 'keyring'), connectors: at('connectors'), connectorsFile: at('connectors', 'connectors.json'), run: at('run'), socket: at('run', 'engine.sock'), backups: at('backups') }; };

/** Settings the owner may pass on. Everything that says where secrets are, or that weakens isolation, is decided here instead. */
const SETTINGS = new Set(['AIF_HTTP_HOST', 'AIF_HTTP_PORT', 'AIF_TRUST_PROXY', 'AIF_CORS_ORIGINS', 'AIF_HSTS', 'AIF_REMOTE_AGENTS', 'AIF_DB_SYNC', 'AIF_AGENT_CREDENTIAL_TTL_MS', 'AIF_LEGACY_AGENT_KEYS_UNTIL']);
/** Owned by root, and nobody else can change it or exchange it for something else. */
export function onlyRootChanges(p: string, what: string): void {
  let real: string; try { real = fs.realpathSync(p); } catch { return bad(`${what} ${p} does not exist`); }
  for (let x = real; ; x = path.dirname(x)) { const st = fs.statSync(x); const sticky = x !== real && (st.mode & 0o1000) !== 0;
    if (st.uid !== 0 || ((st.mode & 0o022) !== 0 && !sticky)) bad(`${what}: ${x} can be changed by an account other than root`); if (x === '/') return; }
}
/** The same for everything below a folder: AIF's program files. Links must stay inside. */
export function onlyRootChangesTree(dir: string, what: string, max = 100_000): void {
  onlyRootChanges(dir, what); const root = fs.realpathSync(dir); if (!fs.statSync(root).isDirectory()) return; const todo = [root]; let n = 0;
  while (todo.length) { const d = todo.pop()!; for (const name of fs.readdirSync(d)) { const f = path.join(d, name), st = fs.lstatSync(f); if (++n > max) bad(`${what}: too many files to check`);
    if (st.isSymbolicLink()) { let t = ''; try { t = fs.realpathSync(f); } catch { continue; } if (!t.startsWith(root + '/') && t !== root) onlyRootChanges(t, what); continue; }
    if (st.uid !== 0 || (st.mode & 0o022) !== 0) bad(`${what}: ${f} can be changed by an account other than root`); if (st.isDirectory()) todo.push(f); } }
}
export interface Accounts { passwd: string; group: string }
const accounts = (): Accounts => ({ passwd: fs.readFileSync('/etc/passwd', 'utf8'), group: fs.readFileSync('/etc/group', 'utf8') });
/** An account that nobody can sign in to, that is in no other group, and that is neither root nor a shared one. A bare number without an entry is possible. */
export function identity(v: unknown, what: string, a: Accounts = accounts()): Identity {
  const rows = a.passwd.split('\n').map((l) => l.split(':')).filter((r) => r.length >= 7); const n = typeof v === 'number' ? v : NaN;
  const row = typeof v === 'string' ? rows.find((r) => r[0] === v) : rows.find((r) => Number(r[2]) === n);
  if (typeof v === 'string' && !row) return bad(`${what}: there is no account '${v.slice(0, 40)}'. Create it: useradd --system --no-create-home --shell /usr/sbin/nologin ${/^[a-z][a-z0-9-]{0,30}$/.test(v) ? v : 'aif'}`);
  if (typeof v !== 'string' && !(Number.isInteger(n) && n > 0)) return bad(`${what} must be the name of an account`);
  const id: Identity = row ? { name: row[0], uid: Number(row[2]), gid: Number(row[3]) } : { name: String(n), uid: n, gid: n };
  if (!Number.isInteger(id.uid) || id.uid <= 0 || id.gid <= 0) return bad(`${what}: '${id.name}' is the administrator or belongs to its group`); if (id.uid >= 65_534) return bad(`${what}: '${id.name}' is an account other programs use`);
  if (row && !/(\/nologin|\/false)$/.test(row[6])) return bad(`${what}: people can sign in to '${id.name}'. Give it the shell /usr/sbin/nologin`);
  if (rows.filter((r) => Number(r[2]) === id.uid).length > 1) return bad(`${what}: another account has the same number ${id.uid}`);
  for (const g of a.group.split('\n').map((l) => l.split(':'))) if (g.length >= 4) { if (row && g[3].split(',').includes(id.name)) bad(`${what}: '${id.name}' is also in the group '${g[0]}'`); if (Number(g[2]) === id.gid && g[3].trim() && g[3] !== id.name) bad(`${what}: others belong to the group of '${id.name}'`); }
  return id;
}
export function parseBoundary(raw: any, a?: Accounts): BoundaryConfig {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) bad('the boundary file must be a JSON object');
  for (const k of Object.keys(raw)) if (!['account', 'gateAccount', 'home', 'settings', 'protectedDestinations'].includes(k)) bad(`unknown setting '${k.slice(0, 40)}'`);
  const engine = identity(raw.account ?? 'aif', 'account', a), gate = identity(raw.gateAccount ?? 'aif-gate', 'gateAccount', a); if (engine.uid === gate.uid || engine.gid === gate.gid) bad('account and gateAccount must be two different accounts with different groups');
  const home = raw.home ?? '/var/lib/aif'; if (typeof home !== 'string' || !path.isAbsolute(home) || path.resolve(home) !== home || home.split('/').length < 3 || /[\s\0]/.test(home)) bad('home must be a full path such as /var/lib/aif');
  const settings = raw.settings ?? {}; if (typeof settings !== 'object' || Array.isArray(settings)) bad('settings must hold names and texts');
  for (const [k, v] of Object.entries(settings)) { if (!SETTINGS.has(k)) bad(`settings: ${k.slice(0, 60)} cannot be set here`); if (typeof v !== 'string' || /[\0\n]/.test(v)) bad(`settings: ${k} must be a text`); }
  const d = raw.protectedDestinations ?? []; if (!Array.isArray(d) || d.length > 200) bad('protectedDestinations must be a list');
  const protectedDestinations = d.map((x: unknown) => { const m = typeof x === 'string' ? /^(?:(\d{1,3}(?:\.\d{1,3}){3})|\[([0-9a-fA-F:.]+)\]):(\d{1,5})$/.exec(x) : null; const port = Number(m?.[3]); const address = m?.[1] ?? m?.[2] ?? '';
    return m && port >= 1 && port <= 65_535 && (m[2] || m[1].split('.').every((y) => Number(y) <= 255)) ? { address, port } : bad(`protectedDestinations: '${String(x).slice(0, 60)}' is not an address with a port, such as 10.0.0.5:5432`); });
  return { engine, gate, home, settings: settings as Record<string, string>, protectedDestinations };
}
export function loadBoundary(file: string): BoundaryConfig { onlyRootChanges(file, 'the boundary file'); let raw: unknown; try { raw = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { bad(`${file} is not valid JSON`); } return parseBoundary(raw); }
/** Running programs of an account. */
export function processesOf(uid: number): Array<{ pid: number; name: string }> {
  const out: Array<{ pid: number; name: string }> = [];
  for (const x of fs.readdirSync('/proc')) if (/^\d+$/.test(x)) try { const s = fs.readFileSync(`/proc/${x}/status`, 'utf8'); if (/^State:\s*Z/m.test(s)) continue; if (/^Uid:\s*(.*)$/m.exec(s)![1].split(/\s+/).some((u) => Number(u) === uid)) out.push({ pid: Number(x), name: /^Name:\s*(.*)$/m.exec(s)![1] }); } catch { /* ended meanwhile */ }
  return out;
}
/** The environment of AIF's own programs inside. Nothing is taken over from whoever started the keeper. */
export function engineEnv(c: BoundaryConfig, l: Layout): Record<string, string> {
  return { ...c.settings, PATH: '/usr/sbin:/usr/bin:/sbin:/bin', HOME: '/tmp', LANG: 'C.UTF-8', NODE_ENV: 'production', AIF_DB_PATH: l.db, AIF_ANCHOR_DIR: l.anchors, AIF_SIGNING_KEY_FILE: l.signingKey, AIF_KEYRING_DIR: l.keyring, AIF_ENGINE_SOCKET: l.socket,
    ...(fs.existsSync(l.connectorsFile) ? { AIF_CONNECTORS_FILE: l.connectorsFile } : {}) };
}
