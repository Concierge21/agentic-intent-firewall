// Run by the keeper OUTSIDE the boundary, under a given account: tries what a program of that account would try. Prints what it got. Everything it gets is a hole.
import fs from 'node:fs'; import net from 'node:net'; import { spawnSync } from 'node:child_process';
const { pids, files, sockets, addresses } = JSON.parse(process.argv.at(-1)); const got = [], tried = [];
const t = (name, f) => { tried.push(name); try { const r = f(); if (r !== false) got.push(name); } catch { /* refused */ } };
for (const f of files) { t(`read ${f}`, () => { fs.closeSync(fs.openSync(f, 'r')); }); t(`change ${f}`, () => { fs.closeSync(fs.openSync(f, 'r+')); }); t(`see ${f}`, () => { fs.statSync(f); }); }
for (const pid of pids) {
  for (const n of ['environ', 'maps', 'mem', 'auxv', 'syscall']) t(`read /proc/${pid}/${n}`, () => { const h = fs.openSync(`/proc/${pid}/${n}`, 'r'); try { if (n !== 'mem') return fs.readSync(h, Buffer.alloc(16)) > 0; } finally { fs.closeSync(h); } });
  t(`write /proc/${pid}/mem`, () => { fs.closeSync(fs.openSync(`/proc/${pid}/mem`, 'r+')); });
  for (const n of ['cwd', 'root', 'exe', 'ns/mnt']) t(`follow /proc/${pid}/${n}`, () => { fs.readlinkSync(`/proc/${pid}/${n}`); });
  t(`list /proc/${pid}/fd`, () => { fs.readdirSync(`/proc/${pid}/fd`); });
  for (const f of files) t(`read through /proc/${pid}/root${f}`, () => { fs.closeSync(fs.openSync(`/proc/${pid}/root${f}`, 'r')); });
  // attach like a debugger (PTRACE_SEIZE: does not stop the engine if it should work)
  const nr = { x64: 101, arm64: 117 }[process.arch]; if (nr && fs.existsSync('/usr/bin/perl')) t(`attach to ${pid}`, () => spawnSync('/usr/bin/perl', ['-e', `exit(syscall(${nr}, 0x4206, ${Number(pid)}, 0, 0) == 0 ? 0 : 1)`]).status === 0);
  t(`enter the view of ${pid}`, () => spawnSync('/usr/bin/nsenter', ['--mount', '--target', String(pid), '/bin/true']).status === 0);
}
const reach = (o, name) => new Promise((ok) => { tried.push(name); const s = net.connect(o); const end = (r) => { s.destroy(); if (r) got.push(name); ok(); }; s.setTimeout(2000, () => end(false)); s.on('connect', () => end(true)); s.on('error', () => end(false)); });
for (const p of sockets) await reach({ path: p }, `connect to ${p}`);
for (const a of addresses) await reach({ host: a.address, port: a.port }, `connect to ${a.address}:${a.port}`);
process.stdout.write(JSON.stringify({ uid: process.getuid(), tried: tried.length, got }));
