/**
 * Agent room: a filter for system calls, applied last, inherited by every child and impossible to take off. It removes what an agent program does not
 * need and kernel attacks do: new namespaces, mounts, tracing, BPF, io_uring, keyrings, modules, foreign socket families (among them VSOCK, which
 * reaches the host of a virtual machine and ignores network namespaces), and typing into a terminal.
 */
const ERRNO = (n: number) => 0x00050000 | n;
const ALLOW = 0x7fff0000, KILL = 0x80000000, EPERM = 1, ENOSYS = 38, EAFNOSUPPORT = 97;
interface Arch { audit: number; deny: number[]; clone: number; clone3: number; socket: number; socketpair: number; ioctl: number; x32: boolean }
const COMMON = [425, 426, 427, 428, 429, 430, 431, 432, 433, 438, 442];                        // io_uring, new mount calls, pidfd_getfd
const ARCH: Partial<Record<string, Arch>> = {
  x64: { audit: 0xc000003e, x32: true, clone: 56, clone3: 435, socket: 41, socketpair: 53, ioctl: 16,
    deny: [101, 103, 155, 161, 163, 164, 165, 166, 167, 168, 169, 175, 176, 179, 246, 248, 249, 250, 272, 298, 303, 304, 308, 310, 311, 312, 313, 320, 321, 323, ...COMMON] },
  arm64: { audit: 0xc00000b7, x32: false, clone: 220, clone3: 435, socket: 198, socketpair: 199, ioctl: 29,
    deny: [39, 40, 41, 51, 60, 89, 97, 104, 105, 106, 116, 117, 142, 170, 217, 218, 219, 224, 225, 241, 264, 265, 268, 270, 271, 272, 273, 280, 282, 294, ...COMMON] },
};
/** The filter as a classic BPF program in hex; undefined where the numbers of the calls are not known here. */
export function syscallFilter(arch: string = process.arch): string | undefined {
  const a = ARCH[arch]; if (!a) return undefined; const p: Array<[number, number, number, number]> = [];
  const load = (k: number) => p.push([0x20, 0, 0, k]), ret = (k: number) => p.push([0x06, 0, 0, k >>> 0]);
  const arg0 = 16, arg1 = 24;                                                                 // low halves of the first two arguments
  load(4); p.push([0x15, 1, 0, a.audit]); ret(KILL); load(0);
  if (a.x32) { p.push([0x35, 0, 1, 0x40000000]); ret(ERRNO(EPERM)); }
  for (const n of a.deny) { p.push([0x15, 0, 1, n]); ret(ERRNO(EPERM)); }
  p.push([0x15, 0, 1, a.clone3]); ret(ERRNO(ENOSYS));                                         // programs then use clone, whose flags can be read
  p.push([0x15, 0, 4, a.clone]); load(arg0); p.push([0x45, 0, 1, 0x7e020000]); ret(ERRNO(EPERM)); ret(ALLOW);
  for (const s of [a.socket, a.socketpair]) { p.push([0x15, 0, 7, s]); load(arg0); for (const [i, f] of [1, 2, 10, 16].entries()) p.push([0x15, 4 - i, 0, f]); ret(ERRNO(EAFNOSUPPORT)); ret(ALLOW); }
  p.push([0x15, 0, 5, a.ioctl]); load(arg1); p.push([0x15, 1, 0, 0x5412]); p.push([0x15, 0, 1, 0x541c]); ret(ERRNO(EPERM)); ret(ALLOW);
  ret(ALLOW); const b = Buffer.alloc(p.length * 8); p.forEach(([c, t, f, k], i) => { b.writeUInt16LE(c, i * 8); b[i * 8 + 2] = t; b[i * 8 + 3] = f; b.writeUInt32LE(k >>> 0, i * 8 + 4); }); return b.toString('hex');
}
/** Arguments: number of prctl, filter, program. Applies the filter and becomes the program in the remaining arguments. prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER). */
export const APPLY_FILTER = `my $n = shift; my $f = pack("H*", shift); my $p = pack("S x6 P", length($f) / 8, $f); syscall($n + 0, 38, 1, 0, 0, 0) == 0 or die "no-new-privs: $!"; syscall($n + 0, 22, 2, $p, 0, 0) == 0 or die "filter: $!"; exec { $ARGV[0] } @ARGV; die "exec: $!"`;
export const PRCTL: Record<string, string> = { x64: '157', arm64: '167' };
