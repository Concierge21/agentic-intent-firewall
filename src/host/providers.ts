/**
 * Tunnel programs AIF can start. Each is installed and signed in by the OWNER; AIF never downloads one, never creates an
 * account and never buys anything. A provider only says how to start the program, how to read its address, and what it costs
 * and depends on. It has no say in who gets in: that is src/host/gate.ts, on this computer, for every provider alike.
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import type { HostConfig, Paths, ProviderId } from './config.ts';
import { baseEnv } from './service.ts';

export type Mode = 'private' | 'public';
export interface Prepared { command: { target: string; args: string[]; env?: Record<string, string> }; /** address if it is known before the program starts */ url?: string; /** output line that says "running" when the address is already known */ running?: RegExp }
export interface Provider {
  id: ProviderId; label: string; mode: Mode; permanence: 'temporary' | 'permanent'; binary: string; clientIpHeader: string; identityHeader?: string;
  needs: string[]; risks: string[]; seesTraffic: boolean;
  readUrl: (line: string) => string | null;
  prepare: (o: { port: number; cfg: HostConfig; paths: Paths; bin: string }) => Promise<Prepared>;
}
export class ProviderProblem extends Error {}
const TS_PORT = 8443;       // not 443, so an existing "tailscale serve" on this computer is left alone; Funnel allows 443, 8443 and 10000

export function findBinary(name: string, env: NodeJS.ProcessEnv = process.env, platform: string = process.platform): string | null {
  const win = platform === 'win32'; const file = win ? name + '.exe' : name;
  const extra = win ? [`C:\\Program Files\\${name === 'tailscale' ? 'Tailscale' : name}`, `C:\\Program Files (x86)\\${name}`] : ['/usr/local/bin', '/opt/homebrew/bin', '/usr/bin', ...(name === 'tailscale' && platform === 'darwin' ? ['/Applications/Tailscale.app/Contents/MacOS'] : [])];
  for (const d of [...String(env.PATH ?? env.Path ?? '').split(path.delimiter), ...extra]) {
    if (!d || !path.isAbsolute(d)) continue;                // a relative PATH entry could pick up a planted program
    for (const f of name === 'tailscale' && d.endsWith('MacOS') ? ['Tailscale'] : [file]) { const p = path.join(d, f); try { if (fs.statSync(p).isFile()) { if (!win) fs.accessSync(p, fs.constants.X_OK); return p; } } catch { /* next */ } }
  }
  return null;
}
const runJson = (bin: string, args: string[]) => new Promise<any>((ok, no) => {
  const k = spawn(bin, args, { env: baseEnv(), stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true, timeout: 10_000 }); let o = '';
  k.stdout.on('data', (d) => { if (o.length < 5e6) o += d; }); k.on('error', no); k.on('close', () => { try { ok(JSON.parse(o)); } catch { no(new ProviderProblem('Tailscale did not answer. Open the Tailscale app and sign in')); } });
});
async function tailscaleUrl(bin: string): Promise<string> {
  const s = await runJson(bin, ['status', '--json']);
  if (s?.BackendState !== 'Running') throw new ProviderProblem(`Tailscale is not connected on this computer (state: ${String(s?.BackendState ?? 'unknown').slice(0, 30)}). Open the Tailscale app and sign in`);
  const name = String(s?.Self?.DNSName ?? '').replace(/\.$/, '').toLowerCase();
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)*\.ts\.net$/.test(name)) throw new ProviderProblem('Tailscale gave no name for this computer. Turn on MagicDNS and HTTPS certificates in the Tailscale admin console');
  return `https://${name}:${TS_PORT}`;
}
const tailscale = (verb: 'serve' | 'funnel') => async ({ port, bin }: { port: number; bin: string }): Promise<Prepared> =>
  ({ command: { target: 'exec:' + bin, args: [verb, `--https=${TS_PORT}`, `http://127.0.0.1:${port}`] }, url: await tailscaleUrl(bin), running: /https:\/\/|press ctrl\+c/i });
/** cloudflared reads ~/.cloudflared/config.yml by itself, which can change or disable a tunnel. It gets an empty private home instead. */
const cfHome = (p: Paths): Record<string, string> => { const h = p.at('cloudflared-home'); fs.mkdirSync(h, { recursive: true, mode: 0o700 }); return { HOME: h, USERPROFILE: h }; };

export const PROVIDERS: Record<ProviderId, Provider> = {
  'tailscale-serve': {
    id: 'tailscale-serve', label: 'Tailscale (private network)', mode: 'private', permanence: 'permanent', binary: 'tailscale', clientIpHeader: 'x-forwarded-for', identityHeader: 'tailscale-user-login', seesTraffic: false,
    needs: ['A Tailscale account', 'Tailscale installed and signed in on this computer and on each device you will use', 'MagicDNS and HTTPS certificates turned on in the Tailscale admin console'],
    risks: ['Everyone in your Tailscale network can reach the pairing page (not AIF itself)', 'Whoever controls the Tailscale account can add devices to the network'],
    readUrl: () => null, prepare: tailscale('serve'),
  },
  'cloudflare-quick': {
    id: 'cloudflare-quick', label: 'Cloudflare Quick Tunnel (temporary address)', mode: 'public', permanence: 'temporary', binary: 'cloudflared', clientIpHeader: 'cf-connecting-ip', seesTraffic: true,
    needs: ['The cloudflared program installed on this computer', 'No account and no domain'],
    risks: ['For testing and demonstrations only: Cloudflare gives no uptime promise', 'The address changes on every start', 'Cloudflare decrypts and re-encrypts the traffic, so it could read it', 'Anyone on the internet who learns the address reaches the pairing page (not AIF itself)'],
    readUrl: (l) => { const m = /https:\/\/([a-z0-9]+(?:-[a-z0-9]+)+)\.trycloudflare\.com(?=[\s|"/]|$)/.exec(l); return m ? `https://${m[1]}.trycloudflare.com` : null; },
    prepare: async ({ port, paths, bin }) => ({ command: { target: 'exec:' + bin, args: ['tunnel', '--no-autoupdate', '--url', `http://127.0.0.1:${port}`], env: cfHome(paths) } }),
  },
  'cloudflare-named': {
    id: 'cloudflare-named', label: 'Cloudflare Tunnel with your own domain', mode: 'public', permanence: 'permanent', binary: 'cloudflared', clientIpHeader: 'cf-connecting-ip', seesTraffic: true,
    needs: ['A Cloudflare account and a domain managed there', 'A tunnel created in the Cloudflare dashboard that sends your host name to http://127.0.0.1:<remote port>', 'The tunnel token saved in secrets/tunnel.token', 'A fixed remote port and the host name in the settings'],
    risks: ['The address stays the same, so it can be found and probed at any time while it is on', 'Cloudflare decrypts and re-encrypts the traffic, so it could read it', 'The tunnel token lets its holder run your tunnel: keep it private'],
    readUrl: () => null,
    prepare: async ({ cfg, paths, bin }) => {
      if (!cfg.remote.hostname) throw new ProviderProblem('Enter your host name in the settings first');
      if (!cfg.remotePort) throw new ProviderProblem('Set a fixed remote port in the settings first: the Cloudflare dashboard needs to know it');
      let t = ''; try { t = fs.readFileSync(paths.tunnelToken, 'utf8').trim(); } catch { /* below */ }
      if (!/^[A-Za-z0-9_\-+/=.]{40,4000}$/.test(t)) throw new ProviderProblem(`Save the tunnel token in ${paths.tunnelToken} first`);
      fs.chmodSync(paths.tunnelToken, 0o600);
      return { command: { target: 'exec:' + bin, args: ['tunnel', '--no-autoupdate', 'run', '--token-file', paths.tunnelToken], env: cfHome(paths) }, url: `https://${cfg.remote.hostname}`, running: /registered tunnel connection/i };   // the token is passed as a file, never on the command line
    },
  },
  'tailscale-funnel': {
    id: 'tailscale-funnel', label: 'Tailscale Funnel (public address)', mode: 'public', permanence: 'permanent', binary: 'tailscale', clientIpHeader: 'x-forwarded-for', seesTraffic: false,
    needs: ['Tailscale installed and signed in on this computer', 'Funnel allowed for this computer in the Tailscale admin console'],
    risks: ['Tailscale describes Funnel as a beta feature', 'The address stays the same, so it can be found and probed at any time while it is on', 'Anyone on the internet who learns the address reaches the pairing page (not AIF itself)'],
    readUrl: () => null, prepare: tailscale('funnel'),
  },
};
