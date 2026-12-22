/** Opens a page in the owner's normal browser. The address goes in as one argument; no shell is involved. */
import { spawn } from 'node:child_process';
export function browserCommand(url: string, platform: string = process.platform): { cmd: string; args: string[] } {
  if (!/^http:\/\/127\.0\.0\.1:\d+\/[A-Za-z0-9_\-/#=&]*$/.test(url)) throw new Error('only the local AIF address is opened');
  if (platform === 'win32') return { cmd: 'rundll32', args: ['url.dll,FileProtocolHandler', url] };
  return { cmd: platform === 'darwin' ? 'open' : 'xdg-open', args: [url] };
}
export function openBrowser(url: string, onFail: () => void): void {
  const { cmd, args } = process.env.AIF_BROWSER ? { cmd: process.env.AIF_BROWSER, args: [url] } : browserCommand(url);
  const k = spawn(cmd, args, { stdio: 'ignore', detached: true, windowsHide: true }); k.on('error', onFail); k.on('exit', (c) => { if (c) onFail(); }); k.unref();
}
