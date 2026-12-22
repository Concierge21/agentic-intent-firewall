/** /host/ on the owner's computer: exchanges the launcher's one-time code for an owner session, then setup, status or AIF itself. */
import { HostError, hostCall, mountHost } from './host.ts';
import { esc } from './ui.ts';
const main = document.getElementById('host')!;
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function whenReady(): Promise<void> {
  main.innerHTML = '<div class="card"><div class="state"><div class="spinner"></div><h4 id="bootline">Starting AIF…</h4></div></div>';
  for (let i = 0; i < 400; i++) { const s = await hostCall('/status').catch(() => null); if (s?.overall === 'online') { location.replace('/'); return; } if (s?.phase === 'blocked') { mountHost(main, { standalone: true }); return; } await wait(400); }
  mountHost(main, { standalone: true });
}
function setup(error = '', keep: Record<string, string> = {}): void {
  main.innerHTML = `<div class="card login host-setup"><h2>Create your administrator account</h2><p class="muted">This happens once. AIF and its database stay on this computer.</p>${error ? `<div class="banner err" role="alert"><span class="dot"></span><span>${esc(error)}</span></div>` : ''}
    <form id="setup"><label class="fld"><span>Organization name</span><input name="orgName" required maxlength="100" autocomplete="organization" value="${esc(keep.orgName ?? '')}"></label><label class="fld"><span>User name</span><input name="userId" required maxlength="64" autocomplete="username" spellcheck="false" value="${esc(keep.userId ?? '')}"></label><label class="fld"><span>Password</span><input name="password" type="password" required maxlength="256" autocomplete="new-password"></label><label class="fld"><span>Password again</span><input name="again" type="password" required maxlength="256" autocomplete="new-password"></label><button class="btn-primary" type="submit">Create account and start AIF</button></form>
    <p class="muted host-note">Nobody can recover this password for you over the internet. Keep it in a password manager.</p></div>`;
  (main.querySelector('input[name=orgName]') as HTMLElement).focus();
  main.querySelector('form')!.addEventListener('submit', async (e) => {
    e.preventDefault(); const v = Object.fromEntries(new FormData(e.target as HTMLFormElement)) as Record<string, string>;
    if (v.password !== v.again) { setup('The two passwords are not the same.', v); return; }
    const b = main.querySelector('button')!; b.disabled = true; b.textContent = 'Creating…';
    try { const r = await hostCall('/setup', { orgName: v.orgName, userId: v.userId, password: v.password });
      main.innerHTML = `<div class="card login host-setup"><h2>Your account is ready</h2><p>Sign in with these details. Write down the organization ID.</p><div class="status-row"><span class="nm">Organization</span><b class="mono" id="orgid">${esc(r.orgId)}</b></div><div class="status-row"><span class="nm">User</span><b class="mono">${esc(r.userId)}</b></div><button class="btn-primary" id="go">Open AIF</button></div>`; main.querySelector('#go')!.addEventListener('click', () => void whenReady()); }
    catch (x) { setup((x as Error).message, v); }
  });
}
async function boot(): Promise<void> {
  const h = new URLSearchParams(location.hash.slice(1)); const code = h.get('open'); const app = h.get('to') === 'app'; history.replaceState(null, '', '/host/');
  let problem = ''; if (code) { try { await hostCall('/session', { code }); } catch (e) { problem = (e as Error).message; } }
  try { const s = await hostCall('/status'); if (s.phase === 'setup') setup(); else if (app) await whenReady(); else mountHost(main, { standalone: true }); }
  catch (e) { const m = (e as HostError).code === 'OWNER_ONLY' ? problem || 'Start AIF with its launcher on this computer. The launcher opens this page with your permission to change host settings.' : (e as Error).message; main.innerHTML = `<div class="card"><h3>Open AIF with its launcher</h3><p class="muted">${esc(m)}</p><p><a class="chip" href="/">Go to the AIF sign-in</a></p></div>`; }
}
void boot();
