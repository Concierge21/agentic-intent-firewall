/**
 * The signed-in user's own second factor: turn on (password -> key for the app -> first code -> recovery codes), replace, turn off.
 * The key and the recovery codes exist only in this page while it is open; nothing is stored in the browser. Passwords and codes are
 * read from the form, sent once and cleared. Data from AIF is checked for its exact form and escaped before it is shown.
 */
import { confirmSecondFactor, secondFactor } from './api.ts';
import type { SecondFactorState } from './validate.ts';
import { esc } from './ui.ts';

const field = (id: string, label: string, attrs: string) => `<label class="fld"><span>${label}</span><input id="${id}" ${attrs} required></label>`;
const PASSWORD = field('sfpassword', 'Your password', 'type="password" maxlength="1024" autocomplete="current-password"');
const code = (label: string) => field('sfcode', label, 'inputmode="numeric" maxlength="40" autocomplete="one-time-code" spellcheck="false"');
const note = (text: string) => `<div class="banner err" role="alert" id="sferror"><span class="dot"></span><span>${esc(text)}</span></div>`;

export function mountSecondFactor(el: HTMLElement, start: SecondFactorState, changed: (s: SecondFactorState) => void): () => void {
  let s = start; let gone = false;
  const draw = (html: string) => { if (!gone) el.innerHTML = `<div class="card" style="max-width:620px">${html}</div>`; };
  const val = (id: string) => (el.querySelector(`#${id}`) as HTMLInputElement | null)?.value ?? '';
  /** One submit at a time; the fields are emptied before anything is sent. */
  const onForm = (id: string, send: (password: string, code: string) => Promise<void>, again: (error: string) => void) => {
    const f = el.querySelector(`#${id}`) as HTMLFormElement | null; let busy = false;
    f?.addEventListener('submit', (e) => {
      e.preventDefault(); if (busy) return; busy = true; const p = val('sfpassword'), c = val('sfcode').trim(); f.querySelectorAll('input').forEach((i) => { i.value = ''; }); f.querySelectorAll('button').forEach((b) => { b.disabled = true; });
      send(p, c).catch((x) => again(x instanceof Error ? x.message : 'failed'));
    });
    (f?.querySelector('input') as HTMLInputElement | null)?.focus();
  };
  function home(error = '') {
    draw(`<h3>${s.active ? 'Your second factor is on' : 'Your second factor is off'}</h3>${error ? note(error) : ''}
      <p class="muted">${s.active ? `Signing in, approving and changing settings ask for a code. Recovery codes left: <b id="sfleft">${s.recoveryCodesLeft}</b>.` : `${s.required ? '<b>AIF requires it. Until you set it up you can look at everything, but not approve.</b>' : 'Today your password alone is enough to approve.'} You need an authenticator app on your phone; any will do.`}</p>
      <form id="sfstart">${PASSWORD}${s.active ? code('Current code, or a recovery code') : ''}<button class="btn-primary" type="submit">${s.active ? 'Set up a new phone or new recovery codes' : 'Turn on'}</button></form>
      ${s.active && !s.required ? '<p style="margin-top:14px"><button class="chip" type="button" id="sfoff">Turn off…</button></p>' : ''}`);
    onForm('sfstart', async (p, c) => { setup(await secondFactor('start', p, c)); }, home);
    el.querySelector('#sfoff')?.addEventListener('click', () => off());
  }
  function setup(raw: unknown, error = '') {
    const d = raw as { secret?: unknown }; const secret = typeof d?.secret === 'string' && /^[A-Z2-7]{32}$/.test(d.secret) ? d.secret : undefined; const uri = typeof (raw as any)?.uri === 'string' && /^otpauth:\/\/totp\/[\x21-\x7e]{1,600}$/.test((raw as any).uri) ? (raw as any).uri as string : undefined;
    if (!secret || !uri) { home('AIF sent an answer that this page does not understand; nothing was changed'); return; }
    draw(`<h3>Add AIF to your authenticator app</h3>${error ? note(error) : ''}<p class="muted">In the app choose "enter a setup key", type of key "time based", and type this key. On the phone itself you can <a id="sfuri" href="${esc(uri)}">open the app directly</a>.</p>
      <p class="mono" id="sfsecret" style="font-size:16px;overflow-wrap:anywhere">${esc(secret.match(/.{4}/g)!.join(' '))}</p>
      <form id="sfconfirm">${code('The 6-digit code the app shows now')}<button class="btn-primary" type="submit">Confirm</button></form><p class="muted">Nothing changes until you confirm. The key is valid for 10 minutes.</p>`);
    onForm('sfconfirm', async (_p, c) => { codes(await confirmSecondFactor(c)); }, (e) => setup(raw, e));
  }
  function codes(raw: unknown) {
    const list = (raw as { recoveryCodes?: unknown })?.recoveryCodes; const ok = Array.isArray(list) ? list.filter((x): x is string => typeof x === 'string' && /^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$/.test(x)) : [];
    s = { ...s, active: true, recoveryCodesLeft: ok.length }; changed(s);
    draw(`<h3>It is on. Save your recovery codes now</h3><p class="muted">If you lose your phone, each of these works <b>once</b> in place of a code. They are shown only here and only now. Print them, or keep them in a password manager, not on the same phone.</p>
      <ul class="mono" id="sfcodes" style="columns:2;font-size:14px">${ok.map((x) => `<li>${esc(x)}</li>`).join('')}</ul><button class="btn-primary" type="button" id="sfdone">I have saved them</button>`);
    el.querySelector('#sfdone')?.addEventListener('click', () => home());
  }
  function off(error = '') {
    draw(`<h3>Turn off your second factor?</h3>${error ? note(error) : ''}<p class="muted">Then your password alone is enough again to sign in and to approve.</p><form id="sfremove">${PASSWORD}${code('Current code, or a recovery code')}<button class="btn-reject" type="submit">Turn off</button> <button class="chip" type="button" id="sfback">Keep it on</button></form>`);
    onForm('sfremove', async (p, c) => { await secondFactor('remove', p, c); s = { ...s, active: false, recoveryCodesLeft: 0 }; changed(s); home(); }, off);
    el.querySelector('#sfback')?.addEventListener('click', () => home());
  }
  home();
  return () => { gone = true; el.innerHTML = ''; };
}
