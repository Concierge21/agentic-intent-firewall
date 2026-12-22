/** What each way of running AIF costs. Prices are list prices read on CHECKED_ON; they change, so the screen shows the date. */
import type { HostConfig, ProviderId } from './config.ts';
export const CHECKED_ON = '2026-12-22';
export interface CostLine { item: string; amount: string; note: string; certainty: 'listed' | 'estimate' | 'not-set' | 'none' }
const TAILSCALE = (commercial: boolean): CostLine => commercial
  ? { item: 'Tunnel: Tailscale', amount: '8 USD per user per month (Standard)', note: 'The free Personal plan is for non-commercial use only. If you use AIF for your business, plan for the paid one', certainty: 'listed' }
  : { item: 'Tunnel: Tailscale', amount: 'Free (Personal plan)', note: 'Up to 6 users, non-commercial use only', certainty: 'listed' };
export function costs(cfg: HostConfig, provider: ProviderId | null): CostLine[] {
  const c = cfg.cost; const out: CostLine[] = [];
  const kwh = c.watts * c.hoursPerDay * 30.4 / 1000;
  out.push(kwh > 0 && c.pricePerKwh > 0 ? { item: 'Electricity for this computer', amount: `about ${(kwh * c.pricePerKwh).toFixed(2)} ${c.currency} per month`, note: `${c.watts} W × ${c.hoursPerDay} h a day × 30.4 days × ${c.pricePerKwh} ${c.currency} per kWh`, certainty: 'estimate' }
    : { item: 'Electricity for this computer', amount: 'not calculated', note: 'Enter watts, hours and price below. The computer must stay on for others to reach AIF', certainty: 'not-set' });
  out.push(provider === null ? { item: 'Tunnel', amount: 'Not used', note: 'Remote access is off', certainty: 'none' }
    : provider.startsWith('tailscale') ? TAILSCALE(c.commercialUse)
    : provider === 'cloudflare-quick' ? { item: 'Tunnel: Cloudflare Quick Tunnel', amount: 'Free', note: 'For testing and demonstrations only; no uptime promise', certainty: 'listed' }
    : { item: 'Tunnel: Cloudflare Tunnel', amount: 'Free', note: 'Needs a Cloudflare account. Its optional extra login (Access) is free up to 50 users', certainty: 'listed' });
  out.push(provider === 'cloudflare-named' ? { item: 'Domain name', amount: 'about 10 USD per year for a .com', note: 'Only this tunnel type needs one; the exact price depends on the ending and the seller', certainty: 'estimate' } : { item: 'Domain name', amount: 'Not needed', note: 'Only a tunnel with your own domain needs one', certainty: 'none' });
  out.push({ item: 'Cloud hosting', amount: 'Not used', note: 'If AIF must stay reachable while this computer is off, it needs a paid server', certainty: 'none' });
  out.push({ item: 'AI models and outside APIs', amount: 'None from AIF', note: 'AIF itself calls no AI model. What your agents use is billed by their own providers', certainty: 'none' });
  return out;
}
