/** Batch 7.1A — small DOM + SVG helpers (no framework, no dependencies). */

export function el(html: string): HTMLElement {
  const t = document.createElement('template'); t.innerHTML = html.trim();
  return t.content.firstElementChild as HTMLElement;
}
export function esc(s: unknown): string {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]!));
}

/** Minimal inline-SVG icon set (stroke = currentColor). */
const P: Record<string, string> = {
  grid:'M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z',
  activity:'M22 12h-4l-3 9L9 3l-3 9H2',
  shield:'M12 2l8 3v6c0 5-3.5 8.5-8 11-4.5-2.5-8-6-8-11V5z',
  check:'M20 6L9 17l-5-5',
  clock:'M12 7v5l3 2M12 3a9 9 0 100 18 9 9 0 000-18z',
  users:'M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8zM23 21v-2a4 4 0 00-3-3.87M16 3.13a4 4 0 010 7.75',
  dollar:'M12 1v22M17 5H9.5a3.5 3.5 0 000 7h5a3.5 3.5 0 010 7H6',
  file:'M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8zM14 2v6h6',
  settings:'M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 11-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H3a2 2 0 110-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06a1.65 1.65 0 001.82.33H9a1.65 1.65 0 001-1.51V3a2 2 0 114 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06a1.65 1.65 0 00-.33 1.82V9a1.65 1.65 0 001.51 1H21a2 2 0 110 4h-.09a1.65 1.65 0 00-1.51 1z',
  search:'M21 21l-4.3-4.3M11 19a8 8 0 100-16 8 8 0 000 16z',
  bell:'M18 8a6 6 0 10-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.73 21a2 2 0 01-3.46 0',
  alert:'M12 9v4M12 17h.01M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L14.7 3.9a2 2 0 00-3.4 0z',
  menu:'M3 12h18M3 6h18M3 18h18',
  close:'M6 6l12 12M18 6L6 18',
  logout:'M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4M16 17l5-5-5-5M21 12H9',
  lock:'M19 11H5a2 2 0 00-2 2v7a2 2 0 002 2h14a2 2 0 002-2v-7a2 2 0 00-2-2zM7 11V7a5 5 0 0110 0v4',
  db:'M12 2c4.4 0 8 1.3 8 3s-3.6 3-8 3-8-1.3-8-3 3.6-3 8-3zM4 5v6c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 11v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6',
  plug:'M12 2v6M9 8h6M7 12h10v3a5 5 0 01-10 0zM12 20v2',
  flame:'M12 2s4 4 4 8a4 4 0 01-8 0c0-1 .5-2 .5-2S6 10 6 13a6 6 0 0012 0c0-5-6-11-6-11z',
  eye:'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8zM12 15a3 3 0 100-6 3 3 0 000 6z',
  pause:'M10 4H6v16h4zM18 4h-4v16h4z',
};
export function icon(name: string, cls = ''): string {
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="${cls}"><path d="${P[name] ?? P.grid}"/></svg>`;
}

/** A compact donut from parts [{label,value,color}]. */
export function donut(parts: Array<{ label: string; value: number; color: string }>, size = 150): string {
  const total = parts.reduce((s, p) => s + p.value, 0) || 1;
  const r = size / 2 - 14, cx = size / 2, cy = size / 2, C = 2 * Math.PI * r;
  let off = 0;
  const rings = parts.map((p) => {
    const frac = p.value / total, len = frac * C;
    const seg = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${p.color}" stroke-width="12" stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-off}" transform="rotate(-90 ${cx} ${cy})" stroke-linecap="butt"/>`;
    off += len; return seg;
  }).join('');
  return `<svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}">
    <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="var(--bg-3)" stroke-width="12"/>${rings}
    <text x="${cx}" y="${cy-2}" text-anchor="middle" style="fill:var(--ink-0);font-size:22px;font-weight:700">${total.toLocaleString()}</text>
    <text x="${cx}" y="${cy+15}" text-anchor="middle" style="fill:var(--ink-3);font-size:10px;letter-spacing:1px">TOTAL</text></svg>`;
}

/** Multi-series line/area chart. series: [{name,color,points:number[]}], labels aligned to points. */
export function lineChart(labels: string[], series: Array<{ name: string; color: string; points: number[] }>, w = 640, h = 220): string {
  const padL = 34, padR = 12, padT = 14, padB = 26;
  const iw = w - padL - padR, ih = h - padT - padB;
  const max = Math.max(1, ...series.flatMap((s) => s.points));
  const nice = Math.ceil(max / 4) * 4 || 4;
  const x = (i: number) => padL + (labels.length <= 1 ? iw / 2 : (i / (labels.length - 1)) * iw);
  const y = (v: number) => padT + ih - (v / nice) * ih;
  const grid = [0, .25, .5, .75, 1].map((f) => { const yy = padT + ih - f * ih; return `<line class="gridln" x1="${padL}" y1="${yy}" x2="${w-padR}" y2="${yy}"/><text x="${padL-6}" y="${yy+3}" text-anchor="end">${Math.round(f*nice)}</text>`; }).join('');
  const every = Math.max(1, Math.ceil(labels.length / 8));
  const xlabels = labels.map((l, i) => (i % every && i !== labels.length - 1) ? '' : `<text x="${x(i)}" y="${h-8}" text-anchor="${i === 0 ? 'start' : i === labels.length - 1 ? 'end' : 'middle'}">${esc(l)}</text>`).join('');
  const defs = series.map((s, si) => `<linearGradient id="g${si}" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="${s.color}" stop-opacity=".28"/><stop offset="1" stop-color="${s.color}" stop-opacity="0"/></linearGradient>`).join('');
  const paths = series.map((s, si) => {
    const line = s.points.map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join(' ');
    const area = `${line} L${x(s.points.length-1).toFixed(1)} ${padT+ih} L${x(0).toFixed(1)} ${padT+ih} Z`;
    const dots = s.points.map((v, i) => `<circle cx="${x(i).toFixed(1)}" cy="${y(v).toFixed(1)}" r="2.6" fill="${s.color}"/>`).join('');
    return `<path d="${area}" fill="url(#g${si})"/><path d="${line}" fill="none" stroke="${s.color}" stroke-width="2.2"/>${dots}`;
  }).join('');
  return `<svg viewBox="0 0 ${w} ${h}" width="100%" height="${h}" preserveAspectRatio="none"><defs>${defs}</defs>${grid}${paths}${xlabels}</svg>`;
}

export function hbars(rows: Array<{ label: string; value: number; color: string; max?: number; suffix?: string }>): string {
  const max = Math.max(1, ...rows.map((r) => r.max ?? r.value));
  return rows.map((r) => `<div class="bar-row"><div class="bl">${esc(r.label)}</div><div class="bar-track"><div class="bar-fill" style="width:${Math.min(100,(r.value/(r.max??max))*100).toFixed(1)}%;background:${r.color}"></div></div><div class="bv">${r.suffix ?? ''}${r.value.toLocaleString()}</div></div>`).join('');
}
