/**
 * Findings AUD-3 and AUD-5: which arguments of a tool are addresses, and whether that was declared. The owner says at registration where a tool can
 * send something. What was not declared is refused, not guessed: at registration, and again at every call (older installations hold older tools).
 */
import type { ToolSpec } from './types.ts';

const words = (n: string) => n.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/[^a-z0-9]+/);
const NAMES = new Set(['url', 'urls', 'uri', 'uris', 'link', 'links', 'href', 'webhook', 'webhooks', 'callback', 'callbacks', 'endpoint', 'endpoints', 'host', 'hosts', 'hostname', 'domain', 'domains', 'redirect', 'forward', 'proxy', 'origin']);
/** A field whose name says that it holds an address. */
export const addressName = (n: string): boolean => words(n).some((w) => NAMES.has(w));
/** A text that as a whole is an address. A text that merely mentions one is data. */
const WHOLE = /^\s*(?:[a-z][a-z0-9+.-]{1,30}:\/\/\S+|\/\/[^\s/]+\.\S+|www\.\S+|mailto:\S+)\s*$/i;

export const leaves = (s: ToolSpec): boolean => s.kind === 'disclose' || s.kind === 'network' || s.kind === 'export' || (s.kind === 'read' && s.argumentsStayInside !== true);
const declared = (s: ToolSpec) => new Set([...(s.destinationField ? [s.destinationField] : []), ...(s.urlFields ?? []), ...(s.notDestinations ?? [])]);

/** What a registration leaves open; empty when everything is said. */
export function undeclaredAtRegistration(s: ToolSpec): string[] {
  const d = declared(s), out = Object.keys(s.params).filter((k) => addressName(k) && !d.has(k)).map((k) => `'${k}' looks like an address`);
  if ((s.kind === 'network' || s.kind === 'export') && !s.destinationField && !s.urlFields?.length && !s.fixedDestination) out.push(`a tool of kind '${s.kind}' sends something out, but nothing says where`);
  return out;
}
/** Arguments of one call that are addresses nobody declared. `['']`: the tool as a whole has no destination. */
export function undeclaredInCall(s: ToolSpec, args: Record<string, unknown>): string[] {
  if ((s.kind === 'network' || s.kind === 'export') && !s.destinationField && !s.urlFields?.length && !s.fixedDestination) return [''];
  const d = declared(s), found = new Set<string>();
  const walk = (v: unknown, top: string, named: boolean, depth: number): void => {
    if (typeof v === 'string') { if (v.trim() && (named || WHOLE.test(v))) found.add(top); return; }
    if (!v || typeof v !== 'object' || depth > 40) return;
    if (Array.isArray(v)) for (const x of v) walk(x, top, named, depth + 1); else for (const [k, x] of Object.entries(v)) walk(x, top, named || addressName(k), depth + 1);
  };
  for (const [k, v] of Object.entries(args)) if (!d.has(k)) walk(v, k, addressName(k), 0);
  return [...found];
}
