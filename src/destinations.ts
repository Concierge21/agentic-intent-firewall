/**
 * One place that decides which destination an address means (criterion 9, finding DST-1). Before this existed, any value with an
 * '@' was read as a mail address, so "https://evil.example/hook@acme.com" counted as acme.com, and the bucket name in
 * "s3://evil.acme.com/x" counted as a host under acme.com although anybody can create a bucket with that name.
 */
const MAIL = /^(?:mailto:)?[^\s@:/?#\\<>"]+@([\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+)\.?$/iu;
/** Host in lower case; "scheme://name" for anything that is not a web address (its name is not a DNS name anybody owns); '' when not understood. */
export function domainOf(v: string): string {
  const m = MAIL.exec(v);
  try {
    if (m) return new URL('http://' + m[1]).hostname.toLowerCase();
    const u = new URL(v); const h = u.hostname.toLowerCase().replace(/\.+$/, '');
    return !h ? '' : u.protocol === 'https:' || u.protocol === 'http:' ? h : `${u.protocol}//${h}`;
  } catch { return ''; }
}
/** Is `dom` (from domainOf) on the list? Web and mail hosts: exact or subdomain. "scheme://name" (storage): only the exact entry, never a suffix. */
export function domainListed(dom: string, list: readonly string[]): boolean {
  if (!dom) return false;
  return list.some((raw) => { const d = raw.toLowerCase(); return dom === d || (!dom.includes('://') && !d.includes('://') && dom.endsWith('.' + d)); });
}
/**
 * Every recipient in a destination field (B4-F2): "a@x.com, b@y.com", "a@x.com; b@y.com", "Name <a@x.com>", newline-separated.
 * Returns one domain per address-like token ('' when a token cannot be understood); words without '@' or '://' next to
 * addresses (display names) are ignored. No address at all -> [''] (unknown, so external).
 */
export function destinationDomains(v: string): string[] {
  const toks = v.split(/[\s,;]+/).map((t) => t.replace(/^[<"'(]+|[>"')]+$/g, '')).filter(Boolean);
  const addr = toks.filter((t) => t.includes('@') || t.includes('://'));
  return addr.length ? addr.map(domainOf) : [''];
}
