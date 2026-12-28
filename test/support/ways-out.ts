/**
 * R02: every place in the source that can put something on the network, or that touches the way of a notice, found by reading the
 * program and not by looking for file names or for lines that look a certain way. TypeScript's own parser reads each file, so
 * comments, strings, spacing and line breaks make no difference, and a name is followed to what it was imported from.
 *
 * What is found is compared with test/support/ways-out.json, where a person has said why each one is there. New, changed and
 * missing ones all count as a difference. The list is not written by a program: `node test/support/ways-out.ts` only prints.
 *
 * Found:   fetch, WebSocket and the like, however reached (alias, `globalThis.x`, `x['fetch']`, destructuring, handed on as a value);
 *          every import of a module that opens connections or starts programs, static or not, renamed or not; packages from outside;
 *          `eval`, `Function`, `.constructor`, `require`, `process[...]`, an import whose name is computed;
 *          every use of a function of AIF's own that sends (`SENDERS`, and whatever contains one of the above), in every file;
 *          every touch of a channel or an adapter (`notify`, `onNotify`, `webhookUrl`, `execute`, ...).
 * Not found: a listed line that is left as it is while the value it sends is changed further up; a method called on an object that
 *          was made elsewhere; what a file outside ROOTS, a dependency, a native add-on or a started program does; a file written for
 *          somebody else to send; a name put together at run time on an object that is none of the ones above. For AIF's own code
 *          in an agent's request and for the Host Manager, src/netguard.ts refuses the connection itself as a second layer.
 */
import fs from 'node:fs'; import path from 'node:path'; import { createHash } from 'node:crypto'; import { pathToFileURL } from 'node:url';
import ts from 'typescript';

export const ROOT = path.resolve(import.meta.dirname, '../..');
/** Where programs that run on the server stand. dashboard/src runs in a browser and gets only what the API gives it. */
export const ROOTS = ['src', 'launch', 'dashboard/serve.mjs'];
const GLOBALS = new Set(['fetch', 'WebSocket', 'EventSource', 'XMLHttpRequest', 'sendBeacon', 'WebTransport', 'RTCPeerConnection', 'importScripts']);
const WHOLE = new Set(['globalThis', 'global', 'self', 'window', 'frames', 'navigator']);
const DYNAMIC = new Set(['eval', 'Function', 'require', 'createRequire', 'getBuiltinModule', 'binding', '_linkedBinding', 'dlopen', 'mainModule', 'constructor', 'runInThisContext', 'runInNewContext']);
const MODULES = new Set(['http', 'https', 'http2', 'net', 'tls', 'dgram', 'dns', 'dns/promises', 'child_process', 'worker_threads', 'cluster', 'module', 'vm', 'inspector', 'inspector/promises', 'undici', 'repl', 'wasi', 'quic']);
/** Members of these modules that only look at a text. */
const HARMLESS = new Set(['isIP', 'isIPv4', 'isIPv6', 'STATUS_CODES', 'METHODS']);
/** AIF's own doors: whoever uses one is listed, by name, under whatever name it was imported. */
const SENDERS = new Set(['attempt', 'sendAlert', 'egressFetch', 'withPermit', 'outside', 'closeProcess', 'reopenProcess', 'runGuarded', 'openNotice', 'checkOutgoing', 'releaseApproval', 'reopenNotice', 'releaseHostAlert', 'releaseOpsNotice', 'WebhookNotifier', 'NotificationBoundary', 'NoticeDesk', 'OpsNotices']);
const CHANNEL = new Set(['execute', 'notify', 'onNotify', 'notifier', 'webhookUrl', 'fetchImpl', 'approvalRequested', 'deliver']);
export type Found = Record<string, string[]>;
type Source = Record<string, string>;

export function sources(root = ROOT): Source {
  const out: Source = {}; const add = (f: string) => { const p = path.join(root, f), s = fs.lstatSync(p, { throwIfNoEntry: false }); if (!s) return; if (s.isDirectory()) for (const x of fs.readdirSync(p).sort()) add(path.posix.join(f, x)); else if (/\.([cm]?[jt]sx?|node|wasm)$/.test(f)) out[f] = /\.(node|wasm)$/.test(f) ? '' : fs.readFileSync(p, 'utf8'); };
  ROOTS.forEach(add); return out;
}
const isType = (n: ts.Node): boolean => { for (let p: ts.Node | undefined = n; p && !ts.isStatement(p); p = p.parent) if (ts.isTypeNode(p) || ts.isTypeElement(p) || ts.isTypeParameterDeclaration(p) || (ts.isImportSpecifier(p) && p.isTypeOnly) || (ts.isExpressionWithTypeArguments(p) && ts.isHeritageClause(p.parent) && p.parent.token === ts.SyntaxKind.ImplementsKeyword)) return true; let q: ts.Node | undefined = n; while (q && !ts.isStatement(q)) q = q.parent; return !!q && (ts.isInterfaceDeclaration(q) || ts.isTypeAliasDeclaration(q)); };
/** The name of the thing being declared, or a key: no use of it. */
const isNaming = (n: ts.Identifier | ts.StringLiteralLike | ts.PrivateIdentifier): boolean => { const p = n.parent as any; return (p.name === n && (ts.isPropertyAssignment(p) || ts.isMethodDeclaration(p) || ts.isPropertyDeclaration(p) || ts.isFunctionDeclaration(p) || ts.isClassDeclaration(p) || ts.isVariableDeclaration(p) || ts.isParameter(p) || ts.isGetAccessor(p) || ts.isFunctionExpression(p))) || ts.isJSDoc(p) || ts.isLabeledStatement(p); };
function nameOf(n: ts.Node): string | undefined {
  if (ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n) || ts.isClassDeclaration(n) || ts.isGetAccessor(n) || ts.isFunctionExpression(n)) return n.name?.getText(); if (ts.isConstructorDeclaration(n)) return 'constructor()';
  if ((ts.isArrowFunction(n) || ts.isFunctionExpression(n)) && (ts.isVariableDeclaration(n.parent) || ts.isPropertyAssignment(n.parent) || ts.isPropertyDeclaration(n.parent))) return n.parent.name.getText(); return undefined;
}
const where = (n: ts.Node): string[] => { const out: string[] = []; for (let p: ts.Node | undefined = n.parent; p; p = p.parent) { const x = nameOf(p); if (x) out.unshift(x); } return out; };
/** The call around it as it is written, with the bodies of functions left out: another address, header or body is another text. */
function written(n: ts.Node): string {
  if (ts.isStatement(n)) return ''; let c: ts.Node = n; for (let p: ts.Node | undefined = n.parent, last = n; p && !ts.isStatement(p) && !ts.isFunctionLike(p); last = p, p = p.parent) { c = p; if ((ts.isCallExpression(p) || ts.isNewExpression(p))) { if (p.expression === last) break; break; } }
  const src = c.getSourceFile().text, start = c.getStart(); let s = '', at = start; const cut = (x: ts.Node): void => { if (ts.isBlock(x) && ts.isFunctionLike(x.parent)) { s += src.slice(at, x.getStart()) + '{}'; at = x.end; } else ts.forEachChild(x, cut); }; cut(c); s += src.slice(at, c.end);
  s = s.replace(/\s+/g, ' '); return s.length <= 150 ? s : `${s.slice(0, 110)}... #${createHash('sha256').update(s).digest('hex').slice(0, 12)}`;
}
/** Without brackets, `as any` and `!`. */
const plain = (n: ts.Expression): ts.Expression => (ts.isParenthesizedExpression(n) || ts.isAsExpression(n) || ts.isNonNullExpression(n) || ts.isTypeAssertionExpression(n) || ts.isSatisfiesExpression(n) ? plain(n.expression) : n);
const bare = (m: string) => m.replace(/^node:/, '');
export function waysOut(src: Source): Found {
  const files = Object.keys(src), parsed = new Map(files.map((f) => [f, ts.createSourceFile(f, src[f], ts.ScriptTarget.Latest, true, /\.m?js$|\.cjs$/.test(f) ? ts.ScriptKind.JS : ts.ScriptKind.TS)]));
  const out: Found = {}; const put = (f: string, what: string) => { (out[f] ??= []).push(what); }; const senders = new Map<string, Set<string>>();       // file -> names in it that send
  const resolve = (f: string, spec: string) => path.posix.normalize(path.posix.join(path.posix.dirname(f), spec));
  type Pass = (f: string, sf: ts.SourceFile, seen: (n: ts.Node, what: string) => void, bound: Map<string, string>) => void;
  const direct: Pass = (_f, sf, seen, bound) => {
    const locals = new Set<string>(); const declared = (n: ts.Node): void => { if ((ts.isVariableDeclaration(n) || ts.isParameter(n)) && ts.isIdentifier(n.name)) locals.add(n.name.text); ts.forEachChild(n, declared); }; declared(sf);
    const spec = (n: ts.Expression | undefined, at: ts.Node, names?: string) => {
      if (!n || !ts.isStringLiteralLike(n)) return seen(at, 'an import whose name is computed'); const m = n.text; if (m.startsWith('.') || m.startsWith('/')) return;
      if (MODULES.has(bare(m))) seen(at, `module ${bare(m)}${names ? ' as ' + names : ''}`); else if (!m.startsWith('node:') && !BUILT_IN.has(m)) seen(at, `package ${m}`);
    };
    const visit = (n: ts.Node): void => {
      if (ts.isImportDeclaration(n) && !n.importClause?.isTypeOnly) {
        const m = (n.moduleSpecifier as ts.StringLiteral).text, c = n.importClause; const names: string[] = []; const bind = (local: string, what: string) => { names.push(local === what ? what : `${what} (${local})`); if (MODULES.has(bare(m))) bound.set(local, `${bare(m)}.${what}`); };
        if (c?.name) bind(c.name.text, 'default'); if (c?.namedBindings) { if (ts.isNamespaceImport(c.namedBindings)) bind(c.namedBindings.name.text, '*'); else for (const e of c.namedBindings.elements) if (!e.isTypeOnly) bind(e.name.text, (e.propertyName ?? e.name).text); }
        const harmless = c && !c.name && c.namedBindings && ts.isNamedImports(c.namedBindings) && c.namedBindings.elements.every((e) => e.isTypeOnly || HARMLESS.has((e.propertyName ?? e.name).text)); if (!harmless) spec(n.moduleSpecifier, n, names.join(', ')); return;
      }
      if (ts.isExportDeclaration(n) && n.moduleSpecifier && !n.isTypeOnly) spec(n.moduleSpecifier, n, 'passed on'); if (ts.isImportEqualsDeclaration(n) && !n.isTypeOnly) seen(n, 'import =');
      if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword) spec(n.arguments[0], n, 'import()');
      if (ts.isElementAccessExpression(n)) { const a = n.argumentExpression; if (ts.isStringLiteralLike(a)) { if (GLOBALS.has(a.text) || DYNAMIC.has(a.text) || CHANNEL.has(a.text)) seen(n, `['${a.text}']`); } else if (plain(n.expression).getText() === 'process') seen(n, 'process[...]'); }
      if (ts.isBindingElement(n) && n.propertyName && ts.isComputedPropertyName(n.propertyName)) seen(n, 'a computed name taken out of an object');
      if (ts.isIdentifier(n) && !isNaming(n) && !isType(n) && !ts.isImportSpecifier(n.parent) && !ts.isImportClause(n.parent) && !ts.isNamespaceImport(n.parent)) {
        const t = n.text, member = ts.isPropertyAccessExpression(n.parent) && n.parent.name === n;
        if (GLOBALS.has(t)) seen(n, t); else if (WHOLE.has(t) && !member && !bound.has(t) && !locals.has(t)) seen(n, t); else if (DYNAMIC.has(t) && !(/binding/i.test(t) && !(member && /process/.test((n.parent as ts.PropertyAccessExpression).expression.getText()))) && !(ts.isPropertyAccessExpression(n.parent) && n.parent.name !== n && t !== 'Function' && t !== 'require')) seen(n, t); else if (CHANNEL.has(t)) seen(n, t);
        else if (bound.has(t) && !member) { const p = n.parent; if (!(ts.isPropertyAccessExpression(p) && HARMLESS.has(p.name.text))) seen(n, ts.isPropertyAccessExpression(p) ? `${bound.get(t)!.split('.')[0]}.${p.name.text}` : bound.get(t)!); }
      }
      ts.forEachChild(n, visit);
    }; ts.forEachChild(sf, visit);
  };
  for (const [f, sf] of parsed) {
    if (/\.(node|wasm)$/.test(f)) { put(f, 'compiled code'); continue; } const mine = new Set<string>(); senders.set(f, mine);
    direct(f, sf, (n, what) => { const w = where(n); const s = written(n); put(f, `${what} @ ${w.join('.') || '(file)'}${s && ': ' + s}`); if (!CHANNEL.has(what) && !/^(module|package|import)/.test(what)) { const own = w.filter((x) => x !== 'constructor()'); for (const x of [own.at(-1), ...own.filter((y) => /^[A-Z]/.test(y))]) if (x) mine.add(x); } }, new Map());
  }
  // AIF's own functions that send: followed by name into every file that imports them, and through the file they stand in.
  for (const [f, sf] of parsed) {
    if (!senders.has(f)) continue; const known = new Map<string, string>(); for (const x of senders.get(f)!) known.set(x, x); sf.forEachChild((n) => { if ((ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n)) && n.name && SENDERS.has(n.name.text)) known.set(n.name.text, n.name.text); });
    const visit = (n: ts.Node): void => {
      if ((ts.isImportDeclaration(n) && !n.importClause?.isTypeOnly) || (ts.isExportDeclaration(n) && !n.isTypeOnly)) {
        const m = n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier) ? n.moduleSpecifier.text : undefined; if (!m) { if (ts.isExportDeclaration(n) && n.exportClause && ts.isNamedExports(n.exportClause)) for (const e of n.exportClause.elements) { const real = (e.propertyName ?? e.name).text; if (!e.isTypeOnly && known.has(real)) put(f, `${known.get(real)} @ (file): passed on as ${e.name.text}`); } return; }
        const from = m.startsWith('.') ? senders.get(resolve(f, m)) : undefined; const b = ts.isImportDeclaration(n) ? n.importClause?.namedBindings : n.exportClause;
        if (from && ((from.size && ts.isExportDeclaration(n) && !b) || (b && (ts.isNamespaceImport(b) || ts.isNamespaceExport(b)) && (from.size || SENDER_FILES.test(m))))) put(f, `all of ${m} @ (file)`);
        if (from && b && (ts.isNamedImports(b) || ts.isNamedExports(b))) for (const e of b.elements) { const real = (e.propertyName ?? e.name).text; if (e.isTypeOnly) continue; if (from.has(real) || SENDERS.has(real)) { known.set(e.name.text, real); put(f, `${real} from ${m} @ (file)${e.name.text === real ? '' : ` as ${e.name.text}`}`); } }
        return;
      }
      if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword && ts.isStringLiteralLike(n.arguments[0] ?? n) && (n.arguments[0] as ts.StringLiteral).text.startsWith('.')) { const m = (n.arguments[0] as ts.StringLiteral).text; if (senders.get(resolve(f, m))?.size || SENDER_FILES.test(m)) put(f, `all of ${m} @ ${where(n).join('.') || '(file)'}`); }
      if (ts.isIdentifier(n) && known.has(n.text) && !isNaming(n) && !isType(n) && !GLOBALS.has(n.text) && !ts.isImportSpecifier(n.parent) && !(/^[A-Z]/.test(n.text) && ts.isPropertyAccessExpression(n.parent) && n.parent.expression === n && senders.get(f)!.has(n.text))) put(f, `${known.get(n.text)} @ ${where(n).join('.') || '(file)'}: ${written(n)}`);
      ts.forEachChild(n, visit);
    }; ts.forEachChild(sf, visit);
  }
  for (const f of Object.keys(out)) out[f] = [...out[f]].sort(); return out;
}
const SENDER_FILES = /notif|notice|netguard|egress|queue/;
const BUILT_IN = new Set(['fs', 'path', 'os', 'crypto', 'url', 'util', 'events', 'stream', 'buffer', 'assert', 'readline', 'zlib', 'timers', 'process', 'async_hooks', 'perf_hooks', 'string_decoder', 'querystring', 'fs/promises', 'timers/promises']);

export type Listed = Record<string, { why: string; ways: string[] }>;
export const listed = (): Listed => JSON.parse(fs.readFileSync(path.join(import.meta.dirname, 'ways-out.json'), 'utf8'));
/** What is there and not listed, and what is listed and not there. Counted: the same line twice is one too many. */
export function differences(found: Found, list: Listed): string[] {
  const out: string[] = [];
  for (const f of new Set([...Object.keys(found), ...Object.keys(list)])) {
    const left = [...(list[f]?.ways ?? [])]; if (list[f] && !(typeof list[f].why === 'string' && list[f].why.length >= 20)) out.push(`${f}: nobody said why`);
    for (const x of found[f] ?? []) { const i = left.indexOf(x); if (i >= 0) left.splice(i, 1); else out.push(`NEW ${f}: ${x}`); } for (const x of left) out.push(`GONE ${f}: ${x}`);
  }
  return out;
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) { const d = differences(waysOut(sources()), listed()); process.stdout.write(d.length ? d.join('\n') + '\n' : 'every way out is listed\n'); process.exitCode = d.length ? 1 : 0; }
