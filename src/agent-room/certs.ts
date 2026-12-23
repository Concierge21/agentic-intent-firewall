/**
 * Agent room: a certificate authority that exists only in the launcher's memory and is trusted only in this one room. With it AIF opens the
 * encrypted connections of the agent, to look at what leaves. It is never installed on the computer.
 */
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

const tlv = (tag: number, ...b: Buffer[]): Buffer => { const v = Buffer.concat(b); const n = v.length; const l = n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255]; return Buffer.concat([Buffer.from([tag, ...l]), v]); };
const seq = (...b: Buffer[]) => tlv(0x30, ...b), oid = (hex: string) => tlv(0x06, Buffer.from(hex, 'hex')), octets = (b: Buffer) => tlv(0x04, b), YES = Buffer.from('0101ff', 'hex');
const SIGNED = seq(oid('2a8648ce3d040302'));                                                   // ecdsa-with-SHA256
const name = (cn: string) => seq(tlv(0x31, seq(oid('550403'), tlv(0x0c, Buffer.from(cn)))));
const time = (ms: number) => tlv(0x17, Buffer.from(new Date(ms).toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));
const ext = (id: string, critical: boolean, v: Buffer) => seq(oid(id), ...(critical ? [YES] : []), octets(v));
const pem = (der: Buffer) => `-----BEGIN CERTIFICATE-----\n${der.toString('base64').replace(/.{64}(?=.)/g, '$&\n')}\n-----END CERTIFICATE-----\n`;

export interface RoomCa { ca: string; forHost: (host: string) => { key: string; cert: string } }
export function roomCa(now = Date.now()): RoomCa {
  const issuer = name('AIF agent room ' + randomBytes(4).toString('hex')), root = generateKeyPairSync('ec', { namedCurve: 'P-256' }), id = (k: KeyObject) => createHash('sha1').update(k.export({ type: 'spki', format: 'der' }).subarray(-65)).digest(); const rootId = id(root.publicKey);
  const make = (subject: Buffer, key: KeyObject, exts: Buffer[]) => {
    const serial = randomBytes(16); serial[0] = (serial[0] & 0x7f) | 0x40;
    const tbs = seq(Buffer.from('a003020102', 'hex'), tlv(0x02, serial), SIGNED, issuer, seq(time(now - 3_600_000), time(now + 30 * 86_400_000)), subject, key.export({ type: 'spki', format: 'der' }), tlv(0xa3, seq(...exts)));
    return pem(seq(tbs, SIGNED, tlv(0x03, Buffer.from([0]), sign('sha256', tbs, root.privateKey))));
  };
  const ca = make(issuer, root.publicKey, [ext('551d13', true, seq(YES)), ext('551d0f', true, Buffer.from('03020106', 'hex')), ext('551d0e', false, octets(rootId))]);
  const done = new Map<string, { key: string; cert: string }>();
  return { ca, forHost: (host) => {
    let c = done.get(host); if (c) return c; const k = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    c = { key: k.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, cert: make(name(host.slice(0, 64)), k.publicKey, [ext('551d11', true, seq(tlv(0x82, Buffer.from(host)))), ext('551d13', true, seq()), ext('551d0f', true, Buffer.from('03020780', 'hex')), ext('551d25', false, seq(oid('2b06010505070301'))), ext('551d23', false, seq(tlv(0x80, rootId))), ext('551d0e', false, octets(id(k.publicKey)))]) };
    done.set(host, c); return c;
  } };
}
