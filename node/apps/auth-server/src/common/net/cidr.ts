// Coincidencia de IP contra rangos CIDR (IPv4 e IPv6). Patrón: función pura sin dependencias —
// lo usa el evaluador ABAC (`ipRange`). Una IP o un rango mal formados NUNCA coinciden (fallo
// cerrado). Las direcciones IPv4 mapeadas a IPv6 (`::ffff:a.b.c.d`) se tratan como IPv4.
import { isIP } from "node:net";

interface ParsedIp {
  readonly bits: 32 | 128;
  readonly value: bigint;
}

function parseV4(ip: string): bigint {
  return ip.split(".").reduce((acc, part) => (acc << 8n) | BigInt(Number(part)), 0n);
}

function parseV6(ip: string): bigint | undefined {
  const [head = "", tail, ...rest] = ip.split("::");
  if (rest.length > 0) return undefined;
  const groups = (part: string): string[] => (part === "" ? [] : part.split(":"));
  const left = groups(head);
  const right = tail === undefined ? [] : groups(tail);
  const missing = 8 - left.length - right.length;
  if (missing < 0 || (tail === undefined && missing !== 0)) return undefined;
  const all = [...left, ...Array.from({ length: missing }, () => "0"), ...right];
  if (all.length !== 8) return undefined;
  let value = 0n;
  for (const g of all) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return undefined;
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }
  return value;
}

function parseIp(raw: string): ParsedIp | undefined {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(raw);
  const ip = mapped?.[1] ?? raw;
  const family = isIP(ip);
  if (family === 4) return { bits: 32, value: parseV4(ip) };
  if (family === 6) {
    const value = parseV6(ip);
    return value === undefined ? undefined : { bits: 128, value };
  }
  return undefined;
}

/** `true` si `ip` pertenece a `cidr` (o es igual a una IP suelta). */
export function ipInCidr(ip: string, cidr: string): boolean {
  const [range, prefixText, ...extra] = cidr.split("/");
  if (range === undefined || extra.length > 0) return false;
  const target = parseIp(ip);
  const base = parseIp(range);
  if (target === undefined || base === undefined) return false;
  if (target.bits !== base.bits) return false;
  const prefix = prefixText === undefined ? base.bits : Number(prefixText);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > base.bits) return false;
  const shift = BigInt(base.bits - prefix);
  return target.value >> shift === base.value >> shift;
}

/** `true` si la IP cae en alguno de los rangos; sin rangos nunca coincide. */
export function ipInAnyCidr(ip: string | undefined, ranges: readonly string[]): boolean {
  return ip === undefined ? false : ranges.some((r) => ipInCidr(ip, r));
}

/** `true` si `value` es una IP o un CIDR bien formado (para validar condiciones al guardarlas). */
export function isValidCidr(value: string): boolean {
  const [range, prefix, ...extra] = value.split("/");
  if (range === undefined || extra.length > 0) return false;
  const parsed = parseIp(range);
  if (parsed === undefined) return false;
  if (prefix === undefined) return true;
  const n = Number(prefix);
  return /^[0-9]{1,3}$/.test(prefix) && n >= 0 && n <= parsed.bits;
}
