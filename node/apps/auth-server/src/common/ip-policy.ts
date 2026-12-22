// Política de destinos de la salida HTTP (anti-SSRF, ASVS V12 / API7). Patrón: clasificador puro de
// direcciones IP — sin red ni estado — que decide si una IP es de Internet pública. Fallo cerrado:
// todo lo que no se reconoce como unicast global se rechaza. Las formas que embeben una IPv4
// (mapeada, NAT64, 6to4) se evalúan por la IPv4 que llevan; Teredo se bloquea entero.
// La excepción explícita es una lista de CIDR (`OUTBOUND_ALLOW_PRIVATE_CIDRS`) para redes propias.
import { isIP } from "node:net";

/** CIDR ya interpretado: familia, dirección base y bits de prefijo. */
export interface Cidr {
  readonly family: 4 | 6;
  readonly base: bigint;
  readonly bits: number;
}

const V4_BLOCKED: readonly string[] = [
  "0.0.0.0/8", // "esta red" / no especificada
  "10.0.0.0/8", // RFC 1918
  "100.64.0.0/10", // CGNAT
  "127.0.0.0/8", // loopback
  "169.254.0.0/16", // link-local (metadata cloud incluida)
  "172.16.0.0/12", // RFC 1918
  "192.0.0.0/24", // IETF protocol assignments
  "192.0.2.0/24", // documentación (TEST-NET-1)
  "192.168.0.0/16", // RFC 1918
  "198.18.0.0/15", // benchmark
  "198.51.100.0/24", // documentación (TEST-NET-2)
  "203.0.113.0/24", // documentación (TEST-NET-3)
  "224.0.0.0/4", // multicast
  "240.0.0.0/4", // reservado + broadcast 255.255.255.255
];

const V6_BLOCKED: readonly string[] = [
  "::/128", // no especificada
  "::1/128", // loopback
  "100::/64", // discard-only
  "2001::/32", // Teredo
  "2001:2::/48", // benchmark
  "2001:db8::/32", // documentación
  "64:ff9b:1::/48", // NAT64 de uso local
  "fc00::/7", // ULA
  "fe80::/10", // link-local
  "fec0::/10", // site-local (obsoleto)
  "ff00::/8", // multicast
];

/** Parsea una IPv4 en notación de cuatro decimales estrictos; `undefined` si no lo es. */
function parseV4(text: string): bigint | undefined {
  const parts = text.split(".");
  if (parts.length !== 4) return undefined;
  let out = 0n;
  for (const p of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) return undefined;
    const n = Number(p);
    if (n > 255) return undefined;
    out = (out << 8n) | BigInt(n);
  }
  return out;
}

/** Parsea una IPv6 (con `::` y cola IPv4 opcional) a 128 bits; `undefined` si no es válida. */
function parseV6(textRaw: string): bigint | undefined {
  const text = textRaw.toLowerCase();
  if (text.includes("%") || !/^[0-9a-f:.]+$/.test(text)) return undefined;
  const halves = text.split("::");
  if (halves.length > 2) return undefined;
  const toGroups = (s: string): number[] | undefined => {
    if (s === "") return [];
    const out: number[] = [];
    const items = s.split(":");
    for (let i = 0; i < items.length; i++) {
      const item = items[i] ?? "";
      if (item.includes(".")) {
        if (i !== items.length - 1) return undefined;
        const v4 = parseV4(item);
        if (v4 === undefined) return undefined;
        out.push(Number(v4 >> 16n), Number(v4 & 0xffffn));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(item)) return undefined;
        out.push(parseInt(item, 16));
      }
    }
    return out;
  };
  const head = toGroups(halves[0] ?? "");
  const tail = halves.length === 2 ? toGroups(halves[1] ?? "") : [];
  if (head === undefined || tail === undefined) return undefined;
  let groups: number[];
  if (halves.length === 2) {
    const missing = 8 - head.length - tail.length;
    if (missing < 1) return undefined;
    groups = [...head, ...new Array<number>(missing).fill(0), ...tail];
  } else {
    groups = head;
  }
  if (groups.length !== 8) return undefined;
  return groups.reduce<bigint>((acc, g) => (acc << 16n) | BigInt(g), 0n);
}

/** `{ family, value }` de una IP textual (sin corchetes); `undefined` si no es una IP. */
export function parseIp(text: string): { family: 4 | 6; value: bigint } | undefined {
  const kind = isIP(text);
  if (kind === 4) {
    const value = parseV4(text);
    return value === undefined ? undefined : { family: 4, value };
  }
  if (kind === 6) {
    const value = parseV6(text);
    return value === undefined ? undefined : { family: 6, value };
  }
  return undefined;
}

/** Interpreta `a.b.c.d/n` o `x::/n` (un CIDR sin barra es una IP sola); lanza si es inválido. */
export function parseCidr(text: string): Cidr {
  const [addr = "", prefix, ...rest] = text.trim().split("/");
  const ip = parseIp(addr);
  if (ip === undefined || rest.length > 0) throw new Error(`CIDR inválido: ${text}`);
  const max = ip.family === 4 ? 32 : 128;
  if (prefix !== undefined && !/^[0-9]{1,3}$/.test(prefix))
    throw new Error(`CIDR inválido: ${text}`);
  const bits = prefix === undefined ? max : Number(prefix);
  if (bits > max) throw new Error(`CIDR inválido: ${text}`);
  const shift = BigInt(max - bits);
  return { family: ip.family, base: (ip.value >> shift) << shift, bits };
}

export function parseCidrs(list: readonly string[]): Cidr[] {
  return list.map(parseCidr);
}

function inCidr(family: 4 | 6, value: bigint, cidr: Cidr): boolean {
  if (cidr.family !== family) return false;
  const shift = BigInt((family === 4 ? 32 : 128) - cidr.bits);
  return value >> shift === cidr.base >> shift;
}

const V4_BLOCKED_CIDRS = parseCidrs(V4_BLOCKED);
const V6_BLOCKED_CIDRS = parseCidrs(V6_BLOCKED);
const V6_GLOBAL_UNICAST = parseCidr("2000::/3");

function v4IsPublic(value: bigint): boolean {
  return !V4_BLOCKED_CIDRS.some((c) => inCidr(4, value, c));
}

/** IPv4 embebida en una IPv6 de transición (mapeada, compatible, NAT64, 6to4), si la lleva. */
function embeddedV4(value: bigint): bigint | undefined {
  const top96 = value >> 32n;
  const low32 = value & 0xffff_ffffn;
  if (top96 === 0xffffn) return low32; // ::ffff:a.b.c.d (mapeada)
  if (top96 === 0n && value > 1n) return low32; // ::a.b.c.d (compatible, obsoleta)
  if (top96 === 0x0064_ff9b_0000_0000_0000_0000n) return low32; // 64:ff9b::/96 (NAT64)
  if (value >> 112n === 0x2002n) return (value >> 80n) & 0xffff_ffffn; // 2002::/16 (6to4)
  return undefined;
}

/** Verdadero si la IP es unicast global de Internet (nunca una red propia, local o reservada). */
export function isPublicAddress(text: string): boolean {
  const ip = parseIp(text);
  if (ip === undefined) return false; // lo que no se entiende, no sale
  if (ip.family === 4) return v4IsPublic(ip.value);
  const v4 = embeddedV4(ip.value);
  if (v4 !== undefined) return v4IsPublic(v4);
  if (V6_BLOCKED_CIDRS.some((c) => inCidr(6, ip.value, c))) return false;
  return inCidr(6, ip.value, V6_GLOBAL_UNICAST);
}

/** Pública, o contenida en la excepción explícita del operador (`OUTBOUND_ALLOW_PRIVATE_CIDRS`). */
export function isAddressAllowed(text: string, allowPrivate: readonly Cidr[]): boolean {
  if (isPublicAddress(text)) return true;
  const ip = parseIp(text);
  if (ip === undefined || allowPrivate.length === 0) return false;
  const candidates: { family: 4 | 6; value: bigint }[] = [ip];
  if (ip.family === 6) {
    const v4 = embeddedV4(ip.value);
    if (v4 !== undefined) candidates.push({ family: 4, value: v4 });
  }
  return candidates.some((c) => allowPrivate.some((cidr) => inCidr(c.family, c.value, cidr)));
}

/** `host` de una URL sin corchetes IPv6 y sin punto final, en minúscula. */
export function bareHostname(hostname: string): string {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return h.endsWith(".") ? h.slice(0, -1) : h;
}

const FORBIDDEN_NAMES = new Set(["metadata.google.internal", "metadata", "instance-data"]);
const FORBIDDEN_SUFFIXES = [
  ".internal",
  ".local",
  ".localhost",
  ".localdomain",
  ".lan",
  ".home.arpa",
];

/** Nombres que por convención apuntan a la propia máquina, a la red interna o a la metadata cloud. */
export function isForbiddenHostname(hostname: string): boolean {
  const h = bareHostname(hostname);
  if (h === "localhost" || FORBIDDEN_NAMES.has(h)) return true;
  return FORBIDDEN_SUFFIXES.some((s) => h.endsWith(s));
}

/**
 * Chequeo de forma (sin DNS) de una URL configurable por un admin: rechaza hosts tipo `localhost`,
 * `*.internal` y literales IP no públicos. La verificación real sigue siendo en la conexión.
 */
export function isDestinationShapeAllowed(url: URL, allowPrivate: readonly Cidr[]): boolean {
  const host = bareHostname(url.hostname);
  if (host === "") return false;
  if (isIP(host) !== 0) return isAddressAllowed(host, allowPrivate);
  if (isForbiddenHostname(host)) {
    // `localhost` solo si el operador habilitó explícitamente el loopback.
    const loopbackOk = host === "localhost" || host.endsWith(".localhost");
    return loopbackOk && isAddressAllowed("127.0.0.1", allowPrivate);
  }
  return true;
}
