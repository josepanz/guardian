// IP del cliente para los eventos (OPCIONAL, apagado por defecto) y sus filtros. Patrón: funciones
// puras. Se guarda en forma canónica para que el filtro por prefijo sea exacto:
//   v4: cuatro octetos decimales (`192.168.1.10`);
//   v6: ocho grupos en minúscula, sin ceros a la izquierda y sin `::` (`2001:db8:0:0:0:0:0:1`);
//   v4 mapeada en v6 (`::ffff:a.b.c.d`) se guarda como v4.
// Un prefijo se escribe con punto o dos puntos finales, en granularidad de octeto (v4) o de grupo
// (v6): `192.168.` o `2001:db8:`. Nunca hay regex del usuario ni comodines (los LIKE los escapa Prisma).
import { isIPv4, isIPv6 } from "node:net";

function expandV6(raw: string): string[] | undefined {
  let s = raw.toLowerCase();
  const zone = s.indexOf("%");
  if (zone >= 0) s = s.slice(0, zone);
  const lastColon = s.lastIndexOf(":");
  const tail = s.slice(lastColon + 1);
  if (tail.includes(".")) {
    if (!isIPv4(tail)) return undefined;
    const [a = 0, b = 0, c = 0, d = 0] = tail.split(".").map(Number);
    s = `${s.slice(0, lastColon + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return undefined;
  const head = halves[0] === undefined || halves[0] === "" ? [] : halves[0].split(":");
  const rest = halves[1] === undefined || halves[1] === "" ? [] : halves[1].split(":");
  let groups: string[];
  if (halves.length === 2) {
    const fill = 8 - head.length - rest.length;
    if (fill < 1) return undefined;
    groups = [...head, ...Array.from({ length: fill }, () => "0"), ...rest];
  } else groups = head;
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return undefined;
  return groups.map((g) => parseInt(g, 16).toString(16));
}

/** IP en forma canónica, o `undefined` si no es una IPv4/IPv6 válida. */
export function normalizeIp(raw: string): string | undefined {
  const text = raw.trim();
  if (text.length === 0 || text.length > 64) return undefined;
  if (isIPv4(text)) return text;
  if (!isIPv6(text)) return undefined;
  const g = expandV6(text);
  if (g === undefined) return undefined;
  if (g.slice(0, 5).every((x) => x === "0") && g[5] === "ffff") {
    const hi = parseInt(g[6] ?? "0", 16);
    const lo = parseInt(g[7] ?? "0", 16);
    return `${String(hi >> 8)}.${String(hi & 255)}.${String(lo >> 8)}.${String(lo & 255)}`;
  }
  return g.join(":");
}

const OCTET_PREFIX = /^\d{1,3}(?:\.\d{1,3}){0,3}\.?$/;
const GROUP_PREFIX = /^[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,7}:?$/i;

/**
 * Prefijo (v4 o v6) o IP completa en forma canónica para `startsWith`, o `undefined` si no es válido.
 * v4: 1 a 3 octetos con punto final (`10.`, `10.1.`, `10.1.2.`) o los 4 sin él.
 * v6: 1 a 7 grupos con `:` final (`2001:db8:`) o los 8 sin él. No admite `::`.
 */
export function normalizeIpPrefix(raw: string): string | undefined {
  const text = raw.trim();
  if (text.length === 0 || text.length > 64) return undefined;
  if (text.includes(".") && !text.includes(":")) {
    if (!OCTET_PREFIX.test(text)) return undefined;
    const trailing = text.endsWith(".");
    const parts = (trailing ? text.slice(0, -1) : text).split(".").map(Number);
    if (parts.some((p) => p > 255)) return undefined;
    if (trailing ? parts.length > 3 : parts.length !== 4) return undefined;
    return parts.join(".") + (trailing ? "." : "");
  }
  if (!text.includes(":") || text.includes("::") || !GROUP_PREFIX.test(text)) return undefined;
  const trailing = text.endsWith(":");
  const groups = (trailing ? text.slice(0, -1) : text).split(":").map((g) => parseInt(g, 16));
  if (trailing ? groups.length > 7 : groups.length !== 8) return undefined;
  return groups.map((g) => g.toString(16)).join(":") + (trailing ? ":" : "");
}

/** User-Agent para guardar: sin caracteres de control y truncado a 512. */
export function storableUserAgent(ua: string | undefined): string | undefined {
  if (ua === undefined) return undefined;
  const clean = ua.replace(/[\u0000-\u001f\u007f]/g, "").trim();
  return clean === "" ? undefined : clean.slice(0, 512);
}

/** Texto de búsqueda de UA: sin control, 1 a 100 caracteres; `undefined` si no sirve. */
export function userAgentNeedle(raw: string): string | undefined {
  const clean = storableUserAgent(raw)?.slice(0, 100);
  return clean === undefined || clean === "" ? undefined : clean;
}
