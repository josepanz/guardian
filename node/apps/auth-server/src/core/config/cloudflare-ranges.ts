// Rangos publicados de Cloudflare (https://www.cloudflare.com/ips/, `ips-v4` e `ips-v6`). Los expande la
// palabra `cloudflare` en `TRUSTED_PROXIES`, para plataformas que ponen Cloudflare delante (Render, por
// ejemplo). Cloudflare los cambia muy de vez en cuando: si publica uno nuevo, se actualiza esta lista
// en una versión de guardian (o se declaran los CIDR a mano en la variable, que se suman a estos).

export const CLOUDFLARE_KEYWORD = "cloudflare";

export const CLOUDFLARE_RANGES: readonly string[] = [
  "173.245.48.0/20",
  "103.21.244.0/22",
  "103.22.200.0/22",
  "103.31.4.0/22",
  "141.101.64.0/18",
  "108.162.192.0/18",
  "190.93.240.0/20",
  "188.114.96.0/20",
  "197.234.240.0/22",
  "198.41.128.0/17",
  "162.158.0.0/15",
  "104.16.0.0/13",
  "104.24.0.0/14",
  "172.64.0.0/13",
  "131.0.72.0/22",
  "2400:cb00::/32",
  "2606:4700::/32",
  "2803:f800::/32",
  "2405:b500::/32",
  "2405:8100::/32",
  "2a06:98c0::/29",
  "2c0f:f248::/32",
];

/** Reemplaza la palabra `cloudflare` (sin distinguir mayúsculas) por sus rangos, sin duplicar. */
export function expandTrustedProxies(entries: readonly string[]): string[] {
  const out: string[] = [];
  for (const e of entries) {
    const items = e.toLowerCase() === CLOUDFLARE_KEYWORD ? CLOUDFLARE_RANGES : [e];
    for (const i of items) if (!out.includes(i)) out.push(i);
  }
  return out;
}
