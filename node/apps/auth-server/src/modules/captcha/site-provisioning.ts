// Piezas puras compartidas entre el servicio de administración de sitios y la CLI `guardian-seed`
// (alta declarativa desde el seed.json). Patrón: funciones sin Nest ni HTTP, para que las dos vías
// produzcan EXACTAMENTE el mismo formato de sitekey, secreta y hostnames.
import { randomToken } from "@josepanz/guardian-core";
import { normalizeHostPattern } from "./hosts";

export const SITE_KEY_PREFIX = "gck_";
export const SECRET_PREFIX = "gcs";

/** Hostnames normalizados y sin duplicados, o `undefined` si la lista está vacía o hay uno inválido. */
export function normalizeAllowedHosts(raw: readonly string[]): string[] | undefined {
  const out = raw.map((h) => normalizeHostPattern(h));
  if (out.length === 0 || out.some((h) => h === undefined)) return undefined;
  return [...new Set(out as string[])];
}

export const newSiteKey = (): string => `${SITE_KEY_PREFIX}${randomToken(16)}`;

export interface SiteIdentity {
  readonly id: string;
  readonly publicId: string;
  readonly masterKeyVersion: number;
}

/** Secreta `gcs.<publicId>.<aleatorio>` y su HMAC con clave del sitio (lo único que se guarda). */
export function newSiteSecret(
  keys: { secretHash(siteId: string, version: number, secret: string): string },
  site: SiteIdentity,
): { plain: string; hash: string } {
  const plain = `${SECRET_PREFIX}.${site.publicId}.${randomToken(24)}`;
  return { plain, hash: keys.secretHash(site.id, site.masterKeyVersion, plain) };
}
