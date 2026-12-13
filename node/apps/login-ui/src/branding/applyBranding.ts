// Aplicación del branding del tenant. Patrón: adaptador fino sobre `@josepanz/guardian-react`
// (`applyBranding`, parseo defensivo y mezcla por pantalla) — los tokens se revalidan en el cliente y
// se aplican con `style.setProperty` (CSSOM), que la CSP estricta (`style-src 'self'`) permite;
// nunca se inyecta CSS ni HTML del tenant. Acá solo vive lo propio de login-ui: los textos.
import {
  applyBranding,
  parseBrandingTokens,
  safeHttpsUrl,
  type BrandingTokens,
} from "@josepanz/guardian-react";
import { BRANDING_TEXT_KEYS, type Lang, type MessageKey } from "../i18n";

export { applyBranding, parseBrandingTokens, safeHttpsUrl };

/** Textos del tenant (ya mezclados por pantalla) para el idioma actual, solo claves conocidas. */
export function textOverrides(
  texts: BrandingTokens["texts"],
  lang: Lang,
): Partial<Record<MessageKey, string>> {
  const out: Partial<Record<MessageKey, string>> = {};
  const bundle = texts?.[lang] ?? {};
  for (const [brandingKey, messageKey] of Object.entries(BRANDING_TEXT_KEYS)) {
    const value = bundle[brandingKey];
    if (value !== undefined && value !== "") out[messageKey] = value;
  }
  return out;
}
