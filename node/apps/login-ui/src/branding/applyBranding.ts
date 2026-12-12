// Aplicación del branding del tenant. Patrón: función pura sobre el DOM — los colores se
// validan otra vez en el cliente (hex de 6 dígitos) y se aplican con `style.setProperty` (CSSOM),
// que la CSP estricta (`style-src 'self'`) permite; nunca se inyecta CSS ni HTML del tenant.
import type { Branding } from "../api/client";
import { BRANDING_TEXT_KEYS, type Lang, type MessageKey } from "../i18n";

const HEX = /^#[0-9a-fA-F]{6}$/;

export function applyColors(root: HTMLElement, branding: Branding): void {
  const { primaryColor, accentColor } = branding;
  if (primaryColor !== undefined && HEX.test(primaryColor)) {
    root.style.setProperty("--gd-primary", primaryColor);
  }
  if (accentColor !== undefined && HEX.test(accentColor)) {
    root.style.setProperty("--gd-accent", accentColor);
  }
}

/** Solo https para el logo; cualquier otra cosa (javascript:, data:, http:) se ignora. */
export function safeLogoUrl(branding: Branding): string | undefined {
  const url = branding.logoUrl;
  if (url === undefined) return undefined;
  try {
    return new URL(url).protocol === "https:" ? url : undefined;
  } catch {
    return undefined;
  }
}

/** Textos del tenant para el idioma actual, restringidos a las claves conocidas. */
export function textOverrides(branding: Branding, lang: Lang): Partial<Record<MessageKey, string>> {
  const out: Partial<Record<MessageKey, string>> = {};
  const bundle = branding.texts?.[lang] ?? {};
  for (const [brandingKey, messageKey] of Object.entries(BRANDING_TEXT_KEYS)) {
    const value = bundle[brandingKey];
    if (value !== undefined && value !== "") out[messageKey] = value;
  }
  return out;
}
