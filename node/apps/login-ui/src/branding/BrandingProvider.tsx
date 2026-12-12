// Branding por tenant. Patrón: context + efecto — al conocer el slug (viene en la descripción
// de la interacción) se pide `GET /v1/tenants/:slug/branding`, se aplican colores, textos y
// logo. Si falla, la UI sigue con el tema por defecto (el branding es cosmético, no crítico).
import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import type { Branding, GuardianApi } from "../api/client";
import { useI18n } from "../i18n/I18nProvider";
import { applyColors, safeLogoUrl, textOverrides } from "./applyBranding";

interface BrandingValue {
  readonly name: string | undefined;
  readonly logoUrl: string | undefined;
  readonly setTenant: (slug: string | undefined) => void;
}

const BrandingContext = createContext<BrandingValue | undefined>(undefined);

export function BrandingProvider(props: {
  readonly api: GuardianApi;
  readonly children: ReactNode;
}) {
  const { api } = props;
  const { lang, setOverrides } = useI18n();
  const [slug, setSlug] = useState<string | undefined>(undefined);
  const [branding, setBranding] = useState<Branding | undefined>(undefined);

  useEffect(() => {
    if (slug === undefined) return;
    let cancelled = false;
    api
      .getBranding(slug)
      .then((b) => {
        if (cancelled || b === undefined) return;
        setBranding(b);
        applyColors(document.documentElement, b);
        setOverrides(textOverrides(b, lang));
      })
      .catch(() => {
        // Tema por defecto: el branding es opcional.
      });
    return () => {
      cancelled = true;
    };
  }, [api, slug, lang, setOverrides]);

  const value = useMemo<BrandingValue>(
    () => ({
      name: branding?.name,
      logoUrl: branding === undefined ? undefined : safeLogoUrl(branding),
      setTenant: setSlug,
    }),
    [branding],
  );
  return <BrandingContext.Provider value={value}>{props.children}</BrandingContext.Provider>;
}

export function useBranding(): BrandingValue {
  const ctx = useContext(BrandingContext);
  if (ctx === undefined) throw new Error("useBranding requiere <BrandingProvider>");
  return ctx;
}
