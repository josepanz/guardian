// Branding por tenant. Patrón: context + efecto — al conocer el slug (viene en la descripción de la
// interacción) se pide `GET /v1/tenants/:slug/branding`; el documento completo (global y
// `screens.<screenId>`) se guarda y se aplica: el global sobre `<html>` y el de cada pantalla sobre
// su raíz (`applyTo`). Orígenes de fuente permitidos: `/theme/config.json` (lo publica nginx). Si
// algo falla, la UI sigue con el tema por defecto (el branding es cosmético, no crítico).
import {
  applyBranding,
  loadThemeConfig,
  parseBrandingTokens,
  resolveScreenTokens,
  type BrandingTokens,
  type ScreenTokens,
} from "@josepanz/guardian-react";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import type { GuardianApi } from "../api/client";
import { useI18n } from "../i18n/I18nProvider";
import { textOverrides } from "./applyBranding";

export interface CaptchaTheme {
  readonly theme?: "light" | "dark";
  readonly primary?: string;
  readonly radius?: number;
}

interface BrandingValue {
  readonly name: string | undefined;
  /** Logo de la pantalla actual (override por pantalla sobre el global). */
  readonly logoUrl: string | undefined;
  readonly setTenant: (slug: string | undefined) => void;
  /** Marca la pantalla actual (textos y logo); devuelve la limpieza. */
  readonly enterScreen: (screen: string) => () => void;
  /** Aplica los tokens de `screen` (mezclados sobre el global) a un elemento raíz. */
  readonly applyTo: (el: HTMLElement, screen: string) => void;
  /** Tokens `theme`, `primary` y `radius` del widget de captcha (`screens.captcha-widget`). */
  readonly captchaTheme: CaptchaTheme;
}

/** Color por defecto del widget: el texto de sus botones es blanco, por eso el oscuro es medio. */
const CAPTCHA_PRIMARY = { light: "#2f5d62", dark: "#3f7f86" } as const;

const BrandingContext = createContext<BrandingValue | undefined>(undefined);

const prefersDark = (): boolean =>
  typeof window.matchMedia === "function" &&
  window.matchMedia("(prefers-color-scheme: dark)").matches;

export function BrandingProvider(props: {
  readonly api: GuardianApi;
  readonly children: ReactNode;
}) {
  const { api } = props;
  const { lang, setOverrides } = useI18n();
  const [slug, setSlug] = useState<string | undefined>(undefined);
  const [name, setName] = useState<string | undefined>(undefined);
  const [doc, setDoc] = useState<BrandingTokens | undefined>(undefined);
  const [screen, setScreen] = useState<string | undefined>(undefined);
  const [fontOrigins, setFontOrigins] = useState<readonly string[]>([]);
  const [dark, setDark] = useState<boolean>(prefersDark);

  useEffect(() => {
    let cancelled = false;
    void loadThemeConfig().then((c) => {
      if (!cancelled) setFontOrigins(c.fontOrigins);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (typeof window.matchMedia !== "function") return undefined;
    const query = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (): void => {
      setDark(query.matches);
    };
    query.addEventListener("change", onChange);
    return () => {
      query.removeEventListener("change", onChange);
    };
  }, []);

  useEffect(() => {
    if (slug === undefined) return;
    let cancelled = false;
    api
      .getBranding(slug)
      .then((b) => {
        if (cancelled || b === undefined) return;
        setName(b.name);
        setDoc(parseBrandingTokens(b.tokens));
      })
      .catch(() => {
        // Tema por defecto: el branding es opcional.
      });
    return () => {
      cancelled = true;
    };
  }, [api, slug]);

  // Global sobre <html>: modo oscuro (auto/light/dark), favicon, fuente permitida y variables.
  useEffect(() => {
    if (doc === undefined) return;
    applyBranding(document.documentElement, doc, { fontOrigins, prefersDark: dark });
  }, [doc, fontOrigins, dark]);

  const resolved = useMemo<ScreenTokens>(
    () => (doc === undefined ? {} : resolveScreenTokens(doc, screen)),
    [doc, screen],
  );

  useEffect(() => {
    setOverrides(textOverrides(resolved.texts, lang));
  }, [resolved, lang, setOverrides]);

  const applyTo = useCallback(
    (el: HTMLElement, id: string): void => {
      if (doc !== undefined)
        applyBranding(el, doc, { screen: id, links: false, prefersDark: dark });
    },
    [doc, dark],
  );
  const enterScreen = useCallback((id: string) => {
    setScreen(id);
    return () => {
      setScreen((current) => (current === id ? undefined : current));
    };
  }, []);

  // El iframe siempre recibe el esquema y los colores efectivos de la página: así su texto se lee
  // sobre la tarjeta aunque su documento no herede el esquema de quien lo embebe.
  const captchaTheme = useMemo<CaptchaTheme>(() => {
    const tokens = doc === undefined ? {} : resolveScreenTokens(doc, "captcha-widget");
    const mode = doc?.colorScheme ?? "auto";
    const scheme = mode === "auto" ? (dark ? "dark" : "light") : mode;
    return {
      theme: scheme,
      primary: tokens.palette?.[scheme]?.primary ?? CAPTCHA_PRIMARY[scheme],
      ...(tokens.radius === undefined ? {} : { radius: tokens.radius }),
    };
  }, [doc, dark]);

  const value = useMemo<BrandingValue>(
    () => ({
      name,
      logoUrl: resolved.logoUrl,
      setTenant: setSlug,
      enterScreen,
      applyTo,
      captchaTheme,
    }),
    [name, resolved.logoUrl, enterScreen, applyTo, captchaTheme],
  );
  return <BrandingContext.Provider value={value}>{props.children}</BrandingContext.Provider>;
}

export function useBranding(): BrandingValue {
  const ctx = useContext(BrandingContext);
  if (ctx === undefined) throw new Error("useBranding requiere <BrandingProvider>");
  return ctx;
}
