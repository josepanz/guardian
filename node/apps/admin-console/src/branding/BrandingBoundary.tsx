// Branding de plataforma aplicado a la admin-console. Patrón: context + efecto — al montar pide el
// `GET /v1/platform/branding` (público, sin sesión) y aplica los tokens globales sobre `<html>`
// (modo oscuro auto/light/dark, favicon, fuente permitida por `/theme/config.json`, variables CSS por
// CSSOM) y, por pantalla, sobre su raíz (`applyTo`). Si falla, se queda el tema por defecto.
import {
  applyBranding,
  loadThemeConfig,
  parseBrandingTokens,
  type BrandingTokens,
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
import type { ConsoleApi } from "../api/http";

interface BrandingValue {
  /** Aplica los tokens de `screen` (mezclados sobre el global) a un elemento raíz. */
  readonly applyTo: (el: HTMLElement, screen: string) => void;
  /** Vuelve a leer el branding de plataforma (tras guardarlo). */
  readonly reload: () => void;
  readonly fontOrigins: readonly string[];
}

const Ctx = createContext<BrandingValue | undefined>(undefined);

const prefersDark = (): boolean =>
  typeof window.matchMedia === "function" &&
  window.matchMedia("(prefers-color-scheme: dark)").matches;

export function BrandingBoundary(props: {
  readonly api: ConsoleApi;
  readonly children: ReactNode;
}) {
  const { api } = props;
  const [doc, setDoc] = useState<BrandingTokens | undefined>(undefined);
  const [fontOrigins, setFontOrigins] = useState<readonly string[]>([]);
  const [dark, setDark] = useState<boolean>(prefersDark);
  const [tick, setTick] = useState(0);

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
    let cancelled = false;
    api
      .get("/v1/platform/branding", (v) => parseBrandingTokens(v))
      .then((d) => {
        if (!cancelled) setDoc(d);
      })
      .catch(() => {
        // Tema por defecto: el branding es cosmético.
      });
    return () => {
      cancelled = true;
    };
  }, [api, tick]);

  useEffect(() => {
    if (doc !== undefined)
      applyBranding(document.documentElement, doc, { fontOrigins, prefersDark: dark });
  }, [doc, fontOrigins, dark]);

  const applyTo = useCallback(
    (el: HTMLElement, screen: string): void => {
      if (doc !== undefined) applyBranding(el, doc, { screen, links: false, prefersDark: dark });
    },
    [doc, dark],
  );
  const reload = useCallback(() => {
    setTick((n) => n + 1);
  }, []);
  const value = useMemo<BrandingValue>(
    () => ({ applyTo, reload, fontOrigins }),
    [applyTo, reload, fontOrigins],
  );
  return <Ctx.Provider value={value}>{props.children}</Ctx.Provider>;
}

export function useBranding(): BrandingValue {
  const v = useContext(Ctx);
  if (v === undefined) throw new Error("useBranding requiere <BrandingBoundary>");
  return v;
}
