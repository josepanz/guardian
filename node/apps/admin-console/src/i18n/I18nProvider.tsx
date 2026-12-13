// Proveedor de i18n. Patrón: context — el idioma se resuelve al montar (query > guardado >
// navegador > es), se puede cambiar desde el selector del encabezado y se persiste. Mantiene
// `<html lang>` al día (accesibilidad: los lectores de pantalla eligen la voz por ese atributo).
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  detectLang,
  formatDateTime,
  formatNumber,
  makeTranslate,
  LOCALES,
  type Lang,
  type Translate,
} from "./index";
import { readStoredLang, writeStoredLang } from "./storage";

interface I18nValue {
  readonly lang: Lang;
  readonly locale: string;
  readonly t: Translate;
  readonly setLang: (lang: Lang) => void;
  /** Fecha y hora en el idioma activo. */
  readonly when: (iso: string | null) => string;
  /** Número en el idioma activo. */
  readonly num: (n: number) => string;
}

const I18nContext = createContext<I18nValue | undefined>(undefined);

export function I18nProvider(props: { readonly children: ReactNode; readonly search?: string }) {
  const [lang, setLangState] = useState<Lang>(() =>
    detectLang(props.search ?? window.location.search, readStoredLang(), navigator.language),
  );
  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);
  const setLang = useCallback((next: Lang) => {
    writeStoredLang(next);
    setLangState(next);
    // Un `?lang=` en la URL ganaría en la próxima carga: se quita para respetar la elección.
    const url = new URL(window.location.href);
    if (url.searchParams.has("lang")) {
      url.searchParams.delete("lang");
      window.history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
    }
  }, []);
  const value = useMemo<I18nValue>(
    () => ({
      lang,
      locale: LOCALES[lang],
      t: makeTranslate(lang),
      setLang,
      when: (iso) => formatDateTime(lang, iso),
      num: (n) => formatNumber(lang, n),
    }),
    [lang, setLang],
  );
  return <I18nContext.Provider value={value}>{props.children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  const ctx = useContext(I18nContext);
  if (ctx === undefined) throw new Error("useI18n requiere <I18nProvider>");
  return ctx;
}
