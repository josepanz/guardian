// Proveedor de i18n. Patrón: context — el idioma se detecta al montar (query > preferencia guardada
// > navegador) y puede cambiarse con `setLang` (guarda la preferencia y actualiza `?lang=` de la URL
// sin recargar, así `interaction_id`, `tenant` y `token` se conservan); el branding del tenant puede
// sobrescribir algunos textos. Mantiene `<html lang>` al día
// (accesibilidad: los lectores de pantalla eligen la voz por ese atributo).
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { detectLang, makeTranslate, type Lang, type MessageKey, type Translate } from "./index";
import { readStoredLang, storeLang } from "./preference";

interface I18nValue {
  readonly lang: Lang;
  readonly t: Translate;
  readonly setLang: (lang: Lang) => void;
  readonly setOverrides: (o: Readonly<Partial<Record<MessageKey, string>>>) => void;
}

const I18nContext = createContext<I18nValue | undefined>(undefined);

export function I18nProvider(props: { readonly children: ReactNode; readonly search?: string }) {
  const [lang, setLangState] = useState<Lang>(() =>
    detectLang(props.search ?? window.location.search, navigator.language, readStoredLang()),
  );
  const setLang = useCallback((next: Lang) => {
    storeLang(next);
    const url = new URL(window.location.href);
    url.searchParams.set("lang", next);
    window.history.replaceState(
      window.history.state,
      "",
      `${url.pathname}${url.search}${url.hash}`,
    );
    setLangState(next);
  }, []);
  const [overrides, setOverrides] = useState<Readonly<Partial<Record<MessageKey, string>>>>({});
  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);
  const value = useMemo<I18nValue>(
    () => ({ lang, t: makeTranslate(lang, overrides), setLang, setOverrides }),
    [lang, overrides, setLang],
  );
  return <I18nContext.Provider value={value}>{props.children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  const ctx = useContext(I18nContext);
  if (ctx === undefined) throw new Error("useI18n requiere <I18nProvider>");
  return ctx;
}
