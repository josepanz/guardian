// Proveedor de i18n. Patrón: context — el idioma se fija una vez (query o navegador) y el
// branding del tenant puede sobrescribir algunos textos. Mantiene `<html lang>` al día
// (accesibilidad: los lectores de pantalla eligen la voz por ese atributo).
import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { detectLang, makeTranslate, type Lang, type MessageKey, type Translate } from "./index";

interface I18nValue {
  readonly lang: Lang;
  readonly t: Translate;
  readonly setOverrides: (o: Readonly<Partial<Record<MessageKey, string>>>) => void;
}

const I18nContext = createContext<I18nValue | undefined>(undefined);

export function I18nProvider(props: { readonly children: ReactNode; readonly search?: string }) {
  const [lang] = useState<Lang>(() =>
    detectLang(props.search ?? window.location.search, navigator.language),
  );
  const [overrides, setOverrides] = useState<Readonly<Partial<Record<MessageKey, string>>>>({});
  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);
  const value = useMemo<I18nValue>(
    () => ({ lang, t: makeTranslate(lang, overrides), setOverrides }),
    [lang, overrides],
  );
  return <I18nContext.Provider value={value}>{props.children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  const ctx = useContext(I18nContext);
  if (ctx === undefined) throw new Error("useI18n requiere <I18nProvider>");
  return ctx;
}
