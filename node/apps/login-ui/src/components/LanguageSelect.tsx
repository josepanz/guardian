// Selector de idioma (es/en/pt) común a todas las pantallas. Cada opción se muestra en su propio
// idioma (autónimo) para que se entienda aunque la pantalla esté en otro; la etiqueta accesible sí
// sigue el idioma actual. Sin estilos en línea (CSP estricta): usa la clase `gd-lang`.
import { useI18n } from "../i18n/I18nProvider";
import { LANGS, type Lang } from "../i18n";
import { isLang } from "../i18n/preference";

const AUTONYMS: Readonly<Record<Lang, string>> = {
  es: "Español",
  en: "English",
  pt: "Português",
};

export function LanguageSelect() {
  const { lang, setLang, t } = useI18n();
  return (
    <div className="gd-lang">
      <label className="gd-lang-label" htmlFor="gd-lang-select">
        {t("lang.label")}
      </label>
      <select
        id="gd-lang-select"
        className="gd-lang-select"
        value={lang}
        onChange={(e) => {
          if (isLang(e.target.value)) setLang(e.target.value);
        }}
      >
        {LANGS.map((l) => (
          <option key={l} value={l} lang={l}>
            {AUTONYMS[l]}
          </option>
        ))}
      </select>
    </div>
  );
}
