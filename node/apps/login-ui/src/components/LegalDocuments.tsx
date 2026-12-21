// Lista de documentos legales con su casilla de aceptación (pantalla de términos y alta). Los textos
// del documento se muestran SIEMPRE como texto (React los escapa; nunca HTML) y el enlace solo se
// dibuja si es `https:` (el servidor ya lo exige; acá se revalida por defensa en profundidad).
import { useId } from "react";
import type { LegalDocument } from "../api/client";
import { useI18n } from "../i18n/I18nProvider";

const LANG_ORDER = ["es", "en", "pt"] as const;

/** Contenido en el idioma activo; si falta, el primero disponible. */
export function contentFor(
  doc: LegalDocument,
  lang: string,
): { readonly url?: string; readonly text?: string } {
  const own = (LANG_ORDER as readonly string[]).includes(lang)
    ? doc.content[lang as (typeof LANG_ORDER)[number]]
    : undefined;
  return own ?? LANG_ORDER.map((l) => doc.content[l]).find((c) => c !== undefined) ?? {};
}

function safeHttps(url: string | undefined): string | undefined {
  if (url === undefined) return undefined;
  try {
    return new URL(url).protocol === "https:" ? url : undefined;
  } catch {
    return undefined;
  }
}

export function LegalDocuments(props: {
  readonly documents: readonly LegalDocument[];
  readonly checked: ReadonlySet<string>;
  readonly onToggle: (id: string, value: boolean) => void;
  readonly disabled?: boolean;
}) {
  const { t, lang } = useI18n();
  const base = useId();
  return (
    <ul className="gd-legal" aria-label={t("terms.list")}>
      {props.documents.map((doc, i) => {
        const name = t(doc.type === "terms" ? "terms.type.terms" : "terms.type.privacy");
        const { url, text } = contentFor(doc, lang);
        const link = safeHttps(url);
        const id = `${base}-${String(i)}`;
        return (
          <li key={doc.id} className="gd-legal-item">
            <p className="gd-legal-name">
              {t("terms.doc", { name, version: String(doc.version) })}
              {!doc.required && <span className="gd-hint"> {t("terms.informative")}</span>}
            </p>
            {text !== undefined && <p className="gd-legal-text">{text}</p>}
            {link !== undefined && (
              <p>
                <a href={link} target="_blank" rel="noopener noreferrer">
                  {t("terms.read", { name })}
                </a>
              </p>
            )}
            {doc.required && (
              <div className="gd-check">
                <input
                  id={id}
                  type="checkbox"
                  checked={props.checked.has(doc.id)}
                  disabled={props.disabled === true}
                  onChange={(e) => {
                    props.onToggle(doc.id, e.currentTarget.checked);
                  }}
                />
                <label htmlFor={id}>{t("terms.accept", { name })}</label>
              </div>
            )}
          </li>
        );
      })}
    </ul>
  );
}
