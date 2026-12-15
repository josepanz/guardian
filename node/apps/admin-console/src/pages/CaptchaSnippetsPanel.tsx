// Pestaña "Integración": snippets con los paquetes reales de guardian (React, Next.js, NestJS y
// Java) y las variables de entorno del backend, con la sitekey y las URLs del sitio. La secreta
// nunca se muestra: el bloque de variables lleva un marcador. Cada bloque tiene su botón "Copiar".
import { useState } from "react";
import { Field, Notice, Section } from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import { Tour } from "../tour/Tour";
import { SNIPPET_KINDS, snippetOf, type SnippetKind } from "./captcha-site-model";

export function CaptchaSnippetsPanel(props: { readonly siteKey: string }) {
  const { t } = useI18n();
  const [baseUrl, setBaseUrl] = useState(window.location.origin);
  const [notice, setNotice] = useState<string | undefined>(undefined);

  async function copy(kind: SnippetKind, name: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(snippetOf(kind, { siteKey: props.siteKey, baseUrl }));
      setNotice(t("captchaSite.integration.copied", { name }));
    } catch {
      setNotice(t("captchaSite.integration.copyFailed"));
    }
  }

  return (
    <Section title={t("captchaSite.integration.title")} tour="captcha-integration">
      <Tour id="captcha-integration" />
      <p>{t("captchaSite.integration.intro")}</p>
      <p className="gd-hint">{t("captchaSite.integration.secretWarning")}</p>
      <Field
        label={t("captchaSite.integration.baseUrl")}
        hint={t("captchaSite.integration.baseUrl.hint")}
        data-tour="captcha-integration-baseurl"
        value={baseUrl}
        onChange={(e) => {
          setBaseUrl(e.target.value.trim());
        }}
      />
      <Notice message={notice} />
      {SNIPPET_KINDS.map((kind) => {
        const name = t(`captchaSite.integration.${kind}`);
        return (
          <section key={kind} aria-label={name}>
            <h3>{name}</h3>
            <pre className="gd-code">
              <code>{snippetOf(kind, { siteKey: props.siteKey, baseUrl })}</code>
            </pre>
            <button
              type="button"
              className="gd-button gd-button--secondary"
              onClick={() => {
                void copy(kind, name);
              }}
            >
              {t("captchaSite.integration.copy", { name })}
            </button>
          </section>
        );
      })}
    </Section>
  );
}
