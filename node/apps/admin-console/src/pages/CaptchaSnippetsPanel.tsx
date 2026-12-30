// Pestaña "Integración": una pestaña por forma de integrar, con los paquetes reales de guardian y la
// sitekey y URLs del sitio, y la CSP que necesita la página según dónde se dibuje el proveedor. La
// secreta nunca se muestra: el bloque de variables lleva un marcador. Cada bloque tiene "Copiar".
import { useState } from "react";
import { Tabs } from "../components/Tabs";
import { Field, Notice, Section } from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import { Tour } from "../tour/Tour";
import { cspSnippet, snippetOf, type SnippetKind } from "./captcha-site-model";

const TABS = [
  "install",
  "html",
  "explicit",
  "react",
  "next",
  "nestjs",
  "java",
  "migrate",
] as const satisfies readonly SnippetKind[];

export function CaptchaSnippetsPanel(props: {
  readonly siteKey: string;
  /** Proveedor externo que el sitio dibuja en la página (`providerRender: "host"`). */
  readonly hostProvider?: string | undefined;
}) {
  const { t } = useI18n();
  const [baseUrl, setBaseUrl] = useState(window.location.origin);
  const [notice, setNotice] = useState<string | undefined>(undefined);
  const [tab, setTab] = useState<string>("install");

  async function copy(code: string, name: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(code);
      setNotice(t("captchaSite.integration.copied", { name }));
    } catch {
      setNotice(t("captchaSite.integration.copyFailed"));
    }
  }

  const block = (name: string, code: string) => (
    <section key={name} aria-label={name}>
      <h3>{name}</h3>
      <pre className="gd-code">
        <code>{code}</code>
      </pre>
      <button
        type="button"
        className="gd-button gd-button--secondary"
        onClick={() => {
          void copy(code, name);
        }}
      >
        {t("captchaSite.integration.copy", { name })}
      </button>
    </section>
  );
  const snippet = (kind: SnippetKind) =>
    block(
      t(`captchaSite.integration.${kind}`),
      snippetOf(kind, { siteKey: props.siteKey, baseUrl }),
    );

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
      <Tabs
        label={t("captchaSite.integration.tabs")}
        active={tab}
        onChange={setTab}
        tabs={TABS.map((kind) => ({
          id: kind,
          label: t(`captchaSite.integration.${kind}`),
          content:
            kind === "install" ? (
              <>
                {snippet("install")}
                {snippet("env")}
              </>
            ) : (
              snippet(kind)
            ),
        }))}
      />
      <p className="gd-hint">
        {t("captchaSite.integration.cspHint")}
        {props.hostProvider !== undefined && ` ${t("captchaSite.integration.cspHost")}`}
      </p>
      {block(t("captchaSite.integration.csp"), cspSnippet(baseUrl, props.hostProvider))}
    </Section>
  );
}
