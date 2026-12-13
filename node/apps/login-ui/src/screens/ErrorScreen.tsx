// Error genérico. Nunca muestra texto del servidor ni del query: un mensaje fijo y, si hay,
// un código de referencia (`traceId`, 32 hex) para soporte.
import { Layout } from "../components/Layout";
import { useI18n } from "../i18n/I18nProvider";

const TRACE = /^[0-9a-f]{32}$/;

export function ErrorScreen(props: { readonly search?: string }) {
  const { t } = useI18n();
  const ref = new URLSearchParams(props.search ?? "").get("ref");
  return (
    <Layout screen="error" title={t("error.title")}>
      <p role="alert">{t("error.body")}</p>
      {ref !== null && TRACE.test(ref) && <p className="gd-muted">{t("error.ref", { ref })}</p>}
    </Layout>
  );
}
