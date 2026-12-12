// Rutas reservadas. TODO(oleada 8): MFA y step-up (TOTP, OTP, WebAuthn, recuperación).
// Hasta entonces responden un aviso fijo y enlazan de vuelta; no hacen ninguna llamada al servidor.
import { Layout } from "../components/Layout";
import { useI18n } from "../i18n/I18nProvider";

export type StubKind = "mfa";

export function StubScreen(props: { readonly kind: StubKind }) {
  const { t } = useI18n();
  return (
    <Layout title={t("stub.title")}>
      <p data-stub={props.kind}>{t("stub.body")}</p>
      <nav className="links">
        <a href="/login">{t("stub.back")}</a>
      </nav>
    </Layout>
  );
}
