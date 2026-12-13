// Verificación de email: consume el token del enlace (de un solo uso) al montar la pantalla.
// Resultado fijo: verificado o enlace inválido/vencido (el servidor no distingue los motivos).
import { useEffect, useState } from "react";
import type { GuardianApi } from "../api/client";
import { Alert } from "../components/Alert";
import { Layout } from "../components/Layout";
import { useI18n } from "../i18n/I18nProvider";

type State = "working" | "ok" | "failed";

export function VerifyEmailScreen(props: {
  readonly api: GuardianApi;
  readonly tenant: string | undefined;
  readonly token: string | undefined;
  readonly interactionId: string | undefined;
}) {
  const { api, tenant, token, interactionId } = props;
  const { t } = useI18n();
  const [state, setState] = useState<State>(
    tenant === undefined || token === undefined ? "failed" : "working",
  );
  const back =
    interactionId === undefined
      ? "/login"
      : `/login?interaction_id=${encodeURIComponent(interactionId)}`;

  useEffect(() => {
    if (tenant === undefined || token === undefined) return;
    let cancelled = false;
    api
      .verifyEmail(tenant, token)
      .then(() => {
        if (!cancelled) setState("ok");
      })
      .catch(() => {
        if (!cancelled) setState("failed");
      });
    return () => {
      cancelled = true;
    };
  }, [api, tenant, token]);

  return (
    <Layout screen="login" title={t("verify.title")}>
      {state === "working" && <p>{t("common.loading")}</p>}
      {state === "ok" && <p role="status">{t("verify.ok")}</p>}
      <Alert message={state === "failed" ? t("verify.failed") : undefined} />
      <nav className="gd-links">
        <a href={back}>{t("stub.back")}</a>
      </nav>
    </Layout>
  );
}
