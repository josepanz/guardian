// Aviso posterior al login, NO bloqueante. Se muestra solo tras una autenticación exitosa (el
// servidor responde 404 si la interacción no está autenticada, así que nada de esto se ve antes):
// contraseña próxima a vencer y/o nombre faltante. "Cambiar ahora" y "Completar mi nombre" llevan a
// "Mi cuenta"; "Más tarde" continúa el flujo OAuth (consentimiento o `resume`) sin cambiar nada.
import { useEffect, useState } from "react";
import { type GuardianApi, type InteractionNotices } from "../api/client";
import { Alert } from "../components/Alert";
import { Layout } from "../components/Layout";
import { Notice } from "../components/Notice";
import { useI18n } from "../i18n/I18nProvider";
import { screenLink } from "../links";
import { targetFor } from "../navigation";
import { PasswordExpiryText } from "./account-notices";

export function NoticeScreen(props: {
  readonly api: GuardianApi;
  readonly interactionId: string;
  readonly navigate: (path: string) => void;
  readonly go: (url: string) => void;
}) {
  const { api, interactionId, navigate, go } = props;
  const { t, lang } = useI18n();
  const [notices, setNotices] = useState<InteractionNotices | undefined>(undefined);
  const [failed, setFailed] = useState(false);
  const [error, setError] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api
      .getNotices(interactionId)
      .then((n) => {
        if (!cancelled) setNotices(n);
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, [api, interactionId]);

  function later(next: InteractionNotices["continue"]): void {
    if (next.next === "consent" || next.next === "mfa") {
      navigate(`/${next.next}?interaction_id=${encodeURIComponent(interactionId)}`);
      return;
    }
    const target = targetFor(next);
    if (target === undefined) {
      setError(true);
      return;
    }
    go(target);
  }

  if (failed) {
    return (
      <Layout screen="login" title={t("notice.title")}>
        <Alert message={t("login.error.expired")} />
      </Layout>
    );
  }
  if (notices === undefined) {
    return (
      <Layout screen="login" title={t("notice.title")}>
        <p>{t("common.loading")}</p>
      </Layout>
    );
  }
  return (
    <Layout screen="login" title={t("notice.title")}>
      <Alert message={error ? t("login.error.generic") : undefined} />
      {notices.passwordExpiryWarning && (
        <Notice>
          <PasswordExpiryText
            days={notices.passwordDaysRemaining ?? 0}
            expiresAt={notices.passwordExpiresAt}
          />
        </Notice>
      )}
      {notices.missingName && <Notice>{t("notice.name")}</Notice>}
      <div className="gd-actions">
        {notices.passwordExpiryWarning && (
          <a className="gd-button" href={screenLink("/account", { lang }, "#account-password")}>
            {t("notice.changeNow")}
          </a>
        )}
        {notices.missingName && (
          <a
            className={
              notices.passwordExpiryWarning ? "gd-button gd-button--secondary" : "gd-button"
            }
            href={screenLink("/account", { lang }, "#account-profile")}
          >
            {t("notice.completeName")}
          </a>
        )}
        <button
          type="button"
          className="gd-button gd-button--secondary"
          onClick={() => {
            later(notices.continue);
          }}
        >
          {t("notice.later")}
        </button>
      </div>
      <p className="gd-hint">{t("notice.hint")}</p>
    </Layout>
  );
}
