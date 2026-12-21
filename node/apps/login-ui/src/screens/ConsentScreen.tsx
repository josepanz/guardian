// Pantalla de consentimiento. Muestra quién pide acceso (cliente y tenant) y los permisos en
// lenguaje claro (scopes conocidos traducidos; los desconocidos se listan tal cual, sin HTML).
// "Permitir" sigue al `resume` del servidor; "Denegar" lleva al redirect de error registrado.
// Si la pantalla se abre a mano con términos pendientes (el servidor igual bloquea el código), el estado
// de la interacción dice `step: "terms"` y la UI navega a /terms en lugar de mostrar el consentimiento.
import { useEffect, useState } from "react";
import { ApiError, type GuardianApi, type InteractionView } from "../api/client";
import { useBranding } from "../branding/BrandingProvider";
import { Alert } from "../components/Alert";
import { Layout } from "../components/Layout";
import { useI18n } from "../i18n/I18nProvider";
import type { MessageKey } from "../i18n";
import { targetFor } from "../navigation";

const KNOWN_SCOPES: Readonly<Record<string, MessageKey>> = {
  openid: "scope.openid",
  profile: "scope.profile",
  email: "scope.email",
};

export function ConsentScreen(props: {
  readonly api: GuardianApi;
  readonly interactionId: string;
  readonly navigate: (path: string) => void;
  readonly go: (url: string) => void;
}) {
  const { api, interactionId, navigate, go } = props;
  const { t } = useI18n();
  const { setTenant } = useBranding();
  const [view, setView] = useState<InteractionView | undefined>(undefined);
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api
      .getInteraction(interactionId)
      .then((v) => {
        if (cancelled) return;
        if (v.step === "terms") {
          navigate(`/terms?interaction_id=${encodeURIComponent(interactionId)}`);
          return;
        }
        setView(v);
        setTenant(v.tenant.slug);
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, [api, interactionId, navigate, setTenant]);

  async function decide(approve: boolean): Promise<void> {
    setBusy(true);
    setError(false);
    try {
      const next = await api.consent(interactionId, approve);
      const target = targetFor(next);
      if (target === undefined) throw new ApiError(502);
      go(target);
    } catch {
      setError(true);
      setBusy(false);
    }
  }

  if (failed) {
    return (
      <Layout screen="consent" title={t("consent.title")}>
        <Alert message={t("login.error.expired")} />
      </Layout>
    );
  }
  if (view === undefined) {
    return (
      <Layout screen="consent" title={t("consent.title")}>
        <p>{t("common.loading")}</p>
      </Layout>
    );
  }
  return (
    <Layout screen="consent" title={t("consent.title")}>
      <p>
        {t(view.device ? "consent.device.intro" : "consent.intro", {
          client: view.client.name,
          tenant: view.tenant.name,
        })}
      </p>
      <h2 id="scopes-title">{t("consent.scopes")}</h2>
      <ul aria-labelledby="scopes-title" className="gd-scopes">
        {view.scopes.map((scope) => {
          const key = KNOWN_SCOPES[scope];
          return <li key={scope}>{key === undefined ? t("scope.unknown", { scope }) : t(key)}</li>;
        })}
      </ul>
      <Alert message={error ? t("consent.error") : undefined} />
      <div className="gd-actions">
        <button
          className="gd-button"
          type="button"
          disabled={busy}
          onClick={() => void decide(true)}
        >
          {t("consent.approve")}
        </button>
        <button
          type="button"
          className="gd-button gd-button--secondary"
          disabled={busy}
          onClick={() => void decide(false)}
        >
          {t("consent.deny")}
        </button>
      </div>
    </Layout>
  );
}
