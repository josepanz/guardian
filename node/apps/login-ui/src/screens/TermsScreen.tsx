// Aceptación de términos dentro del login. Se muestra solo tras autenticar (el servidor responde 404
// si la interacción no está autenticada: nada de esto se ve antes) y antes del consentimiento OAuth.
// Una casilla por documento obligatorio; "Aceptar y continuar" registra y sigue el `next` del
// servidor; "Rechazar" cancela la interacción y vuelve al cliente con el error OAuth `access_denied`.
// Si no queda nada por aceptar (p. ej. al recargar), continúa solo. Sin almacenamiento del navegador.
import { useEffect, useState } from "react";
import {
  ApiError,
  type GuardianApi,
  type InteractionView,
  type LegalDocument,
} from "../api/client";
import { useBranding } from "../branding/BrandingProvider";
import { Alert } from "../components/Alert";
import { Layout } from "../components/Layout";
import { LegalDocuments } from "../components/LegalDocuments";
import { useI18n } from "../i18n/I18nProvider";
import { targetFor } from "../navigation";
import { followNext } from "./mfa-common";

export function TermsScreen(props: {
  readonly api: GuardianApi;
  readonly interactionId: string;
  readonly navigate: (path: string) => void;
  readonly go: (url: string) => void;
}) {
  const { api, interactionId, navigate, go } = props;
  const { t } = useI18n();
  const { setTenant } = useBranding();
  const [view, setView] = useState<InteractionView | undefined>(undefined);
  const [documents, setDocuments] = useState<readonly LegalDocument[] | undefined>(undefined);
  const [checked, setChecked] = useState<ReadonlySet<string>>(new Set());
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);

  async function proceed(accepted: readonly string[]): Promise<void> {
    setBusy(true);
    setError(false);
    try {
      followNext(await api.acceptTerms(interactionId, accepted), { interactionId, navigate, go });
    } catch {
      setError(true);
      setBusy(false);
    }
  }

  useEffect(() => {
    let cancelled = false;
    Promise.all([api.getInteraction(interactionId), api.getTerms(interactionId)])
      .then(([v, docs]) => {
        if (cancelled) return;
        setView(v);
        setTenant(v.tenant.slug);
        setDocuments(docs);
        // Nada pendiente: se continúa sin pedir nada (el servidor lo reverifica).
        if (docs.length === 0) void proceed([]);
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- `proceed` solo usa props estables
  }, [api, interactionId, setTenant]);

  async function decline(): Promise<void> {
    setBusy(true);
    setError(false);
    try {
      const next = await api.declineTerms(interactionId);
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
      <Layout screen="terms" title={t("terms.title")}>
        <Alert message={t("login.error.expired")} />
      </Layout>
    );
  }
  if (view === undefined || documents === undefined) {
    return (
      <Layout screen="terms" title={t("terms.title")}>
        <p>{t("common.loading")}</p>
      </Layout>
    );
  }
  const required = documents.filter((d) => d.required);
  const all = required.every((d) => checked.has(d.id));
  return (
    <Layout screen="terms" title={t("terms.title")}>
      <p>{t("terms.intro", { client: view.client.name, tenant: view.tenant.name })}</p>
      <LegalDocuments
        documents={documents}
        checked={checked}
        disabled={busy}
        onToggle={(id, value) => {
          setChecked((prev) => {
            const next = new Set(prev);
            if (value) next.add(id);
            else next.delete(id);
            return next;
          });
        }}
      />
      <Alert message={error ? t("terms.error") : undefined} />
      <div className="gd-actions">
        <button
          className="gd-button"
          type="button"
          disabled={busy || !all}
          onClick={() => void proceed([...checked])}
        >
          {t("terms.submit")}
        </button>
        <button
          type="button"
          className="gd-button gd-button--secondary"
          disabled={busy}
          onClick={() => void decline()}
        >
          {t("terms.decline")}
        </button>
      </div>
      <p className="gd-hint">{t("terms.declineHint", { client: view.client.name })}</p>
    </Layout>
  );
}
