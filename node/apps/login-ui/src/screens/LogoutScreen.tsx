// Pantalla de logout. El servidor redirige acá cuando el cierre de sesión necesita confirmación
// (sin `id_token_hint`: así un tercero no puede forzar un logout) o terminó. Con sesión BFF
// vigente se pide el token CSRF y el botón hace `POST /oauth2/logout` (CSRF + Origin); sin
// sesión se muestra directamente que la sesión está cerrada.
import { useEffect, useState } from "react";
import type { GuardianApi } from "../api/client";
import { Alert } from "../components/Alert";
import { Layout } from "../components/Layout";
import { useI18n } from "../i18n/I18nProvider";

type State =
  | { readonly kind: "loading" }
  | { readonly kind: "confirm"; readonly csrf: string }
  | { readonly kind: "done" };

export function LogoutScreen(props: { readonly api: GuardianApi }) {
  const { api } = props;
  const { t } = useI18n();
  const [state, setState] = useState<State>({ kind: "loading" });
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api
      .getSessionCsrf()
      .then((csrf) => {
        if (!cancelled) setState(csrf === undefined ? { kind: "done" } : { kind: "confirm", csrf });
      })
      .catch(() => {
        if (!cancelled) setState({ kind: "done" });
      });
    return () => {
      cancelled = true;
    };
  }, [api]);

  async function confirm(csrf: string): Promise<void> {
    setBusy(true);
    setError(false);
    try {
      await api.logout(csrf);
      setState({ kind: "done" });
    } catch {
      setError(true);
      setBusy(false);
    }
  }

  if (state.kind === "done") {
    return (
      <Layout screen="logout" title={t("logout.done.title")}>
        <p>{t("logout.done.body")}</p>
      </Layout>
    );
  }
  return (
    <Layout screen="logout" title={t("logout.title")}>
      {state.kind === "loading" ? (
        <p>{t("common.loading")}</p>
      ) : (
        <>
          <p>{t("logout.body")}</p>
          <Alert message={error ? t("logout.error") : undefined} />
          <button
            className="gd-button"
            type="button"
            disabled={busy}
            onClick={() => void confirm(state.csrf)}
          >
            {t("logout.confirm")}
          </button>
        </>
      )}
    </Layout>
  );
}
