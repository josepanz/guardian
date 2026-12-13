// Pantalla `device` (device grant, RFC 8628 §3.3): la persona ingresa el código que muestra su
// dispositivo. El código se normaliza en el servidor (mayúsculas, sin guiones ni espacios); si es válido,
// el servidor abre una interacción de login y consentimiento y esta pantalla navega a `/login`. Al
// volver del consentimiento trae `?result=approved` (listo) o `?error=access_denied` (rechazado).
// Sin almacenamiento del navegador; el código no se guarda ni se loguea.
import { useRef, useState, type SyntheticEvent } from "react";
import { ApiError, type GuardianApi } from "../api/client";
import { Alert } from "../components/Alert";
import { Field } from "../components/Field";
import { Layout } from "../components/Layout";
import { useI18n } from "../i18n/I18nProvider";
import { queryParam } from "../router";

export function DeviceScreen(props: {
  readonly api: GuardianApi;
  readonly search: string;
  readonly navigate: (path: string) => void;
}) {
  const { api, search, navigate } = props;
  const { t } = useI18n();
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const field = useRef<HTMLInputElement>(null);
  const outcome = new URLSearchParams(search);

  async function submit(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const code = new FormData(event.currentTarget).get("userCode");
    if (typeof code !== "string" || code.trim() === "") return;
    setBusy(true);
    setError(undefined);
    try {
      const id = await api.verifyDeviceCode(code.trim());
      navigate(`/login?interaction_id=${encodeURIComponent(id)}`);
    } catch (e) {
      setError(
        e instanceof ApiError && e.status === 404
          ? t("device.error.invalid")
          : e instanceof ApiError && e.status === 429
            ? t("device.error.rateLimited")
            : t("device.error.generic"),
      );
      setBusy(false);
      field.current?.focus();
    }
  }

  if (outcome.get("result") === "approved") {
    return (
      <Layout screen="device" title={t("device.done.title")}>
        <p role="status">{t("device.done.body")}</p>
      </Layout>
    );
  }
  if (outcome.get("error") === "access_denied") {
    return (
      <Layout screen="device" title={t("device.denied.title")}>
        <p role="status">{t("device.denied.body")}</p>
      </Layout>
    );
  }
  return (
    <Layout screen="device" title={t("device.title")}>
      <p>{t("device.intro")}</p>
      <Alert message={error} />
      <form onSubmit={(e) => void submit(e)} noValidate aria-busy={busy}>
        <Field
          inputRef={field}
          label={t("device.code")}
          name="userCode"
          type="text"
          inputMode="text"
          autoComplete="off"
          autoCapitalize="characters"
          autoCorrect="off"
          spellCheck={false}
          maxLength={32}
          defaultValue={queryParam(search, "user_code") ?? ""}
          required
        />
        <p className="gd-hint">{t("device.hint")}</p>
        <button className="gd-button" type="submit" disabled={busy}>
          {busy ? t("device.submitting") : t("device.submit")}
        </button>
      </form>
    </Layout>
  );
}
