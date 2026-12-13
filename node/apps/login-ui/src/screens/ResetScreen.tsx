// Reset de contraseña en dos pasos: sin `token` en la URL se pide el correo (respuesta idéntica
// exista o no la cuenta); con `token` se fija la contraseña nueva (de un solo uso en el servidor).
// El token viene del enlace del correo; no se guarda en ningún almacenamiento del navegador.
import { useRef, useState, type SyntheticEvent } from "react";
import { ApiError, type GuardianApi } from "../api/client";
import { Alert } from "../components/Alert";
import { CaptchaSlot, NO_CAPTCHA, type CaptchaState } from "../components/CaptchaSlot";
import { Field } from "../components/Field";
import { Layout } from "../components/Layout";
import { useI18n } from "../i18n/I18nProvider";
import { reasonKeys } from "./PasswordFields";

export function ResetScreen(props: {
  readonly api: GuardianApi;
  readonly tenant: string | undefined;
  readonly token: string | undefined;
  readonly interactionId: string | undefined;
}) {
  const { api, tenant, token, interactionId } = props;
  const { t } = useI18n();
  const [errors, setErrors] = useState<readonly string[]>([]);
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  const [captcha, setCaptcha] = useState<CaptchaState>(NO_CAPTCHA);
  const [captchaNonce, setCaptchaNonce] = useState(0);
  const field = useRef<HTMLInputElement>(null);
  const back =
    interactionId === undefined
      ? "/login"
      : `/login?interaction_id=${encodeURIComponent(interactionId)}`;

  async function submit(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (tenant === undefined) return;
    const form = new FormData(event.currentTarget);
    if (token === undefined && captcha.required && captcha.token === undefined) {
      setErrors([t("captcha.required")]);
      return;
    }
    setBusy(true);
    setErrors([]);
    try {
      if (token === undefined) {
        const email = form.get("email");
        if (typeof email !== "string") return;
        await api.requestReset(tenant, email.trim(), captcha.token);
      } else {
        const pass = form.get("password");
        if (typeof pass !== "string") return;
        await api.confirmReset(tenant, token, pass);
      }
      setDone(true);
    } catch (e) {
      if (e instanceof ApiError && e.status === 422) {
        setErrors(reasonKeys(e.reasons).map((k) => t(k)));
      } else if (e instanceof ApiError && e.status === 429) {
        setErrors([t("login.error.rateLimited")]);
      } else if (e instanceof ApiError && e.status === 400) {
        setErrors([t("reset.error.invalidLink")]);
      } else {
        setErrors([t("reset.error")]);
      }
      field.current?.focus();
    } finally {
      setBusy(false);
      setCaptcha((c) => ({ ...c, token: undefined })); // token de un solo uso, ya consumido
      setCaptchaNonce((n) => n + 1);
    }
  }

  if (tenant === undefined) {
    return (
      <Layout screen="recovery" title={t("error.title")}>
        <p>{t("error.body")}</p>
      </Layout>
    );
  }
  if (done) {
    return (
      <Layout
        screen="recovery"
        title={token === undefined ? t("reset.sent.title") : t("reset.done.title")}
      >
        <p role="status">{token === undefined ? t("reset.sent.body") : t("reset.done.body")}</p>
        <nav className="gd-links">
          <a href={back}>{t("stub.back")}</a>
        </nav>
      </Layout>
    );
  }
  return (
    <Layout screen="recovery" title={token === undefined ? t("reset.title") : t("reset.new.title")}>
      <Alert message={errors.length === 0 ? undefined : errors.join(" ")} />
      <form onSubmit={(e) => void submit(e)} noValidate aria-busy={busy}>
        {token === undefined ? (
          <>
            <p>{t("reset.intro")}</p>
            <Field
              inputRef={field}
              label={t("login.email")}
              name="email"
              type="email"
              autoComplete="username"
              required
            />
          </>
        ) : (
          <>
            <Field
              inputRef={field}
              label={t("reset.new.password")}
              name="password"
              type="password"
              autoComplete="new-password"
              required
              aria-describedby="password-hint"
            />
            <p id="password-hint" className="gd-hint">
              {t("password.hint")}
            </p>
          </>
        )}
        <CaptchaSlot
          api={api}
          tenant={tenant}
          action="reset"
          enabled={token === undefined}
          resetNonce={captchaNonce}
          onChange={setCaptcha}
        />
        <button
          className="gd-button"
          type="submit"
          disabled={
            busy || (token === undefined && captcha.required && captcha.token === undefined)
          }
        >
          {busy
            ? t("login.submitting")
            : token === undefined
              ? t("reset.submit")
              : t("reset.new.submit")}
        </button>
      </form>
      <nav className="gd-links">
        <a href={back}>{t("stub.back")}</a>
      </nav>
    </Layout>
  );
}
