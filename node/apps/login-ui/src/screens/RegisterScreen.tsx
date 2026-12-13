// Registro de cuenta (fuente `internal`). La respuesta del servidor es siempre la misma exista o
// no el correo (anti-enumeración): la pantalla muestra "revisá tu correo". Razones de política de
// contraseña: mensajes fijos (nunca texto del servidor). Sin tokens en JS ni almacenamiento.
import { useRef, useState, type SyntheticEvent } from "react";
import { ApiError, type GuardianApi } from "../api/client";
import { Alert } from "../components/Alert";
import { CaptchaSlot, NO_CAPTCHA, type CaptchaState } from "../components/CaptchaSlot";
import { Field } from "../components/Field";
import { Layout } from "../components/Layout";
import { useI18n } from "../i18n/I18nProvider";
import { reasonKeys } from "./PasswordFields";

export function RegisterScreen(props: {
  readonly api: GuardianApi;
  readonly tenant: string | undefined;
  readonly interactionId: string | undefined;
}) {
  const { api, tenant, interactionId } = props;
  const { t } = useI18n();
  const [errors, setErrors] = useState<readonly string[]>([]);
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  const [captcha, setCaptcha] = useState<CaptchaState>(NO_CAPTCHA);
  const [captchaNonce, setCaptchaNonce] = useState(0);
  const password = useRef<HTMLInputElement>(null);
  const back =
    interactionId === undefined
      ? "/login"
      : `/login?interaction_id=${encodeURIComponent(interactionId)}`;

  async function submit(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const email = form.get("email");
    const pass = form.get("password");
    const name = form.get("displayName");
    if (tenant === undefined || typeof email !== "string" || typeof pass !== "string") return;
    if (captcha.required && captcha.token === undefined) {
      setErrors([t("captcha.required")]);
      return;
    }
    setBusy(true);
    setErrors([]);
    try {
      await api.register(
        tenant,
        email.trim(),
        pass,
        typeof name === "string" ? name.trim() : undefined,
        captcha.token,
      );
      setDone(true);
    } catch (e) {
      if (e instanceof ApiError && e.status === 422) {
        setErrors(reasonKeys(e.reasons).map((k) => t(k)));
      } else if (e instanceof ApiError && e.status === 429) {
        setErrors([t("login.error.rateLimited")]);
      } else {
        setErrors([t("register.error")]);
      }
      password.current?.focus();
    } finally {
      setBusy(false);
      setCaptcha((c) => ({ ...c, token: undefined })); // token de un solo uso, ya consumido
      setCaptchaNonce((n) => n + 1);
    }
  }

  if (tenant === undefined) {
    return (
      <Layout screen="login" title={t("error.title")}>
        <p>{t("error.body")}</p>
      </Layout>
    );
  }
  if (done) {
    return (
      <Layout screen="login" title={t("register.done.title")}>
        <p role="status">{t("register.done.body")}</p>
        <nav className="gd-links">
          <a href={back}>{t("stub.back")}</a>
        </nav>
      </Layout>
    );
  }
  return (
    <Layout screen="login" title={t("register.title")}>
      <Alert message={errors.length === 0 ? undefined : errors.join(" ")} />
      <form onSubmit={(e) => void submit(e)} noValidate aria-busy={busy}>
        <Field label={t("login.email")} name="email" type="email" autoComplete="email" required />
        <Field label={t("register.name")} name="displayName" type="text" autoComplete="name" />
        <Field
          inputRef={password}
          label={t("login.password")}
          name="password"
          type="password"
          autoComplete="new-password"
          required
          aria-describedby="password-hint"
        />
        <p id="password-hint" className="gd-hint">
          {t("password.hint")}
        </p>
        <CaptchaSlot
          api={api}
          tenant={tenant}
          action="register"
          resetNonce={captchaNonce}
          onChange={setCaptcha}
        />
        <button
          className="gd-button"
          type="submit"
          disabled={busy || (captcha.required && captcha.token === undefined)}
        >
          {busy ? t("register.submitting") : t("register.submit")}
        </button>
      </form>
      <nav className="gd-links">
        <a href={back}>{t("stub.back")}</a>
      </nav>
    </Layout>
  );
}
