// Reset de contraseña en dos pasos: sin `token` en la URL se pide el correo (respuesta idéntica
// exista o no la cuenta); con `token` se fija la contraseña nueva (de un solo uso en el servidor).
// El token viene del enlace del correo; no se guarda en ningún almacenamiento del navegador.
import { useRef, useState, type SyntheticEvent } from "react";
import { ApiError, type GuardianApi } from "../api/client";
import { Alert } from "../components/Alert";
import { CaptchaSlot } from "../components/CaptchaSlot";
import { Honeypot, honeypotValue } from "../components/Honeypot";
import { useCaptchaGate } from "../components/useCaptchaGate";
import { Field } from "../components/Field";
import { Layout } from "../components/Layout";
import { useI18n } from "../i18n/I18nProvider";
import { screenLink } from "../links";
import { reasonKeys } from "./PasswordFields";

export function ResetScreen(props: {
  readonly api: GuardianApi;
  readonly tenant: string | undefined;
  readonly token: string | undefined;
  readonly interactionId: string | undefined;
}) {
  const { api, tenant, token, interactionId } = props;
  const { t, lang } = useI18n();
  const [errors, setErrors] = useState<readonly string[]>([]);
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  const captcha = useCaptchaGate();
  const field = useRef<HTMLInputElement>(null);
  const back = screenLink("/login", { interactionId, lang });

  async function submit(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (tenant === undefined) return;
    const form = new FormData(event.currentTarget);
    setErrors([]);
    const answer = await captcha.acquire();
    if (!answer.ok) {
      setErrors([t(answer.message)]);
      return;
    }
    setBusy(true);
    try {
      if (token === undefined) {
        const email = form.get("email");
        if (typeof email !== "string") return;
        await api.requestReset(tenant, email.trim(), answer.token, honeypotValue(form));
      } else {
        const pass = form.get("password");
        if (typeof pass !== "string") return;
        await api.confirmReset(tenant, token, pass, honeypotValue(form));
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
      captcha.consume(); // token de un solo uso, ya consumido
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
        <Honeypot />
        <CaptchaSlot
          api={api}
          tenant={tenant}
          action="reset"
          enabled={token === undefined}
          gate={captcha}
        />
        <button className="gd-button" type="submit" disabled={busy || captcha.waiting}>
          {captcha.waiting
            ? t("captcha.waiting")
            : busy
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
