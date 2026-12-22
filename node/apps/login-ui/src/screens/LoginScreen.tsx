// Pantalla de login. Flujo: describe la interacción (trae el CSRF y el tenant), el usuario
// envía email y contraseña y la UI sigue el `next` del servidor: `consent` -> pantalla de
// consentimiento; `resume` -> navegación al servidor, que emite el código y redirige al cliente.
// Los errores son genéricos (no se distingue usuario inexistente de contraseña mala).
import { browserSupportsWebAuthn, startAuthentication } from "@simplewebauthn/browser";
import { useEffect, useRef, useState, type SyntheticEvent } from "react";
import { ApiError, type GuardianApi, type InteractionView } from "../api/client";
import { useBranding } from "../branding/BrandingProvider";
import { Alert } from "../components/Alert";
import { CaptchaSlot, NO_CAPTCHA, type CaptchaState } from "../components/CaptchaSlot";
import { Field } from "../components/Field";
import { ProviderIcon } from "../components/ProviderIcon";
import { ScreenScope } from "../components/ScreenScope";
import { Layout } from "../components/Layout";
import { useI18n } from "../i18n/I18nProvider";
import { screenLink } from "../links";
import { targetFor } from "../navigation";

type FederationSource = InteractionView["federation"][number];

/**
 * Texto del botón de una fuente: la marca ("Continuar con Google") si es de un proveedor y es la única de
 * ese proveedor; con DOS o más del mismo proveedor se agrega el nombre que le puso el administrador
 * ("Continuar con Google (Cuenta corporativa)") para que se distingan; una fuente genérica usa su nombre.
 */
function federationLabel(
  t: ReturnType<typeof useI18n>["t"],
  source: FederationSource,
  all: readonly FederationSource[],
): string {
  if (source.provider === undefined) return t("login.federation.continue", { name: source.name });
  const same = all.filter((s) => s.provider === source.provider).length;
  return same > 1
    ? t("login.federation.providerNamed", {
        provider: source.provider === "google" ? "Google" : "Apple",
        name: source.name,
      })
    : t(`login.federation.${source.provider}`);
}

export function LoginScreen(props: {
  readonly api: GuardianApi;
  readonly interactionId: string;
  readonly navigate: (path: string) => void;
  readonly go: (url: string) => void;
}) {
  const { api, interactionId, navigate, go } = props;
  const { t, lang } = useI18n();
  const { setTenant } = useBranding();
  const [view, setView] = useState<InteractionView | undefined>(undefined);
  const [loadFailed, setLoadFailed] = useState(false);
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [captcha, setCaptcha] = useState<CaptchaState>(NO_CAPTCHA);
  const [captchaNonce, setCaptchaNonce] = useState(0);
  const email = useRef<HTMLInputElement>(null);
  const failed = new URLSearchParams(window.location.search).get("error") === "federation_failed";

  useEffect(() => {
    let cancelled = false;
    api
      .getInteraction(interactionId)
      .then((v) => {
        if (cancelled) return;
        if (v.step === "consent" || v.step === "terms") {
          navigate(`/${v.step}?interaction_id=${encodeURIComponent(interactionId)}`);
          return;
        }
        if (v.step === "mfa" || v.step === "enroll") {
          navigate(
            `${v.stepUp ? "/stepup" : "/mfa"}?interaction_id=${encodeURIComponent(interactionId)}`,
          );
          return;
        }
        setView(v);
        setTenant(v.tenant.slug);
      })
      .catch(() => {
        if (!cancelled) setLoadFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, [api, interactionId, navigate, setTenant]);

  async function submit(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const emailValue = form.get("email");
    const passwordValue = form.get("password");
    if (typeof emailValue !== "string" || typeof passwordValue !== "string") return;
    if (captcha.required && captcha.token === undefined) {
      setError(t("captcha.required"));
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const next = await api.login(interactionId, emailValue.trim(), passwordValue, captcha.token);
      if (
        next.next === "consent" ||
        next.next === "terms" ||
        next.next === "mfa" ||
        next.next === "notice"
      ) {
        navigate(`/${next.next}?interaction_id=${encodeURIComponent(interactionId)}`);
        return;
      }
      const target = targetFor(next);
      if (target === undefined) throw new ApiError(502);
      go(target);
    } catch (e) {
      const status = e instanceof ApiError ? e.status : 0;
      setError(
        status === 401
          ? t("login.error.invalid")
          : status === 429
            ? t("login.error.rateLimited")
            : status === 404
              ? t("login.error.expired")
              : t("login.error.generic"),
      );
      email.current?.focus();
    } finally {
      setBusy(false);
      // El token es de un solo uso: el intento (bueno o malo) lo consumió.
      setCaptcha((c) => ({ ...c, token: undefined }));
      setCaptchaNonce((n) => n + 1);
    }
  }

  /** Login sin contraseña: la ceremonia WebAuthn identifica al usuario (credencial descubrible). */
  async function passkey(): Promise<void> {
    setBusy(true);
    setError(undefined);
    try {
      const options = await api.passkeyOptions(interactionId);
      let response;
      try {
        response = await startAuthentication({
          optionsJSON: options as Parameters<typeof startAuthentication>[0]["optionsJSON"],
        });
      } catch {
        setError(t("login.passkey.failed"));
        return;
      }
      const next = await api.passkeyVerify(interactionId, response);
      if (
        next.next === "consent" ||
        next.next === "terms" ||
        next.next === "mfa" ||
        next.next === "notice"
      ) {
        navigate(`/${next.next}?interaction_id=${encodeURIComponent(interactionId)}`);
        return;
      }
      const target = targetFor(next);
      if (target === undefined) throw new ApiError(502);
      go(target);
    } catch (e) {
      const status = e instanceof ApiError ? e.status : 0;
      setError(
        status === 401
          ? t("login.passkey.failed")
          : status === 404
            ? t("login.error.expired")
            : t("login.error.generic"),
      );
    } finally {
      setBusy(false);
    }
  }

  async function federate(sourceId: string): Promise<void> {
    setBusy(true);
    setError(undefined);
    try {
      const target = targetFor(await api.federate(interactionId, sourceId));
      if (target === undefined) throw new ApiError(502);
      go(target);
    } catch {
      setError(t("login.error.generic"));
    } finally {
      setBusy(false);
    }
  }

  if (view === undefined) {
    return (
      <Layout screen="login" title={t("login.title")}>
        <Alert message={loadFailed ? t("login.error.expired") : undefined} />
        {!loadFailed && <p>{t("common.loading")}</p>}
      </Layout>
    );
  }
  return (
    <Layout screen="login" title={t("login.title")}>
      <p>{t("login.subtitle", { client: view.client.name })}</p>
      <Alert message={error ?? (failed ? t("login.error.federation") : undefined)} />
      <form onSubmit={(e) => void submit(e)} noValidate aria-busy={busy}>
        <Field
          inputRef={email}
          label={t("login.email")}
          name="email"
          type="email"
          autoComplete="username"
          required
        />
        <Field
          label={t("login.password")}
          name="password"
          type="password"
          autoComplete="current-password"
          required
        />
        <CaptchaSlot
          api={api}
          tenant={view.tenant.slug}
          action="login"
          resetNonce={captchaNonce}
          onChange={setCaptcha}
        />
        <button
          className="gd-button"
          type="submit"
          disabled={busy || (captcha.required && captcha.token === undefined)}
        >
          {busy ? t("login.submitting") : t("login.submit")}
        </button>
      </form>
      {view.passkeyLogin && (
        <ScreenScope
          as="section"
          screen="passkey"
          label={t("login.passkey")}
          className="gd-federation gd-passkey"
        >
          <button
            type="button"
            className="gd-button gd-button--secondary"
            disabled={busy || !browserSupportsWebAuthn()}
            onClick={() => void passkey()}
          >
            {t("login.passkey")}
          </button>
          {!browserSupportsWebAuthn() && (
            <p className="gd-hint">{t("login.passkey.unsupported")}</p>
          )}
        </ScreenScope>
      )}
      {view.federation.length > 0 && (
        <section aria-label={t("login.federation")} className="gd-federation">
          {view.federation.map((source) => (
            <button
              key={source.id}
              type="button"
              className={`gd-button gd-button--secondary${source.provider === undefined ? "" : ` gd-provider gd-provider--${source.provider}`}`}
              disabled={busy}
              onClick={() => void federate(source.id)}
            >
              {source.provider !== undefined && <ProviderIcon provider={source.provider} />}
              {federationLabel(t, source, view.federation)}
            </button>
          ))}
        </section>
      )}
      <nav className="gd-links">
        <a href={screenLink("/reset", { interactionId, tenant: view.tenant.slug, lang })}>
          {t("login.forgot")}
        </a>
        {view.registrationEnabled && (
          <a href={screenLink("/register", { interactionId, tenant: view.tenant.slug, lang })}>
            {t("login.register")}
          </a>
        )}
      </nav>
    </Layout>
  );
}
