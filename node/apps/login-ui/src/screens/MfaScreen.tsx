// Segundo factor del login (`/mfa`) y step-up (`/stepup`, RFC 9470). Flujo: el servidor describe
// los métodos que el usuario tiene (TOTP, OTP por correo o SMS, llave WebAuthn y códigos de
// recuperación); la pantalla ofrece la selección, pide el código o dispara la ceremonia del
// navegador y sigue el `next` del servidor. Sin factor configurado manda a `/mfa/enroll`.
// Los errores son genéricos: no distinguen código inválido de vencido.
import { startAuthentication, browserSupportsWebAuthn } from "@simplewebauthn/browser";
import { useEffect, useState } from "react";
import { ApiError, type GuardianApi, type MfaMethod, type MfaState } from "../api/client";
import { useBranding } from "../branding/BrandingProvider";
import { Alert } from "../components/Alert";
import { Layout } from "../components/Layout";
import { useI18n } from "../i18n/I18nProvider";
import { CodeForm } from "./CodeForm";
import { followNext, mfaErrorKey } from "./mfa-common";

type Choice =
  | { readonly kind: "totp" }
  | { readonly kind: "recovery" }
  | { readonly kind: "webauthn" }
  | { readonly kind: "otp"; readonly method: MfaMethod };

export function MfaScreen(props: {
  readonly api: GuardianApi;
  readonly interactionId: string;
  /** `true` en `/stepup`: misma verificación, con el texto de reautenticación. */
  readonly stepUp: boolean;
  readonly navigate: (path: string) => void;
  readonly go: (url: string) => void;
}) {
  const { api, interactionId, navigate, go } = props;
  const { t } = useI18n();
  const { setTenant } = useBranding();
  const [state, setState] = useState<MfaState | undefined>(undefined);
  const [choice, setChoice] = useState<Choice | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  const [info, setInfo] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [loadFailed, setLoadFailed] = useState(false);

  useEffect(() => {
    const life = { cancelled: false };
    void (async () => {
      try {
        const view = await api.getInteraction(interactionId);
        const mfa = await api.getMfa(interactionId);
        if (life.cancelled) return;
        setTenant(view.tenant.slug);
        if (mfa.mustEnroll) {
          navigate(`/mfa/enroll?interaction_id=${encodeURIComponent(interactionId)}`);
          return;
        }
        setState(mfa);
        const direct = mfa.methods.filter((m) => m.type === "totp");
        if (mfa.methods.length === 1 && direct.length === 1) setChoice({ kind: "totp" });
      } catch {
        if (!life.cancelled) setLoadFailed(true);
      }
    })();
    return () => {
      life.cancelled = true;
    };
  }, [api, interactionId, navigate, setTenant]);

  async function run(action: () => Promise<void>): Promise<void> {
    setBusy(true);
    setError(undefined);
    try {
      await action();
    } catch (e) {
      setError(t(mfaErrorKey(e)));
      setBusy(false);
    }
  }

  function verify(method: "totp" | "otp" | "recovery", code: string, factorId?: string): void {
    void run(async () => {
      followNext(await api.verifyMfa(interactionId, method, code, factorId), {
        interactionId,
        navigate,
        go,
      });
    });
  }

  function sendOtp(method: MfaMethod): void {
    setInfo(undefined);
    void run(async () => {
      await api.sendOtp(interactionId, method.id);
      setInfo(t("mfa.otp.sent", { destination: method.destination ?? "" }));
      setBusy(false);
    });
  }

  function useWebauthn(): void {
    void run(async () => {
      if (!browserSupportsWebAuthn()) throw new ApiError(0);
      const options = await api.webauthnOptions(interactionId);
      let response;
      try {
        response = await startAuthentication({
          optionsJSON: options as Parameters<typeof startAuthentication>[0]["optionsJSON"],
        });
      } catch {
        setError(t("mfa.webauthn.failed"));
        setBusy(false);
        return;
      }
      followNext(await api.webauthnVerify(interactionId, response), {
        interactionId,
        navigate,
        go,
      });
    });
  }

  const title = props.stepUp ? t("mfa.stepup.title") : t("mfa.title");
  if (state === undefined) {
    return (
      <Layout screen="mfa" title={title}>
        <Alert message={loadFailed ? t("mfa.error.expired") : undefined} />
        {!loadFailed && <p>{t("common.loading")}</p>}
      </Layout>
    );
  }
  const back = (
    <button
      type="button"
      className="gd-button gd-button--secondary"
      onClick={() => {
        setChoice(undefined);
        setError(undefined);
        setInfo(undefined);
      }}
    >
      {t("mfa.back")}
    </button>
  );
  return (
    <Layout screen="mfa" title={title}>
      <p>{props.stepUp ? t("mfa.stepup.intro") : t("mfa.intro")}</p>
      <Alert message={error} />
      {choice === undefined && (
        <section aria-label={t("mfa.methods")}>
          <ul className="gd-methods">
            {state.methods.map((m) => (
              <li key={m.id}>
                <button
                  type="button"
                  className="gd-button gd-button--secondary"
                  onClick={() => {
                    setChoice(
                      m.type === "totp"
                        ? { kind: "totp" }
                        : m.type === "webauthn"
                          ? { kind: "webauthn" }
                          : { kind: "otp", method: m },
                    );
                  }}
                >
                  {t(`mfa.method.${m.type}`, { destination: m.destination ?? "" })}
                  {m.type === "webauthn" && m.label !== null ? ` (${m.label})` : ""}
                </button>
              </li>
            ))}
            {state.recovery && (
              <li>
                <button
                  type="button"
                  className="gd-button gd-button--secondary"
                  onClick={() => {
                    setChoice({ kind: "recovery" });
                  }}
                >
                  {t("mfa.method.recovery")}
                </button>
              </li>
            )}
          </ul>
        </section>
      )}
      {choice?.kind === "totp" && (
        <>
          <p>{t("mfa.totp.intro")}</p>
          <CodeForm
            label={t("mfa.code")}
            hint={t("mfa.code.hint")}
            submitLabel={t("mfa.verify")}
            busyLabel={t("mfa.verifying")}
            numeric
            busy={busy}
            onSubmit={(code) => {
              verify("totp", code);
            }}
          />
          {state.methods.length > 1 || state.recovery ? back : null}
        </>
      )}
      {choice?.kind === "otp" && (
        <>
          <p>
            {info ??
              t(`mfa.method.${choice.method.type}`, {
                destination: choice.method.destination ?? "",
              })}
          </p>
          <button
            type="button"
            className="gd-button gd-button--secondary"
            disabled={busy}
            onClick={() => {
              sendOtp(choice.method);
            }}
          >
            {info === undefined ? t("mfa.otp.send") : t("mfa.otp.resend")}
          </button>
          {info !== undefined && (
            <CodeForm
              label={t("mfa.code")}
              hint={t("mfa.code.hint")}
              submitLabel={t("mfa.verify")}
              busyLabel={t("mfa.verifying")}
              numeric
              busy={busy}
              onSubmit={(code) => {
                verify("otp", code, choice.method.id);
              }}
            />
          )}
          {back}
        </>
      )}
      {choice?.kind === "recovery" && (
        <>
          <p>{t("mfa.recovery.intro")}</p>
          <CodeForm
            label={t("mfa.recovery.code")}
            submitLabel={t("mfa.verify")}
            busyLabel={t("mfa.verifying")}
            numeric={false}
            busy={busy}
            onSubmit={(code) => {
              verify("recovery", code);
            }}
          />
          {back}
        </>
      )}
      {choice?.kind === "webauthn" && (
        <>
          <p>
            {browserSupportsWebAuthn() ? t("mfa.webauthn.intro") : t("mfa.webauthn.unsupported")}
          </p>
          <button
            className="gd-button"
            type="button"
            disabled={busy || !browserSupportsWebAuthn()}
            onClick={useWebauthn}
          >
            {t("mfa.webauthn.start")}
          </button>
          {back}
        </>
      )}
    </Layout>
  );
}
