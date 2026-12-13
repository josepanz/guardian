// Enrolamiento de un segundo factor (`/mfa/enroll`): cuando la política lo exige y el usuario no
// tiene ninguno. Opciones según lo que el servidor permite: app autenticadora (QR del URI
// `otpauth://`, confirmada con el primer código), código por correo o SMS (confirmado con el
// código recibido) y llave WebAuthn o passkey (ceremonia del navegador). Al enrolar el primer
// factor el servidor devuelve los códigos de recuperación UNA vez: se muestran antes de seguir.
import { startRegistration, browserSupportsWebAuthn } from "@simplewebauthn/browser";
import { useEffect, useState, type SyntheticEvent } from "react";
import {
  ApiError,
  type FactorType,
  type GuardianApi,
  type MfaDone,
  type TotpEnrollment,
} from "../api/client";
import { useBranding } from "../branding/BrandingProvider";
import { Alert } from "../components/Alert";
import { Field } from "../components/Field";
import { Layout } from "../components/Layout";
import { QrCode } from "../components/QrCode";
import { useI18n } from "../i18n/I18nProvider";
import { CodeForm } from "./CodeForm";
import { followNext, mfaErrorKey } from "./mfa-common";

type Step =
  | { readonly kind: "choose" }
  | { readonly kind: "totp"; readonly enrollment: TotpEnrollment }
  | {
      readonly kind: "otp";
      readonly type: "email" | "sms";
      readonly factorId?: string;
      readonly destination?: string;
    }
  | { readonly kind: "webauthn" }
  | { readonly kind: "codes"; readonly done: MfaDone; readonly codes: readonly string[] };

export function EnrollScreen(props: {
  readonly api: GuardianApi;
  readonly interactionId: string;
  readonly navigate: (path: string) => void;
  readonly go: (url: string) => void;
}) {
  const { api, interactionId, navigate, go } = props;
  const { t } = useI18n();
  const { setTenant } = useBranding();
  const [enrollable, setEnrollable] = useState<readonly FactorType[] | undefined>(undefined);
  const [step, setStep] = useState<Step>({ kind: "choose" });
  const [error, setError] = useState<string | undefined>(undefined);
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
        if (!mfa.mustEnroll) {
          navigate(`/mfa?interaction_id=${encodeURIComponent(interactionId)}`);
          return;
        }
        setEnrollable(mfa.enrollable);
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
      setError(
        e instanceof ApiError && e.status === 401 ? t("mfa.error.invalid") : t(mfaErrorKey(e)),
      );
    } finally {
      setBusy(false);
    }
  }

  /** Cierra el enrolamiento: con códigos de recuperación se muestran antes de seguir. */
  function finished(done: MfaDone): void {
    if (done.recoveryCodes !== undefined && done.recoveryCodes.length > 0) {
      setStep({ kind: "codes", done, codes: done.recoveryCodes });
      return;
    }
    followNext(done, { interactionId, navigate, go });
  }

  function choose(type: FactorType): void {
    void run(async () => {
      if (type === "totp") {
        setStep({ kind: "totp", enrollment: await api.enrollTotp(interactionId) });
      } else if (type === "webauthn") {
        setStep({ kind: "webauthn" });
      } else {
        setStep({ kind: "otp", type });
      }
    });
  }

  function startWebauthn(label: string): void {
    void run(async () => {
      const options = await api.enrollWebauthnOptions(interactionId);
      let response;
      try {
        response = await startRegistration({
          optionsJSON: options as Parameters<typeof startRegistration>[0]["optionsJSON"],
        });
      } catch {
        setError(t("enroll.error"));
        return;
      }
      finished(
        await api.enrollWebauthnVerify(interactionId, response, label === "" ? undefined : label),
      );
    });
  }

  function sendOtp(event: SyntheticEvent<HTMLFormElement>, type: "email" | "sms"): void {
    event.preventDefault();
    const phone = new FormData(event.currentTarget).get("phone");
    void run(async () => {
      const sent = await api.enrollOtp(
        interactionId,
        type,
        type === "sms" && typeof phone === "string" ? phone.trim() : undefined,
      );
      setStep({
        kind: "otp",
        type,
        factorId: sent.factorId,
        ...(sent.destination === null ? {} : { destination: sent.destination }),
      });
    });
  }

  if (step.kind === "codes") {
    return (
      <Layout screen="mfa" title={t("recovery.title")}>
        <p>{t("recovery.body")}</p>
        <ul className="gd-recovery-codes" aria-label={t("recovery.list")}>
          {step.codes.map((code) => (
            <li key={code}>
              <code>{code}</code>
            </li>
          ))}
        </ul>
        <button
          className="gd-button"
          type="button"
          onClick={() => {
            followNext(step.done, { interactionId, navigate, go });
          }}
        >
          {t("recovery.continue")}
        </button>
      </Layout>
    );
  }
  if (enrollable === undefined) {
    return (
      <Layout screen="mfa" title={t("enroll.title")}>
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
        setStep({ kind: "choose" });
        setError(undefined);
      }}
    >
      {t("enroll.back")}
    </button>
  );
  return (
    <Layout screen="mfa" title={t("enroll.title")}>
      <Alert message={error} />
      {step.kind === "choose" && (
        <>
          <p>{enrollable.length === 0 ? t("enroll.none") : t("enroll.intro")}</p>
          <section aria-label={t("enroll.choose")}>
            <ul className="gd-methods">
              {enrollable.map((type) => (
                <li key={type}>
                  <button
                    type="button"
                    className="gd-button gd-button--secondary"
                    disabled={busy}
                    onClick={() => {
                      choose(type);
                    }}
                  >
                    {t(`enroll.choose.${type}`)}
                  </button>
                </li>
              ))}
            </ul>
          </section>
        </>
      )}
      {step.kind === "totp" && (
        <>
          <p>{t("enroll.totp.scan")}</p>
          <QrCode value={step.enrollment.otpauthUri} label={t("enroll.totp.qr")} />
          <p className="gd-hint">
            {t("enroll.totp.manual")} <code>{step.enrollment.secret}</code>
          </p>
          <p>{t("enroll.totp.confirm")}</p>
          <CodeForm
            label={t("mfa.code")}
            hint={t("mfa.code.hint")}
            submitLabel={t("enroll.confirm")}
            busyLabel={t("enroll.confirming")}
            numeric
            busy={busy}
            onSubmit={(code) => {
              void run(async () => {
                finished(await api.confirmTotp(interactionId, step.enrollment.factorId, code));
              });
            }}
          />
          {back}
        </>
      )}
      {step.kind === "otp" && step.factorId === undefined && (
        <form
          onSubmit={(e) => {
            sendOtp(e, step.type);
          }}
          noValidate
          aria-busy={busy}
        >
          {step.type === "sms" && (
            <Field label={t("enroll.phone")} name="phone" type="tel" autoComplete="tel" required />
          )}
          <button className="gd-button" type="submit" disabled={busy}>
            {t("enroll.otp.send")}
          </button>
          {back}
        </form>
      )}
      {step.kind === "otp" && step.factorId !== undefined && (
        <>
          <p>{t("enroll.otp.sent", { destination: step.destination ?? "" })}</p>
          <CodeForm
            label={t("mfa.code")}
            hint={t("mfa.code.hint")}
            submitLabel={t("enroll.confirm")}
            busyLabel={t("enroll.confirming")}
            numeric
            busy={busy}
            onSubmit={(code) => {
              const factorId = step.factorId;
              if (factorId === undefined) return;
              void run(async () => {
                finished(await api.confirmOtp(interactionId, factorId, code));
              });
            }}
          />
          {back}
        </>
      )}
      {step.kind === "webauthn" && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const label = new FormData(e.currentTarget).get("label");
            startWebauthn(typeof label === "string" ? label.trim() : "");
          }}
          aria-busy={busy}
        >
          <p>
            {browserSupportsWebAuthn() ? t("enroll.webauthn.intro") : t("mfa.webauthn.unsupported")}
          </p>
          <Field label={t("enroll.webauthn.label")} name="label" type="text" maxLength={50} />
          <button className="gd-button" type="submit" disabled={busy || !browserSupportsWebAuthn()}>
            {t("enroll.webauthn.start")}
          </button>
          {back}
        </form>
      )}
    </Layout>
  );
}
