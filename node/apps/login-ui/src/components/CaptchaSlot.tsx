// Ranura del captcha. Patrón: componente que consulta la política del tenant (`/v1/tenants/:slug/captcha`)
// y, si la acción exige captcha, monta el widget de `@josepanz/guardian-captcha-widget` (adapter React:
// iframe aislado del propio servidor, mismo origen). Informa al formulario (`gate`) el token y el
// estado, y muestra una fila de estado con espacio reservado (el formulario no salta): verificando,
// requiere a la persona, verificado (solo el ícono; el texto queda para lectores) o falló, con
// "Reintentar". Sin política (o si no se pudo leer), la
// ranura queda oculta y es el servidor quien decide (fallo cerrado allá).
import { GuardianCaptcha } from "@josepanz/guardian-captcha-widget/react";
import { useEffect, useState } from "react";
import type { GuardianApi } from "../api/client";
import { useBranding } from "../branding/BrandingProvider";
import { ScreenScope } from "./ScreenScope";
import { NO_CAPTCHA, type CaptchaGate } from "./useCaptchaGate";
import { useI18n } from "../i18n/I18nProvider";

export type CaptchaAction = "login" | "register" | "reset";

export function CaptchaSlot(props: {
  readonly api: GuardianApi;
  readonly tenant: string | undefined;
  readonly action: CaptchaAction;
  /** `false` en pasos que no exigen captcha (p. ej. confirmar el reset con el token del correo). */
  readonly enabled?: boolean;
  readonly gate: CaptchaGate;
}) {
  const { api, tenant, action, enabled = true, gate } = props;
  const { nonce, state, update, consume } = gate;
  const { t, lang } = useI18n();
  const { captchaTheme } = useBranding();
  const [resolved, setResolved] = useState<{ tenant: string; siteKey: string | undefined }>();
  const active = tenant !== undefined && enabled;
  const siteKey = active && resolved?.tenant === tenant ? resolved.siteKey : undefined;

  useEffect(() => {
    if (tenant === undefined || !enabled) {
      update(() => NO_CAPTCHA);
      return undefined;
    }
    let cancelled = false;
    void api.getCaptchaPolicy(tenant).then((policy) => {
      if (cancelled) return;
      const entry = policy.actions[action];
      setResolved({ tenant, siteKey: entry?.siteKey });
      update(() => (entry === undefined ? NO_CAPTCHA : { ...NO_CAPTCHA, required: true }));
    });
    return () => {
      cancelled = true;
    };
  }, [api, tenant, action, enabled, update]);

  const failed = state.status === "failed";
  return (
    <ScreenScope
      screen="captcha-widget"
      className="gd-captcha"
      dataCaptchaSlot={action}
      hidden={siteKey === undefined}
    >
      {siteKey !== undefined && (
        <>
          <GuardianCaptcha
            key={nonce}
            sitekey={siteKey}
            baseUrl={window.location.origin}
            action={action}
            locale={lang}
            {...captchaTheme}
            onToken={(token) => {
              update((s) => ({ ...s, token, status: "verified", slow: false }));
            }}
            onExpired={() => {
              update((s) => ({ ...s, token: undefined, status: "verifying" }));
            }}
            onError={(code) => {
              // La página no puede dibujar al proveedor: el servidor puede seguir con otro desafío.
              if (code === "provider-host-unavailable") return;
              update((s) => ({ ...s, token: undefined, status: "failed" }));
            }}
            onInteractive={(needed) => {
              update((s) => {
                if (s.token !== undefined) return s;
                if (!needed) return { ...s, status: "verifying" };
                return s.status === "failed" ? s : { ...s, status: "interaction" };
              });
            }}
          />
          <div className="gd-captcha-status" data-gd-captcha-status={state.status}>
            <span className="gd-captcha-mark" aria-hidden="true" />
            {/* En éxito el widget ya lo dice en pantalla: acá solo se anuncia, sin repetirlo. */}
            <span
              aria-live="polite"
              className={state.status === "verified" ? "gd-captcha-quiet" : undefined}
            >
              {t(`captcha.status.${state.status}`)}
            </span>
            {(failed || state.slow) && (
              <button type="button" className="gd-captcha-retry" onClick={consume}>
                {t("captcha.retry")}
              </button>
            )}
          </div>
        </>
      )}
    </ScreenScope>
  );
}
