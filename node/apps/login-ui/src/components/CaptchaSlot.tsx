// Ranura del captcha. Patrón: componente que consulta la política del tenant (`/v1/tenants/:slug/captcha`)
// y, si la acción exige captcha, monta el widget de `@josepanz/guardian-captcha-widget` (adapter React:
// iframe aislado del propio servidor, mismo origen). Informa al formulario el estado (`required`,
// `token`) para habilitar el envío solo con un token válido. El token es de UN solo uso: el formulario
// incrementa `resetNonce` después de cada envío y el widget se remonta con uno nuevo. Sin política (o
// si no se pudo leer), la ranura queda oculta y es el servidor quien decide (fallo cerrado allá).
import { GuardianCaptcha } from "@josepanz/guardian-captcha-widget/react";
import { useEffect, useState } from "react";
import type { GuardianApi } from "../api/client";
import { useBranding } from "../branding/BrandingProvider";
import { ScreenScope } from "./ScreenScope";
import { useI18n } from "../i18n/I18nProvider";

export type CaptchaAction = "login" | "register" | "reset";

export interface CaptchaState {
  /** El tenant exige captcha para esta acción. */
  readonly required: boolean;
  /** Token GCT-1 vigente (de un solo uso), si la persona ya lo resolvió. */
  readonly token: string | undefined;
}

export const NO_CAPTCHA: CaptchaState = { required: false, token: undefined };

export function CaptchaSlot(props: {
  readonly api: GuardianApi;
  readonly tenant: string | undefined;
  readonly action: CaptchaAction;
  /** `false` en pasos que no exigen captcha (p. ej. confirmar el reset con el token del correo). */
  readonly enabled?: boolean;
  readonly resetNonce?: number;
  readonly onChange: (state: CaptchaState) => void;
}) {
  const { api, tenant, action, enabled = true, resetNonce = 0, onChange } = props;
  const { lang } = useI18n();
  const { captchaTheme } = useBranding();
  const [resolved, setResolved] = useState<{ tenant: string; siteKey: string | undefined }>();
  const active = tenant !== undefined && enabled;
  const siteKey = active && resolved?.tenant === tenant ? resolved.siteKey : undefined;

  useEffect(() => {
    if (tenant === undefined || !enabled) {
      onChange(NO_CAPTCHA);
      return undefined;
    }
    let cancelled = false;
    void api.getCaptchaPolicy(tenant).then((policy) => {
      if (cancelled) return;
      const entry = policy.actions[action];
      setResolved({ tenant, siteKey: entry?.siteKey });
      onChange(entry === undefined ? NO_CAPTCHA : { required: true, token: undefined });
    });
    return () => {
      cancelled = true;
    };
  }, [api, tenant, action, enabled, onChange]);

  return (
    <ScreenScope
      screen="captcha-widget"
      className="gd-captcha"
      dataCaptchaSlot={action}
      hidden={siteKey === undefined}
    >
      {siteKey !== undefined && (
        <GuardianCaptcha
          key={resetNonce}
          sitekey={siteKey}
          baseUrl={window.location.origin}
          action={action}
          locale={lang}
          {...captchaTheme}
          onToken={(token) => {
            onChange({ required: true, token });
          }}
          onExpired={() => {
            onChange({ required: true, token: undefined });
          }}
        />
      )}
    </ScreenScope>
  );
}
