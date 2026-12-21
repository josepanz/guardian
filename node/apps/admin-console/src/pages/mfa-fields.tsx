// Campos MFA compartidos por las pantallas de cliente OAuth y de tenant: modo y factores permitidos.
// MFA es opcional por defecto y obligatorio solo si se marca; el texto de ayuda lo explica.
import { Check } from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import type { Translate } from "../i18n";

export const MFA_FACTORS: readonly string[] = ["totp", "email", "sms", "webauthn"];

/** Modos que un cliente puede declarar (`""` = sin política propia). */
export const mfaModeOptions = (t: Translate): readonly { value: string; label: string }[] => [
  { value: "", label: t("oauthClients.mfa.none") },
  { value: "optional", label: t("oauthClients.mfa.optional") },
  { value: "required", label: t("oauthClients.mfa.required") },
];

export function MfaFactorChecks(props: {
  readonly selected?: readonly string[];
  readonly legend?: string;
}) {
  const { t } = useI18n();
  return (
    <fieldset className="gd-fieldset">
      <legend>{props.legend ?? t("oauthClients.mfa.factors")}</legend>
      {MFA_FACTORS.map((f) => (
        <Check
          key={f}
          label={t(`mfa.factor.${f}` as "mfa.factor.totp")}
          name="mfaFactors"
          value={f}
          defaultChecked={props.selected?.includes(f) ?? false}
        />
      ))}
    </fieldset>
  );
}
