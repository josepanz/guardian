// Texto del aviso de vencimiento de contraseña, compartido por el paso posterior al login y el
// banner de "Mi cuenta". La fecha se formatea con el idioma activo; siempre como texto.
import { useI18n } from "../i18n/I18nProvider";

export function PasswordExpiryText(props: {
  readonly days: number;
  readonly expiresAt: string | undefined;
}) {
  const { t, lang } = useI18n();
  const date =
    props.expiresAt === undefined
      ? ""
      : new Intl.DateTimeFormat(lang, { dateStyle: "long" }).format(new Date(props.expiresAt));
  if (props.days <= 0) return <>{t("notice.password.today", { date })}</>;
  if (props.days === 1) return <>{t("notice.password.one", { date })}</>;
  return <>{t("notice.password.many", { days: String(props.days), date })}</>;
}
