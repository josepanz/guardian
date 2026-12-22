import { Section } from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";

export function HomePage() {
  const { me, operatingTenant } = useSession();
  const { t } = useI18n();
  return (
    <>
      <Section title={t("home.session")}>
        <dl className="gd-profile">
          <dt>{t("home.account")}</dt>
          <dd>{me.email}</dd>
          <dt>{t("home.homeTenant")}</dt>
          <dd>
            {me.tenant.name} ({me.tenant.slug})
          </dd>
          <dt>{t("home.operatingOn")}</dt>
          <dd>
            {operatingTenant.name} ({operatingTenant.slug})
          </dd>
          <dt>{t("home.acr")}</dt>
          <dd>{me.acr ?? t("home.noAcr")}</dd>
        </dl>
      </Section>
      <Section title={t("home.permissions")}>
        <p className="gd-hint">{t("home.permissionsHint")}</p>
        <ul className="gd-chips" aria-label={t("home.permissionsGranted")}>
          {me.permissions.map((p) => (
            <li key={p}>
              <code>{p}</code>
            </li>
          ))}
        </ul>
      </Section>
    </>
  );
}
