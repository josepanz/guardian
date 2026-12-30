// Pestaña "Resumen": datos de solo lectura del sitio, para consultar sin entrar al editor.
import { useState, type ReactNode } from "react";
import { Notice, Section, StateBadge } from "../components/ui";
import type { MessageKey } from "../i18n";
import { useI18n } from "../i18n/I18nProvider";
import type { SiteDetail } from "./captcha-config-model";

const text = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);
const part = (config: SiteDetail["config"], key: string): Readonly<Record<string, unknown>> => {
  const v = config[key];
  return typeof v === "object" && v !== null ? (v as Record<string, unknown>) : {};
};

export function CaptchaSummaryPanel(props: { readonly site: SiteDetail }) {
  const { site } = props;
  const { t, when } = useI18n();
  const [notice, setNotice] = useState<string | undefined>(undefined);
  const provider = text(part(site.config, "gateway").provider) ?? "local";
  const clickMode = text(part(site.config, "interaction").clickMode) ?? "never";
  const rows: readonly (readonly [string, ReactNode])[] = [
    [t("captchaSite.summary.name"), site.name],
    [
      t("captchaSite.summary.status"),
      <StateBadge
        key="status"
        status={site.status}
        deletedAt={null}
        label={
          ["active", "suspended", "revoked"].includes(site.status)
            ? t(`common.status.${site.status}` as MessageKey)
            : undefined
        }
      />,
    ],
    [t("captchaSite.summary.mode"), text(part(site.config, "widget").mode) ?? "managed"],
    [
      t("captchaSite.summary.provider"),
      provider === "local" ? t("captchaSite.provider.local") : provider,
    ],
    [t("captchaSite.summary.checkbox"), t(`captchaCfg.clickMode.${clickMode}` as MessageKey)],
    [
      t("captchaSite.summary.hosts"),
      <ul key="hosts" className="gd-chips">
        {site.allowedHosts.map((h) => (
          <li key={h} className="gd-chip">
            {h}
          </li>
        ))}
      </ul>,
    ],
    [t("captchaSite.summary.created"), when(site.createdAt)],
    [t("captchaSite.summary.version"), site.version],
    [
      t("captchaSite.summary.sitekey"),
      <span key="sitekey" className="gd-input-row">
        <code>{site.siteKey}</code>
        <button
          type="button"
          className="gd-button gd-button--secondary"
          onClick={() => {
            navigator.clipboard.writeText(site.siteKey).then(
              () => {
                setNotice(t("captchaSite.summary.copied"));
              },
              () => {
                setNotice(t("captchaSite.integration.copyFailed"));
              },
            );
          }}
        >
          {t("captchaSite.summary.copy")}
        </button>
      </span>,
    ],
    [
      t("captchaSite.summary.credentials"),
      site.hasGatewaySecret
        ? t("captchaSite.summary.configured")
        : t("captchaSite.summary.notConfigured"),
    ],
  ];
  return (
    <Section title={t("captchaSite.summary.title")}>
      <dl className="gd-summary">
        {rows.map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      <Notice message={notice} />
      <p className="gd-hint">{t("captchaSite.summary.history")}</p>
    </Section>
  );
}
