// Pestaña "Analytics": totales por resultado, tasas de resolución y de escalamiento y la serie
// horaria (solo horas con actividad), con filtros de rango, acción, hostname, navegador y sistema.
import { useEffect, useMemo, useState } from "react";
import { query, tenantPath } from "../api/http";
import { Alert, Section, Select, TableScroll } from "../components/ui";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";
import {
  BROWSERS,
  METRIC_LEVELS,
  METRIC_PROVIDERS,
  OSES,
  RANGES,
  metricSeries,
  percent,
  summarize,
  type MetricBucket,
  type RangeKey,
} from "./captcha-site-model";

const OTHER = "other";

export function CaptchaAnalyticsPanel(props: {
  readonly siteId: string;
  readonly actions: readonly string[];
  readonly hostnames: readonly string[];
}) {
  const { api, tenantId, describe } = useSession();
  const { t, when, locale } = useI18n();
  const [range, setRange] = useState<RangeKey>("24h");
  const [action, setAction] = useState("");
  const [hostname, setHostname] = useState("");
  const [browser, setBrowser] = useState("");
  const [os, setOs] = useState("");
  const [provider, setProvider] = useState("");
  const [level, setLevel] = useState("");
  const [result, setResult] = useState<
    { readonly key: string; readonly series: readonly MetricBucket[] } | undefined
  >(undefined);
  const [error, setError] = useState<string | undefined>(undefined);

  const path = tenantPath(tenantId, `/captcha-sites/${encodeURIComponent(props.siteId)}/metrics`);
  const key = JSON.stringify([range, action, hostname, browser, os, provider, level]);
  useEffect(() => {
    let cancelled = false;
    api
      .get(
        `${path}${query({ hours: String(RANGES[range]), action, hostname, browser, os, provider, level })}`,
        metricSeries,
      )
      .then((series) => {
        if (cancelled) return;
        setError(undefined);
        setResult({ key, series });
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(describe(e) ?? t("err.generic"));
      });
    return () => {
      cancelled = true;
    };
  }, [api, path, key, range, action, hostname, browser, os, provider, level, describe, t]);

  // Mientras llegan los datos de otro filtro, no se muestran los del anterior.
  const current = result?.key === key ? result.series : undefined;
  const summary = useMemo(
    () => (current === undefined ? undefined : summarize(current)),
    [current],
  );
  const all = { value: "", label: t("captchaSite.analytics.all") };
  const other = { value: OTHER, label: t("captchaSite.analytics.other") };

  return (
    <Section title={t("captchaSite.analytics.title")} tour="captcha-analytics">
      <Tour id="captcha-analytics" />
      <div className="gd-filters" data-tour="captcha-analytics-filters">
        <Select
          label={t("captchaSite.analytics.range")}
          value={range}
          options={(Object.keys(RANGES) as RangeKey[]).map((r) => ({
            value: r,
            label: t(`captchaSite.analytics.range.${r}`),
          }))}
          onChange={(e) => {
            setRange(e.target.value as RangeKey);
          }}
        />
        <Select
          label={t("captchaSite.analytics.action")}
          value={action}
          options={[
            all,
            ...["default", ...props.actions.filter((a) => a !== "default")].map((a) => ({
              value: a,
              label: a,
            })),
            other,
          ]}
          onChange={(e) => {
            setAction(e.target.value);
          }}
        />
        <Select
          label={t("captchaSite.analytics.hostname")}
          value={hostname}
          options={[all, ...props.hostnames.map((h) => ({ value: h, label: h })), other]}
          onChange={(e) => {
            setHostname(e.target.value);
          }}
        />
        <Select
          label={t("captchaSite.analytics.browser")}
          value={browser}
          options={[all, ...BROWSERS.map((b) => ({ value: b, label: b }))]}
          onChange={(e) => {
            setBrowser(e.target.value);
          }}
        />
        <Select
          label={t("captchaSite.analytics.os")}
          value={os}
          options={[all, ...OSES.map((o) => ({ value: o, label: o }))]}
          onChange={(e) => {
            setOs(e.target.value);
          }}
        />
        <Select
          label={t("captchaSite.analytics.provider")}
          value={provider}
          options={[
            all,
            ...METRIC_PROVIDERS.map((p) => ({
              value: p,
              label: p === "local" ? t("captchaSite.provider.local") : p,
            })),
            other,
          ]}
          onChange={(e) => {
            setProvider(e.target.value);
          }}
        />
        <Select
          label={t("captchaSite.analytics.level")}
          value={level}
          options={[
            all,
            ...METRIC_LEVELS.map((l) => ({ value: l, label: t(`captchaSite.level.${l}`) })),
            other,
          ]}
          onChange={(e) => {
            setLevel(e.target.value);
          }}
        />
      </div>
      <Alert message={error} />
      {summary === undefined && error === undefined && <p>{t("common.loading")}</p>}
      {summary?.rows.length === 0 && <p className="gd-hint">{t("captchaSite.analytics.empty")}</p>}
      {summary !== undefined && summary.rows.length > 0 && (
        <>
          <h3>{t("captchaSite.analytics.totals")}</h3>
          <dl className="gd-stats">
            {(["issued", "solved", "failed", "redeemed", "escalated"] as const).map((k) => (
              <div key={k}>
                <dt>{t(`captchaSite.analytics.${k}`)}</dt>
                <dd>{summary[k]}</dd>
              </div>
            ))}
            <div>
              <dt>{t("captchaSite.analytics.solveRate")}</dt>
              <dd>{percent(summary.solveRate, locale)}</dd>
            </div>
            <div>
              <dt>{t("captchaSite.analytics.escalationRate")}</dt>
              <dd>{percent(summary.escalationRate, locale)}</dd>
            </div>
          </dl>
          <TableScroll>
            <table className="gd-table">
              <caption>{t("captchaSite.analytics.series")}</caption>
              <thead>
                <tr>
                  <th scope="col">{t("captchaSite.analytics.hour")}</th>
                  <th scope="col">{t("captchaSite.analytics.issued")}</th>
                  <th scope="col">{t("captchaSite.analytics.solved")}</th>
                  <th scope="col">{t("captchaSite.analytics.failed")}</th>
                  <th scope="col">{t("captchaSite.analytics.redeemed")}</th>
                  <th scope="col">{t("captchaSite.analytics.escalated")}</th>
                </tr>
              </thead>
              <tbody>
                {summary.rows.map((r) => (
                  <tr key={r.bucket}>
                    <th scope="row">{when(r.bucket)}</th>
                    <td>{r.issued}</td>
                    <td>{r.solved}</td>
                    <td>{r.failed}</td>
                    <td>{r.redeemed}</td>
                    <td>{r.escalated}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        </>
      )}
    </Section>
  );
}
