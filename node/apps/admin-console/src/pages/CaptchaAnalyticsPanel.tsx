// Pestaña "Analytics": totales por resultado (los calcula el servidor), tasas de resolución y de
// escalamiento y la serie de actividad (por hora, o por día en rangos de más de 48 horas), con
// filtros de rango, acción, hostname, navegador, sistema, proveedor y nivel.
import { useState } from "react";
import { query, tenantPath } from "../api/http";
import { InfoTip } from "../components/InfoTip";
import { Alert, Field, Section, Select, Skeleton, TableScroll } from "../components/ui";
import { useResource } from "../hooks/useResource";
import type { MessageKey } from "../i18n";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";
import {
  BROWSERS,
  METRIC_FIELDS,
  METRIC_LEVELS,
  METRIC_PROVIDERS,
  OSES,
  RANGES,
  groupByDay,
  metrics,
  percent,
  summarize,
  type MetricField,
  type RangeKey,
} from "./captcha-site-model";

const OTHER = "other";
const HOUR_MS = 3_600_000;
const DAILY_FROM_HOURS = 48;
const MAX_CUSTOM_HOURS = 720;
const SERIES: readonly MetricField[] = [
  "issued",
  "solved",
  "failed",
  "verified",
  "redeemed",
  "escalated",
];

const HELP: Readonly<Record<MetricField, MessageKey>> = {
  issued: "captchaSite.outcome.issued.help",
  solved: "captchaSite.outcome.solved.help",
  failed: "captchaSite.outcome.failed.help",
  verified: "captchaSite.outcome.verified.help",
  invalid: "captchaSite.outcome.invalid.help",
  duplicate: "captchaSite.outcome.duplicate.help",
  expired: "captchaSite.outcome.expired.help",
  bypass: "captchaSite.outcome.bypass.help",
  escalated: "captchaSite.analytics.help.escalated",
  redeemed: "captchaSite.analytics.help.redeemed",
};

/** Barra proporcional detrás de la cifra; decorativa (la cifra siempre está escrita). */
function Bar(props: { readonly value: number; readonly max: number }) {
  return (
    <svg className="gd-bar" aria-hidden="true" focusable="false">
      <rect
        height="100%"
        width={`${String(props.max === 0 ? 0 : (props.value / props.max) * 100)}%`}
      />
    </svg>
  );
}

/** Rango pedido a la API: horas hacia atrás o `from`/`to`; `undefined` si es inválido. */
function windowOf(
  range: RangeKey | "custom",
  from: string,
  to: string,
): { readonly hours: number; readonly params: Record<string, string> } | undefined {
  if (range !== "custom") return { hours: RANGES[range], params: { hours: String(RANGES[range]) } };
  const start = new Date(from);
  const end = new Date(to);
  const hours = (end.getTime() - start.getTime()) / HOUR_MS;
  if (!(hours > 0 && hours <= MAX_CUSTOM_HOURS)) return undefined;
  return { hours, params: { from: start.toISOString(), to: end.toISOString() } };
}

export function CaptchaAnalyticsPanel(props: {
  readonly siteId: string;
  readonly actions: readonly string[];
  readonly hostnames: readonly string[];
}) {
  const { api, tenantId } = useSession();
  const { t, when, num, locale } = useI18n();
  const [range, setRange] = useState<RangeKey | "custom">("24h");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [filters, setFilters] = useState({
    action: "",
    hostname: "",
    browser: "",
    os: "",
    provider: "",
    level: "",
  });

  const path = tenantPath(tenantId, `/captcha-sites/${encodeURIComponent(props.siteId)}/metrics`);
  const window_ = windowOf(range, from, to);
  const search = query({ ...window_?.params, ...filters, totals: true });
  const result = useResource(
    `metrics:${path}:${window_ === undefined ? "invalid" : search}`,
    (signal) =>
      window_ === undefined
        ? Promise.resolve({ items: [], totals: undefined })
        : api.get(`${path}${search}`, metrics, signal),
  );

  const summary =
    window_ === undefined || result.data === undefined
      ? undefined
      : summarize(result.data.items, result.data.totals);
  const daily = window_ !== undefined && window_.hours > DAILY_FROM_HOURS;
  const rows = summary === undefined ? [] : daily ? groupByDay(summary.rows) : summary.rows;
  const series = daily ? [...rows].sort((a, b) => (a.bucket < b.bucket ? 1 : -1)) : rows;
  const max = Math.max(0, ...series.flatMap((r) => SERIES.map((f) => r[f])));
  const day = new Intl.DateTimeFormat(locale, { dateStyle: "medium" });
  const active = summary !== undefined && METRIC_FIELDS.some((f) => summary[f] > 0);

  const all = { value: "", label: t("captchaSite.analytics.all") };
  const other = { value: OTHER, label: t("captchaSite.analytics.other") };
  const pairs = (values: readonly string[]): { value: string; label: string }[] =>
    values.map((v) => ({ value: v, label: v }));
  const select = (name: keyof typeof filters, options: { value: string; label: string }[]) => (
    <Select
      label={t(`captchaSite.analytics.${name}`)}
      value={filters[name]}
      options={[all, ...options]}
      onChange={(e) => {
        setFilters({ ...filters, [name]: e.target.value });
      }}
    />
  );

  return (
    <Section title={t("captchaSite.analytics.title")} tour="captcha-analytics">
      <Tour id="captcha-analytics" />
      <div className="gd-toolbar" data-tour="captcha-analytics-filters">
        <Select
          label={t("captchaSite.analytics.range")}
          value={range}
          options={[...(Object.keys(RANGES) as RangeKey[]), "custom" as const].map((r) => ({
            value: r,
            label: t(`captchaSite.analytics.range.${r}`),
          }))}
          onChange={(e) => {
            setRange(e.target.value as RangeKey | "custom");
          }}
        />
        {range === "custom" && (
          <>
            <Field
              label={t("captchaSite.analytics.from")}
              type="datetime-local"
              value={from}
              onChange={(e) => {
                setFrom(e.target.value);
              }}
            />
            <Field
              label={t("captchaSite.analytics.to")}
              type="datetime-local"
              value={to}
              onChange={(e) => {
                setTo(e.target.value);
              }}
            />
          </>
        )}
        {select("action", [
          ...pairs(["default", ...props.actions.filter((a) => a !== "default")]),
          other,
        ])}
        {select("hostname", [...pairs(props.hostnames), other])}
        {select("browser", pairs(BROWSERS))}
        {select("os", pairs(OSES))}
        {select("provider", [
          ...METRIC_PROVIDERS.map((p) => ({
            value: p,
            label: p === "local" ? t("captchaSite.provider.local") : p,
          })),
          other,
        ])}
        {select("level", [
          ...METRIC_LEVELS.map((l) => ({ value: l, label: t(`captchaSite.level.${l}`) })),
          other,
        ])}
      </div>
      {window_ === undefined && (
        <p className="gd-hint" role="status">
          {t("captchaSite.analytics.rangeInvalid")}
        </p>
      )}
      <Alert message={result.error} />
      {window_ !== undefined && result.loading && <Skeleton lines={5} />}
      {summary !== undefined && !active && (
        <p className="gd-hint">{t("captchaSite.analytics.empty")}</p>
      )}
      {summary !== undefined && active && (
        <>
          <h3>{t("captchaSite.analytics.totals")}</h3>
          <dl className="gd-stats">
            {METRIC_FIELDS.map((k) => (
              <div key={k}>
                <dt>
                  {t(`captchaSite.analytics.${k}`)}
                  <InfoTip label={t(`captchaSite.analytics.${k}`)} text={t(HELP[k])} />
                </dt>
                <dd>{num(summary[k])}</dd>
              </div>
            ))}
          </dl>
          <dl className="gd-stats gd-stats--rates">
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
              <caption>
                {t(daily ? "captchaSite.analytics.seriesDaily" : "captchaSite.analytics.series")}
              </caption>
              <thead>
                <tr>
                  <th scope="col">
                    {t(daily ? "captchaSite.analytics.day" : "captchaSite.analytics.hour")}
                  </th>
                  {SERIES.map((f) => (
                    <th key={f} scope="col" className="gd-num">
                      {t(`captchaSite.analytics.${f}`)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {series.map((r) => (
                  <tr key={r.bucket}>
                    <th scope="row">{daily ? day.format(new Date(r.bucket)) : when(r.bucket)}</th>
                    {SERIES.map((f) => (
                      <td key={f} className="gd-num gd-bar-cell">
                        <Bar value={r[f]} max={max} />
                        <span>{num(r[f])}</span>
                      </td>
                    ))}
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
