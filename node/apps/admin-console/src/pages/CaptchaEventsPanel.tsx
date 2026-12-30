// Pestaña "Eventos" del sitio de captcha: log paginado (más nuevos primero) con período, filtros por
// resultado (varios), hostname, acción, proveedor, tipo, escalón, código de error, navegador y
// sistema, IP y User-Agent, "misma IP que el evento X" y "cadena del desafío" (todos los eventos de
// un mismo `cid`). Cuenta el total, exporta lo filtrado (lo arma el servidor) y agrupa los orígenes
// con más fallos. Los filtros de texto de IP y UA se aplican con un botón para no consultar a cada
// tecla.
import { useState, type ReactNode } from "react";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  Badge,
  Check,
  DataTable,
  Field,
  Section,
  Select,
  type Column,
  type Tone,
} from "../components/ui";
import { downloadText } from "../components/ExportCsvButton";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import type { MessageKey } from "../i18n";
import { useI18n } from "../i18n/I18nProvider";
import { csvFilename } from "../export/csv";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";
import { CaptchaTopPanel } from "./CaptchaTopPanel";
import {
  BROWSERS,
  ERROR_CODES,
  EVENT_KINDS,
  EVENT_PROVIDERS,
  EVENT_RANGES,
  OSES,
  OUTCOMES,
  eventsPage,
  hasClientData,
  type CaptchaEvent,
  type EventRange,
} from "./captcha-site-model";

const OUTCOME_TONES: Readonly<Record<string, Tone>> = {
  issued: "info",
  solved: "success",
  verified: "success",
  failed: "danger",
  invalid: "danger",
  duplicate: "warning",
  expired: "warning",
  "rejected-suspended": "warning",
  bypass: "warning",
};

interface Filters {
  readonly range: EventRange;
  readonly from: string;
  readonly to: string;
  readonly outcomes: readonly string[];
  readonly hostname: string;
  readonly action: string;
  readonly provider: string;
  readonly kind: string;
  readonly level: string;
  readonly errorCode: string;
  readonly browser: string;
  readonly os: string;
  readonly ip: string;
  readonly ipPrefix: string;
  readonly userAgent: string;
  readonly sameIp: string;
  readonly cid: string;
}

const NONE: Filters = {
  range: "all",
  from: "",
  to: "",
  outcomes: [],
  hostname: "",
  action: "",
  provider: "",
  kind: "",
  level: "",
  errorCode: "",
  browser: "",
  os: "",
  ip: "",
  ipPrefix: "",
  userAgent: "",
  sameIp: "",
  cid: "",
};
const NO_CLIENT = { ip: "", ipPrefix: "", userAgent: "" };
const HOUR_MS = 3_600_000;

const isoOf = (local: string): string | undefined => {
  if (local === "") return undefined;
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
};

/** Parámetros de consulta de los filtros; `now` fija el inicio de los períodos relativos. */
function paramsOf(f: Filters, now: number): Record<string, string | undefined> {
  const relative =
    f.range === "all" || f.range === "custom"
      ? undefined
      : new Date(now - EVENT_RANGES[f.range] * HOUR_MS).toISOString();
  return {
    outcome: f.outcomes.join(","),
    hostname: f.hostname,
    action: f.action,
    from: f.range === "custom" ? isoOf(f.from) : relative,
    to: f.range === "custom" ? isoOf(f.to) : undefined,
    provider: f.provider,
    kind: f.kind,
    level: f.level,
    errorCode: f.errorCode,
    browser: f.browser,
    os: f.os,
    sameIpAs: f.sameIp,
    ip: f.ip,
    ipPrefix: f.ipPrefix,
    userAgent: f.userAgent,
    cid: f.cid,
  };
}

/** `812 ms` o `1,2 s`, en el idioma activo. */
const duration = (ms: number, locale: string): string =>
  new Intl.NumberFormat(locale, {
    style: "unit",
    unit: ms < 1000 ? "millisecond" : "second",
    unitDisplay: "short",
    maximumFractionDigits: 1,
  }).format(ms < 1000 ? ms : ms / 1000);

export function CaptchaEventsPanel(props: {
  readonly siteId: string;
  readonly siteName: string;
  readonly hostnames: readonly string[];
}) {
  const { api, tenantId } = useSession();
  const { t, when, num, locale } = useI18n();
  const [filters, setFilters] = useState<Filters>(NONE);
  // Borrador de los filtros de IP/UA.
  const [draft, setDraft] = useState(NO_CLIENT);
  const [total, setTotal] = useState<
    { readonly key: string; readonly count: number; readonly capped: boolean } | undefined
  >(undefined);
  const exporting = useAction();

  const key = `events:${props.siteId}:${JSON.stringify(filters)}`;
  const path = tenantPath(tenantId, `/captcha-sites/${encodeURIComponent(props.siteId)}/events`);
  const list = useList(async (cursor) => {
    const result = await api.get(
      `${path}${query({
        ...paramsOf(filters, Date.now()),
        cursor,
        limit: "50",
        withTotal: cursor === undefined,
      })}`,
      eventsPage,
    );
    if (result.total !== undefined)
      setTotal({ key, count: result.total, capped: result.totalCapped });
    return result;
  }, key);

  const set = (patch: Partial<Filters>): void => {
    setFilters((f) => ({ ...f, ...patch }));
  };
  const clear = (): void => {
    setFilters(NONE);
    setDraft(NO_CLIENT);
  };
  const toggle = (o: string): void => {
    set({
      outcomes: filters.outcomes.includes(o)
        ? filters.outcomes.filter((x) => x !== o)
        : [...filters.outcomes, o],
    });
  };
  const showClient = hasClientData(list.items);
  const filtered = JSON.stringify(filters) !== JSON.stringify(NONE);
  const outcomeLabel = (o: string): string => t(`captchaSite.outcome.${o}` as MessageKey);
  const codeLabel = (code: string): string =>
    (ERROR_CODES as readonly string[]).includes(code)
      ? t(`captchaSite.errorCode.${code}` as MessageKey)
      : code;
  const providerLabel = (p: string): string =>
    p === "local"
      ? t("captchaSite.provider.local")
      : p === "other"
        ? t("captchaSite.analytics.other")
        : p;
  const all = { value: "", label: t("captchaSite.events.all") };
  const options = (
    values: readonly string[],
    label: (v: string) => string = (v) => v,
  ): { value: string; label: string }[] => [
    all,
    ...values.map((v) => ({ value: v, label: label(v) })),
  ];
  const select = (
    name: keyof Filters,
    label: MessageKey,
    choices: { value: string; label: string }[],
  ): ReactNode => (
    <Select
      label={t(label)}
      value={String(filters[name])}
      options={choices}
      onChange={(e) => {
        set({ [name]: e.target.value });
      }}
    />
  );

  const exportCsv = (): void => {
    void exporting.run(async () => {
      const text = await api.getText(
        `${path}/export${query({ ...paramsOf(filters, Date.now()), format: "csv" })}`,
      );
      downloadText(csvFilename("captcha-events"), text);
      return t("captchaSite.events.exported");
    });
  };

  // La cadena se lee de lo cargado: la consulta ya trae solo ese desafío, del más nuevo al más viejo.
  const chain = filters.cid === "" ? [] : [...list.items].reverse();
  const first = chain[0] === undefined ? 0 : new Date(chain[0].ts).getTime();

  const columns: readonly Column<CaptchaEvent>[] = [
    {
      header: t("captchaSite.events.col.time"),
      cell: (e) => {
        const cid = e.cid;
        return cid === null || filters.cid !== "" ? (
          when(e.ts)
        ) : (
          <button
            type="button"
            className="gd-link"
            aria-label={t("captchaSite.events.openChain", { time: when(e.ts) })}
            onClick={() => {
              set({ cid });
            }}
          >
            {when(e.ts)}
          </button>
        );
      },
    },
    {
      header: t("captchaSite.events.col.outcome"),
      cell: (e) => (
        <Badge tone={OUTCOME_TONES[e.outcome] ?? "neutral"}>{outcomeLabel(e.outcome)}</Badge>
      ),
    },
    {
      header: t("captchaSite.events.col.code"),
      cell: (e) =>
        e.errorCode === null ? "—" : <span title={e.errorCode}>{codeLabel(e.errorCode)}</span>,
    },
    ...(showClient
      ? [
          {
            header: t("captchaSite.events.col.ip"),
            cell: (e: CaptchaEvent) => (e.ip === null ? "—" : <code>{e.ip}</code>),
          },
        ]
      : []),
    {
      header: t("captchaSite.events.col.client"),
      cell: (e) => {
        const summary = `${e.browser} / ${e.os}`;
        return e.userAgent === null ? (
          summary
        ) : (
          <details className="gd-ua">
            <summary>{summary}</summary>
            <code aria-label={t("captchaSite.events.ua")}>{e.userAgent}</code>
          </details>
        );
      },
    },
    {
      header: t("captchaSite.events.col.kind"),
      cell: (e) => (e.kind === null ? "—" : `${e.kind} / ${String(e.level ?? 0)}`),
    },
    {
      header: t("captchaSite.events.col.provider"),
      cell: (e) =>
        e.provider === null
          ? "—"
          : e.provider === "local"
            ? t("captcha.provider.localShort")
            : providerLabel(e.provider),
    },
    { header: t("captchaSite.events.col.action"), cell: (e) => e.action },
    { header: t("captchaSite.events.col.hostname"), cell: (e) => e.hostname || "—" },
    {
      header: t("captchaSite.events.col.interaction"),
      cell: (e) =>
        e.interaction === null
          ? "—"
          : e.interaction === "click"
            ? t("captchaSite.events.click")
            : t("captchaSite.events.auto"),
    },
    {
      header: t("captchaSite.events.solveMs"),
      numeric: true,
      cell: (e) => (e.solveMs === null ? "—" : duration(e.solveMs, locale)),
    },
    {
      header: t("captchaSite.events.col.actions"),
      cell: (e) => (
        <button
          type="button"
          className="gd-button gd-button--secondary"
          title={t("captchaSite.events.sameIpHint")}
          aria-label={t("captchaSite.events.sameIp", { id: e.id.slice(0, 8) })}
          onClick={() => {
            set({ sameIp: e.id });
          }}
        >
          {t("captchaSite.events.sameIpShort")}
        </button>
      ),
    },
  ];

  return (
    <>
      <Section title={t("captchaSite.events.title")} tour="captcha-events">
        <Tour id="captcha-events" />
        <p className="gd-hint">{t("captchaSite.events.hint")}</p>
        <div className="gd-toolbar">
          {select(
            "range",
            "captchaSite.events.range",
            (["all", "1h", "24h", "7d", "30d", "custom"] as const).map((r) => ({
              value: r,
              label: t(`captchaSite.events.range.${r}`),
            })),
          )}
          {filters.range === "custom" &&
            (["from", "to"] as const).map((end) => (
              <Field
                key={end}
                label={t(`captchaSite.events.${end}`)}
                type="datetime-local"
                value={filters[end]}
                onChange={(e) => {
                  set({ [end]: e.target.value });
                }}
              />
            ))}
          {select("hostname", "captchaSite.events.hostname", options(props.hostnames))}
          <Field
            label={t("captchaSite.events.action")}
            value={filters.action}
            maxLength={32}
            onChange={(e) => {
              set({ action: e.target.value.trim() });
            }}
          />
          {select(
            "provider",
            "captchaSite.events.provider",
            options(EVENT_PROVIDERS, providerLabel),
          )}
        </div>
        <fieldset className="gd-outcomes" data-tour="captcha-events-filters">
          <legend>{t("captchaSite.events.outcomes")}</legend>
          <div className="gd-filters">
            {OUTCOMES.map((o) => (
              <Check
                key={o}
                label={outcomeLabel(o)}
                help={t(`captchaSite.outcome.${o}.help`)}
                checked={filters.outcomes.includes(o)}
                onChange={() => {
                  toggle(o);
                }}
              />
            ))}
          </div>
        </fieldset>
        <details className="gd-more">
          <summary>{t("captchaSite.events.more")}</summary>
          <div className="gd-toolbar">
            {select("kind", "captchaSite.events.kind", options(EVENT_KINDS))}
            <Field
              label={t("captchaSite.events.level")}
              type="number"
              min={0}
              max={7}
              value={filters.level}
              onChange={(e) => {
                set({ level: e.target.value });
              }}
            />
            {select("errorCode", "captchaSite.events.errorCode", options(ERROR_CODES, codeLabel))}
            {select("browser", "captchaSite.events.browser", options(BROWSERS))}
            {select("os", "captchaSite.events.os", options(OSES))}
          </div>
          <form
            aria-label={t("captchaSite.events.clientFilters")}
            onSubmit={(e) => {
              e.preventDefault();
              set({
                ip: draft.ip.trim(),
                ipPrefix: draft.ipPrefix.trim(),
                userAgent: draft.userAgent.trim(),
              });
            }}
            noValidate
          >
            <p className="gd-hint">{t("captchaSite.events.clientFilters.hint")}</p>
            <div className="gd-toolbar">
              {(["ip", "ipPrefix", "userAgent"] as const).map((name) => (
                <Field
                  key={name}
                  label={t(`captchaSite.events.${name}`)}
                  value={draft[name]}
                  maxLength={name === "userAgent" ? 100 : 64}
                  autoComplete="off"
                  onChange={(e) => {
                    setDraft({ ...draft, [name]: e.target.value });
                  }}
                />
              ))}
              <button type="submit" className="gd-button gd-button--secondary">
                {t("captchaSite.events.applyClient")}
              </button>
            </div>
          </form>
        </details>

        <div className="gd-results-bar">
          <p className="gd-total" aria-live="polite">
            {total?.key === key
              ? t(total.capped ? "captchaSite.events.totalCapped" : "captchaSite.events.total", {
                  count: num(total.count),
                })
              : ""}
          </p>
          {filtered && (
            <button type="button" className="gd-button gd-button--quiet" onClick={clear}>
              {t("captchaSite.events.clear")}
            </button>
          )}
          <button
            type="button"
            className="gd-button gd-button--secondary"
            disabled={exporting.busy}
            onClick={exportCsv}
          >
            {exporting.busy ? t("captchaSite.events.exporting") : t("captchaSite.events.export")}
          </button>
        </div>
        <ActionStatus action={exporting} />
        {filters.sameIp !== "" && (
          <p role="status">
            {t("captchaSite.events.sameIpActive", { id: filters.sameIp.slice(0, 8) })}{" "}
            <button
              type="button"
              className="gd-button gd-button--secondary"
              onClick={() => {
                set({ sameIp: "" });
              }}
            >
              {t("captchaSite.events.sameIpClear")}
            </button>
          </p>
        )}
        {filters.cid !== "" && (
          <section className="gd-chain" aria-label={t("captchaSite.events.chain")}>
            <h3>{t("captchaSite.events.chain")}</h3>
            <p className="gd-hint">
              {t("captchaSite.events.chainOf", { id: filters.cid.slice(0, 12) })}
            </p>
            {chain.length === 0 && !list.loading && (
              <p className="gd-hint">{t("captchaSite.events.chainEmpty")}</p>
            )}
            <ol>
              {chain.map((e) => (
                <li key={e.id}>
                  <Badge tone={OUTCOME_TONES[e.outcome] ?? "neutral"}>
                    {outcomeLabel(e.outcome)}
                  </Badge>
                  <span>{when(e.ts)}</span>
                  <span className="gd-hint">
                    +{duration(new Date(e.ts).getTime() - first, locale)}
                  </span>
                  {e.errorCode !== null && <span>{codeLabel(e.errorCode)}</span>}
                </li>
              ))}
            </ol>
            <button
              type="button"
              className="gd-button gd-button--secondary"
              onClick={() => {
                set({ cid: "" });
              }}
            >
              {t("captchaSite.events.chainClose")}
            </button>
          </section>
        )}
        {showClient && <p className="gd-hint">{t("captchaSite.events.eventsNote")}</p>}
        <DataTable<CaptchaEvent>
          caption={t("captchaSite.events.caption", { name: props.siteName })}
          list={list}
          rowKey={(e) => e.id}
          empty={t("captchaSite.events.empty")}
          columns={columns}
        />
      </Section>
      <CaptchaTopPanel
        path={path}
        params={() => paramsOf(filters, Date.now())}
        cacheKey={key}
        onPick={(by, value) => {
          const patch = by === "ip" ? { ip: value } : { userAgent: value.slice(0, 100) };
          set({ ...patch, outcomes: ["failed"] });
          setDraft((d) => ({ ...d, ...patch }));
        }}
      />
    </>
  );
}
