// Pestaña "Eventos" del sitio de captcha: log paginado (más nuevos primero) con filtros por
// resultado (varios), hostname, acción y rango de fechas, y "misma IP que el evento X". Los eventos
// nunca traen la IP ni su hash: el filtro de IP lo resuelve el servidor a partir del id del evento.
import { useState } from "react";
import { page } from "../api/parse";
import { query, tenantPath } from "../api/http";
import { Check, DataTable, Field, Select, Section } from "../components/ui";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";
import { OUTCOMES, captchaEvent, type CaptchaEvent } from "./captcha-site-model";
import type { MessageKey } from "../i18n";

const isoOf = (local: string): string | undefined => {
  if (local === "") return undefined;
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
};

export function CaptchaEventsPanel(props: {
  readonly siteId: string;
  readonly siteName: string;
  readonly hostnames: readonly string[];
}) {
  const { api, tenantId } = useSession();
  const { t, when } = useI18n();
  const [outcomes, setOutcomes] = useState<readonly string[]>([]);
  const [hostname, setHostname] = useState("");
  const [action, setAction] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [sameIp, setSameIp] = useState<string | undefined>(undefined);

  const params = {
    outcome: outcomes.join(","),
    hostname,
    action,
    from: isoOf(from),
    to: isoOf(to),
    sameIpAs: sameIp,
  };
  const path = tenantPath(tenantId, `/captcha-sites/${encodeURIComponent(props.siteId)}/events`);
  const list = useList(
    (cursor) => api.get(`${path}${query({ ...params, cursor, limit: "50" })}`, page(captchaEvent)),
    `events:${props.siteId}:${JSON.stringify(params)}`,
  );

  const toggle = (o: string): void => {
    setOutcomes(outcomes.includes(o) ? outcomes.filter((x) => x !== o) : [...outcomes, o]);
  };
  const outcomeLabel = (o: string): string => t(`captchaSite.outcome.${o}` as MessageKey, {});

  return (
    <Section title={t("captchaSite.events.title")} tour="captcha-events">
      <Tour id="captcha-events" />
      <p className="gd-hint">{t("captchaSite.events.hint")}</p>
      <fieldset data-tour="captcha-events-filters">
        <legend>{t("captchaSite.events.outcomes")}</legend>
        <div className="gd-filters">
          {OUTCOMES.map((o) => (
            <Check
              key={o}
              label={outcomeLabel(o)}
              checked={outcomes.includes(o)}
              onChange={() => {
                toggle(o);
              }}
            />
          ))}
        </div>
      </fieldset>
      <div className="gd-filters">
        <Select
          label={t("captchaSite.events.hostname")}
          value={hostname}
          options={[
            { value: "", label: t("captchaSite.events.all") },
            ...props.hostnames.map((h) => ({ value: h, label: h })),
          ]}
          onChange={(e) => {
            setHostname(e.target.value);
          }}
        />
        <Field
          label={t("captchaSite.events.action")}
          value={action}
          maxLength={32}
          onChange={(e) => {
            setAction(e.target.value.trim());
          }}
        />
        <Field
          label={t("captchaSite.events.from")}
          type="datetime-local"
          value={from}
          onChange={(e) => {
            setFrom(e.target.value);
          }}
        />
        <Field
          label={t("captchaSite.events.to")}
          type="datetime-local"
          value={to}
          onChange={(e) => {
            setTo(e.target.value);
          }}
        />
      </div>
      {sameIp !== undefined && (
        <p role="status">
          {t("captchaSite.events.sameIpActive", { id: sameIp.slice(0, 8) })}{" "}
          <button
            type="button"
            className="gd-button gd-button--secondary"
            onClick={() => {
              setSameIp(undefined);
            }}
          >
            {t("captchaSite.events.sameIpClear")}
          </button>
        </p>
      )}
      <DataTable<CaptchaEvent>
        caption={t("captchaSite.events.caption", { name: props.siteName })}
        list={list}
        rowKey={(e) => e.id}
        empty={t("captchaSite.events.empty")}
        columns={[
          { header: t("captchaSite.events.col.time"), cell: (e) => when(e.ts) },
          { header: t("captchaSite.events.col.outcome"), cell: (e) => outcomeLabel(e.outcome) },
          {
            header: t("captchaSite.events.col.kind"),
            cell: (e) => (e.kind === null ? "—" : `${e.kind} / ${String(e.level ?? 0)}`),
          },
          { header: t("captchaSite.events.col.action"), cell: (e) => e.action },
          { header: t("captchaSite.events.col.hostname"), cell: (e) => e.hostname || "—" },
          { header: t("captchaSite.events.col.client"), cell: (e) => `${e.browser} / ${e.os}` },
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
            header: t("captchaSite.events.col.solveMs"),
            cell: (e) => (e.solveMs === null ? "—" : String(e.solveMs)),
          },
          { header: t("captchaSite.events.col.code"), cell: (e) => e.errorCode ?? "—" },
          {
            header: t("captchaSite.events.col.actions"),
            cell: (e) => (
              <button
                type="button"
                className="gd-button gd-button--secondary"
                title={t("captchaSite.events.sameIpHint")}
                onClick={() => {
                  setSameIp(e.id);
                }}
              >
                {t("captchaSite.events.sameIp", { id: e.id.slice(0, 8) })}
              </button>
            ),
          },
        ]}
      />
    </Section>
  );
}
