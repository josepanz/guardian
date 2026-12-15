// Auditoría unificada del tenant: eventos de seguridad de la cadena append-only (del más nuevo al más
// viejo) con filtros por código, actor, rango y traza, y, con "Incluir cambios de datos", los cambios
// de datos hechos en la misma traza (vista unificada; el diff completo está en "Auditoría de datos").
// La verificación recalcula los hashes encadenados y detecta filas alteradas o faltantes. Los textos
// `name` y `description` los genera el servidor desde el código (nunca texto libre del usuario).
import { useState } from "react";
import { items, record, type Page } from "../api/parse";
import {
  auditEvent,
  auditVerification,
  type AuditEvent,
  type AuditVerification,
} from "../api/models";
import { ApiError, query, tenantPath } from "../api/http";
import { ExportCsvButton } from "../components/ExportCsvButton";
import { ActionStatus, Check, DataTable, Field, Section, Select } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { LANGS, LANG_NAMES } from "../i18n";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";

interface Filters {
  readonly action: string;
  readonly outcome: string;
  readonly code: string;
  readonly actor: string;
  readonly from: string;
  readonly to: string;
  readonly traceId: string;
  readonly lang: string;
  readonly includeData: boolean;
}

const EMPTY: Filters = {
  action: "",
  outcome: "",
  code: "",
  actor: "",
  from: "",
  to: "",
  traceId: "",
  lang: "",
  includeData: false,
};

const text = (data: FormData, name: string): string => {
  const v = data.get(name);
  return typeof v === "string" ? v.trim() : "";
};

/** `datetime-local` (hora del navegador) a ISO; vacío o inválido se omite. */
const iso = (local: string): string => {
  if (local === "") return "";
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString();
};

export function AuditPage(props: { readonly navigate?: (path: string) => void }) {
  const { api, can, tenantId } = useSession();
  const { t, when, num, lang } = useI18n();
  const [filters, setFilters] = useState<Filters>(EMPTY);
  const [verdict, setVerdict] = useState<AuditVerification | undefined>(undefined);
  const verify = useAction();
  const fetchEvents = async (cursor: string | undefined): Promise<Page<AuditEvent>> => {
    const qs = query({
      before: cursor,
      action: filters.action,
      outcome: filters.outcome,
      code: filters.code,
      actor: filters.actor,
      from: iso(filters.from),
      to: iso(filters.to),
      traceId: filters.traceId,
      lang: filters.lang === "" ? lang : filters.lang,
      includeData: filters.includeData,
    });
    return api.get(tenantPath(tenantId, `/audit${qs}`), (v) => {
      const parsed = items(auditEvent)(v);
      if (parsed === undefined) return undefined;
      const before = record(v)?.nextBefore;
      return { items: parsed, nextCursor: typeof before === "number" ? String(before) : null };
    });
  };
  const list = useList(fetchEvents, `audit:${tenantId}:${lang}:${JSON.stringify(filters)}`);

  return (
    <>
      <Section title={t("audit.verifyTitle")}>
        <p className="gd-hint">{t("audit.verifyHint")}</p>
        <ActionStatus action={verify} />
        {can("audit:verify") && (
          <button
            className="gd-button"
            type="button"
            disabled={verify.busy}
            onClick={() => {
              void verify.run(async () => {
                const res = await api.post(tenantPath(tenantId, "/audit/verify"), {});
                const parsed = auditVerification(res.body);
                if (parsed === undefined) throw new ApiError(502);
                setVerdict(parsed);
              });
            }}
          >
            {t("audit.verify")}
          </button>
        )}
        {verdict?.ok === true && (
          <p role="status" className="gd-notice">
            {t("audit.intact", { length: num(verdict.length) })}{" "}
            <code>{verdict.head.slice(0, 16)}…</code>
          </p>
        )}
        {verdict?.ok === false && (
          <p role="alert" className="gd-alert">
            {t("audit.broken", { code: verdict.code })}
          </p>
        )}
      </Section>
      <Section title={t("audit.eventsTitle")}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const data = new FormData(e.currentTarget);
            setFilters({
              action: text(data, "action"),
              outcome: text(data, "outcome"),
              code: text(data, "code").toUpperCase(),
              actor: text(data, "actor"),
              from: text(data, "from"),
              to: text(data, "to"),
              traceId: text(data, "traceId"),
              lang: text(data, "lang"),
              includeData: data.get("includeData") === "on",
            });
          }}
          className="gd-filters"
        >
          <Field label={t("audit.f.action")} name="action" maxLength={60} />
          <Field
            label={t("audit.f.code")}
            name="code"
            maxLength={64}
            pattern="[A-Za-z][A-Za-z0-9_]*"
          />
          <Field label={t("audit.f.actor")} name="actor" maxLength={200} />
          <Field label={t("audit.f.traceId")} name="traceId" maxLength={64} />
          <Field label={t("audit.f.from")} name="from" type="datetime-local" />
          <Field label={t("audit.f.to")} name="to" type="datetime-local" />
          <Select
            label={t("audit.f.outcome")}
            name="outcome"
            options={[
              { value: "", label: t("audit.f.all") },
              { value: "success", label: "success" },
              { value: "failure", label: "failure" },
              { value: "denied", label: "denied" },
            ]}
          />
          <Select
            label={t("audit.f.lang")}
            name="lang"
            options={[
              { value: "", label: t("audit.f.langConsole") },
              ...LANGS.map((l) => ({ value: l, label: LANG_NAMES[l] })),
            ]}
          />
          {can("data-audit:read") && <Check label={t("audit.f.includeData")} name="includeData" />}
          <button type="submit" className="gd-button gd-button--secondary">
            {t("audit.f.submit")}
          </button>
        </form>
        {/* Sin `hash` de la cadena ni datos de filas: solo lo que muestra la tabla. */}
        <ExportCsvButton
          permission="audit:read"
          filename="audit-events"
          load={fetchEvents}
          columns={[
            { header: "#", value: (e) => e.seq },
            { header: t("audit.col.date"), value: (e) => e.at },
            { header: "code", value: (e) => e.code },
            { header: "name", value: (e) => e.name },
            { header: t("audit.col.actor"), value: (e) => e.actor },
            { header: t("audit.col.action"), value: (e) => e.action },
            { header: t("audit.col.resource"), value: (e) => e.resource },
            { header: t("audit.col.outcome"), value: (e) => e.outcome },
            { header: t("audit.col.reason"), value: (e) => e.reason },
            { header: t("audit.col.trace"), value: (e) => e.traceId },
          ]}
        />
        <DataTable
          caption={t("audit.caption")}
          list={list}
          rowKey={(e) => String(e.seq)}
          columns={[
            { header: "#", cell: (e) => e.seq },
            { header: t("audit.col.date"), cell: (e) => when(e.at) },
            {
              header: t("audit.col.event"),
              cell: (e) => (
                <>
                  {e.code !== "" && <code>{e.code}</code>}{" "}
                  {e.name !== e.action && e.name !== "" && <strong>{e.name}</strong>}
                  {e.description !== "" && <span className="gd-hint"> {e.description}</span>}
                </>
              ),
            },
            { header: t("audit.col.actor"), cell: (e) => e.actor },
            { header: t("audit.col.action"), cell: (e) => e.action },
            { header: t("audit.col.resource"), cell: (e) => e.resource },
            { header: t("audit.col.outcome"), cell: (e) => e.outcome },
            { header: t("audit.col.reason"), cell: (e) => e.reason || "—" },
            {
              header: t("audit.col.trace"),
              cell: (e) => (e.traceId === null ? "—" : <code>{e.traceId}</code>),
            },
            {
              header: t("audit.col.dataChanges"),
              cell: (e) =>
                e.dataChanges.length === 0 ? (
                  "—"
                ) : (
                  <ul className="gd-chips">
                    {e.dataChanges.map((c) => (
                      <li key={c.seq}>
                        {c.operation} {c.table}
                        {c.version !== null && ` v${String(c.version)}`}
                        {c.changedColumns.length > 0 && ` (${c.changedColumns.join(", ")})`}
                        {c.recordId !== null && props.navigate !== undefined && (
                          <>
                            {" "}
                            <button
                              type="button"
                              className="gd-button gd-button--secondary"
                              onClick={() => {
                                props.navigate?.(
                                  `/data-audit${query({ table: c.table, recordId: c.recordId ?? "" })}`,
                                );
                              }}
                            >
                              {t("audit.viewDiff", { seq: String(c.seq) })}
                            </button>
                          </>
                        )}
                      </li>
                    ))}
                  </ul>
                ),
            },
          ]}
        />
      </Section>
    </>
  );
}
