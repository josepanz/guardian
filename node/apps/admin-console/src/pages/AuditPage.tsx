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
import { ActionStatus, Check, DataTable, Field, Section, Select, when } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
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
  const [filters, setFilters] = useState<Filters>(EMPTY);
  const [verdict, setVerdict] = useState<AuditVerification | undefined>(undefined);
  const verify = useAction();
  const list = useList(
    async (cursor): Promise<Page<AuditEvent>> => {
      const qs = query({
        before: cursor,
        action: filters.action,
        outcome: filters.outcome,
        code: filters.code,
        actor: filters.actor,
        from: iso(filters.from),
        to: iso(filters.to),
        traceId: filters.traceId,
        lang: filters.lang,
        includeData: filters.includeData,
      });
      return api.get(tenantPath(tenantId, `/audit${qs}`), (v) => {
        const parsed = items(auditEvent)(v);
        if (parsed === undefined) return undefined;
        const before = record(v)?.nextBefore;
        return { items: parsed, nextCursor: typeof before === "number" ? String(before) : null };
      });
    },
    `audit:${tenantId}:${JSON.stringify(filters)}`,
  );

  return (
    <>
      <Section title="Verificación de la cadena">
        <p className="gd-hint">
          Recalcula la cadena de hashes del tenant: detecta eventos alterados, borrados o
          reordenados.
        </p>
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
            Verificar cadena
          </button>
        )}
        {verdict?.ok === true && (
          <p role="status" className="gd-notice">
            Cadena íntegra: {verdict.length} eventos. Cabeza{" "}
            <code>{verdict.head.slice(0, 16)}…</code>
          </p>
        )}
        {verdict?.ok === false && (
          <p role="alert" className="gd-alert">
            ¡Cadena rota! El servidor detectó una manipulación (código {verdict.code}).
          </p>
        )}
      </Section>
      <Section title="Eventos">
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
          <Field label="Acción (prefijo)" name="action" maxLength={60} />
          <Field label="Código" name="code" maxLength={64} pattern="[A-Za-z][A-Za-z0-9_]*" />
          <Field label="Actor" name="actor" maxLength={200} />
          <Field label="Traza (trace id)" name="traceId" maxLength={64} />
          <Field label="Desde" name="from" type="datetime-local" />
          <Field label="Hasta" name="to" type="datetime-local" />
          <Select
            label="Resultado"
            name="outcome"
            options={[
              { value: "", label: "Todos" },
              { value: "success", label: "success" },
              { value: "failure", label: "failure" },
              { value: "denied", label: "denied" },
            ]}
          />
          <Select
            label="Idioma de los textos"
            name="lang"
            options={[
              { value: "", label: "Por defecto" },
              { value: "es", label: "Español" },
              { value: "en", label: "English" },
            ]}
          />
          {can("data-audit:read") && <Check label="Incluir cambios de datos" name="includeData" />}
          <button type="submit" className="gd-button gd-button--secondary">
            Filtrar
          </button>
        </form>
        <DataTable
          caption="Eventos de auditoría"
          list={list}
          rowKey={(e) => String(e.seq)}
          columns={[
            { header: "#", cell: (e) => e.seq },
            { header: "Fecha", cell: (e) => when(e.at) },
            {
              header: "Evento",
              cell: (e) => (
                <>
                  {e.code !== "" && <code>{e.code}</code>}{" "}
                  {e.name !== e.action && e.name !== "" && <strong>{e.name}</strong>}
                  {e.description !== "" && <span className="gd-hint"> {e.description}</span>}
                </>
              ),
            },
            { header: "Actor", cell: (e) => e.actor },
            { header: "Acción", cell: (e) => e.action },
            { header: "Recurso", cell: (e) => e.resource },
            { header: "Resultado", cell: (e) => e.outcome },
            { header: "Motivo", cell: (e) => e.reason || "—" },
            { header: "Traza", cell: (e) => (e.traceId === null ? "—" : <code>{e.traceId}</code>) },
            {
              header: "Cambios de datos",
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
                              Ver diff {String(c.seq)}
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
