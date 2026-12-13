// Auditoría de datos: cada cambio de una tabla de configuración (insert, update, delete) con el
// antes y el después, quién y por qué. Los secretos nunca están: el servidor los redacta (columnas
// `_hash`, `_block`, `_encrypted`, `secret*` y la tabla de redacción). Cada fila es una cadena
// verificable; la verificación de plataforma recorre las cadenas y los anclajes en la auditoría.
import { useState } from "react";
import { items, record, type Json, type Page } from "../api/parse";
import {
  dataAuditEntry,
  dataAuditVerification,
  type DataAuditEntry,
  type DataAuditVerification,
} from "../api/models";
import { ApiError, query, tenantPath } from "../api/http";
import { ActionStatus, DataTable, Field, Section, when } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

const show = (v: unknown): string => {
  if (v === undefined) return "—";
  if (v === null) return "null";
  return typeof v === "string" ? v : JSON.stringify(v);
};

/** Diff de una entrada: una fila por columna cambiada (en un insert o delete, todas las columnas). */
export function diffRows(
  entry: Pick<DataAuditEntry, "operation" | "changedColumns" | "oldData" | "newData">,
): readonly { readonly column: string; readonly before: string; readonly after: string }[] {
  const oldData: Json = entry.oldData ?? {};
  const newData: Json = entry.newData ?? {};
  const columns =
    entry.operation === "update" && entry.changedColumns.length > 0
      ? entry.changedColumns
      : [...new Set([...Object.keys(oldData), ...Object.keys(newData)])].sort();
  return columns.map((column) => ({
    column,
    before: show(oldData[column]),
    after: show(newData[column]),
  }));
}

export function DataAuditPage(props: { readonly search?: string }) {
  const { api, can, tenantId } = useSession();
  const initial = new URLSearchParams(props.search ?? "");
  const [filters, setFilters] = useState({
    table: initial.get("table") ?? "",
    recordId: initial.get("recordId") ?? "",
    actor: "",
    from: "",
    to: "",
  });
  const [open, setOpen] = useState<DataAuditEntry | undefined>(undefined);
  const [verdict, setVerdict] = useState<DataAuditVerification | undefined>(undefined);
  const verify = useAction();
  const list = useList(
    async (cursor): Promise<Page<DataAuditEntry>> => {
      const qs = query({
        before: cursor,
        table: filters.table,
        recordId: filters.recordId,
        actor: filters.actor,
        from: filters.from === "" ? "" : new Date(filters.from).toISOString(),
        to: filters.to === "" ? "" : new Date(filters.to).toISOString(),
      });
      return api.get(tenantPath(tenantId, `/data-audit${qs}`), (v) => {
        const parsed = items(dataAuditEntry)(v);
        if (parsed === undefined) return undefined;
        const before = record(v)?.nextBefore;
        return { items: parsed, nextCursor: typeof before === "number" ? String(before) : null };
      });
    },
    `data-audit:${tenantId}:${JSON.stringify(filters)}`,
  );

  return (
    <>
      {can("data-audit:verify") && (
        <Section title="Verificación de las cadenas">
          <p className="gd-hint">
            Recorre la cadena global del log, las cadenas por registro y los anclajes en la
            auditoría de seguridad.
          </p>
          <ActionStatus action={verify} />
          <button
            className="gd-button"
            type="button"
            disabled={verify.busy}
            onClick={() => {
              void verify.run(async () => {
                const res = await api.post("/v1/admin/platform/data-audit/verify", {});
                const parsed = dataAuditVerification(res.body);
                if (parsed === undefined) throw new ApiError(502);
                setVerdict(parsed);
              });
            }}
          >
            Verificar auditoría de datos
          </button>
          {verdict?.ok === true && (
            <p role="status" className="gd-notice">
              Cadenas íntegras: {verdict.dataRows} cambios y {verdict.auditEvents} eventos
              verificados ({verdict.anchorsChecked} anclajes).
            </p>
          )}
          {verdict?.ok === false && (
            <p role="alert" className="gd-alert">
              ¡Cadena rota! El servidor detectó una manipulación (código {verdict.code}).
            </p>
          )}
        </Section>
      )}
      <Section title="Cambios de datos">
        <form
          key={`${filters.table}:${filters.recordId}`}
          className="gd-filters"
          onSubmit={(e) => {
            e.preventDefault();
            const data = new FormData(e.currentTarget);
            const get = (n: string): string => {
              const v = data.get(n);
              return typeof v === "string" ? v.trim() : "";
            };
            setFilters({
              table: get("table"),
              recordId: get("recordId"),
              actor: get("actor"),
              from: get("from"),
              to: get("to"),
            });
          }}
        >
          <Field
            label="Tabla"
            name="table"
            defaultValue={filters.table}
            maxLength={63}
            pattern="[a-z_]*"
          />
          <Field label="Registro" name="recordId" defaultValue={filters.recordId} maxLength={100} />
          <Field label="Actor" name="actor" maxLength={200} />
          <Field label="Desde" name="from" type="datetime-local" />
          <Field label="Hasta" name="to" type="datetime-local" />
          <button type="submit" className="gd-button gd-button--secondary">
            Filtrar
          </button>
        </form>
        <DataTable
          caption="Auditoría de datos"
          list={list}
          rowKey={(e) => String(e.seq)}
          columns={[
            { header: "#", cell: (e) => e.seq },
            { header: "Fecha", cell: (e) => when(e.at) },
            { header: "Tabla", cell: (e) => e.table },
            { header: "Registro", cell: (e) => e.recordPublicId ?? e.recordId },
            { header: "Operación", cell: (e) => e.operation },
            { header: "Versión", cell: (e) => e.version ?? "—" },
            { header: "Actor", cell: (e) => e.actor },
            { header: "Motivo", cell: (e) => e.reason ?? "—" },
            {
              header: "Detalle",
              cell: (e) => (
                <button
                  type="button"
                  className="gd-button gd-button--secondary"
                  onClick={() => {
                    setOpen(e);
                  }}
                >
                  Ver diff {String(e.seq)}
                </button>
              ),
            },
          ]}
        />
      </Section>
      {open !== undefined && (
        <Section title={`Diff del cambio ${String(open.seq)} (${open.operation} ${open.table})`}>
          <table className="gd-table gd-diff">
            <caption>Antes y después</caption>
            <thead>
              <tr>
                <th scope="col">Columna</th>
                <th scope="col">Antes</th>
                <th scope="col">Después</th>
              </tr>
            </thead>
            <tbody>
              {diffRows(open).map((r) => (
                <tr key={r.column}>
                  <th scope="row">{r.column}</th>
                  <td>
                    <code>{r.before}</code>
                  </td>
                  <td>
                    <code>{r.after}</code>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {open.traceId !== null && (
            <p className="gd-hint">
              Traza <code>{open.traceId}</code>: la comparte con el evento de seguridad de la misma
              operación.
            </p>
          )}
          <button
            type="button"
            className="gd-button gd-button--secondary"
            onClick={() => {
              setOpen(undefined);
            }}
          >
            Cerrar diff
          </button>
        </Section>
      )}
    </>
  );
}
