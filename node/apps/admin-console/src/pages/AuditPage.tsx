// Auditoría del tenant: eventos de la cadena append-only (del más nuevo al más viejo), filtros y
// verificación de la cadena (recalcula los hashes encadenados; detecta filas alteradas o faltantes).
import { useState } from "react";
import { items, record, type Page } from "../api/parse";
import {
  auditEvent,
  auditVerification,
  type AuditEvent,
  type AuditVerification,
} from "../api/models";
import { ApiError, tenantPath } from "../api/http";
import { ActionStatus, DataTable, Field, Section, Select, when } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

export function AuditPage() {
  const { api, can, tenantId } = useSession();
  const [filters, setFilters] = useState({ action: "", outcome: "" });
  const [verdict, setVerdict] = useState<AuditVerification | undefined>(undefined);
  const verify = useAction();
  const list = useList(async (cursor): Promise<Page<AuditEvent>> => {
    const q = new URLSearchParams();
    if (cursor !== undefined) q.set("before", cursor);
    if (filters.action !== "") q.set("action", filters.action);
    if (filters.outcome !== "") q.set("outcome", filters.outcome);
    const query = q.toString();
    return api.get(tenantPath(tenantId, `/audit${query === "" ? "" : `?${query}`}`), (v) => {
      const parsed = items(auditEvent)(v);
      if (parsed === undefined) return undefined;
      const before = record(v)?.nextBefore;
      return { items: parsed, nextCursor: typeof before === "number" ? String(before) : null };
    });
  }, `audit:${tenantId}:${filters.action}:${filters.outcome}`);

  return (
    <>
      <Section title="Verificación de la cadena">
        <p className="hint">
          Recalcula la cadena de hashes del tenant: detecta eventos alterados, borrados o
          reordenados.
        </p>
        <ActionStatus action={verify} />
        {can("audit:verify") && (
          <button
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
          <p role="status" className="notice">
            Cadena íntegra: {verdict.length} eventos. Cabeza{" "}
            <code>{verdict.head.slice(0, 16)}…</code>
          </p>
        )}
        {verdict?.ok === false && (
          <p role="alert" className="alert">
            ¡Cadena rota! El servidor detectó una manipulación (código {verdict.code}).
          </p>
        )}
      </Section>
      <Section title="Eventos">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const data = new FormData(e.currentTarget);
            const action = data.get("action");
            const outcome = data.get("outcome");
            setFilters({
              action: typeof action === "string" ? action.trim() : "",
              outcome: typeof outcome === "string" ? outcome : "",
            });
          }}
          className="filters"
        >
          <Field label="Acción (prefijo)" name="action" maxLength={60} />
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
          <button type="submit" className="secondary">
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
            { header: "Actor", cell: (e) => e.actor },
            { header: "Acción", cell: (e) => e.action },
            { header: "Recurso", cell: (e) => e.resource },
            { header: "Resultado", cell: (e) => e.outcome },
            { header: "Motivo", cell: (e) => e.reason || "—" },
          ]}
        />
      </Section>
    </>
  );
}
