// Auditoría de datos: cada cambio de una tabla de configuración (insert, update, delete) con el
// antes y el después, quién y por qué. Los secretos nunca están: el servidor los redacta (columnas
// `_hash`, `_block`, `_encrypted`, `secret*` y la tabla de redacción). Cada fila es una cadena
// verificable; la verificación de plataforma recorre las cadenas y los anclajes en la auditoría.
import { useEffect, useId, useRef, useState } from "react";
import { items, record, type Json, type Page } from "../api/parse";
import {
  dataAuditEntry,
  dataAuditVerification,
  type DataAuditEntry,
  type DataAuditVerification,
} from "../api/models";
import { ApiError, query, tenantPath } from "../api/http";
import { ExportCsvButton } from "../components/ExportCsvButton";
import { ActionStatus, DataTable, Field, Section, TableScroll } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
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

/** Detalle de un cambio en un diálogo modal accesible: foco al abrir, Escape y botón cerrar. */
function DiffDialog(props: { readonly entry: DataAuditEntry; readonly onClose: () => void }) {
  const { t } = useI18n();
  const { entry, onClose } = props;
  const titleId = useId();
  const box = useRef<HTMLDivElement>(null);
  const opener = useRef<Element | null>(null);
  useEffect(() => {
    opener.current = document.activeElement;
    box.current?.focus();
    return () => {
      if (opener.current instanceof HTMLElement) opener.current.focus();
    };
  }, [entry.seq]);
  useEffect(() => {
    const onKey = (ev: KeyboardEvent): void => {
      if (ev.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
    };
  }, [onClose]);
  return (
    <div className="gd-modal-backdrop">
      <div
        ref={box}
        className="gd-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
      >
        <h2 id={titleId}>
          {t("dataAudit.diffTitle", {
            seq: String(entry.seq),
            operation: entry.operation,
            table: entry.table,
          })}
        </h2>
        <TableScroll>
          <table className="gd-table gd-diff">
            <caption>{t("dataAudit.diffCaption")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("dataAudit.diff.column")}</th>
                <th scope="col">{t("dataAudit.diff.before")}</th>
                <th scope="col">{t("dataAudit.diff.after")}</th>
              </tr>
            </thead>
            <tbody>
              {diffRows(entry).map((r) => (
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
        </TableScroll>
        {entry.traceId !== null && (
          <p className="gd-hint">
            {t("dataAudit.traceBefore")} <code>{entry.traceId}</code>
            {t("dataAudit.traceAfter")}
          </p>
        )}
        <button type="button" className="gd-button gd-button--secondary" onClick={onClose}>
          {t("dataAudit.closeDiff")}
        </button>
      </div>
    </div>
  );
}

export function DataAuditPage(props: { readonly search?: string }) {
  const { api, can, tenantId } = useSession();
  const { t, when, num } = useI18n();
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
  const fetchEntries = async (cursor: string | undefined): Promise<Page<DataAuditEntry>> => {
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
  };
  const list = useList(fetchEntries, `data-audit:${tenantId}:${JSON.stringify(filters)}`);

  return (
    <>
      {can("data-audit:verify") && (
        <Section title={t("dataAudit.verifyTitle")}>
          <p className="gd-hint">{t("dataAudit.verifyHint")}</p>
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
            {t("dataAudit.verify")}
          </button>
          {verdict?.ok === true && (
            <p role="status" className="gd-notice">
              {t("dataAudit.intact", {
                rows: num(verdict.dataRows),
                events: num(verdict.auditEvents),
                anchors: num(verdict.anchorsChecked),
              })}
            </p>
          )}
          {verdict?.ok === false && (
            <p role="alert" className="gd-alert">
              {t("dataAudit.broken", { code: verdict.code })}
            </p>
          )}
        </Section>
      )}
      <Section title={t("dataAudit.changesTitle")}>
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
            label={t("dataAudit.f.table")}
            name="table"
            defaultValue={filters.table}
            maxLength={63}
            pattern="[a-z_]*"
          />
          <Field
            label={t("dataAudit.f.record")}
            name="recordId"
            defaultValue={filters.recordId}
            maxLength={100}
          />
          <Field label={t("dataAudit.f.actor")} name="actor" maxLength={200} />
          <Field label={t("dataAudit.f.from")} name="from" type="datetime-local" />
          <Field label={t("dataAudit.f.to")} name="to" type="datetime-local" />
          <button type="submit" className="gd-button gd-button--secondary">
            {t("dataAudit.f.submit")}
          </button>
        </form>
        {/* Solo metadatos y nombres de columnas cambiadas: el antes y el después no se exportan. */}
        <ExportCsvButton
          permission="data-audit:read"
          filename="data-audit"
          load={fetchEntries}
          columns={[
            { header: "#", value: (e) => e.seq },
            { header: t("dataAudit.col.date"), value: (e) => e.at },
            { header: t("dataAudit.col.table"), value: (e) => e.table },
            { header: t("dataAudit.col.record"), value: (e) => e.recordPublicId ?? e.recordId },
            { header: t("dataAudit.col.operation"), value: (e) => e.operation },
            { header: t("dataAudit.col.version"), value: (e) => e.version },
            { header: t("export.col.changedColumns"), value: (e) => e.changedColumns.join(" ") },
            { header: t("dataAudit.col.actor"), value: (e) => e.actor },
            { header: t("dataAudit.col.reason"), value: (e) => e.reason },
          ]}
        />
        <DataTable
          caption={t("dataAudit.caption")}
          list={list}
          rowKey={(e) => String(e.seq)}
          columns={[
            { header: "#", cell: (e) => e.seq },
            { header: t("dataAudit.col.date"), cell: (e) => when(e.at) },
            { header: t("dataAudit.col.table"), cell: (e) => e.table },
            { header: t("dataAudit.col.record"), cell: (e) => e.recordPublicId ?? e.recordId },
            { header: t("dataAudit.col.operation"), cell: (e) => e.operation },
            { header: t("dataAudit.col.version"), cell: (e) => e.version ?? "—" },
            { header: t("dataAudit.col.actor"), cell: (e) => e.actor },
            { header: t("dataAudit.col.reason"), cell: (e) => e.reason ?? "—" },
            {
              header: t("dataAudit.col.detail"),
              cell: (e) => (
                <button
                  type="button"
                  className="gd-button gd-button--secondary"
                  onClick={() => {
                    setOpen(e);
                  }}
                >
                  {t("dataAudit.viewDiff", { seq: String(e.seq) })}
                </button>
              ),
            },
          ]}
        />
      </Section>
      {open !== undefined && (
        <DiffDialog
          entry={open}
          onClose={() => {
            setOpen(undefined);
          }}
        />
      )}
    </>
  );
}
