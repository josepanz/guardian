// Diff de un cambio de la auditoría de datos, al estilo de GitHub/GitLab: la columna Antes con fondo
// rojo suave y la columna Después con fondo verde suave, más una línea resumen con el conteo. El color
// nunca es la única señal: cada valor lleva el prefijo −/+ y cada fila una etiqueta (cambiada, añadida,
// quitada); null, cadena vacía y columna ausente se distinguen. Todo valor se muestra como TEXTO.
import type { DataAuditEntry } from "../api/models";
import type { Json } from "../api/parse";
import { TableScroll } from "../components/ui";
import type { MessageKey } from "../i18n";
import { useI18n } from "../i18n/I18nProvider";

export type DiffKind = "changed" | "added" | "removed";
export type DiffValueState = "text" | "null" | "empty" | "absent";

export interface DiffRow {
  readonly column: string;
  /** Texto del valor (para `null` y ausente, un marcador legible). */
  readonly before: string;
  readonly after: string;
  readonly kind: DiffKind;
  readonly beforeState: DiffValueState;
  readonly afterState: DiffValueState;
}

const describe = (data: Json, column: string): { text: string; state: DiffValueState } => {
  if (!Object.hasOwn(data, column) || data[column] === undefined) {
    return { text: "—", state: "absent" };
  }
  const v = data[column];
  if (v === null) return { text: "null", state: "null" };
  const text = typeof v === "string" ? v : JSON.stringify(v);
  return text === "" ? { text, state: "empty" } : { text, state: "text" };
};

/** Diff de una entrada: una fila por columna cambiada (en un insert o delete, todas las columnas). */
export function diffRows(
  entry: Pick<DataAuditEntry, "operation" | "changedColumns" | "oldData" | "newData">,
): readonly DiffRow[] {
  const oldData: Json = entry.oldData ?? {};
  const newData: Json = entry.newData ?? {};
  const columns =
    entry.operation === "update" && entry.changedColumns.length > 0
      ? entry.changedColumns
      : [...new Set([...Object.keys(oldData), ...Object.keys(newData)])].sort();
  return columns.map((column) => {
    const before = describe(oldData, column);
    const after = describe(newData, column);
    const kind: DiffKind =
      before.state === "absent" ? "added" : after.state === "absent" ? "removed" : "changed";
    return {
      column,
      before: before.text,
      after: after.text,
      kind,
      beforeState: before.state,
      afterState: after.state,
    };
  });
}

/** Conteo por tipo de fila; el resumen dice "cambiadas", "añadidas" o "quitadas" según la operación. */
export function summaryOf(
  rows: readonly DiffRow[],
  operation: string,
): { readonly kind: DiffKind; readonly count: number } {
  if (operation === "insert") return { kind: "added", count: rows.length };
  if (operation === "delete") return { kind: "removed", count: rows.length };
  return { kind: "changed", count: rows.length };
}

const SUMMARY_KEYS: Readonly<Record<DiffKind, Readonly<Record<"one" | "other", MessageKey>>>> = {
  changed: {
    one: "dataAudit.diff.summary.changed.one",
    other: "dataAudit.diff.summary.changed.other",
  },
  added: { one: "dataAudit.diff.summary.added.one", other: "dataAudit.diff.summary.added.other" },
  removed: {
    one: "dataAudit.diff.summary.removed.one",
    other: "dataAudit.diff.summary.removed.other",
  },
};

const KIND_KEYS: Readonly<Record<DiffKind, MessageKey>> = {
  changed: "dataAudit.diff.kind.changed",
  added: "dataAudit.diff.kind.added",
  removed: "dataAudit.diff.kind.removed",
};

function DiffValue(props: {
  readonly side: "before" | "after";
  readonly text: string;
  readonly state: DiffValueState;
}) {
  const { t } = useI18n();
  const { side, text, state } = props;
  const cls = `gd-diff__cell gd-diff__cell--${side}${state === "absent" ? " gd-diff__cell--none" : ""}`;
  if (state === "absent") {
    return (
      <td className={cls}>
        <span aria-hidden="true">—</span>
        <span className="gd-sr-only">{t("dataAudit.diff.absent")}</span>
      </td>
    );
  }
  return (
    <td className={cls}>
      <span className="gd-diff__mark" aria-hidden="true">
        {side === "before" ? "−" : "+"}
      </span>
      {state === "empty" ? (
        <span className="gd-diff__value gd-diff__value--empty">{t("dataAudit.diff.empty")}</span>
      ) : (
        <code className={`gd-diff__value${state === "null" ? " gd-diff__value--null" : ""}`}>
          {text}
        </code>
      )}
    </td>
  );
}

export function DiffView(props: { readonly entry: DataAuditEntry }) {
  const { t, locale, num } = useI18n();
  const rows = diffRows(props.entry);
  const { kind, count } = summaryOf(rows, props.entry.operation);
  const plural = new Intl.PluralRules(locale).select(count) === "one" ? "one" : "other";
  return (
    <>
      <p className="gd-diff__summary" role="status">
        {t(SUMMARY_KEYS[kind][plural], { count: num(count) })}
      </p>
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
            {rows.map((r) => (
              <tr key={r.column} className={`gd-diff__row gd-diff__row--${r.kind}`}>
                <th scope="row">
                  <span className="gd-diff__column">{r.column}</span>
                  <span className={`gd-diff__tag gd-diff__tag--${r.kind}`}>
                    {t(KIND_KEYS[r.kind])}
                  </span>
                </th>
                <DiffValue side="before" text={r.before} state={r.beforeState} />
                <DiffValue side="after" text={r.after} state={r.afterState} />
              </tr>
            ))}
          </tbody>
        </table>
      </TableScroll>
    </>
  );
}
