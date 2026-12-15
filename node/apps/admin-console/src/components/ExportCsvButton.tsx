// Botón "Exportar CSV": descarga lo FILTRADO de una lista (si es paginada en el servidor, itera las
// páginas hasta un tope de filas y avisa si se truncó). Se muestra solo con el permiso de lectura de
// la pantalla. El archivo se arma en el navegador (Blob, sin dependencias) y se descarga con un
// enlace temporal; nada se guarda en el almacenamiento del navegador.
import { useState } from "react";
import type { Page } from "../api/parse";
import { collectPages, csvFilename, MAX_EXPORT_ROWS, toCsv, type CsvColumn } from "../export/csv";
import { useAction } from "../hooks/useAction";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { ActionStatus, Notice } from "./ui";

/** Entrega el texto como descarga; separado para poder sustituirlo en pruebas. */
export function downloadText(filename: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: "text/csv;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.append(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function ExportCsvButton<T>(props: {
  /** Permiso de lectura de la pantalla (el export no pide más que ver la lista). */
  readonly permission: string;
  /** Base del nombre del archivo. */
  readonly filename: string;
  readonly columns: readonly CsvColumn<T>[];
  /** Carga una página de lo que hoy está filtrado en pantalla. */
  readonly load: (cursor: string | undefined) => Promise<Page<T>>;
  readonly max?: number;
  readonly tour?: string;
}) {
  const { can } = useSession();
  const { t, num } = useI18n();
  const action = useAction();
  const [truncated, setTruncated] = useState<number | undefined>(undefined);
  if (!can(props.permission)) return null;
  const max = props.max ?? MAX_EXPORT_ROWS;
  return (
    <div {...(props.tour === undefined ? {} : { "data-tour": props.tour })}>
      <button
        type="button"
        className="gd-button gd-button--secondary"
        disabled={action.busy}
        onClick={() => {
          setTruncated(undefined);
          void action.run(async () => {
            const { rows, truncated: cut } = await collectPages(props.load, max);
            downloadText(csvFilename(props.filename), toCsv(props.columns, rows));
            if (cut) setTruncated(rows.length);
            return t("export.done", { count: num(rows.length) });
          });
        }}
      >
        {action.busy ? t("export.busy") : t("export.button")}
      </button>
      <ActionStatus action={action} />
      {truncated !== undefined && (
        <Notice message={t("export.truncated", { count: num(truncated), max: num(max) })} />
      )}
    </div>
  );
}
