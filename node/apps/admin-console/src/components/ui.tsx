// Piezas de UI compartidas, accesibles y sin estilos en línea (CSP `style-src 'self'`).
import {
  useId,
  useState,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from "react";
import type { Action } from "../hooks/useAction";
import type { ListState } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import type { Translate } from "../i18n";
import { useSession } from "../state/session";
import { InfoTip } from "./InfoTip";

/** Rótulo de un campo con su ayuda contextual opcional (botón "i"). */
function LabelRow(props: {
  readonly id: string;
  readonly label: string;
  readonly help?: string | undefined;
}) {
  if (props.help === undefined) return <label htmlFor={props.id}>{props.label}</label>;
  return (
    <div className="gd-label-row">
      <label htmlFor={props.id}>{props.label}</label>
      <InfoTip label={props.label} text={props.help} />
    </div>
  );
}

export function Alert(props: { readonly message: string | undefined }) {
  return (
    <div aria-live="assertive" aria-atomic="true" className="gd-alert-region">
      {props.message !== undefined && (
        <p role="alert" className="gd-alert">
          {props.message}
        </p>
      )}
    </div>
  );
}

export function Notice(props: { readonly message: string | undefined }) {
  return (
    <div aria-live="polite" aria-atomic="true" className="gd-alert-region">
      {props.message !== undefined && (
        <p role="status" className="gd-notice">
          {props.message}
        </p>
      )}
    </div>
  );
}

/** Mensajes de una `Action` (error y aviso de éxito). */
export function ActionStatus(props: { readonly action: Action }) {
  return (
    <>
      <Alert message={props.action.error} />
      <Notice message={props.action.notice} />
    </>
  );
}

export function Field(
  props: {
    readonly label: string;
    readonly hint?: string;
    /** Ayuda contextual (botón "i") para campos no obvios. */
    readonly help?: string;
  } & Omit<InputHTMLAttributes<HTMLInputElement>, "id" | "className">,
) {
  const { label, hint, help, ...input } = props;
  const id = useId();
  return (
    <div className="gd-field">
      <LabelRow id={id} label={label} help={help} />
      <input
        className="gd-input"
        id={id}
        aria-describedby={hint === undefined ? undefined : `${id}-hint`}
        {...input}
      />
      {hint !== undefined && (
        <span id={`${id}-hint`} className="gd-hint">
          {hint}
        </span>
      )}
    </div>
  );
}

/** Área de texto accesible (una entrada por línea, JSON...). */
export function Area(
  props: {
    readonly label: string;
    readonly hint?: string | undefined;
    readonly help?: string | undefined;
  } & Omit<TextareaHTMLAttributes<HTMLTextAreaElement>, "id" | "className">,
) {
  const { label, hint, help, ...area } = props;
  const id = useId();
  return (
    <div className="gd-field">
      <LabelRow id={id} label={label} help={help} />
      <textarea
        className="gd-input"
        id={id}
        rows={3}
        aria-describedby={hint === undefined ? undefined : `${id}-hint`}
        {...area}
      />
      {hint !== undefined && (
        <span id={`${id}-hint`} className="gd-hint">
          {hint}
        </span>
      )}
    </div>
  );
}

export function Select(
  props: {
    readonly label: string;
    readonly help?: string | undefined;
    readonly options: readonly { readonly value: string; readonly label: string }[];
  } & Omit<SelectHTMLAttributes<HTMLSelectElement>, "id" | "className" | "children">,
) {
  const { label, options, help, ...select } = props;
  const id = useId();
  return (
    <div className="gd-field">
      <LabelRow id={id} label={label} help={help} />
      <select className="gd-select" id={id} {...select}>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </div>
  );
}

export function Check(
  props: { readonly label: string; readonly help?: string | undefined } & Omit<
    InputHTMLAttributes<HTMLInputElement>,
    "id" | "className" | "type"
  >,
) {
  const { label, help, ...input } = props;
  const id = useId();
  return (
    <div className="gd-check">
      <input className="gd-input" id={id} type="checkbox" {...input} />
      <label htmlFor={id}>{label}</label>
      {help !== undefined && <InfoTip label={label} text={help} />}
    </div>
  );
}

export type Tone = "neutral" | "info" | "success" | "warning" | "danger";

/** Etiqueta de estado. El tono refuerza el texto: el color nunca es la única señal. */
export function Badge(props: { readonly tone?: Tone; readonly children: ReactNode }) {
  return <span className={`gd-badge gd-badge--${props.tone ?? "neutral"}`}>{props.children}</span>;
}

const stateTone = (status: string, deletedAt: string | null): Tone => {
  if (deletedAt !== null) return "neutral";
  if (status === "active") return "success";
  if (status === "suspended" || status === "disabled" || status === "inactive") return "warning";
  return status === "revoked" || status === "locked" ? "danger" : "neutral";
};

/** Estado de una fila (`active`, `suspended`…); lo borrado lógicamente se muestra como eliminado. */
export function StateBadge(props: {
  readonly status: string;
  readonly deletedAt: string | null;
  /** Rótulo propio (p. ej. traducido); por defecto, el valor del servidor. */
  readonly label?: string | undefined;
}) {
  const { t } = useI18n();
  return (
    <Badge tone={stateTone(props.status, props.deletedAt)}>
      {props.deletedAt === null && props.label !== undefined
        ? props.label
        : stateLabel(t, props.status, props.deletedAt)}
    </Badge>
  );
}

/** Carga en curso: barras de relleno; el texto queda para lectores de pantalla. */
export function Skeleton(props: { readonly lines?: number }) {
  const { t } = useI18n();
  return (
    <div className="gd-skeleton" role="status">
      <span className="gd-sr-only">{t("common.loading")}</span>
      {Array.from({ length: props.lines ?? 3 }, (_, i) => (
        <span key={i} className="gd-skeleton-line" aria-hidden="true" />
      ))}
    </div>
  );
}

export interface Column<T> {
  readonly header: string;
  /** Columna numérica: alineada a la derecha y con cifras tabulares. */
  readonly numeric?: boolean;
  readonly cell: (row: T) => ReactNode;
  /** Ayuda contextual (botón "i") junto al encabezado. */
  readonly tip?: string;
}

/** Contenedor con scroll horizontal propio: una tabla ancha nunca ensancha el documento (móvil). */
export function TableScroll(props: { readonly children: ReactNode }) {
  return <div className="gd-table-scroll">{props.children}</div>;
}

/** Tabla con el estado de la lista (cargando, vacío, error) y "Cargar más". */
export function DataTable<T>(props: {
  readonly caption: string;
  readonly list: ListState<T>;
  readonly columns: readonly Column<T>[];
  readonly rowKey: (row: T) => string;
  readonly empty?: string;
  /** Ancla de tutorial (`data-tour`). */
  readonly tour?: string;
}) {
  const { list, columns } = props;
  const { t } = useI18n();
  return (
    <>
      <Alert message={list.error} />
      <TableScroll>
        <table
          className="gd-table"
          {...(props.tour === undefined ? {} : { "data-tour": props.tour })}
        >
          <caption>{props.caption}</caption>
          <thead>
            <tr>
              {columns.map((c) => (
                <th
                  key={c.header}
                  scope="col"
                  className={c.numeric === true ? "gd-num" : undefined}
                >
                  {c.header}
                  {c.tip !== undefined && <InfoTip label={c.header} text={c.tip} />}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {list.items.map((row) => (
              <tr key={props.rowKey(row)}>
                {columns.map((c) => (
                  <td key={c.header} className={c.numeric === true ? "gd-num" : undefined}>
                    {c.cell(row)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </TableScroll>
      {list.loading && <Skeleton />}
      {!list.loading && list.items.length === 0 && list.error === undefined && (
        <p className="gd-hint">{props.empty ?? t("common.empty")}</p>
      )}
      {list.hasMore && !list.loading && (
        <button type="button" className="gd-button gd-button--secondary" onClick={list.more}>
          {t("common.more")}
        </button>
      )}
    </>
  );
}

/** Botón que pide confirmación antes de ejecutar (acciones destructivas). */
export function ConfirmButton(props: {
  readonly label: string;
  /** Texto visible corto cuando `label` ya identifica la fila (pasa a ser el nombre accesible). */
  readonly short?: string;
  readonly confirmLabel?: string;
  readonly disabled?: boolean;
  readonly onConfirm: () => void;
}) {
  const [asking, setAsking] = useState(false);
  const { t } = useI18n();
  if (!asking) {
    return (
      <button
        type="button"
        className="gd-button gd-button--secondary gd-button--danger"
        disabled={props.disabled}
        aria-label={props.short === undefined ? undefined : props.label}
        onClick={() => {
          setAsking(true);
        }}
      >
        {props.short ?? props.label}
      </button>
    );
  }
  return (
    <span
      className="gd-confirm"
      role="group"
      aria-label={t("common.confirmGroup", { label: props.label })}
    >
      <button
        type="button"
        className="gd-button gd-button--danger"
        onClick={() => {
          setAsking(false);
          props.onConfirm();
        }}
      >
        {props.confirmLabel ?? t("common.confirm")}
      </button>
      <button
        type="button"
        className="gd-button gd-button--secondary"
        onClick={() => {
          setAsking(false);
        }}
      >
        {t("common.cancel")}
      </button>
    </span>
  );
}

/**
 * Secreto que se muestra UNA vez (secreto de client, API key, secreta de captcha). Vive solo en el
 * estado del padre: al descartarlo desaparece y no se puede recuperar ni escribe en el
 * almacenamiento del navegador.
 */
export function SecretOnce(props: {
  readonly title: string;
  readonly secrets: readonly { readonly label: string; readonly value: string }[];
  readonly onDismiss: () => void;
}) {
  const [copied, setCopied] = useState<string | undefined>(undefined);
  const { t } = useI18n();
  return (
    <section className="gd-secret" aria-label={props.title}>
      <h3>{props.title}</h3>
      <p className="gd-alert-inline">{t("common.secret.once")}</p>
      {props.secrets.map((s) => (
        <div key={s.label} className="gd-secret-row">
          <span>{s.label}</span>
          <code data-testid="secret-value">{s.value}</code>
          <button
            type="button"
            className="gd-button gd-button--secondary"
            onClick={() => {
              void navigator.clipboard.writeText(s.value).then(() => {
                setCopied(s.label);
              });
            }}
          >
            {copied === s.label
              ? t("common.secret.copied")
              : t("common.secret.copy", { label: s.label })}
          </button>
        </div>
      ))}
      <button className="gd-button" type="button" onClick={props.onDismiss}>
        {t("common.secret.done")}
      </button>
    </section>
  );
}

/** Estado visible: lo borrado lógicamente se muestra como "eliminado". */
export const stateLabel = (t: Translate, status: string, deletedAt: string | null): string =>
  deletedAt === null ? status : t("common.deleted");

/**
 * Filtro "incluir eliminados" de los listados. Solo se muestra a quien tiene `audit:read` (el
 * servidor responde 403 si se pide sin ese permiso: no se degrada en silencio).
 */
export function IncludeDeletedToggle(props: {
  readonly checked: boolean;
  readonly onChange: (value: boolean) => void;
}) {
  const { can } = useSession();
  const { t } = useI18n();
  if (!can("audit:read")) return null;
  return (
    <Check
      label={t("common.includeDeleted")}
      help={t("help.includeDeleted")}
      checked={props.checked}
      onChange={(e) => {
        props.onChange(e.target.checked);
      }}
    />
  );
}

/**
 * Acciones de ciclo de vida de una fila: activar o inactivar (PATCH status) y, si el recurso está
 * borrado y el API lo soporta, restaurar. Sin permiso de actualización no muestra nada.
 */
export function LifecycleActions(props: {
  /** Nombre del recurso para el rótulo accesible. */
  readonly name: string;
  readonly status: string;
  readonly deletedAt: string | null;
  /** Valor de `status` que significa inactivo (`disabled` o `suspended`). */
  readonly inactive: string;
  readonly canUpdate: boolean;
  readonly busy?: boolean;
  readonly onStatus: (next: string) => void;
  /** Ausente si el API no ofrece restaurar este recurso. */
  readonly onRestore?: () => void;
}) {
  const { t } = useI18n();
  if (!props.canUpdate) return null;
  if (props.deletedAt !== null) {
    return props.onRestore === undefined ? null : (
      <button
        type="button"
        className="gd-button gd-button--secondary"
        disabled={props.busy === true}
        aria-label={t("common.restore", { name: props.name })}
        onClick={props.onRestore}
      >
        {t("common.restoreShort")}
      </button>
    );
  }
  const active = props.status === "active";
  return (
    <button
      type="button"
      className="gd-button gd-button--secondary"
      disabled={props.busy === true}
      aria-label={
        active
          ? t("common.deactivate", { name: props.name })
          : t("common.activate", { name: props.name })
      }
      onClick={() => {
        props.onStatus(active ? props.inactive : "active");
      }}
    >
      {active ? t("common.deactivateShort") : t("common.activateShort")}
    </button>
  );
}

export function Section(props: {
  readonly title: string;
  readonly children: ReactNode;
  /** Ancla de tutorial (`data-tour`): ver `tour/tours.ts`. */
  readonly tour?: string;
}) {
  const id = useId();
  return (
    <section
      aria-labelledby={id}
      {...(props.tour === undefined ? {} : { "data-tour": props.tour })}
    >
      <h2 id={id}>{props.title}</h2>
      {props.children}
    </section>
  );
}
