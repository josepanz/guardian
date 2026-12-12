// Piezas de UI compartidas, accesibles y sin estilos en línea (CSP `style-src 'self'`).
import {
  useId,
  useState,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
} from "react";
import type { Action } from "../hooks/useAction";
import type { ListState } from "../hooks/useList";

export function Alert(props: { readonly message: string | undefined }) {
  return (
    <div aria-live="assertive" aria-atomic="true" className="alert-region">
      {props.message !== undefined && (
        <p role="alert" className="alert">
          {props.message}
        </p>
      )}
    </div>
  );
}

export function Notice(props: { readonly message: string | undefined }) {
  return (
    <div aria-live="polite" aria-atomic="true" className="alert-region">
      {props.message !== undefined && (
        <p role="status" className="notice">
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
  props: { readonly label: string; readonly hint?: string } & Omit<
    InputHTMLAttributes<HTMLInputElement>,
    "id" | "className"
  >,
) {
  const { label, hint, ...input } = props;
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input id={id} aria-describedby={hint === undefined ? undefined : `${id}-hint`} {...input} />
      {hint !== undefined && (
        <span id={`${id}-hint`} className="hint">
          {hint}
        </span>
      )}
    </div>
  );
}

export function Select(
  props: {
    readonly label: string;
    readonly options: readonly { readonly value: string; readonly label: string }[];
  } & Omit<SelectHTMLAttributes<HTMLSelectElement>, "id" | "className" | "children">,
) {
  const { label, options, ...select } = props;
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <select id={id} {...select}>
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
  props: { readonly label: string } & Omit<
    InputHTMLAttributes<HTMLInputElement>,
    "id" | "className" | "type"
  >,
) {
  const { label, ...input } = props;
  const id = useId();
  return (
    <div className="check">
      <input id={id} type="checkbox" {...input} />
      <label htmlFor={id}>{label}</label>
    </div>
  );
}

export interface Column<T> {
  readonly header: string;
  readonly cell: (row: T) => ReactNode;
}

/** Tabla con el estado de la lista (cargando, vacío, error) y "Cargar más". */
export function DataTable<T>(props: {
  readonly caption: string;
  readonly list: ListState<T>;
  readonly columns: readonly Column<T>[];
  readonly rowKey: (row: T) => string;
  readonly empty?: string;
}) {
  const { list, columns } = props;
  return (
    <>
      <Alert message={list.error} />
      <table>
        <caption>{props.caption}</caption>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.header} scope="col">
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {list.items.map((row) => (
            <tr key={props.rowKey(row)}>
              {columns.map((c) => (
                <td key={c.header}>{c.cell(row)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {list.loading && <p>Cargando…</p>}
      {!list.loading && list.items.length === 0 && list.error === undefined && (
        <p className="hint">{props.empty ?? "No hay registros."}</p>
      )}
      {list.hasMore && !list.loading && (
        <button type="button" className="secondary" onClick={list.more}>
          Cargar más
        </button>
      )}
    </>
  );
}

/** Botón que pide confirmación antes de ejecutar (acciones destructivas). */
export function ConfirmButton(props: {
  readonly label: string;
  readonly confirmLabel?: string;
  readonly disabled?: boolean;
  readonly onConfirm: () => void;
}) {
  const [asking, setAsking] = useState(false);
  if (!asking) {
    return (
      <button
        type="button"
        className="secondary danger"
        disabled={props.disabled}
        onClick={() => {
          setAsking(true);
        }}
      >
        {props.label}
      </button>
    );
  }
  return (
    <span className="confirm" role="group" aria-label={`Confirmar: ${props.label}`}>
      <button
        type="button"
        className="danger"
        onClick={() => {
          setAsking(false);
          props.onConfirm();
        }}
      >
        {props.confirmLabel ?? "Confirmar"}
      </button>
      <button
        type="button"
        className="secondary"
        onClick={() => {
          setAsking(false);
        }}
      >
        Cancelar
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
  return (
    <section className="secret" aria-label={props.title}>
      <h3>{props.title}</h3>
      <p className="alert-inline">Copialo ahora: no se vuelve a mostrar.</p>
      {props.secrets.map((s) => (
        <div key={s.label} className="secret-row">
          <span>{s.label}</span>
          <code data-testid="secret-value">{s.value}</code>
          <button
            type="button"
            className="secondary"
            onClick={() => {
              void navigator.clipboard.writeText(s.value).then(() => {
                setCopied(s.label);
              });
            }}
          >
            {copied === s.label ? "Copiado" : `Copiar ${s.label}`}
          </button>
        </div>
      ))}
      <button type="button" onClick={props.onDismiss}>
        Ya lo guardé
      </button>
    </section>
  );
}

export function Section(props: { readonly title: string; readonly children: ReactNode }) {
  const id = useId();
  return (
    <section aria-labelledby={id}>
      <h2 id={id}>{props.title}</h2>
      {props.children}
    </section>
  );
}

/** Fecha legible en la zona del navegador; vacío si no hay o es inválida. */
export function when(iso: string | null): string {
  if (iso === null) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString("es");
}
