// Campos de atributos extensibles `editableBy: self`, generados desde el esquema del tenant (oleada 22).
// Los controles se llaman `attr.<clave>` y se leen con `readValues`. Todo valor es texto en pantalla.
import { useId, type ReactNode } from "react";
import { inputName, labelOf, toText, type SelfField } from "../api/attributes";
import { useI18n } from "../i18n/I18nProvider";

function Wrapper(props: {
  readonly id: string;
  readonly label: string;
  readonly hint?: string | undefined;
  readonly error?: string | undefined;
  readonly children: ReactNode;
}) {
  return (
    <div className="gd-field">
      <label htmlFor={props.id}>{props.label}</label>
      {props.children}
      {props.hint !== undefined && <span className="gd-hint">{props.hint}</span>}
      {props.error !== undefined && <span className="gd-field-error">{props.error}</span>}
    </div>
  );
}

function One(props: {
  readonly field: SelfField;
  readonly value: unknown;
  readonly error?: string | undefined;
}) {
  const { field: f, value, error } = props;
  const { t, lang } = useI18n();
  const id = useId();
  const label = `${labelOf(f, lang)}${f.required ? ` ${t("attr.requiredMark")}` : ""}`;
  const name = inputName(f.key);
  const text = toText(value);
  const a11y = {
    id,
    name,
    "aria-invalid": error === undefined ? undefined : true,
  } as const;
  switch (f.type) {
    case "boolean":
      return (
        <Wrapper id={id} label={label} error={error}>
          <select className="gd-input" defaultValue={text} {...a11y}>
            <option value="">{t("attr.pickEmpty")}</option>
            <option value="true">{t("attr.yes")}</option>
            <option value="false">{t("attr.no")}</option>
          </select>
        </Wrapper>
      );
    case "enum":
      return (
        <Wrapper id={id} label={label} error={error}>
          <select className="gd-input" defaultValue={text} {...a11y}>
            <option value="">{t("attr.pickEmpty")}</option>
            {f.options.map((o) => (
              <option key={o} value={o}>
                {o}
              </option>
            ))}
          </select>
        </Wrapper>
      );
    case "string_list":
      return (
        <Wrapper id={id} label={label} hint={t("attr.listHint")} error={error}>
          <textarea className="gd-input" rows={3} defaultValue={text} {...a11y} />
        </Wrapper>
      );
    case "number":
    case "integer":
      return (
        <Wrapper id={id} label={label} error={error}>
          <input
            className="gd-input"
            type="number"
            step={f.type === "integer" ? 1 : "any"}
            defaultValue={text}
            {...(f.min === null ? {} : { min: f.min })}
            {...(f.max === null ? {} : { max: f.max })}
            {...a11y}
          />
        </Wrapper>
      );
    case "date":
      return (
        <Wrapper id={id} label={label} error={error}>
          <input className="gd-input" type="date" defaultValue={text} {...a11y} />
        </Wrapper>
      );
    default:
      return (
        <Wrapper id={id} label={label} error={error}>
          <input
            className="gd-input"
            type="text"
            defaultValue={text}
            {...(f.maxLength === null ? {} : { maxLength: f.maxLength })}
            {...a11y}
          />
        </Wrapper>
      );
  }
}

export function AttributeFields(props: {
  readonly fields: readonly SelfField[];
  readonly values?: Readonly<Record<string, unknown>> | undefined;
  /** Errores por clave (ya traducidos). */
  readonly errors?: Readonly<Record<string, string>> | undefined;
}) {
  return (
    <>
      {props.fields.map((f) => (
        <One key={f.key} field={f} value={props.values?.[f.key]} error={props.errors?.[f.key]} />
      ))}
    </>
  );
}
