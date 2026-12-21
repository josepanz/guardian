// Campos del formulario genérico de edición de una fuente sin plantilla (20f). El esquema por tipo está
// en `source-generic-model`; el secreto es de solo escritura (vacío conserva el guardado).
import { Check, Field, Select } from "../components/ui";
import type { Translate } from "../i18n";
import { AUTH_METHOD_CHOICES, type GenericSchema } from "./source-generic-model";

const asText = (v: unknown): string => (typeof v === "string" ? v : "");
const asList = (v: unknown): string =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === "string").join(", ") : "";

export function SourceGenericFields(props: {
  readonly schema: GenericSchema;
  readonly t: Translate;
  readonly current: Readonly<Record<string, unknown>>;
  readonly hasSecret: boolean;
}) {
  const { schema, t, current } = props;
  return (
    <>
      <p className="gd-hint">{t("sources.g.preserved")}</p>
      {schema.fields.map((f) =>
        f.kind === "boolean" ? (
          <Check
            key={f.key}
            label={t(f.label)}
            name={`gf.${f.key}`}
            defaultChecked={current[f.key] === true}
          />
        ) : f.kind === "choice" ? (
          <Select
            key={f.key}
            label={t(f.label)}
            name={`gf.${f.key}`}
            defaultValue={asText(current[f.key])}
            options={[
              { value: "", label: t("sources.g.authDefault") },
              ...AUTH_METHOD_CHOICES.map((m) => ({ value: m, label: m })),
            ]}
          />
        ) : (
          <Field
            key={f.key}
            label={t(f.label)}
            name={`gf.${f.key}`}
            autoComplete="off"
            defaultValue={f.kind === "list" ? asList(current[f.key]) : asText(current[f.key])}
            required={f.required}
            {...(f.kind === "list" ? { hint: t("sources.f.listHint") } : {})}
          />
        ),
      )}
      {schema.secretLabel !== undefined && (
        <Field
          label={t(schema.secretLabel)}
          name="gf.secret"
          type="password"
          autoComplete="new-password"
          maxLength={512}
          hint={props.hasSecret ? t("sources.f.secretKeep") : t("sources.f.secretMissing")}
        />
      )}
      {schema.rotatable === true && <Check label={t("sources.g.rotate")} name="gf.rotate" />}
    </>
  );
}
