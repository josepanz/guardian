// Formulario de atributos extensibles generado desde el esquema del tenant (oleada 22). Los textos del
// usuario siempre se muestran como TEXTO (nunca como HTML). Los controles se llaman `attr.<clave>` para
// convivir con otros campos del mismo `<form>` y leerse con `readAttributes`. `AttributesEditor` es el
// panel autónomo de una entidad ya creada: carga el esquema, muestra el formulario y guarda el parche.
import { useState, type SyntheticEvent } from "react";
import { tenantPath } from "../api/http";
import type { AttributeDefinition, AttributeEntity } from "../api/models";
import { isRecord, record, type Json } from "../api/parse";
import {
  inputName,
  labelOf,
  limitsOf,
  readAttributes,
  toFormText,
} from "../attributes/attribute-form";
import { useAction } from "../hooks/useAction";
import { useAttributeDefs } from "../hooks/useAttributeDefs";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { ActionStatus, Area, Field, Section, Select } from "./ui";

/** Campos del formulario; `current` precarga los valores guardados. */
export function AttributeFields(props: {
  readonly defs: readonly AttributeDefinition[];
  readonly current?: Json | undefined;
  readonly disabled?: boolean | undefined;
  /** Edición por la propia persona: solo los `editableBy: self`. */
  readonly onlySelf?: boolean | undefined;
}) {
  const { t, lang } = useI18n();
  const defs =
    props.onlySelf === true ? props.defs.filter((d) => d.editableBy === "self") : props.defs;
  if (defs.length === 0) return null;
  return (
    <fieldset className="gd-attributes" disabled={props.disabled}>
      <legend>{t("attributes.form.fieldset")}</legend>
      {defs.map((def) => {
        const name = inputName(def.key);
        const label = `${labelOf(def, lang)}${def.required ? ` ${t("attributes.form.requiredMark")}` : ""}`;
        const limits = limitsOf(def);
        const hint =
          [limits, def.pii ? t("attributes.form.pii") : ""].filter((x) => x !== "").join(" · ") ||
          undefined;
        const value = toFormText(def.type, props.current?.[def.key]);
        switch (def.type) {
          case "boolean":
            return (
              <Select
                key={def.id}
                label={label}
                name={name}
                defaultValue={value}
                {...(hint === undefined ? {} : { hint })}
                options={[
                  { value: "", label: t("attributes.form.pickEmpty") },
                  { value: "true", label: t("attributes.form.yes") },
                  { value: "false", label: t("attributes.form.no") },
                ]}
              />
            );
          case "enum":
            return (
              <Select
                key={def.id}
                label={label}
                name={name}
                defaultValue={value}
                options={[
                  { value: "", label: t("attributes.form.pickEmpty") },
                  ...def.options.map((o) => ({ value: o, label: o })),
                ]}
              />
            );
          case "string_list":
            return (
              <Area
                key={def.id}
                label={label}
                name={name}
                defaultValue={value}
                hint={[t("attributes.form.listHint"), hint ?? ""]
                  .filter((x) => x !== "")
                  .join(" · ")}
              />
            );
          case "number":
          case "integer":
            return (
              <Field
                key={def.id}
                label={label}
                name={name}
                type="number"
                step={def.type === "integer" ? 1 : "any"}
                defaultValue={value}
                {...(def.min === null ? {} : { min: def.min })}
                {...(def.max === null ? {} : { max: def.max })}
                {...(hint === undefined ? {} : { hint })}
              />
            );
          case "date":
            return (
              <Field key={def.id} label={label} name={name} type="date" defaultValue={value} />
            );
          default:
            return (
              <Field
                key={def.id}
                label={label}
                name={name}
                type="text"
                defaultValue={value}
                {...(def.maxLength === null ? {} : { maxLength: def.maxLength })}
                {...(hint === undefined ? {} : { hint })}
              />
            );
        }
      })}
    </fieldset>
  );
}

/** Panel "Atributos de X" de una entidad existente: guarda solo lo que cambió con PATCH. */
export function AttributesEditor(props: {
  readonly entity: AttributeEntity;
  /** Ruta del recurso (relativa al tenant, p. ej. `/users/<id>`), sin `/v1/admin/tenants/<t>`. */
  readonly path: string;
  readonly name: string;
  readonly current: Json;
  readonly canWrite: boolean;
  /** Tenant dueño de la entidad (solo cuando no es el que se opera: la pantalla de tenants). */
  readonly owner?: string | undefined;
  readonly onSaved?: (() => void) | undefined;
}) {
  const { api, tenantId: operating } = useSession();
  const tenantId = props.owner ?? operating;
  const { t } = useI18n();
  const defs = useAttributeDefs(props.entity, props.owner);
  const action = useAction();
  const [version, setVersion] = useState(0);
  // Lo guardado: arranca con lo que trae la entidad y se actualiza con la respuesta del PATCH.
  const [current, setCurrent] = useState<Json>(props.current);
  if (defs.length === 0) return null;

  async function submit(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const patch = readAttributes(defs, new FormData(event.currentTarget), current);
    if (Object.keys(patch).length === 0) {
      action.reset();
      return;
    }
    const ok = await action.run(async () => {
      const res = await api.patch(tenantPath(tenantId, props.path), { attributes: patch });
      const saved = isRecord(res.body) ? record(res.body.attributes) : undefined;
      if (saved !== undefined) setCurrent(saved);
    }, t("attributes.form.saved"));
    if (ok) {
      setVersion((n) => n + 1);
      props.onSaved?.();
    }
  }

  return (
    <Section title={t("attributes.form.title", { name: props.name })}>
      <form
        key={version}
        onSubmit={(e) => {
          void submit(e);
        }}
        noValidate
      >
        <AttributeFields defs={defs} current={current} disabled={!props.canWrite} />
        <ActionStatus action={action} />
        {props.canWrite && (
          <button className="gd-button" type="submit" disabled={action.busy}>
            {t("attributes.form.save")}
          </button>
        )}
      </form>
    </Section>
  );
}
