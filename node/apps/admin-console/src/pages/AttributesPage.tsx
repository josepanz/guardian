// "Atributos" (oleada 22): campos extensibles por tenant y entidad. Acá se definen (clave, etiqueta en
// es/en/pt, tipo, límites, quién lo edita, dato personal y claim opcional) y se ve una VISTA PREVIA del
// formulario que generan. Los valores se cargan en cada entidad (personas, roles, clientes…). Reglas:
// la entidad, la clave y el tipo no cambian tras el alta; baja lógica con restauración; todo texto del
// usuario se muestra como texto.
import { useState, type SyntheticEvent } from "react";
import { query, tenantPath } from "../api/http";
import {
  ATTRIBUTE_ENTITIES,
  ATTRIBUTE_TYPES,
  attributeDefinition,
  type AttributeDefinition,
  type AttributeEntity,
} from "../api/models";
import { page } from "../api/parse";
import { AttributeFields } from "../components/AttributeFields";
import {
  ActionStatus,
  Area,
  Check,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  Section,
  Select,
} from "../components/ui";
import {
  EMPTY_DRAFT,
  bodyOf,
  draftOf,
  isAttributeType,
  previewDef,
  previewable,
  type Draft,
} from "../attributes/definition-draft";
import { labelOf } from "../attributes/attribute-form";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import type { MessageKey } from "../i18n";
import { useSession } from "../state/session";

const isEntity = (v: string): v is AttributeEntity =>
  (ATTRIBUTE_ENTITIES as readonly string[]).includes(v);

export function AttributesPage() {
  const { api, can, tenantId, operatingTenant } = useSession();
  const { t, lang } = useI18n();
  const [entity, setEntity] = useState<AttributeEntity>("user");
  const [withDeleted, setWithDeleted] = useState(false);
  const [draft, setDraft] = useState<Draft>(EMPTY_DRAFT);
  const [editing, setEditing] = useState<AttributeDefinition | undefined>(undefined);
  const action = useAction();
  const canWrite = can("attributes:write");
  const list = useList(
    (c) =>
      api.get(
        tenantPath(
          tenantId,
          `/attribute-definitions${query({ entity, cursor: c, includeDeleted: withDeleted })}`,
        ),
        page(attributeDefinition),
      ),
    `attributes:${tenantId}:${entity}:${String(withDeleted)}`,
  );
  const base = (id: string): string =>
    tenantPath(tenantId, `/attribute-definitions/${encodeURIComponent(id)}`);
  const set = <K extends keyof Draft>(key: K, value: Draft[K]): void => {
    setDraft((d) => ({ ...d, [key]: value }));
  };
  const reset = (): void => {
    setDraft(EMPTY_DRAFT);
    setEditing(undefined);
  };

  async function submit(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const ok = await action.run(
      async () => {
        if (editing === undefined) {
          await api.post(
            tenantPath(tenantId, "/attribute-definitions"),
            bodyOf(draft, entity, "create"),
          );
        } else {
          await api.patch(base(editing.id), bodyOf(draft, entity, "update"));
        }
      },
      editing === undefined ? t("attributes.created") : t("attributes.updated"),
    );
    if (ok) {
      reset();
      list.reload();
    }
  }

  const type = draft.type;
  const textual = type === "string" || type === "string_list";
  const numeric = type === "number" || type === "integer";
  const sample = previewable(draft) ? previewDef(draft, entity) : undefined;
  const typeLabel = (v: string): string => t(`attributes.type.${v}` as MessageKey);

  return (
    <>
      <ActionStatus action={action} />
      <Section title={t("route.attributes")}>
        <p className="gd-hint">{t("attributes.intro")}</p>
        <Select
          label={t("attributes.entityLabel")}
          name="entity"
          value={entity}
          onChange={(e) => {
            if (isEntity(e.target.value)) {
              setEntity(e.target.value);
              reset();
            }
          }}
          options={ATTRIBUTE_ENTITIES.map((v) => ({
            value: v,
            label: t(`attributes.entity.${v}` as MessageKey),
          }))}
        />
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={t("attributes.caption", {
            entity: t(`attributes.entity.${entity}` as MessageKey),
            tenant: operatingTenant.name,
          })}
          list={list}
          rowKey={(d) => d.id}
          columns={[
            { header: t("attributes.col.key"), cell: (d) => <code>{d.key}</code> },
            { header: t("attributes.col.label"), cell: (d) => labelOf(d, lang) },
            { header: t("attributes.col.type"), cell: (d) => typeLabel(d.type) },
            {
              header: t("attributes.col.required"),
              cell: (d) => t(d.required ? "attributes.yes" : "attributes.no"),
            },
            {
              header: t("attributes.col.editableBy"),
              cell: (d) =>
                t(
                  d.editableBy === "self"
                    ? "attributes.editableBy.self"
                    : "attributes.editableBy.admin",
                ),
            },
            {
              header: t("attributes.col.pii"),
              cell: (d) => t(d.pii ? "attributes.yes" : "attributes.no"),
            },
            {
              header: t("attributes.col.claim"),
              cell: (d) =>
                d.claim === null
                  ? t("common.none")
                  : t("attributes.claimOf", { name: d.claim.name, scope: d.claim.scope }),
            },
            {
              header: t("attributes.col.actions"),
              cell: (d) =>
                !canWrite ? null : d.deletedAt !== null ? (
                  <button
                    type="button"
                    className="gd-button gd-button--secondary"
                    disabled={action.busy}
                    onClick={() => {
                      void action
                        .run(async () => {
                          await api.post(`${base(d.id)}/restore`);
                        }, t("attributes.restored"))
                        .then(list.reload);
                    }}
                  >
                    {t("attributes.restoreRow", { key: d.key })}
                  </button>
                ) : (
                  <span className="gd-row-actions">
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setEditing(d);
                        setDraft(draftOf(d));
                        action.reset();
                      }}
                    >
                      {t("attributes.editRow", { key: d.key })}
                    </button>
                    <ConfirmButton
                      label={t("attributes.deleteRow", { key: d.key })}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(base(d.id));
                          }, t("attributes.deleted"))
                          .then(list.reload);
                      }}
                    />
                  </span>
                ),
            },
          ]}
        />
      </Section>
      {canWrite && (
        <Section
          title={
            editing === undefined
              ? t("attributes.new")
              : t("attributes.editing", { key: editing.key })
          }
        >
          {editing !== undefined && <p className="gd-hint">{t("attributes.editingHint")}</p>}
          <form
            onSubmit={(e) => {
              void submit(e);
            }}
            noValidate
          >
            <Field
              label={t("attributes.field.key")}
              name="key"
              value={draft.key}
              maxLength={40}
              disabled={editing !== undefined}
              hint={t("attributes.field.keyHint")}
              help={t("help.attributes.key")}
              onChange={(e) => {
                set("key", e.target.value);
              }}
            />
            {(["es", "en", "pt"] as const).map((l) => {
              const field = l === "es" ? "labelEs" : l === "en" ? "labelEn" : "labelPt";
              return (
                <Field
                  key={l}
                  label={t("attributes.field.label", { lang: l.toUpperCase() })}
                  name={`label-${l}`}
                  value={draft[field]}
                  maxLength={80}
                  onChange={(e) => {
                    set(field, e.target.value);
                  }}
                />
              );
            })}
            <Select
              label={t("attributes.field.type")}
              name="type"
              value={draft.type}
              disabled={editing !== undefined}
              onChange={(e) => {
                if (isAttributeType(e.target.value)) set("type", e.target.value);
              }}
              options={ATTRIBUTE_TYPES.map((v) => ({ value: v, label: typeLabel(v) }))}
            />
            <Check
              label={t("attributes.field.required")}
              name="required"
              checked={draft.required}
              onChange={(e) => {
                set("required", e.target.checked);
              }}
            />
            {type === "enum" && (
              <Area
                label={t("attributes.field.options")}
                name="options"
                value={draft.options}
                hint={t("attributes.field.optionsHint")}
                onChange={(e) => {
                  set("options", e.target.value);
                }}
              />
            )}
            {textual && (
              <Field
                label={t("attributes.field.maxLength")}
                name="maxLength"
                type="number"
                min={1}
                max={1000}
                value={draft.maxLength}
                onChange={(e) => {
                  set("maxLength", e.target.value);
                }}
              />
            )}
            {numeric && (
              <>
                <Field
                  label={t("attributes.field.min")}
                  name="min"
                  type="number"
                  step="any"
                  value={draft.min}
                  onChange={(e) => {
                    set("min", e.target.value);
                  }}
                />
                <Field
                  label={t("attributes.field.max")}
                  name="max"
                  type="number"
                  step="any"
                  value={draft.max}
                  onChange={(e) => {
                    set("max", e.target.value);
                  }}
                />
              </>
            )}
            {textual && (
              <Field
                label={t("attributes.field.pattern")}
                name="pattern"
                value={draft.pattern}
                maxLength={256}
                hint={t("attributes.field.patternHint")}
                help={t("help.attributes.pattern")}
                onChange={(e) => {
                  set("pattern", e.target.value);
                }}
              />
            )}
            <Area
              label={t("attributes.field.default")}
              name="default"
              value={draft.defaultText}
              hint={t("attributes.field.defaultHint")}
              onChange={(e) => {
                set("defaultText", e.target.value);
              }}
            />
            {entity === "user" && (
              <Select
                label={t("attributes.field.editableBy")}
                name="editableBy"
                value={draft.editableBy}
                help={t("help.attributes.editableBy")}
                onChange={(e) => {
                  set("editableBy", e.target.value === "self" ? "self" : "admin");
                }}
                options={[
                  { value: "admin", label: t("attributes.editableBy.admin") },
                  { value: "self", label: t("attributes.editableBy.self") },
                ]}
              />
            )}
            <Check
              label={t("attributes.field.pii")}
              name="pii"
              checked={draft.pii}
              help={t("help.attributes.pii")}
              onChange={(e) => {
                set("pii", e.target.checked);
              }}
            />
            <Field
              label={t("attributes.field.claimName")}
              name="claimName"
              value={draft.claimName}
              maxLength={64}
              hint={t("attributes.field.claimHint")}
              help={t("help.attributes.claim")}
              onChange={(e) => {
                set("claimName", e.target.value);
              }}
            />
            <Field
              label={t("attributes.field.claimScope")}
              name="claimScope"
              value={draft.claimScope}
              maxLength={64}
              onChange={(e) => {
                set("claimScope", e.target.value);
              }}
            />
            <div className="gd-actions">
              <button className="gd-button" type="submit" disabled={action.busy}>
                {t("attributes.save")}
              </button>
              {editing !== undefined && (
                <button
                  type="button"
                  className="gd-button gd-button--secondary"
                  onClick={() => {
                    reset();
                    action.reset();
                  }}
                >
                  {t("attributes.cancelEdit")}
                </button>
              )}
            </div>
          </form>
          <div className="gd-attributes-preview" aria-live="polite">
            <h3>{t("attributes.preview.title")}</h3>
            <p className="gd-hint">{t("attributes.preview.hint")}</p>
            {sample === undefined ? (
              <p className="gd-hint">{t("attributes.preview.invalid")}</p>
            ) : (
              <AttributeFields key={JSON.stringify(draft)} defs={[sample]} />
            )}
          </div>
        </Section>
      )}
    </>
  );
}
