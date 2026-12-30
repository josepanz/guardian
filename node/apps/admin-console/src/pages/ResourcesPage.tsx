// Recursos (APIs) del integrador del tenant. Un recurso es una API tuya: su identificador es el `aud`
// de los tokens (RFC 8707 `resource`) y su catálogo de permisos es lo que el token lleva en el claim
// `permissions` cuando se pide ese recurso. El identificador no se cambia (rompería a quienes lo
// validan): se crea otro. Borrado lógico con restore (vuelve deshabilitado y sin asignaciones).
import { useState, type SyntheticEvent } from "react";
import { AttributeFields } from "../components/AttributeFields";
import { readAttributes } from "../attributes/attribute-form";
import { useAttributeDefs } from "../hooks/useAttributeDefs";
import { text } from "../api/forms";
import { query, tenantPath } from "../api/http";
import { resource } from "../api/models";
import { page } from "../api/parse";
import { ExportCsvButton } from "../components/ExportCsvButton";
import {
  ActionStatus,
  Area,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  Section,
  stateLabel,
  StateBadge,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { ResourceDetail } from "./ResourceDetail";
import { parsePermissionLines } from "./resource-draft";

export function ResourcesPage() {
  const { api, can, tenantId, operatingTenant } = useSession();
  const { t } = useI18n();
  const [withDeleted, setWithDeleted] = useState(false);
  const fetchPage = (c: string | undefined, includeDeleted: boolean) =>
    api.get(
      tenantPath(tenantId, `/resources${query({ cursor: c, includeDeleted })}`),
      page(resource),
    );
  const list = useList(
    (c) => fetchPage(c, withDeleted),
    `resources:${tenantId}:${String(withDeleted)}`,
  );
  const [selected, setSelected] = useState<string | undefined>(undefined);
  const attrDefs = useAttributeDefs("resource");
  const action = useAction();
  const base = (id: string): string => tenantPath(tenantId, `/resources/${encodeURIComponent(id)}`);
  const reload = (): void => {
    list.reload();
  };

  async function create(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const description = text(data, "description");
    const attributes = readAttributes(attrDefs, data, undefined);
    const ok = await action.run(async () => {
      await api.post(tenantPath(tenantId, "/resources"), {
        identifier: text(data, "identifier"),
        name: text(data, "name"),
        ...(description === "" ? {} : { description }),
        permissions: parsePermissionLines(text(data, "permissions")),
        ...(Object.keys(attributes).length > 0 ? { attributes } : {}),
      });
    }, t("resources.created"));
    if (ok) {
      form.reset();
      reload();
    }
  }

  return (
    <>
      <ActionStatus action={action} />
      <Section title={t("route.resources")} tour="resources-list">
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <ExportCsvButton
          permission="resources:read"
          filename="resources"
          load={(c) => fetchPage(c, withDeleted)}
          columns={[
            { header: t("resources.col.identifier"), value: (r) => r.identifier },
            { header: t("resources.col.name"), value: (r) => r.name },
            { header: t("resources.col.permissions"), value: (r) => r.permissionsCount },
            {
              header: t("resources.col.status"),
              value: (r) => stateLabel(t, r.status, r.deletedAt),
            },
          ]}
        />
        <DataTable
          caption={t("resources.caption", { tenant: operatingTenant.name })}
          list={list}
          rowKey={(r) => r.id}
          columns={[
            { header: t("resources.col.identifier"), cell: (r) => <code>{r.identifier}</code> },
            { header: t("resources.col.name"), cell: (r) => r.name },
            { header: t("resources.col.permissions"), cell: (r) => r.permissionsCount },
            {
              header: t("resources.col.status"),
              cell: (r) => <StateBadge status={r.status} deletedAt={r.deletedAt} />,
            },
            {
              header: t("resources.col.actions"),
              cell: (r) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={r.identifier}
                    status={r.status}
                    deletedAt={r.deletedAt}
                    inactive="disabled"
                    canUpdate={can("resources:update")}
                    busy={action.busy}
                    onStatus={(status) => {
                      void action
                        .run(
                          async () => {
                            await api.patch(base(r.id), { status });
                          },
                          status === "active" ? t("resources.activated") : t("resources.disabled"),
                        )
                        .then(reload);
                    }}
                    onRestore={() => {
                      void action
                        .run(async () => {
                          await api.post(`${base(r.id)}/restore`);
                        }, t("resources.restored"))
                        .then(reload);
                    }}
                  />
                  {r.deletedAt === null && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setSelected(r.id);
                        action.reset();
                      }}
                    >
                      {t("resources.manageLabel", { identifier: r.identifier })}
                    </button>
                  )}
                  {r.deletedAt === null && can("resources:delete") && (
                    <ConfirmButton
                      label={t("resources.deleteLabel", { identifier: r.identifier })}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(base(r.id));
                          }, t("resources.deleted"))
                          .then(() => {
                            if (selected === r.id) setSelected(undefined);
                            reload();
                          });
                      }}
                    />
                  )}
                </span>
              ),
            },
          ]}
        />
      </Section>
      {selected !== undefined && <ResourceDetail resourceId={selected} onChanged={reload} />}
      {can("resources:create") && (
        <Section title={t("resources.new")} tour="resources-new">
          <form
            onSubmit={(e) => {
              void create(e);
            }}
            noValidate
          >
            <Field
              label={t("resources.field.identifier")}
              name="identifier"
              hint={t("resources.field.identifierHint")}
              help={t("help.resources.identifier")}
              maxLength={2048}
              required
            />
            <Field label={t("resources.field.name")} name="name" maxLength={120} required />
            <Field label={t("resources.field.description")} name="description" maxLength={500} />
            <Area
              label={t("resources.field.permissions")}
              name="permissions"
              rows={5}
              hint={t("resources.addPermissionsHint")}
              help={t("help.resources.keys")}
            />
            <AttributeFields defs={attrDefs} />
            <button className="gd-button" type="submit" disabled={action.busy}>
              {t("resources.create")}
            </button>
          </form>
        </Section>
      )}
    </>
  );
}
