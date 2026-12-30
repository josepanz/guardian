// Roles del tenant: alta con permisos `recurso:acción` (comodín `recurso:*`), edición del conjunto de
// permisos y baja. Un rol marcado como privilegiado dispara maker-checker al asignarse. Los roles de
// sistema no se pueden borrar (lo impone el backend).
import { useEffect, useRef, useState, type SyntheticEvent } from "react";
import { AttributeFields, AttributesEditor } from "../components/AttributeFields";
import { readAttributes } from "../attributes/attribute-form";
import { useAttributeDefs } from "../hooks/useAttributeDefs";
import { page } from "../api/parse";
import { role, type Role } from "../api/models";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  Check,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  Section,
  stateLabel,
  StateBadge,
} from "../components/ui";
import { ExportCsvButton } from "../components/ExportCsvButton";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";
import { PermissionPicker, splitPermissionFields } from "./PermissionPicker";
import { RoleMfaForm } from "./RoleMfaForm";

export function RolesPage() {
  const { api, can, tenantId, operatingTenant } = useSession();
  const { t } = useI18n();
  const [withDeleted, setWithDeleted] = useState(false);
  const fetchRoles = (c: string | undefined) =>
    api.get(
      tenantPath(tenantId, `/roles${query({ cursor: c, includeDeleted: withDeleted })}`),
      page(role),
    );
  const list = useList(fetchRoles, `roles:${tenantId}:${String(withDeleted)}`);
  /** Rol a duplicar: precarga el formulario de alta (nombre "Copia de X", permisos del original). */
  const [template, setTemplate] = useState<
    { readonly of: Role; readonly nonce: number } | undefined
  >(undefined);
  const [editing, setEditing] = useState<Role | undefined>(undefined);
  const attrDefs = useAttributeDefs("role");
  const create = useAction();
  const edit = useAction();
  const newRole = useRef<HTMLDivElement>(null);
  // Al duplicar, el foco va al nombre del formulario precargado (y se lo trae a la vista).
  useEffect(() => {
    if (template === undefined) return;
    const name = newRole.current?.querySelector<HTMLInputElement>('input[name="name"]');
    name?.focus();
    if (typeof name?.scrollIntoView === "function") name.scrollIntoView({ block: "center" });
  }, [template]);

  async function submitCreate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = data.get("name");
    const description = data.get("description");
    const permissions = splitPermissionFields(data.getAll("permissions"));
    const attributes = readAttributes(attrDefs, data, undefined);
    if (typeof name !== "string") return;
    const ok = await create.run(async () => {
      await api.post(tenantPath(tenantId, "/roles"), {
        name: name.trim(),
        ...(typeof description === "string" && description.trim() !== ""
          ? { description: description.trim() }
          : {}),
        privileged: data.get("privileged") === "on",
        permissions,
        ...(Object.keys(attributes).length > 0 ? { attributes } : {}),
      });
    }, t("roles.created"));
    if (ok) {
      form.reset();
      setTemplate(undefined);
      list.reload();
    }
  }

  async function submitPermissions(
    event: SyntheticEvent<HTMLFormElement>,
    current: Role,
  ): Promise<void> {
    event.preventDefault();
    const permissions = splitPermissionFields(
      new FormData(event.currentTarget).getAll("permissions"),
    );
    const ok = await edit.run(async () => {
      await api.put(tenantPath(tenantId, `/roles/${encodeURIComponent(current.id)}/permissions`), {
        permissions,
      });
    }, t("roles.permissionsUpdated"));
    if (ok) {
      setEditing(undefined);
      list.reload();
    }
  }

  return (
    <>
      <Section title={t("route.roles")} tour="roles-list">
        <Tour id="roles" />
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <ExportCsvButton
          tour="roles-export"
          permission="roles:read"
          filename="roles"
          load={fetchRoles}
          columns={[
            { header: t("roles.col.name"), value: (r) => r.name },
            { header: t("roles.col.description"), value: (r) => r.description },
            {
              header: t("roles.col.type"),
              value: (r) =>
                `${r.system ? t("roles.type.system") : t("roles.type.regular")}${r.privileged ? t("roles.type.privilegedSuffix") : ""}`,
            },
            { header: t("roles.col.permissions"), value: (r) => r.permissions.join(" ") },
            { header: t("roles.col.status"), value: (r) => stateLabel(t, r.status, r.deletedAt) },
          ]}
        />
        {editing === undefined && <ActionStatus action={edit} />}
        <DataTable
          caption={t("roles.caption", { tenant: operatingTenant.name })}
          list={list}
          rowKey={(r) => r.id}
          columns={[
            { header: t("roles.col.name"), cell: (r) => r.name },
            { header: t("roles.col.description"), cell: (r) => r.description ?? t("common.none") },
            {
              header: t("roles.col.type"),
              cell: (r) =>
                `${r.system ? t("roles.type.system") : t("roles.type.regular")}${r.privileged ? t("roles.type.privilegedSuffix") : ""}`,
            },
            { header: t("roles.col.permissions"), cell: (r) => r.permissions.length },
            {
              header: t("roles.col.status"),
              cell: (r) => <StateBadge status={r.status} deletedAt={r.deletedAt} />,
            },
            {
              header: t("identity.actions"),
              cell: (r) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={r.name}
                    status={r.status}
                    deletedAt={r.deletedAt}
                    inactive="disabled"
                    canUpdate={can("roles:update") && !r.system}
                    busy={edit.busy}
                    onStatus={(status) => {
                      void edit
                        .run(
                          async () => {
                            await api.patch(
                              tenantPath(tenantId, `/roles/${encodeURIComponent(r.id)}`),
                              { status },
                            );
                          },
                          status === "active" ? t("roles.activated") : t("roles.deactivated"),
                        )
                        .then(list.reload);
                    }}
                    onRestore={() => {
                      void edit
                        .run(async () => {
                          await api.post(
                            tenantPath(tenantId, `/roles/${encodeURIComponent(r.id)}/restore`),
                          );
                        }, t("roles.restored"))
                        .then(list.reload);
                    }}
                  />
                  {r.deletedAt === null && can("roles:update") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setEditing(r);
                        edit.reset();
                      }}
                    >
                      {t("roles.permissionsOf", { name: r.name })}
                    </button>
                  )}
                  {r.deletedAt === null && can("roles:create") && !r.system && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      data-tour="roles-duplicate"
                      onClick={() => {
                        setTemplate({ of: r, nonce: (template?.nonce ?? 0) + 1 });
                        create.reset();
                      }}
                    >
                      {t("roles.duplicateRow", { name: r.name })}
                    </button>
                  )}
                  {r.deletedAt === null && can("roles:delete") && !r.system && (
                    <ConfirmButton
                      label={t("roles.deleteRow", { name: r.name })}
                      onConfirm={() => {
                        void edit
                          .run(async () => {
                            await api.delete(
                              tenantPath(tenantId, `/roles/${encodeURIComponent(r.id)}`),
                            );
                          }, t("roles.deleted"))
                          .then(list.reload);
                      }}
                    />
                  )}
                </span>
              ),
            },
          ]}
        />
      </Section>
      {editing !== undefined && (
        <Section title={t("roles.permissionsOf", { name: editing.name })}>
          <form
            key={editing.id}
            onSubmit={(e) => {
              void submitPermissions(e, editing);
            }}
            noValidate
          >
            <PermissionPicker
              legend={t("roles.picker.legend")}
              fallbackLabel={t("roles.permissionsLabel")}
              fallbackId="role-permissions"
              rows={6}
              selected={editing.permissions}
              help={t("help.roles.permissions")}
            />
            <ActionStatus action={edit} />
            <button className="gd-button" type="submit" disabled={edit.busy}>
              {t("roles.savePermissions")}
            </button>
          </form>
          {can("tenants:update") && <RoleMfaForm key={editing.id} roleName={editing.name} />}
        </Section>
      )}
      {editing !== undefined && !editing.system && (
        <AttributesEditor
          key={`attrs-${editing.id}`}
          entity="role"
          path={`/roles/${encodeURIComponent(editing.id)}`}
          name={editing.name}
          current={editing.attributes}
          canWrite={can("roles:update")}
          onSaved={list.reload}
        />
      )}
      {can("roles:create") && (
        <Section title={t("roles.new")} tour="roles-create">
          <div ref={newRole}>
            {template !== undefined && (
              <p role="status" className="gd-notice">
                {t("roles.duplicating", { name: template.of.name })}
              </p>
            )}
            <form
              key={template?.nonce ?? 0}
              onSubmit={(e) => {
                void submitCreate(e);
              }}
              noValidate
            >
              <Field
                label={t("roles.nameLabel")}
                name="name"
                maxLength={64}
                defaultValue={
                  template === undefined
                    ? undefined
                    : t("roles.copyName", { name: template.of.name })
                }
                required
              />
              <Field
                label={t("roles.col.description")}
                name="description"
                maxLength={200}
                defaultValue={template?.of.description ?? undefined}
              />
              <div data-tour="roles-privileged">
                <Check
                  label={t("roles.privileged")}
                  name="privileged"
                  defaultChecked={template?.of.privileged ?? false}
                  help={t("help.roles.privileged")}
                />
              </div>
              <PermissionPicker
                legend={t("roles.initialPermissions")}
                fallbackLabel={t("roles.initialPermissions")}
                fallbackId="new-role-permissions"
                rows={4}
                placeholder="users:read"
                selected={template?.of.permissions ?? []}
                help={t("help.roles.permissions")}
              />
              <AttributeFields defs={attrDefs} />
              <ActionStatus action={create} />
              <button className="gd-button" type="submit" disabled={create.busy}>
                {t("roles.createButton")}
              </button>
            </form>
          </div>
        </Section>
      )}
    </>
  );
}
