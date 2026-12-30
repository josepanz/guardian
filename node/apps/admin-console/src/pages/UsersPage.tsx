// Usuarios del tenant: alta, estado, baja y asignación de roles. Asignar un rol privilegiado puede
// quedar pendiente de aprobación (maker-checker): la consola lo informa y la decisión se toma en
// "Aprobaciones". Un usuario no se puede aprobar a sí mismo (lo hace cumplir el backend).
import { useState, type SyntheticEvent } from "react";
import { page } from "../api/parse";
import { role, user, type User } from "../api/models";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  Section,
  Select,
  stateLabel,
  StateBadge,
} from "../components/ui";
import { AttributeFields, AttributesEditor } from "../components/AttributeFields";
import { displayValue, readAttributes } from "../attributes/attribute-form";
import { useAttributeDefs } from "../hooks/useAttributeDefs";
import { ExportCsvButton } from "../components/ExportCsvButton";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useI18n } from "../i18n/I18nProvider";
import { useSession } from "../state/session";
import { Tour } from "../tour/Tour";
import { UsersImport } from "./UsersImport";

const q = (cursor: string | undefined): string => query({ cursor });

export function UsersPage() {
  const { api, can, tenantId, operatingTenant } = useSession();
  const { t, when } = useI18n();
  const [withDeleted, setWithDeleted] = useState(false);
  const fetchUsers = (c: string | undefined) =>
    api.get(
      tenantPath(tenantId, `/users${query({ cursor: c, includeDeleted: withDeleted })}`),
      page(user),
    );
  const users = useList(fetchUsers, `users:${tenantId}:${String(withDeleted)}`);
  const roles = useList(
    (c) => api.get(tenantPath(tenantId, `/roles${q(c)}`), page(role)),
    `roles:${tenantId}`,
  );
  const attrDefs = useAttributeDefs("user");
  const [selected, setSelected] = useState<User | undefined>(undefined);
  const create = useAction();
  const manage = useAction();

  async function submitCreate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const email = data.get("email");
    const displayName = data.get("displayName");
    const password = data.get("password");
    if (typeof email !== "string") return;
    const attributes = readAttributes(attrDefs, data, undefined);
    const ok = await create.run(async () => {
      await api.post(tenantPath(tenantId, "/users"), {
        email: email.trim(),
        ...(typeof displayName === "string" && displayName.trim() !== ""
          ? { displayName: displayName.trim() }
          : {}),
        ...(typeof password === "string" && password !== "" ? { password } : {}),
        ...(Object.keys(attributes).length > 0 ? { attributes } : {}),
      });
    }, t("users.created"));
    if (ok) {
      form.reset();
      users.reload();
    }
  }

  function assign(u: User, form: HTMLFormElement, remove: boolean): void {
    const roleId = new FormData(form).get("role");
    if (typeof roleId !== "string" || roleId === "") return;
    void manage.run(async () => {
      const path = tenantPath(
        tenantId,
        `/users/${encodeURIComponent(u.id)}/roles/${encodeURIComponent(roleId)}`,
      );
      if (remove) {
        await api.delete(path);
        return t("users.roleRemoved");
      }
      const res = await api.put(path, {});
      return res.status === 202 ? t("tenants.pending") : t("users.roleAssigned");
    });
  }

  return (
    <>
      <Section title={t("route.users")} tour="users-list">
        <Tour id="users" />
        {selected === undefined && <ActionStatus action={manage} />}
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <ExportCsvButton
          tour="users-export"
          permission="users:read"
          filename="users"
          load={fetchUsers}
          columns={[
            { header: t("users.col.email"), value: (u) => u.email },
            { header: t("users.col.name"), value: (u) => u.displayName },
            { header: t("users.col.status"), value: (u) => stateLabel(t, u.status, u.deletedAt) },
            { header: t("export.col.emailVerified"), value: (u) => u.emailVerified },
            { header: t("users.col.lastLogin"), value: (u) => u.lastLoginAt },
            // Atributos extensibles (oleada 22): los marcados como dato personal salen enmascarados.
            ...attrDefs.map((d) => ({
              header: t("attributes.csv.col", { key: d.key }),
              value: (u: User) => displayValue(d, u.attributes[d.key], true),
            })),
          ]}
        />
        <DataTable
          caption={t("users.caption", { tenant: operatingTenant.name })}
          list={users}
          rowKey={(u) => u.id}
          columns={[
            { header: t("users.col.email"), cell: (u) => u.email },
            { header: t("users.col.name"), cell: (u) => u.displayName ?? t("common.none") },
            {
              header: t("users.col.status"),
              cell: (u) => <StateBadge status={u.status} deletedAt={u.deletedAt} />,
            },
            { header: t("users.col.lastLogin"), cell: (u) => when(u.lastLoginAt) },
            {
              header: t("identity.actions"),
              cell: (u) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={u.email}
                    status={u.status}
                    deletedAt={u.deletedAt}
                    inactive="disabled"
                    canUpdate={can("users:update")}
                    busy={manage.busy}
                    onStatus={(status) => {
                      void manage
                        .run(
                          async () => {
                            await api.patch(
                              tenantPath(tenantId, `/users/${encodeURIComponent(u.id)}`),
                              { status },
                            );
                          },
                          status === "active" ? t("users.activated") : t("users.deactivated"),
                        )
                        .then(users.reload);
                    }}
                    onRestore={() => {
                      void manage
                        .run(async () => {
                          await api.post(
                            tenantPath(tenantId, `/users/${encodeURIComponent(u.id)}/restore`),
                          );
                        }, t("users.restored"))
                        .then(users.reload);
                    }}
                  />
                  {u.deletedAt === null && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setSelected(u);
                        manage.reset();
                      }}
                    >
                      {t("users.manageRow", { email: u.email })}
                    </button>
                  )}
                </span>
              ),
            },
          ]}
        />
      </Section>
      {selected !== undefined && (
        <Section title={t("users.manageRow", { email: selected.email })} tour="users-manage">
          <ActionStatus action={manage} />
          {can("users:update") && (
            <button
              type="button"
              className="gd-button gd-button--secondary"
              disabled={manage.busy}
              onClick={() => {
                const status = selected.status === "active" ? "disabled" : "active";
                void manage
                  .run(
                    async () => {
                      await api.patch(
                        tenantPath(tenantId, `/users/${encodeURIComponent(selected.id)}`),
                        { status },
                      );
                      setSelected({ ...selected, status });
                    },
                    status === "active" ? t("users.enabled") : t("users.disabled"),
                  )
                  .then(users.reload);
              }}
            >
              {selected.status === "active" ? t("users.disable") : t("users.enable")}
            </button>
          )}
          {can("roles:assign") && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                assign(selected, e.currentTarget, false);
              }}
              noValidate
            >
              <Select
                label={t("users.role")}
                name="role"
                options={[
                  { value: "", label: t("users.pickRole") },
                  ...roles.items.map((r) => ({ value: r.id, label: r.name })),
                ]}
              />
              <div className="gd-actions">
                <button className="gd-button" type="submit" disabled={manage.busy}>
                  {t("users.assignRole")}
                </button>
                <button
                  type="button"
                  className="gd-button gd-button--secondary"
                  disabled={manage.busy}
                  onClick={(e) => {
                    const form = e.currentTarget.form;
                    if (form !== null) assign(selected, form, true);
                  }}
                >
                  {t("users.removeRole")}
                </button>
              </div>
            </form>
          )}
          {can("users:delete") && (
            <ConfirmButton
              label={t("users.delete")}
              onConfirm={() => {
                void manage
                  .run(async () => {
                    await api.delete(
                      tenantPath(tenantId, `/users/${encodeURIComponent(selected.id)}`),
                    );
                    setSelected(undefined);
                  }, t("users.deleted"))
                  .then(users.reload);
              }}
            />
          )}
        </Section>
      )}
      {selected !== undefined && (
        <AttributesEditor
          key={`attrs-${selected.id}`}
          entity="user"
          path={`/users/${encodeURIComponent(selected.id)}`}
          name={selected.email}
          current={selected.attributes}
          canWrite={can("users:update")}
          onSaved={users.reload}
        />
      )}
      {can("users:create") && (
        <Section title={t("users.new")} tour="users-create">
          <form
            onSubmit={(e) => {
              void submitCreate(e);
            }}
            noValidate
          >
            <Field
              label={t("users.emailLabel")}
              name="email"
              type="email"
              maxLength={254}
              required
            />
            <Field label={t("users.col.name")} name="displayName" maxLength={100} />
            <Field
              label={t("users.initialPassword")}
              name="password"
              type="password"
              autoComplete="new-password"
              hint={t("users.passwordHint")}
              help={t("help.users.password")}
            />
            <AttributeFields defs={attrDefs} />
            <ActionStatus action={create} />
            <button className="gd-button" type="submit" disabled={create.busy}>
              {t("users.createButton")}
            </button>
          </form>
        </Section>
      )}
      <UsersImport />
    </>
  );
}
