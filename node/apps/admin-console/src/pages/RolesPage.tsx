// Roles del tenant: alta con permisos `recurso:acción` (comodín `recurso:*`), edición del conjunto de
// permisos y baja. Un rol marcado como privilegiado dispara maker-checker al asignarse. Los roles de
// sistema no se pueden borrar (lo impone el backend).
import { useState, type SyntheticEvent } from "react";
import { page } from "../api/parse";
import { role, type Role } from "../api/models";
import { tenantPath } from "../api/http";
import { ActionStatus, Check, ConfirmButton, DataTable, Field, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

const splitKeys = (raw: string): string[] =>
  raw
    .split(/[\s,]+/)
    .map((k) => k.trim())
    .filter((k) => k !== "");

export function RolesPage() {
  const { api, can, tenantId } = useSession();
  const list = useList(
    (c) =>
      api.get(
        tenantPath(tenantId, `/roles${c === undefined ? "" : `?cursor=${encodeURIComponent(c)}`}`),
        page(role),
      ),
    `roles:${tenantId}`,
  );
  const [editing, setEditing] = useState<Role | undefined>(undefined);
  const create = useAction();
  const edit = useAction();

  async function submitCreate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = data.get("name");
    const description = data.get("description");
    const permissions = data.get("permissions");
    if (typeof name !== "string") return;
    const ok = await create.run(async () => {
      await api.post(tenantPath(tenantId, "/roles"), {
        name: name.trim(),
        ...(typeof description === "string" && description.trim() !== ""
          ? { description: description.trim() }
          : {}),
        privileged: data.get("privileged") === "on",
        permissions: typeof permissions === "string" ? splitKeys(permissions) : [],
      });
    }, "Rol creado.");
    if (ok) {
      form.reset();
      list.reload();
    }
  }

  async function submitPermissions(
    event: SyntheticEvent<HTMLFormElement>,
    current: Role,
  ): Promise<void> {
    event.preventDefault();
    const permissions = new FormData(event.currentTarget).get("permissions");
    if (typeof permissions !== "string") return;
    const ok = await edit.run(async () => {
      await api.put(tenantPath(tenantId, `/roles/${encodeURIComponent(current.id)}/permissions`), {
        permissions: splitKeys(permissions),
      });
    }, "Permisos actualizados.");
    if (ok) {
      setEditing(undefined);
      list.reload();
    }
  }

  return (
    <>
      <Section title="Roles">
        <DataTable
          caption={`Roles de ${tenantId}`}
          list={list}
          rowKey={(r) => r.id}
          columns={[
            { header: "Nombre", cell: (r) => r.name },
            { header: "Descripción", cell: (r) => r.description ?? "—" },
            {
              header: "Tipo",
              cell: (r) =>
                `${r.system ? "sistema" : "común"}${r.privileged ? ", privilegiado" : ""}`,
            },
            { header: "Permisos", cell: (r) => r.permissions.length },
            {
              header: "Acciones",
              cell: (r) => (
                <span className="row-actions">
                  {can("roles:update") && (
                    <button
                      type="button"
                      className="secondary"
                      onClick={() => {
                        setEditing(r);
                        edit.reset();
                      }}
                    >
                      Permisos de {r.name}
                    </button>
                  )}
                  {can("roles:delete") && !r.system && (
                    <ConfirmButton
                      label={`Eliminar ${r.name}`}
                      onConfirm={() => {
                        void edit
                          .run(async () => {
                            await api.delete(
                              tenantPath(tenantId, `/roles/${encodeURIComponent(r.id)}`),
                            );
                          }, "Rol eliminado.")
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
        <Section title={`Permisos de ${editing.name}`}>
          <form
            key={editing.id}
            onSubmit={(e) => {
              void submitPermissions(e, editing);
            }}
            noValidate
          >
            <div className="field">
              <label htmlFor="role-permissions">
                Permisos (uno por línea o separados por coma)
              </label>
              <textarea
                id="role-permissions"
                name="permissions"
                rows={6}
                defaultValue={editing.permissions.join("\n")}
              />
            </div>
            <ActionStatus action={edit} />
            <button type="submit" disabled={edit.busy}>
              Guardar permisos
            </button>
          </form>
        </Section>
      )}
      {can("roles:create") && (
        <Section title="Nuevo rol">
          <form
            onSubmit={(e) => {
              void submitCreate(e);
            }}
            noValidate
          >
            <Field label="Nombre del rol" name="name" maxLength={64} required />
            <Field label="Descripción" name="description" maxLength={200} />
            <Check
              label="Privilegiado (asignarlo requiere aprobación si maker-checker está activo)"
              name="privileged"
            />
            <div className="field">
              <label htmlFor="new-role-permissions">Permisos iniciales</label>
              <textarea
                id="new-role-permissions"
                name="permissions"
                rows={4}
                placeholder="users:read"
              />
            </div>
            <ActionStatus action={create} />
            <button type="submit" disabled={create.busy}>
              Crear rol
            </button>
          </form>
        </Section>
      )}
    </>
  );
}
