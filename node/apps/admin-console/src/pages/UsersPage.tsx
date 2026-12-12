// Usuarios del tenant: alta, estado, baja y asignación de roles. Asignar un rol privilegiado puede
// quedar pendiente de aprobación (maker-checker): la consola lo informa y la decisión se toma en
// "Aprobaciones". Un usuario no se puede aprobar a sí mismo (lo hace cumplir el backend).
import { useState, type SyntheticEvent } from "react";
import { page } from "../api/parse";
import { role, user, type User } from "../api/models";
import { tenantPath } from "../api/http";
import {
  ActionStatus,
  ConfirmButton,
  DataTable,
  Field,
  Section,
  Select,
  when,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";
import { PENDING } from "./TenantsPage";

const q = (cursor: string | undefined): string =>
  cursor === undefined ? "" : `?cursor=${encodeURIComponent(cursor)}`;

export function UsersPage() {
  const { api, can, tenantId } = useSession();
  const users = useList(
    (c) => api.get(tenantPath(tenantId, `/users${q(c)}`), page(user)),
    `users:${tenantId}`,
  );
  const roles = useList(
    (c) => api.get(tenantPath(tenantId, `/roles${q(c)}`), page(role)),
    `roles:${tenantId}`,
  );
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
    const ok = await create.run(async () => {
      await api.post(tenantPath(tenantId, "/users"), {
        email: email.trim(),
        ...(typeof displayName === "string" && displayName.trim() !== ""
          ? { displayName: displayName.trim() }
          : {}),
        ...(typeof password === "string" && password !== "" ? { password } : {}),
      });
    }, "Usuario creado.");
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
        return "Rol quitado.";
      }
      const res = await api.put(path, {});
      return res.status === 202 ? PENDING : "Rol asignado.";
    });
  }

  return (
    <>
      <Section title="Usuarios">
        <DataTable
          caption={`Usuarios de ${tenantId}`}
          list={users}
          rowKey={(u) => u.id}
          columns={[
            { header: "Correo", cell: (u) => u.email },
            { header: "Nombre", cell: (u) => u.displayName ?? "—" },
            { header: "Estado", cell: (u) => u.status },
            { header: "Último ingreso", cell: (u) => when(u.lastLoginAt) },
            {
              header: "Acciones",
              cell: (u) => (
                <span className="row-actions">
                  <button
                    type="button"
                    className="secondary"
                    onClick={() => {
                      setSelected(u);
                      manage.reset();
                    }}
                  >
                    Gestionar {u.email}
                  </button>
                </span>
              ),
            },
          ]}
        />
      </Section>
      {selected !== undefined && (
        <Section title={`Gestionar ${selected.email}`}>
          <ActionStatus action={manage} />
          {can("users:update") && (
            <button
              type="button"
              className="secondary"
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
                    status === "active" ? "Usuario habilitado." : "Usuario deshabilitado.",
                  )
                  .then(users.reload);
              }}
            >
              {selected.status === "active" ? "Deshabilitar" : "Habilitar"}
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
                label="Rol"
                name="role"
                options={[
                  { value: "", label: "Elegí un rol" },
                  ...roles.items.map((r) => ({ value: r.id, label: r.name })),
                ]}
              />
              <div className="actions">
                <button type="submit" disabled={manage.busy}>
                  Asignar rol
                </button>
                <button
                  type="button"
                  className="secondary"
                  disabled={manage.busy}
                  onClick={(e) => {
                    const form = e.currentTarget.form;
                    if (form !== null) assign(selected, form, true);
                  }}
                >
                  Quitar rol
                </button>
              </div>
            </form>
          )}
          {can("users:delete") && (
            <ConfirmButton
              label="Eliminar usuario"
              onConfirm={() => {
                void manage
                  .run(async () => {
                    await api.delete(
                      tenantPath(tenantId, `/users/${encodeURIComponent(selected.id)}`),
                    );
                    setSelected(undefined);
                  }, "Usuario eliminado.")
                  .then(users.reload);
              }}
            />
          )}
        </Section>
      )}
      {can("users:create") && (
        <Section title="Nuevo usuario">
          <form
            onSubmit={(e) => {
              void submitCreate(e);
            }}
            noValidate
          >
            <Field label="Correo electrónico" name="email" type="email" maxLength={254} required />
            <Field label="Nombre" name="displayName" maxLength={100} />
            <Field
              label="Contraseña inicial (opcional)"
              name="password"
              type="password"
              autoComplete="new-password"
              hint="Sin contraseña el usuario la define por el enlace de recuperación."
            />
            <ActionStatus action={create} />
            <button type="submit" disabled={create.busy}>
              Crear usuario
            </button>
          </form>
        </Section>
      )}
    </>
  );
}
