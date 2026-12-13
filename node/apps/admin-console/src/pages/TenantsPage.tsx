// Tenants: alta (maker-checker si está activo), edición de nombre y estado, passkey como primer
// factor y modo MFA, y selección del tenant sobre el que opera el resto de la consola. Cambiar la
// política MFA o crear tenants exige step-up: el aviso global ofrece reautenticar.
import { useState, type SyntheticEvent } from "react";
import { page } from "../api/parse";
import { query } from "../api/http";
import { tenant, type Tenant } from "../api/models";
import {
  ActionStatus,
  Check,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  Section,
  Select,
  stateLabel,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

/** Aviso cuando el backend deja el cambio pendiente de un segundo aprobador (maker-checker). */
export const PENDING = "Quedó pendiente de aprobación (maker-checker).";

const PROFILES = [
  { value: "classic", label: "classic (ES256)" },
  { value: "hybrid", label: "hybrid (ES256 + ML-DSA-65)" },
  { value: "pq", label: "pq (ML-DSA-65)" },
];

const MODES = [
  { value: "", label: "Sin cambios" },
  { value: "off", label: "Apagado (off)" },
  { value: "optional", label: "Opcional" },
  { value: "required", label: "Obligatorio" },
];

export function TenantsPage() {
  const { api, can, tenantId, setTenantId } = useSession();
  const [withDeleted, setWithDeleted] = useState(false);
  const list = useList(
    (cursor) =>
      api.get(`/v1/admin/tenants${query({ cursor, includeDeleted: withDeleted })}`, page(tenant)),
    `tenants:${String(withDeleted)}`,
  );
  const [editing, setEditing] = useState<Tenant | undefined>(undefined);
  const create = useAction();
  const edit = useAction();

  async function submitCreate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const slug = data.get("slug");
    const name = data.get("name");
    if (typeof slug !== "string" || typeof name !== "string") return;
    const ok = await create.run(async () => {
      const res = await api.post("/v1/admin/tenants", { slug: slug.trim(), name: name.trim() });
      return res.status === 202 ? PENDING : undefined;
    }, "Tenant creado.");
    if (ok) {
      form.reset();
      list.reload();
    }
  }

  async function submitEdit(
    event: SyntheticEvent<HTMLFormElement>,
    current: Tenant,
  ): Promise<void> {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const mode = data.get("mode");
    const name = data.get("name");
    const status = data.get("status");
    const profile = data.get("tokenProfile");
    const body: Record<string, unknown> = {
      ...(typeof name === "string" && name.trim() !== current.name ? { name: name.trim() } : {}),
      ...(typeof status === "string" && status !== current.status ? { status } : {}),
      passkeyLogin: data.get("passkeyLogin") === "on",
      ...(typeof profile === "string" && profile !== current.tokenProfile
        ? { tokenProfile: profile }
        : {}),
      ...(typeof mode === "string" && mode !== "" ? { mfa: { ...(current.mfa ?? {}), mode } } : {}),
    };
    const ok = await edit.run(async () => {
      await api.patch(`/v1/admin/tenants/${encodeURIComponent(current.id)}`, body);
    }, "Tenant actualizado.");
    if (ok) {
      setEditing(undefined);
      list.reload();
    }
  }

  return (
    <>
      <ActionStatus action={edit} />
      <Section title="Tenants">
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption="Tenants a los que pertenecés"
          list={list}
          rowKey={(t) => t.id}
          columns={[
            { header: "Slug", cell: (t) => t.slug },
            { header: "Nombre", cell: (t) => t.name },
            { header: "Estado", cell: (t) => stateLabel(t.status, t.deletedAt) },
            { header: "Passkey", cell: (t) => (t.passkeyLogin ? "habilitada" : "no") },
            { header: "Perfil de firma", cell: (t) => t.tokenProfile },
            {
              header: "Acciones",
              cell: (t) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={t.slug}
                    status={t.status}
                    deletedAt={t.deletedAt}
                    inactive="suspended"
                    canUpdate={can("tenants:update")}
                    busy={edit.busy}
                    onStatus={(status) => {
                      void edit
                        .run(
                          async () => {
                            await api.patch(`/v1/admin/tenants/${encodeURIComponent(t.id)}`, {
                              status,
                            });
                          },
                          status === "active" ? "Tenant activado." : "Tenant inactivado.",
                        )
                        .then(list.reload);
                    }}
                    onRestore={() => {
                      void edit
                        .run(async () => {
                          await api.post(`/v1/admin/tenants/${encodeURIComponent(t.id)}/restore`);
                        }, "Tenant restaurado.")
                        .then(list.reload);
                    }}
                  />
                  {t.deletedAt === null && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      disabled={t.id === tenantId}
                      onClick={() => {
                        setTenantId(t.id);
                      }}
                    >
                      {t.id === tenantId ? "Operando aquí" : `Operar sobre ${t.slug}`}
                    </button>
                  )}
                  {t.deletedAt === null && can("tenants:update") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setEditing(t);
                        edit.reset();
                      }}
                    >
                      Editar {t.slug}
                    </button>
                  )}
                  {t.deletedAt === null && can("tenants:delete") && (
                    <ConfirmButton
                      label={`Eliminar ${t.slug}`}
                      onConfirm={() => {
                        void edit
                          .run(async () => {
                            await api.delete(`/v1/admin/tenants/${encodeURIComponent(t.id)}`);
                          }, "Tenant eliminado.")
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
        <Section title={`Editar ${editing.slug}`}>
          <form
            key={editing.id}
            onSubmit={(e) => {
              void submitEdit(e, editing);
            }}
            noValidate
          >
            <Field label="Nombre" name="name" defaultValue={editing.name} maxLength={120} />
            <Select
              label="Estado"
              name="status"
              defaultValue={editing.status}
              options={[
                { value: "active", label: "Activo" },
                { value: "suspended", label: "Suspendido" },
              ]}
            />
            <Check
              label="Login sin contraseña con passkey"
              name="passkeyLogin"
              defaultChecked={editing.passkeyLogin}
            />
            <Select label="Modo MFA" name="mode" options={MODES} defaultValue="" />
            <Select
              label="Perfil de firma de tokens"
              name="tokenProfile"
              options={PROFILES}
              defaultValue={editing.tokenProfile}
            />
            <p className="gd-hint">
              Cambiar el perfil invalida los access tokens vigentes del tenant: hay que volver a
              iniciar sesión.
            </p>
            <p className="gd-hint">
              Cambios de política exigen una autenticación con segundo factor reciente.
            </p>
            <button className="gd-button" type="submit" disabled={edit.busy}>
              Guardar cambios
            </button>
          </form>
        </Section>
      )}
      {can("tenants:create") && (
        <Section title="Nuevo tenant">
          <form
            onSubmit={(e) => {
              void submitCreate(e);
            }}
            noValidate
          >
            <Field label="Slug" name="slug" pattern="[a-z0-9][a-z0-9-]*" maxLength={64} required />
            <Field label="Nombre del tenant" name="name" maxLength={120} required />
            <ActionStatus action={create} />
            <button className="gd-button" type="submit" disabled={create.busy}>
              Crear tenant
            </button>
          </form>
        </Section>
      )}
    </>
  );
}
