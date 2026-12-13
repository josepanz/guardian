// Fuentes de identidad del tenant (internal, oidc_federation, ldap, remote_verifier, trusted_issuer).
// Para el login federado se elige la política MFA: `require_local_mfa` (default seguro, se exige el
// factor local según la política del tenant) o `trust_idp_amr` (se confía en el `amr` del IdP solo si
// trae mfa, hwk u otp). Crear y editar fuentes exige step-up. Los secretos nunca se devuelven.
import { useState, type SyntheticEvent } from "react";
import { page } from "../api/parse";
import { identitySource, type IdentitySource } from "../api/models";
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
  Select,
  stateLabel,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { MapRulesPanel } from "./MapRulesPanel";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

const KINDS = ["internal", "oidc_federation", "ldap", "remote_verifier", "trusted_issuer"] as const;
const POLICIES = [
  { value: "require_local_mfa", label: "Exigir MFA local (recomendado)" },
  { value: "trust_idp_amr", label: "Confiar en el amr del IdP" },
];

export function SourcesPage() {
  const { api, can, tenantId } = useSession();
  const [withDeleted, setWithDeleted] = useState(false);
  const list = useList(
    (c) =>
      api.get(
        tenantPath(
          tenantId,
          `/identity-sources${query({ cursor: c, includeDeleted: withDeleted })}`,
        ),
        page(identitySource),
      ),
    `sources:${tenantId}:${String(withDeleted)}`,
  );
  const [editing, setEditing] = useState<IdentitySource | undefined>(undefined);
  const [mapping, setMapping] = useState<IdentitySource | undefined>(undefined);
  const create = useAction();
  const edit = useAction();

  async function submitCreate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const kind = data.get("kind");
    const name = data.get("name");
    const policy = data.get("policy");
    const config = data.get("config");
    if (typeof kind !== "string" || typeof name !== "string") return;
    let parsed: unknown;
    try {
      parsed = typeof config === "string" && config.trim() !== "" ? JSON.parse(config) : undefined;
    } catch {
      create.reset();
      await create.run(() => Promise.reject(new SyntaxError("config")));
      return;
    }
    const ok = await create.run(async () => {
      await api.post(tenantPath(tenantId, "/identity-sources"), {
        kind,
        name: name.trim(),
        ...(parsed === undefined ? {} : { config: parsed }),
        ...(kind === "oidc_federation" && typeof policy === "string"
          ? { federatedMfaPolicy: policy }
          : {}),
      });
    }, "Fuente creada.");
    if (ok) {
      form.reset();
      list.reload();
    }
  }

  async function submitEdit(
    event: SyntheticEvent<HTMLFormElement>,
    current: IdentitySource,
  ): Promise<void> {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const policy = data.get("policy");
    const ok = await edit.run(async () => {
      await api.patch(tenantPath(tenantId, `/identity-sources/${encodeURIComponent(current.id)}`), {
        enabled: data.get("enabled") === "on",
        ...(current.kind === "oidc_federation" && typeof policy === "string"
          ? { federatedMfaPolicy: policy }
          : {}),
      });
    }, "Fuente actualizada.");
    if (ok) {
      setEditing(undefined);
      list.reload();
    }
  }

  return (
    <>
      <ActionStatus action={edit} />
      <Section title="Fuentes de identidad">
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={`Fuentes de ${tenantId}`}
          list={list}
          rowKey={(s) => s.id}
          columns={[
            { header: "Nombre", cell: (s) => s.name },
            { header: "Tipo", cell: (s) => s.kind },
            { header: "Habilitada", cell: (s) => (s.enabled ? "sí" : "no") },
            { header: "Estado", cell: (s) => stateLabel(s.status, s.deletedAt) },
            { header: "Prioridad", cell: (s) => s.priority },
            {
              header: "MFA federado",
              cell: (s) => (s.kind === "oidc_federation" ? s.federatedMfaPolicy : "—"),
            },
            {
              header: "Acciones",
              cell: (s) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={s.name}
                    status={s.status}
                    deletedAt={s.deletedAt}
                    inactive="disabled"
                    canUpdate={can("identity-sources:update")}
                    busy={edit.busy}
                    onStatus={(status) => {
                      void edit
                        .run(
                          async () => {
                            await api.patch(
                              tenantPath(tenantId, `/identity-sources/${encodeURIComponent(s.id)}`),
                              { status },
                            );
                          },
                          status === "active" ? "Fuente activada." : "Fuente inactivada.",
                        )
                        .then(list.reload);
                    }}
                  />
                  {s.deletedAt === null && can("identity-sources:update") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      onClick={() => {
                        setEditing(s);
                        edit.reset();
                      }}
                    >
                      Editar {s.name}
                    </button>
                  )}
                  {s.deletedAt === null &&
                    s.kind !== "internal" &&
                    can("identity-sources:read") && (
                      <button
                        type="button"
                        className="gd-button gd-button--secondary"
                        onClick={() => {
                          setMapping(s);
                        }}
                      >
                        Reglas de mapeo de {s.name}
                      </button>
                    )}
                  {s.deletedAt === null && can("identity-sources:delete") && (
                    <ConfirmButton
                      label={`Eliminar ${s.name}`}
                      onConfirm={() => {
                        void edit
                          .run(async () => {
                            await api.delete(
                              tenantPath(tenantId, `/identity-sources/${encodeURIComponent(s.id)}`),
                            );
                          }, "Fuente eliminada.")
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
      {mapping !== undefined && <MapRulesPanel key={mapping.id} source={mapping} />}
      {editing !== undefined && (
        <Section title={`Editar ${editing.name}`}>
          <form
            key={editing.id}
            onSubmit={(e) => {
              void submitEdit(e, editing);
            }}
            noValidate
          >
            <Check label="Habilitada" name="enabled" defaultChecked={editing.enabled} />
            {editing.kind === "oidc_federation" && (
              <Select
                label="Política MFA del login federado"
                name="policy"
                options={POLICIES}
                defaultValue={editing.federatedMfaPolicy}
              />
            )}
            <button className="gd-button" type="submit" disabled={edit.busy}>
              Guardar fuente
            </button>
          </form>
        </Section>
      )}
      {can("identity-sources:create") && (
        <Section title="Nueva fuente">
          <form
            onSubmit={(e) => {
              void submitCreate(e);
            }}
            noValidate
          >
            <Select
              label="Tipo de fuente"
              name="kind"
              options={KINDS.map((k) => ({ value: k, label: k }))}
            />
            <Field label="Nombre de la fuente" name="name" maxLength={64} required />
            <Select
              label="Política MFA (solo oidc_federation)"
              name="policy"
              options={POLICIES}
              defaultValue="require_local_mfa"
            />
            <div className="gd-field">
              <label htmlFor="source-config">Configuración (JSON, sin secretos)</label>
              <textarea className="gd-input" id="source-config" name="config" rows={5} />
            </div>
            <ActionStatus action={create} />
            <button className="gd-button" type="submit" disabled={create.busy}>
              Crear fuente
            </button>
          </form>
        </Section>
      )}
    </>
  );
}
