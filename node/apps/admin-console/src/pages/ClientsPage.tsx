// Clients de API (modos basic, api_key, client_credentials y firmado) y sus credenciales. Los
// secretos (`gcs1_...` y API keys GAK-1) llegan en la respuesta de alta, regeneración o rotación y
// se muestran UNA sola vez (`SecretOnce`): viven en el estado de esta pantalla y no se guardan en
// ningún lado. Rotar con gracia deja válida la credencial anterior hasta `graceUntil`.
import { useState, type SyntheticEvent } from "react";
import { items, page } from "../api/parse";
import {
  apiClient,
  clientProfile,
  consumer,
  credential,
  issuedSecrets,
  type ApiClient,
  type Credential,
  type IssuedSecrets,
} from "../api/models";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  Check,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  SecretOnce,
  Section,
  Select,
  stateLabel,
  when,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

const MODES = ["basic", "api_key", "client_credentials", "signed"] as const;

const splitList = (raw: string): string[] =>
  raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => s !== "");

function secretsList(issued: IssuedSecrets): { label: string; value: string }[] {
  return [
    ...(issued.secret === undefined ? [] : [{ label: "Secreto del client", value: issued.secret }]),
    ...(issued.apiKey === undefined ? [] : [{ label: "API key", value: issued.apiKey }]),
  ];
}

export function ClientsPage() {
  const { api, can, tenantId } = useSession();
  const [withDeleted, setWithDeleted] = useState(false);
  const clients = useList(
    (c) =>
      api.get(
        tenantPath(tenantId, `/api-clients${query({ cursor: c, includeDeleted: withDeleted })}`),
        page(apiClient),
      ),
    `clients:${tenantId}:${String(withDeleted)}`,
  );
  const consumers = useList(
    (c) =>
      api.get(
        tenantPath(
          tenantId,
          `/consumers${c === undefined ? "" : `?cursor=${encodeURIComponent(c)}`}`,
        ),
        page(consumer),
      ),
    `consumers:${tenantId}`,
  );
  const profiles = useList(
    (c) =>
      api.get(
        tenantPath(
          tenantId,
          `/client-profiles${query({ cursor: c, includeDeleted: withDeleted })}`,
        ),
        page(clientProfile),
      ),
    `profiles:${tenantId}:${String(withDeleted)}`,
  );
  const lifecycle = useAction();
  const [selected, setSelected] = useState<ApiClient | undefined>(undefined);
  const [secrets, setSecrets] = useState<
    { title: string; list: { label: string; value: string }[] } | undefined
  >(undefined);
  const create = useAction();

  async function submitCreate(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = data.get("name");
    const consumerId = data.get("consumer");
    const profileId = data.get("profile");
    const scopes = data.get("scopes");
    const expiresAt = data.get("expiresAt");
    if (typeof name !== "string" || typeof consumerId !== "string" || consumerId === "") return;
    const modes = MODES.filter((m) => data.get(`mode-${m}`) === "on");
    const ok = await create.run(async () => {
      const res = await api.post(tenantPath(tenantId, "/api-clients"), {
        name: name.trim(),
        consumerId,
        ...(typeof profileId === "string" && profileId !== "" ? { profileId } : {}),
        ...(modes.length > 0 ? { allowedAuthModes: modes } : {}),
        ...(typeof scopes === "string" && splitList(scopes).length > 0
          ? { scopes: splitList(scopes) }
          : {}),
        ...(typeof expiresAt === "string" && expiresAt !== ""
          ? { expiresAt: new Date(expiresAt).toISOString() }
          : {}),
      });
      const issued = secretsList(issuedSecrets(res.body));
      if (issued.length > 0) setSecrets({ title: `Credenciales de ${name.trim()}`, list: issued });
    }, "Client creado.");
    if (ok) {
      form.reset();
      clients.reload();
    }
  }

  return (
    <>
      {secrets !== undefined && (
        <SecretOnce
          title={secrets.title}
          secrets={secrets.list}
          onDismiss={() => {
            setSecrets(undefined);
          }}
        />
      )}
      <Section title="Clients">
        <ActionStatus action={lifecycle} />
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={`Clients de ${tenantId}`}
          list={clients}
          rowKey={(c) => c.id}
          columns={[
            { header: "Nombre", cell: (c) => c.name },
            { header: "client_id", cell: (c) => <code>{c.clientId}</code> },
            { header: "Modos", cell: (c) => c.allowedAuthModes.join(", ") },
            { header: "Estado", cell: (c) => stateLabel(c.status, c.deletedAt) },
            { header: "Vence", cell: (c) => when(c.expiresAt) },
            { header: "Último uso", cell: (c) => when(c.lastUsedAt) },
            {
              header: "Acciones",
              cell: (c) =>
                c.deletedAt === null ? (
                  <button
                    type="button"
                    className="gd-button gd-button--secondary"
                    onClick={() => {
                      setSelected(c);
                    }}
                  >
                    Credenciales de {c.name}
                  </button>
                ) : (
                  <LifecycleActions
                    name={c.name}
                    status={c.status}
                    deletedAt={c.deletedAt}
                    inactive="suspended"
                    canUpdate={can("api-clients:update")}
                    busy={lifecycle.busy}
                    onStatus={() => undefined}
                    onRestore={() => {
                      void lifecycle
                        .run(async () => {
                          await api.post(
                            tenantPath(
                              tenantId,
                              `/api-clients/${encodeURIComponent(c.id)}/restore`,
                            ),
                          );
                        }, "Client restaurado.")
                        .then(clients.reload);
                    }}
                  />
                ),
            },
          ]}
        />
      </Section>
      <Section title="Perfiles de client">
        <DataTable
          caption={`Perfiles de ${tenantId}`}
          list={profiles}
          rowKey={(p) => p.id}
          columns={[
            { header: "Nombre", cell: (p) => p.name },
            { header: "Estado", cell: (p) => stateLabel(p.status, p.deletedAt) },
            {
              header: "Acciones",
              cell: (p) => (
                <LifecycleActions
                  name={`perfil ${p.name}`}
                  status={p.status}
                  deletedAt={p.deletedAt}
                  inactive="disabled"
                  canUpdate={can("client-profiles:update")}
                  busy={lifecycle.busy}
                  onStatus={(status) => {
                    void lifecycle
                      .run(
                        async () => {
                          await api.patch(
                            tenantPath(tenantId, `/client-profiles/${encodeURIComponent(p.id)}`),
                            { status },
                          );
                        },
                        status === "active" ? "Perfil activado." : "Perfil inactivado.",
                      )
                      .then(profiles.reload);
                  }}
                />
              ),
            },
          ]}
        />
      </Section>
      {selected !== undefined && (
        <ClientDetail
          key={selected.id}
          client={selected}
          onSecrets={(title, list) => {
            setSecrets({ title, list });
          }}
          onChanged={(next) => {
            setSelected(next);
            clients.reload();
          }}
          onDeleted={() => {
            setSelected(undefined);
            clients.reload();
          }}
        />
      )}
      {can("api-clients:create") && (
        <Section title="Nuevo client">
          <form
            onSubmit={(e) => {
              void submitCreate(e);
            }}
            noValidate
          >
            <Field label="Nombre del client" name="name" maxLength={64} required />
            <Select
              label="Consumer"
              name="consumer"
              options={[
                { value: "", label: "Elegí un consumer" },
                ...consumers.items.map((c) => ({ value: c.id, label: c.name })),
              ]}
            />
            <Select
              label="Perfil"
              name="profile"
              options={[
                { value: "", label: "Sin perfil" },
                ...profiles.items
                  .filter((p) => p.deletedAt === null)
                  .map((p) => ({ value: p.id, label: p.name })),
              ]}
            />
            <fieldset>
              <legend>Modos de autenticación</legend>
              {MODES.map((m) => (
                <Check key={m} label={m} name={`mode-${m}`} defaultChecked={m === "api_key"} />
              ))}
            </fieldset>
            <Field label="Scopes (dominio:acción, separados por coma)" name="scopes" />
            <Field
              label="Vencimiento"
              name="expiresAt"
              type="datetime-local"
              hint="Obligatorio si el perfil lo exige."
            />
            <ActionStatus action={create} />
            <button className="gd-button" type="submit" disabled={create.busy}>
              Crear client
            </button>
          </form>
        </Section>
      )}
    </>
  );
}

function ClientDetail(props: {
  readonly client: ApiClient;
  readonly onSecrets: (title: string, list: { label: string; value: string }[]) => void;
  readonly onChanged: (next: ApiClient) => void;
  readonly onDeleted: () => void;
}) {
  const { client } = props;
  const { api, can, tenantId } = useSession();
  const base = tenantPath(tenantId, `/api-clients/${encodeURIComponent(client.id)}`);
  const creds = useList(
    () =>
      api.get(`${base}/credentials`, (v) => {
        const parsed = Array.isArray(v) ? items(credential)({ items: v }) : undefined;
        return parsed === undefined ? undefined : { items: parsed, nextCursor: null };
      }),
    `creds:${client.id}`,
  );
  const action = useAction();

  function shown(title: string, body: unknown): string | undefined {
    const list = secretsList(issuedSecrets(body));
    if (list.length === 0) return undefined;
    props.onSecrets(title, list);
    return "Credencial emitida: copiala ahora.";
  }

  async function rotate(c: Credential, grace: number): Promise<void> {
    const ok = await action.run(async () => {
      const path =
        c.type === "secret"
          ? `${base}/secret/regenerate`
          : `${base}/credentials/${encodeURIComponent(c.id)}/rotate`;
      const res = await api.post(path, { graceSeconds: grace });
      return shown(`Credencial nueva de ${client.name}`, res.body);
    }, "Credencial rotada.");
    if (ok) creds.reload();
  }

  async function setStatus(status: "active" | "suspended" | "revoked"): Promise<void> {
    await action.run(async () => {
      const res = await api.post(`${base}/status`, {
        status,
        ...(status === "active" ? {} : { reason: "Cambio desde la consola" }),
      });
      const next = apiClient(res.body);
      if (next !== undefined) props.onChanged(next);
    }, "Estado actualizado.");
  }

  return (
    <Section title={`Credenciales de ${client.name}`}>
      <ActionStatus action={action} />
      <p className="gd-hint">
        Estado: {client.status}
        {client.statusReason !== null && ` (${client.statusReason})`} · Scopes:{" "}
        {client.scopes.join(", ") || "ninguno"}
      </p>
      <DataTable
        caption={`Credenciales de ${client.name}`}
        list={creds}
        rowKey={(c) => c.id}
        columns={[
          { header: "Tipo", cell: (c) => c.type },
          { header: "Generación", cell: (c) => c.generation },
          { header: "Pista", cell: (c) => c.hint ?? "—" },
          { header: "Estado", cell: (c) => c.status },
          { header: "Gracia hasta", cell: (c) => when(c.graceUntil) },
          {
            header: "Acciones",
            cell: (c) =>
              can("api-clients:update") && c.status === "active" && c.type !== "public_key" ? (
                <span className="gd-row-actions">
                  <button
                    type="button"
                    className="gd-button gd-button--secondary"
                    disabled={action.busy}
                    onClick={() => {
                      void rotate(c, 0);
                    }}
                  >
                    Rotar {c.type === "secret" ? "secreto" : (c.hint ?? c.id)}
                  </button>
                  {c.type === "api_key" && (
                    <ConfirmButton
                      label={`Revocar ${c.hint ?? c.id}`}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.post(
                              `${base}/credentials/${encodeURIComponent(c.id)}/revoke`,
                              { reason: "Revocada desde la consola" },
                            );
                          }, "Credencial revocada.")
                          .then(creds.reload);
                      }}
                    />
                  )}
                </span>
              ) : null,
          },
        ]}
      />
      {can("api-clients:update") && (
        <div className="gd-actions">
          {client.status !== "active" && (
            <button
              className="gd-button"
              type="button"
              disabled={action.busy}
              onClick={() => {
                void setStatus("active");
              }}
            >
              Activar client
            </button>
          )}
          {client.status === "active" && (
            <button
              type="button"
              className="gd-button gd-button--secondary"
              disabled={action.busy}
              onClick={() => {
                void setStatus("suspended");
              }}
            >
              Suspender client
            </button>
          )}
          <button
            type="button"
            className="gd-button gd-button--secondary"
            disabled={action.busy}
            onClick={() => {
              void action
                .run(async () => {
                  const res = await api.post(`${base}/credentials`, { type: "api_key" });
                  return shown(`API key nueva de ${client.name}`, res.body);
                }, "Credencial agregada.")
                .then(creds.reload);
            }}
          >
            Agregar API key
          </button>
        </div>
      )}
      {can("api-clients:delete") && (
        <ConfirmButton
          label={`Eliminar client ${client.name}`}
          onConfirm={() => {
            void action.run(async () => {
              await api.delete(base);
              props.onDeleted();
            }, "Client eliminado.");
          }}
        />
      )}
    </Section>
  );
}
