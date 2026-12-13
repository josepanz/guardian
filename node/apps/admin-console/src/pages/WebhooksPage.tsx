// Webhooks salientes del tenant. La clave de firma (GRS-1) la deriva el servidor: se muestra UNA vez al
// crear, al rotar el secreto y al restaurar (el restore rota la clave); ninguna lectura la devuelve. La
// URL es https y su host debe estar en la allowlist de salida del servidor. Crear y rotar exige step-up.
import { useState, type SyntheticEvent } from "react";
import { lines, text } from "../api/forms";
import { signingKeyOnce, webhook } from "../api/models";
import { page, record } from "../api/parse";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  Area,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  Section,
  SecretOnce,
  stateLabel,
  when,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

interface Once {
  readonly title: string;
  readonly kid: string;
  readonly key: string;
}

export function WebhooksPage() {
  const { api, can, tenantId } = useSession();
  const [withDeleted, setWithDeleted] = useState(false);
  const list = useList(
    (c) =>
      api.get(
        tenantPath(tenantId, `/webhooks${query({ cursor: c, includeDeleted: withDeleted })}`),
        page(webhook),
      ),
    `webhooks:${tenantId}:${String(withDeleted)}`,
  );
  const [once, setOnce] = useState<Once | undefined>(undefined);
  const action = useAction();
  const base = (id: string): string => tenantPath(tenantId, `/webhooks/${encodeURIComponent(id)}`);
  const reload = (): void => {
    list.reload();
  };
  const showKey = (title: string, body: unknown): void => {
    const key = signingKeyOnce(record(body)?.signingKey);
    if (key !== undefined) setOnce({ title, ...key });
  };

  async function create(event: SyntheticEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const ok = await action.run(async () => {
      const res = await api.post(tenantPath(tenantId, "/webhooks"), {
        name: text(data, "name"),
        url: text(data, "url"),
        events: lines(data, "events"),
      });
      showKey("Clave de firma del webhook", res.body);
    }, "Webhook creado.");
    if (ok) {
      form.reset();
      reload();
    }
  }

  return (
    <>
      <ActionStatus action={action} />
      {once !== undefined && (
        <SecretOnce
          title={once.title}
          secrets={[
            { label: "kid", value: once.kid },
            { label: "clave", value: once.key },
          ]}
          onDismiss={() => {
            setOnce(undefined);
          }}
        />
      )}
      <Section title="Webhooks">
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption={`Webhooks de ${tenantId}`}
          list={list}
          rowKey={(w) => w.id}
          columns={[
            { header: "Nombre", cell: (w) => w.name },
            { header: "URL", cell: (w) => <code>{w.url}</code> },
            { header: "Eventos", cell: (w) => w.events.join(", ") },
            { header: "Estado", cell: (w) => stateLabel(w.status, w.deletedAt) },
            { header: "Clave", cell: (w) => `generación ${String(w.secretGeneration)}` },
            {
              header: "Última entrega",
              cell: (w) =>
                w.lastDeliveryAt === null
                  ? "—"
                  : `${when(w.lastDeliveryAt)} (${String(w.lastStatus ?? 0)})`,
            },
            {
              header: "Acciones",
              cell: (w) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={w.name}
                    status={w.status}
                    deletedAt={w.deletedAt}
                    inactive="disabled"
                    canUpdate={can("webhooks:update")}
                    busy={action.busy}
                    onStatus={(status) => {
                      void action
                        .run(
                          async () => {
                            await api.patch(`${base(w.id)}/status`, { status });
                          },
                          status === "active" ? "Webhook activado." : "Webhook inactivado.",
                        )
                        .then(reload);
                    }}
                    onRestore={() => {
                      void action
                        .run(async () => {
                          const res = await api.post(`${base(w.id)}/restore`);
                          showKey("Clave de firma nueva (el restore rota la clave)", res.body);
                        }, "Webhook restaurado: queda inactivo y con una clave nueva.")
                        .then(reload);
                    }}
                  />
                  {w.deletedAt === null && w.status === "active" && can("webhooks:update") && (
                    <button
                      type="button"
                      className="gd-button gd-button--secondary"
                      disabled={action.busy}
                      onClick={() => {
                        void action
                          .run(async () => {
                            await api.patch(`${base(w.id)}/status`, { status: "paused" });
                          }, "Webhook en pausa.")
                          .then(reload);
                      }}
                    >
                      Pausar {w.name}
                    </button>
                  )}
                  {w.deletedAt === null && can("webhooks:update") && (
                    <ConfirmButton
                      label={`Rotar clave de ${w.name}`}
                      confirmLabel="Rotar"
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            const res = await api.post(`${base(w.id)}/rotate-secret`);
                            showKey("Clave de firma nueva", res.body);
                          }, "Clave rotada: las entregas siguientes se firman con la nueva.")
                          .then(reload);
                      }}
                    />
                  )}
                  {w.deletedAt === null && can("webhooks:delete") && (
                    <ConfirmButton
                      label={`Eliminar webhook ${w.name}`}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(base(w.id));
                          }, "Webhook eliminado.")
                          .then(reload);
                      }}
                    />
                  )}
                </span>
              ),
            },
          ]}
        />
      </Section>
      {can("webhooks:create") && (
        <Section title="Nuevo webhook">
          <form
            onSubmit={(e) => {
              void create(e);
            }}
            noValidate
          >
            <Field label="Nombre del webhook" name="name" maxLength={120} required />
            <Field
              label="URL del receptor"
              name="url"
              type="url"
              hint="https; el host debe estar en la allowlist de salida del servidor."
              required
            />
            <Area
              label="Eventos (uno por línea, recurso.acción)"
              name="events"
              hint="Por ejemplo: client.updated"
            />
            <button className="gd-button" type="submit" disabled={action.busy}>
              Crear webhook
            </button>
          </form>
        </Section>
      )}
    </>
  );
}
