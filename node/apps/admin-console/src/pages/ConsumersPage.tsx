// Consumers (sistemas que llaman) y sources (sistemas que exponen APIs) del tenant.
import { useState, type SyntheticEvent } from "react";
import { page } from "../api/parse";
import { consumer, m2mSource } from "../api/models";
import { query, tenantPath } from "../api/http";
import {
  ActionStatus,
  ConfirmButton,
  DataTable,
  Field,
  IncludeDeletedToggle,
  LifecycleActions,
  Section,
  stateLabel,
} from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useList } from "../hooks/useList";
import { useSession } from "../state/session";

export function ConsumersPage() {
  const { api, can, tenantId } = useSession();
  const [withDeleted, setWithDeleted] = useState(false);
  const consumers = useList(
    (c) =>
      api.get(
        tenantPath(tenantId, `/consumers${query({ cursor: c, includeDeleted: withDeleted })}`),
        page(consumer),
      ),
    `consumers:${tenantId}:${String(withDeleted)}`,
  );
  const sources = useList(
    (c) =>
      api.get(
        tenantPath(tenantId, `/sources${query({ cursor: c, includeDeleted: withDeleted })}`),
        page(m2mSource),
      ),
    `sources:${tenantId}:${String(withDeleted)}`,
  );
  const action = useAction();

  async function create(
    event: SyntheticEvent<HTMLFormElement>,
    kind: "consumers" | "sources",
  ): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = data.get("name");
    const extra = data.get("extra");
    if (typeof name !== "string") return;
    const ok = await action.run(
      async () => {
        await api.post(tenantPath(tenantId, `/${kind}`), {
          name: name.trim(),
          ...(typeof extra === "string" && extra.trim() !== ""
            ? kind === "sources"
              ? { audience: extra.trim() }
              : { description: extra.trim() }
            : {}),
        });
      },
      kind === "consumers" ? "Consumer creado." : "Source creado.",
    );
    if (ok) {
      form.reset();
      (kind === "consumers" ? consumers : sources).reload();
    }
  }

  return (
    <>
      <ActionStatus action={action} />
      <Section title="Consumers">
        <IncludeDeletedToggle checked={withDeleted} onChange={setWithDeleted} />
        <DataTable
          caption="Consumers"
          list={consumers}
          rowKey={(c) => c.id}
          columns={[
            { header: "Nombre", cell: (c) => c.name },
            { header: "Descripción", cell: (c) => c.description ?? "—" },
            { header: "Estado", cell: (c) => stateLabel(c.status, c.deletedAt) },
            {
              header: "Acciones",
              cell: (c) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={`consumer ${c.name}`}
                    status={c.status}
                    deletedAt={c.deletedAt}
                    inactive="suspended"
                    canUpdate={can("consumers:update")}
                    busy={action.busy}
                    onStatus={(status) => {
                      void action
                        .run(
                          async () => {
                            await api.patch(
                              tenantPath(tenantId, `/consumers/${encodeURIComponent(c.id)}`),
                              { status },
                            );
                          },
                          status === "active" ? "Consumer activado." : "Consumer inactivado.",
                        )
                        .then(consumers.reload);
                    }}
                    onRestore={() => {
                      void action
                        .run(async () => {
                          await api.post(
                            tenantPath(tenantId, `/consumers/${encodeURIComponent(c.id)}/restore`),
                          );
                        }, "Consumer restaurado.")
                        .then(consumers.reload);
                    }}
                  />
                  {c.deletedAt === null && can("consumers:delete") && (
                    <ConfirmButton
                      label={`Eliminar consumer ${c.name}`}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(
                              tenantPath(tenantId, `/consumers/${encodeURIComponent(c.id)}`),
                            );
                          }, "Consumer eliminado.")
                          .then(consumers.reload);
                      }}
                    />
                  )}
                </span>
              ),
            },
          ]}
        />
        {can("consumers:create") && (
          <form
            onSubmit={(e) => {
              void create(e, "consumers");
            }}
            noValidate
          >
            <Field label="Nombre del consumer" name="name" maxLength={64} required />
            <Field label="Descripción del consumer" name="extra" maxLength={500} />
            <button className="gd-button" type="submit" disabled={action.busy}>
              Crear consumer
            </button>
          </form>
        )}
      </Section>
      <Section title="Sources">
        <DataTable
          caption="Sources"
          list={sources}
          rowKey={(s) => s.id}
          columns={[
            { header: "Nombre", cell: (s) => s.name },
            { header: "Audiencia", cell: (s) => <code>{s.audience}</code> },
            { header: "Estado", cell: (s) => stateLabel(s.status, s.deletedAt) },
            {
              header: "Acciones",
              cell: (s) => (
                <span className="gd-row-actions">
                  <LifecycleActions
                    name={`source ${s.name}`}
                    status={s.status}
                    deletedAt={s.deletedAt}
                    inactive="suspended"
                    canUpdate={can("sources:update")}
                    busy={action.busy}
                    onStatus={(status) => {
                      void action
                        .run(
                          async () => {
                            await api.patch(
                              tenantPath(tenantId, `/sources/${encodeURIComponent(s.id)}`),
                              { status },
                            );
                          },
                          status === "active" ? "Source activado." : "Source inactivado.",
                        )
                        .then(sources.reload);
                    }}
                    onRestore={() => {
                      void action
                        .run(async () => {
                          await api.post(
                            tenantPath(tenantId, `/sources/${encodeURIComponent(s.id)}/restore`),
                          );
                        }, "Source restaurado.")
                        .then(sources.reload);
                    }}
                  />
                  {s.deletedAt === null && can("sources:delete") && (
                    <ConfirmButton
                      label={`Eliminar source ${s.name}`}
                      onConfirm={() => {
                        void action
                          .run(async () => {
                            await api.delete(
                              tenantPath(tenantId, `/sources/${encodeURIComponent(s.id)}`),
                            );
                          }, "Source eliminado.")
                          .then(sources.reload);
                      }}
                    />
                  )}
                </span>
              ),
            },
          ]}
        />
        {can("sources:create") && (
          <form
            onSubmit={(e) => {
              void create(e, "sources");
            }}
            noValidate
          >
            <Field label="Nombre del source" name="name" maxLength={64} required />
            <Field label="Audiencia del source" name="extra" maxLength={512} required />
            <button className="gd-button" type="submit" disabled={action.busy}>
              Crear source
            </button>
          </form>
        )}
      </Section>
    </>
  );
}
